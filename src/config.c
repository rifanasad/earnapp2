/* config.c — authentic unauthenticated SDK endpoints.
 *
 * From RESEARCH.md: the official SDK fetches
 *   GET clientsdk.bright-sdk.com/sdk_config_<platform>.json?appid=&ver=
 * (gated only on appid + ver) and decodes an UNSIGNED base64-shift cloud config
 * from cdn-cloud.b-cdn.net. These carry the real handling parameters:
 * activity_intervals, monitor_heartbeat_interval, slaves_limit, active_limit,
 * and idle_metrics (cpu/mem/battery eligibility thresholds).
 *
 * Called from the daemon at startup and re-read on a timer, exactly like the
 * SDK's own config pull. All functions are portable C (no JSON lib beyond our
 * own parser) and safe when the endpoints are unreachable. */

#define _GNU_SOURCE
#include "eapp.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <ctype.h>

/* ---- defaults if the endpoint is unreachable (documented webos values) ---- */
static void config_defaults(sdk_config_t *cfg) {
    memset(cfg, 0, sizeof(*cfg));
    cfg->monitor_heartbeat_interval = 600000;
    cfg->activity_interval_ms       = 600000;
    cfg->slaves_limit = 3;
    cfg->active_limit = 2;
    /* idle_metrics defaults: eligibility is cpu/mem/battery based. */
    cfg->max_cpu_usage    = 70;
    cfg->max_mem_usage    = 90;
    cfg->min_battery      = 0.2;
    cfg->idle_timeout     = 30;
    cfg->not_idle_timeout = 10;
    cfg->loaded = 0;
}

/* Parse durations like "10m", "3h", "24h", "5m", "600s", "2d" into ms. */
static long parse_duration_ms(const char *s) {
    if (!s || !s[0]) return 0;
    char *end = NULL;
    double val = strtod(s, &end);
    if (end == s || val <= 0) return 0;
    while (*end == ' ') end++;
    double mult;
    if (*end == '\0' || strcasecmp(end, "ms") == 0) mult = 1.0;
    else if (strcasecmp(end, "s") == 0) mult = 1000.0;
    else if (strcasecmp(end, "m") == 0) mult = 60000.0;
    else if (strcasecmp(end, "h") == 0) mult = 3600000.0;
    else if (strcasecmp(end, "d") == 0) mult = 86400000.0;
    else return 0;
    double ms = val * mult;
    if (ms < 1000.0) ms = 1000.0;
    if (ms > 7.0 * 86400000.0) ms = 7.0 * 86400000.0;
    return (long)ms;
}

/* ---- sdk_config ---- */

int config_fetch(sdk_config_t *cfg, const char *appid, const char *ver) {
    if (!cfg) return -1;
    config_defaults(cfg);
    if (!appid || !ver) return -1;

    tls_ctx_t *ctx = tls_ctx_create(1, 1);
    if (!ctx) return -1;
    tls_conn_t *conn = tls_connect_sni(ctx, "clientsdk.bright-sdk.com",
                                       "clientsdk.bright-sdk.com", 443, 15);
    if (!conn) { tls_ctx_free(ctx); return -1; }

    char path[EAPP_MAX_URL];
    int pl = snprintf(path, sizeof(path),
                      "/sdk_config_webos.json?appid=%s&ver=%s", appid, ver);
    if (pl <= 0 || pl >= (int)sizeof(path)) {
        tls_close(conn); tls_ctx_free(ctx); return -1;
    }

    http_resp_t resp = {0};
    int rc = http_request(conn, "GET", path, "clientsdk.bright-sdk.com",
                          "application/json", NULL, 0, EAPP_UA, &resp);
    tls_close(conn);
    tls_ctx_free(ctx);
    if (rc != 0 || resp.status_code != 200) {
        log_warn("config_fetch: sdk_config status=%d rc=%d, using defaults",
                 resp.status_code, rc);
        http_resp_free(&resp);
        return -1;
    }

    json_value_t *root = json_parse(resp.body.data ? resp.body.data : "{}");
    http_resp_free(&resp);
    if (!root) { log_warn("config_fetch: parse failed, using defaults"); return -1; }

    json_value_t *sh = json_get_object(root, "sharing");
    if (sh) {
        double v;
        v = json_get_number(sh, "monitor_heartbeat_interval", 0);
        if (v >= 1000 && v <= 86400000 * 7.0)
            cfg->monitor_heartbeat_interval = (long)v;
        v = json_get_number(sh, "slaves_limit", 0);
        if (v >= 1 && v <= 1000) cfg->slaves_limit = (int)v;
        v = json_get_number(sh, "active_limit", 0);
        if (v >= 1 && v <= 1000) cfg->active_limit = (int)v;

        json_value_t *ai = json_get_object(sh, "activity_intervals");
        if (ai) {
            /* Role-specific intervals; keep the master interval policy
             * (most frequent heartbeat) and fall back through other roles. */
            const char *roles[] = { "master", "agent", "slave" };
            for (size_t r = 0; r < sizeof(roles) / sizeof(roles[0]); r++) {
                const char *s = json_get_string(ai, roles[r]);
                long ms = parse_duration_ms(s);
                if (ms > 0) { cfg->activity_interval_ms = ms; break; }
            }
        }
    }

    json_value_t *im = json_get_object(root, "idle_metrics");
    if (im) {
        double v;
        v = json_get_number(im, "max_cpu_usage", 0);
        if (v > 0 && v <= 100) cfg->max_cpu_usage = (int)v;
        v = json_get_number(im, "max_mem_usage", 0);
        if (v > 0 && v <= 100) cfg->max_mem_usage = (int)v;
        v = json_get_number(im, "min_battery", -1);
        if (v > 0 && v <= 1.0) cfg->min_battery = v;
        else if (v > 1.0 && v <= 100.0) cfg->min_battery = v / 100.0;
        v = json_get_number(im, "idle_timeout", 0);
        if (v > 0 && v <= 86400) cfg->idle_timeout = (int)v;
        v = json_get_number(im, "not_idle_timeout", 0);
        if (v > 0 && v <= 86400) cfg->not_idle_timeout = (int)v;
    }

    cfg->loaded = 1;
    status_configure(cfg->max_cpu_usage, cfg->max_mem_usage, cfg->min_battery);
    json_free(root);
    log_info("config: sdk_config ok heartbeat=%ldms activity=%ldms slaves=%d active=%d cpu<%d%% mem<%d%% battery>=%.2f",
             cfg->monitor_heartbeat_interval, cfg->activity_interval_ms,
             cfg->slaves_limit, cfg->active_limit,
             cfg->max_cpu_usage, cfg->max_mem_usage, cfg->min_battery);
    return 0;
}

/* ---- cloud_config (unsigned base64-shift) ---- */

static int b64_val(unsigned char c) {
    if (c >= 'A' && c <= 'Z') return c - 'A';
    if (c >= 'a' && c <= 'z') return c - 'a' + 26;
    if (c >= '0' && c <= '9') return c - '0' + 52;
    if (c == '+') return 62;
    if (c == '/') return 63;
    return -1;
}

/* Faithful reimplementation of the SDK's util.decode_base64_shift:
 * rotate the last 3 characters before any '=' padding to the front, then
 * decode standard base64. Rejects malformed input instead of silently
 * skipping invalid characters. */
char *config_decode_cloud(const char *b64) {
    if (!b64 || !b64[0]) return NULL;

    /* Strip whitespace first so padding/shift positions are not skewed. */
    size_t in_len = strlen(b64);
    char *clean = malloc(in_len + 1);
    if (!clean) return NULL;
    size_t n = 0;
    for (size_t i = 0; i < in_len; i++) {
        unsigned char c = (unsigned char)b64[i];
        if (c == '\n' || c == '\r' || c == ' ' || c == '\t') continue;
        clean[n++] = (char)c;
    }
    clean[n] = '\0';
    if (n < 4) { free(clean); return NULL; }

    const char *eq = strchr(clean, '=');
    size_t e = eq ? (size_t)(eq - clean) : n;
    if (e < 3) { free(clean); return NULL; }

    char *s = malloc(n + 1);
    if (!s) { free(clean); return NULL; }
    /* chars [e-3,e) move to the front, then [0,e-3), then any padding */
    memcpy(s, clean + (e - 3), 3);
    memcpy(s + 3, clean, e - 3);
    if (e < n) memcpy(s + e, clean + e, n - e);
    s[n] = '\0';
    free(clean);

    if (n % 4 != 0) { free(s); return NULL; }

    size_t pad = 0;
    if (n >= 1 && s[n - 1] == '=') pad++;
    if (n >= 2 && s[n - 2] == '=') pad++;
    if (pad > 2) { free(s); return NULL; }
    size_t data_chars = n - pad;

    /* Validate alphabet and padding placement. */
    for (size_t i = 0; i < data_chars; i++) {
        if (s[i] == '=' || b64_val((unsigned char)s[i]) < 0) { free(s); return NULL; }
    }
    for (size_t i = data_chars; i < n; i++) {
        if (s[i] != '=') { free(s); return NULL; }
    }
    if (data_chars % 4 == 1) { free(s); return NULL; }

    size_t out_cap = (n / 4) * 3;
    unsigned char *out = malloc(out_cap + 1);
    if (!out) { free(s); return NULL; }

    size_t o = 0;
    int quad[4], qn = 0;
    for (size_t i = 0; i < data_chars; i++) {
        quad[qn++] = b64_val((unsigned char)s[i]);
        if (qn == 4) {
            out[o++] = (unsigned char)((quad[0] << 2) | (quad[1] >> 4));
            out[o++] = (unsigned char)((quad[1] << 4) | (quad[2] >> 2));
            out[o++] = (unsigned char)((quad[2] << 6) | quad[3]);
            qn = 0;
        }
    }
    if (qn == 2) {
        out[o++] = (unsigned char)((quad[0] << 2) | (quad[1] >> 4));
    } else if (qn == 3) {
        out[o++] = (unsigned char)((quad[0] << 2) | (quad[1] >> 4));
        out[o++] = (unsigned char)((quad[1] << 4) | (quad[2] >> 2));
    }
    out[o] = '\0';
    free(s);

    char *result = malloc(o + 1);
    if (!result) { free(out); return NULL; }
    memcpy(result, out, o);
    result[o] = '\0';
    free(out);
    return result;
}

int config_fetch_cloud(char **json_out, size_t *len_out) {
    if (!json_out || !len_out) return -1;
    *json_out = NULL;
    *len_out = 0;

    tls_ctx_t *ctx = tls_ctx_create(1, 1);
    if (!ctx) return -1;
    tls_conn_t *conn = tls_connect_sni(ctx, "cdn-cloud.b-cdn.net",
                                       "cdn-cloud.b-cdn.net", 443, 15);
    if (!conn) { tls_ctx_free(ctx); return -1; }

    http_resp_t resp = {0};
    int rc = http_request(conn, "GET", "/static/cloud_config.dat",
                          "cdn-cloud.b-cdn.net", NULL, NULL, 0, EAPP_UA, &resp);
    tls_close(conn);
    tls_ctx_free(ctx);
    if (rc != 0 || resp.status_code != 200) {
        http_resp_free(&resp);
        return -1;
    }

    char *decoded = config_decode_cloud(resp.body.data ? resp.body.data : "");
    http_resp_free(&resp);
    if (!decoded) return -1;

    *len_out = strlen(decoded);
    *json_out = decoded;
    log_info("config: cloud_config decoded (%zu bytes)", *len_out);
    return 0;
}
