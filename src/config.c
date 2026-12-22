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
#include <unistd.h>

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

/* ---- sdk_config ---- */

int config_fetch(sdk_config_t *cfg, const char *appid, const char *ver) {
    if (!cfg) return -1;
    config_defaults(cfg);
    if (!appid || !ver) return -1;

    tls_ctx_t *ctx = tls_ctx_create(0, 0);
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

    http_resp_t resp;
    buf_init(&resp.headers, 2048);
    buf_init(&resp.body, 8192);
    int rc = http_request(conn, "GET", path, "clientsdk.bright-sdk.com",
                          "application/json", NULL, 0, EAPP_UA, &resp);
    tls_close(conn);
    tls_ctx_free(ctx);
    if (rc != 0 || resp.status_code != 200) {
        http_resp_free(&resp);
        log_warn("config_fetch: sdk_config status=%d, using defaults", resp.status_code);
        return -1;
    }

    if (resp.body.len > 0) {
        resp.body.data[resp.body.len] = '\0';
    }
    json_value_t *root = json_parse(resp.body.data ? resp.body.data : "{}");
    http_resp_free(&resp);
    if (!root) { log_warn("config_fetch: parse failed, using defaults"); return -1; }

    json_value_t *sh = json_get_object(root, "sharing");
    if (sh) {
        long v;
        if ((v = json_get_int(sh, "monitor_heartbeat_interval")) > 0)
            cfg->monitor_heartbeat_interval = v;
        if ((v = json_get_int(sh, "slaves_limit")) > 0)
            cfg->slaves_limit = (int)v;
        if ((v = json_get_int(sh, "active_limit")) > 0)
            cfg->active_limit = (int)v;

        json_value_t *ai = json_get_object(sh, "activity_intervals");
        if (ai) {
            const char *master = json_get_string(ai, "master");
            long ms = 0;
            if (master && strcmp(master, "10m") == 0) ms = 600000;
            else if (master && strcmp(master, "3h") == 0) ms = 10800000;
            else if (master && strcmp(master, "24h") == 0) ms = 86400000;
            else if (master && strcmp(master, "5m") == 0) ms = 300000;
            if (ms > 0) cfg->activity_interval_ms = ms;
        }
    }

    json_value_t *im = json_get_object(root, "idle_metrics");
    if (im) {
        int v;
        if ((v = json_get_int(im, "max_cpu_usage")) > 0) cfg->max_cpu_usage = v;
        if ((v = json_get_int(im, "max_mem_usage")) > 0) cfg->max_mem_usage = v;
        long b;
        if ((b = json_get_int(im, "min_battery")) > 0 && b < 100) cfg->min_battery = (double)b / 100.0;
        if ((v = json_get_int(im, "idle_timeout")) > 0) cfg->idle_timeout = v;
        if ((v = json_get_int(im, "not_idle_timeout")) > 0) cfg->not_idle_timeout = v;
    }

    cfg->loaded = 1;
    json_free(root);
    log_info("config: sdk_config ok heartbeat=%ldms activity=%ldms slaves=%d active=%d cpu<%d%% mem<%d%%",
             cfg->monitor_heartbeat_interval, cfg->activity_interval_ms,
             cfg->slaves_limit, cfg->active_limit,
             cfg->max_cpu_usage, cfg->max_mem_usage);
    return 0;
}

/* ---- cloud_config (unsigned base64-shift) ---- */

/* Faithful reimplementation of the SDK's util.decode_base64_shift:
 * rotate the last 3 characters before any '=' padding to the front. */
char *config_decode_cloud(const char *b64) {
    if (!b64 || !b64[0]) return NULL;
    size_t n = strlen(b64);
    if (n < 4) return NULL;

    char *s = malloc(n + 1);
    if (!s) return NULL;

    const char *eq = strchr(b64, '=');
    if (!eq) {
        /* no padding: last 3 chars move to the front */
        memcpy(s, b64 + (n - 3), 3);
        memcpy(s + 3, b64, n - 3);
        s[n] = '\0';
    } else {
        size_t e = (size_t)(eq - b64);
        if (e < 3) { free(s); return NULL; }
        /* chars [e-3,e) move to the front, then [0,e-3), then the padding */
        memcpy(s, b64 + (e - 3), 3);
        memcpy(s + 3, b64, e - 3);
        memcpy(s + 3 + (e - 3), b64 + e, n - e + 1);
    }

    /* strip whitespace so the decoder never sees an invalid char */
    size_t w = 0;
    for (size_t i = 0; s[i]; i++)
        if (s[i] != '\n' && s[i] != '\r' && s[i] != ' ' && s[i] != '\t')
            s[w++] = s[i];
    s[w] = '\0';

    if (w % 4) { free(s); return NULL; }

    size_t out_len = (w / 4) * 3;
    if (w >= 1 && s[w-1] == '=') out_len--;
    if (w >= 2 && s[w-2] == '=') out_len--;

    unsigned char *out = malloc(out_len + 1);
    if (!out) { free(s); return NULL; }

    static const int dec[256] = {
        /* minimal base64 table, filled at runtime below on first use */
    };
    (void)dec;

    /* portable decoder without depending on external libs */
    int T[256];
    for (int i = 0; i < 256; i++) T[i] = -1;
    const char *alpha = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    for (int i = 0; i < 64; i++) T[(unsigned char)alpha[i]] = i;

    size_t o = 0;
    int quad[4], qn = 0;
    for (size_t i = 0; i < w; i++) {
        int c = T[(unsigned char)s[i]];
        if (c < 0) continue;
        quad[qn++] = c;
        if (qn == 4) {
            out[o++] = (unsigned char)((quad[0] << 2) | (quad[1] >> 4));
            out[o++] = (unsigned char)((quad[1] << 4) | (quad[2] >> 2));
            out[o++] = (unsigned char)((quad[2] << 6) | quad[3]);
            qn = 0;
        }
    }
    if (qn >= 2) {
        out[o++] = (unsigned char)((quad[0] << 2) | (quad[1] >> 4));
    }
    if (qn >= 3) {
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

    tls_ctx_t *ctx = tls_ctx_create(0, 0);
    if (!ctx) return -1;
    tls_conn_t *conn = tls_connect_sni(ctx, "cdn-cloud.b-cdn.net",
                                       "cdn-cloud.b-cdn.net", 443, 15);
    if (!conn) { tls_ctx_free(ctx); return -1; }

    http_resp_t resp;
    buf_init(&resp.headers, 2048);
    buf_init(&resp.body, 16384);
    int rc = http_request(conn, "GET", "/static/cloud_config.dat",
                          "cdn-cloud.b-cdn.net", NULL, NULL, 0, EAPP_UA, &resp);
    tls_close(conn);
    tls_ctx_free(ctx);
    if (rc != 0 || resp.status_code != 200) {
        http_resp_free(&resp);
        return -1;
    }

    if (resp.body.len > 0) resp.body.data[resp.body.len] = '\0';
    char *decoded = config_decode_cloud(resp.body.data ? resp.body.data : "");
    http_resp_free(&resp);
    if (!decoded) return -1;

    *len_out = strlen(decoded);
    *json_out = decoded;
    log_info("config: cloud_config decoded (%zu bytes)", *len_out);
    return 0;
}