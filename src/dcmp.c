/*
 * dcmp.c — DCMP worker protocol skeleton (see include/dcmp.h for scope).
 *
 * Pure C11, depends only on the repo's json/log utilities (src/common.c,
 * src/util.c) and the qwen2 engine (src/qwen2.c) for the GPU-runtime marker
 * re-verify. Single-threaded step loop; the real WSS transport plugs in
 * later through dcmp_transport_t.
 *
 * Fidelity notes (from the official-client recon, CATATAN.md §12):
 *   - log lines mirror observed official strings ("Backend unreachable -
 *     result buffered for redelivery", "Redelivering buffered results",
 *     "Task refused - the cpu is in use by its owner", "GPU runtime marker
 *     re-verify", "refusing to answer with simulated output")
 *   - telemetry fields: cpu_usage, memory_usage, gpu_usage, gpu_memory_usage,
 *     power_watts (+ POWER_REPORT)
 *   - tokens travel out-of-band (transport), never in messages or logs
 */
#define _GNU_SOURCE
#include "dcmp.h"

#include <errno.h>
#include <math.h>
#include <stdarg.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>

#include "eapp.h"
#include "qwen2.h"

#include <openssl/evp.h>
#include <openssl/rand.h>
#include <openssl/sha.h>

#define DCMP_BACKOFF_MS 5000
#define DCMP_MSG_CAP 8192

/* ------------------------------------------------------------------ helpers */

static void cfg_set(char *dst, size_t cap, const char *src)
{
    if (!dst || cap == 0)
        return;
    if (!src) {
        dst[0] = '\0';
        return;
    }
    snprintf(dst, cap, "%s", src);
}

/* Minimal JSON string escaping into dst; returns length or -1 on truncation. */
static int json_escape_into(char *dst, size_t cap, const char *src)
{
    size_t o = 0;
    if (!src)
        src = "";
    for (; *src; src++) {
        unsigned char c = (unsigned char)*src;
        const char *rep = NULL;
        char tmp[8];
        switch (c) {
        case '"':  rep = "\\\""; break;
        case '\\': rep = "\\\\"; break;
        case '\n': rep = "\\n";  break;
        case '\r': rep = "\\r";  break;
        case '\t': rep = "\\t";  break;
        default:
            if (c < 0x20) {
                snprintf(tmp, sizeof(tmp), "\\u%04x", c);
                rep = tmp;
            } else {
                if (o + 1 >= cap)
                    return -1;
                dst[o++] = (char)c;
                continue;
            }
        }
        size_t rl = strlen(rep);
        if (o + rl >= cap)
            return -1;
        memcpy(dst + o, rep, rl);
        o += rl;
    }
    dst[o] = '\0';
    return (int)o;
}

static long long now_ms(void)
{
    return (long long)time_ms();
}

/* Test hook: >= 0 overrides every /proc/loadavg read (deterministic r973 and
 * telemetry tests on loaded machines, where real loadavg can exceed the
 * threshold boundaries under test); < 0 (default) = read real /proc/loadavg. */
static double g_load_override = -1.0;

void dcmp_set_loadavg_override(double v) { g_load_override = v; }

/* Read first double of /proc/loadavg; returns 0 on failure. */
static int read_loadavg(double *out)
{
    *out = 0;
    if (g_load_override >= 0.0) {
        *out = g_load_override;
        return 1;
    }
    FILE *f = fopen("/proc/loadavg", "r");
    if (!f)
        return 0;
    double v;
    int ok = (fscanf(f, "%lf", &v) == 1);
    fclose(f);
    if (ok)
        *out = v;
    return ok;
}

static long online_cores(void)
{
    long n = sysconf(_SC_NPROCESSORS_ONLN);
    return n > 0 ? n : 1;
}

/* ------------------------------------------------------------------ config */

void dcmp_config_defaults(dcmp_config_t *c)
{
    if (!c)
        return;
    memset(c, 0, sizeof(*c));
    cfg_set(c->gate_host, sizeof(c->gate_host), "gate.dcmp.brightdata.com");
    c->gate_port = 443;
    cfg_set(c->engine, sizeof(c->engine), "cpu");
    c->claim_cpu_cores = (int)online_cores();
    c->claim_mem_mb = 0; /* filled from meminfo below if possible */
    c->telemetry_interval_s = 60;
    c->heartbeat_interval_s = 30;
    c->r973_threshold_pct = 20;
    c->probe_verify = 1;
    cfg_set(c->probe_model_path, sizeof(c->probe_model_path),
            "tests/data/qwen2_probe.bin");
    cfg_set(c->result_buffer_path, sizeof(c->result_buffer_path),
            "dcmp_results.jsonl");
    cfg_set(c->sdk_token_env, sizeof(c->sdk_token_env), "DCMP_SDK_TOKEN");
    cfg_set(c->dcmp_token_env, sizeof(c->dcmp_token_env), "DCMP_TOKEN");
    /* seed mem claim from the host */
    dcmp_telemetry_t t;
    if (dcmp_sample_telemetry(c, &t) == 0 && t.mem_total_mb > 0)
        c->claim_mem_mb = (int)t.mem_total_mb;
}

int dcmp_config_load_json(dcmp_config_t *c, const char *json_text)
{
    if (!c || !json_text)
        return -1;
    json_value_t *root = json_parse(json_text);
    if (!root)
        return -1;
    const char *s;
    int i;
    if ((s = json_get_string(root, "gate_host")))
        cfg_set(c->gate_host, sizeof(c->gate_host), s);
    if ((i = json_get_int(root, "gate_port")))
        c->gate_port = i;
    if ((s = json_get_string(root, "device_id")))
        cfg_set(c->device_id, sizeof(c->device_id), s);
    if ((s = json_get_string(root, "uuid")))
        cfg_set(c->uuid, sizeof(c->uuid), s);
    if ((s = json_get_string(root, "engine")))
        cfg_set(c->engine, sizeof(c->engine), s);
    if ((i = json_get_int(root, "claim_cpu_cores")))
        c->claim_cpu_cores = i;
    if ((i = json_get_int(root, "claim_mem_mb")))
        c->claim_mem_mb = i;
    if (json_get_object(root, "claims") || json_get_int(root, "claim_gpu_present") ||
        json_get_bool(root, "claim_gpu_present"))
        c->claim_gpu_present = json_get_bool(root, "claim_gpu_present");
    if ((s = json_get_string(root, "claim_gpu_name")))
        cfg_set(c->claim_gpu_name, sizeof(c->claim_gpu_name), s);
    if ((i = json_get_int(root, "claim_gpu_mem_mb")))
        c->claim_gpu_mem_mb = i;
    if ((s = json_get_string(root, "result_buffer_path")))
        cfg_set(c->result_buffer_path, sizeof(c->result_buffer_path), s);
    if ((i = json_get_int(root, "telemetry_interval_s")))
        c->telemetry_interval_s = i;
    if ((i = json_get_int(root, "heartbeat_interval_s")))
        c->heartbeat_interval_s = i;
    if ((i = json_get_int(root, "r973_threshold_pct")))
        c->r973_threshold_pct = i;
    if ((s = json_get_string(root, "r973_flag_path")))
        cfg_set(c->r973_flag_path, sizeof(c->r973_flag_path), s);
    if (json_get_bool(root, "probe_verify") || json_get_int(root, "probe_verify"))
        c->probe_verify = json_get_bool(root, "probe_verify");
    if ((s = json_get_string(root, "probe_model_path")))
        cfg_set(c->probe_model_path, sizeof(c->probe_model_path), s);
    if ((s = json_get_string(root, "sdk_token_env")))
        cfg_set(c->sdk_token_env, sizeof(c->sdk_token_env), s);
    if ((s = json_get_string(root, "dcmp_token_env")))
        cfg_set(c->dcmp_token_env, sizeof(c->dcmp_token_env), s);
    if (json_get_bool(root, "mock_mode") || json_get_int(root, "mock_mode"))
        c->mock_mode = json_get_bool(root, "mock_mode");
    json_free(root);
    return 0;
}

/* ------------------------------------------------------------------ telemetry */

int dcmp_sample_telemetry(const dcmp_config_t *cfg, dcmp_telemetry_t *t)
{
    (void)cfg;
    if (!t)
        return -1;
    memset(t, 0, sizeof(*t));

    double l1 = 0;
    if (read_loadavg(&l1)) {
        t->cpu_usage = l1 * 100.0 / (double)online_cores();
        if (t->cpu_usage < 0)
            t->cpu_usage = 0;
        if (t->cpu_usage > 100)
            t->cpu_usage = 100;
    }

    FILE *f = fopen("/proc/meminfo", "r");
    if (f) {
        char line[256];
        long total = 0, avail = 0;
        while (fgets(line, sizeof(line), f)) {
            char key[32];
            long val;
            char unit[16];
            if (sscanf(line, "%31[^:]: %ld %15s", key, &val, unit) == 3) {
                if (strcmp(key, "MemTotal") == 0)
                    total = val;
                else if (strcmp(key, "MemAvailable") == 0)
                    avail = val;
            }
        }
        fclose(f);
        if (total > 0) {
            t->mem_total_mb = total / 1024;
            long used = total - (avail > 0 ? avail : 0);
            if (used < 0)
                used = 0;
            t->mem_used_mb = used / 1024;
            t->mem_usage = (double)used * 100.0 / (double)total;
        }
    }
    /* GPU + power: no sensor in the skeleton — reported as 0 (honest). */
    return 0;
}

/* ------------------------------------------------------------------ R-973 owner guard */

int dcmp_r973_owner_busy(const dcmp_config_t *cfg)
{
    if (!cfg)
        return 0;
    if (cfg->r973_flag_path[0] && access(cfg->r973_flag_path, F_OK) == 0)
        return 1;
    double l1 = 0;
    if (!read_loadavg(&l1))
        return 0; /* unknown load => do not block on it alone */
    double pct = l1 * 100.0 / (double)online_cores();
    return pct >= (double)cfg->r973_threshold_pct;
}

/* ------------------------------------------------------------------ result buffer */

struct dcmp_result_buf {
    char *path;
    char **lines;
    size_t count;
    size_t cap;
};

static void rbuf_rewrite(dcmp_result_buf_t *b)
{
    FILE *f = fopen(b->path, "w");
    if (!f)
        return;
    for (size_t i = 0; i < b->count; i++) {
        fputs(b->lines[i], f);
        fputc('\n', f);
    }
    fclose(f);
}

dcmp_result_buf_t *dcmp_result_buf_open(const char *path)
{
    if (!path || !path[0])
        return NULL;
    dcmp_result_buf_t *b = calloc(1, sizeof(*b));
    if (!b)
        return NULL;
    b->path = strdup(path);
    if (!b->path) {
        free(b);
        return NULL;
    }
    FILE *f = fopen(path, "r");
    if (f) {
        char buf[DCMP_MSG_CAP];
        while (fgets(buf, sizeof(buf), f)) {
            size_t n = strlen(buf);
            while (n && (buf[n - 1] == '\n' || buf[n - 1] == '\r'))
                buf[--n] = '\0';
            if (n == 0)
                continue;
            /* skip corrupt lines (must parse as a JSON object) */
            json_value_t *probe = json_parse(buf);
            if (!probe) {
                log_warn("dcmp: result buffer: skipping corrupt line in %s", path);
                continue;
            }
            json_free(probe);
            if (b->count == b->cap) {
                size_t nc = b->cap ? b->cap * 2 : 8;
                char **nl = realloc(b->lines, nc * sizeof(*nl));
                if (!nl)
                    break;
                b->lines = nl;
                b->cap = nc;
            }
            b->lines[b->count] = strdup(buf);
            if (!b->lines[b->count])
                break;
            b->count++;
        }
        fclose(f);
    }
    return b;
}

void dcmp_result_buf_close(dcmp_result_buf_t *b)
{
    if (!b)
        return;
    for (size_t i = 0; i < b->count; i++)
        free(b->lines[i]);
    free(b->lines);
    free(b->path);
    free(b);
}

int dcmp_result_buf_append(dcmp_result_buf_t *b, const char *message_json)
{
    if (!b || !message_json || !message_json[0])
        return -1;
    /* store as one line: strip embedded newlines */
    char *line = strdup(message_json);
    if (!line)
        return -1;
    for (char *p = line; *p; p++)
        if (*p == '\n' || *p == '\r')
            *p = ' ';
    if (b->count == b->cap) {
        size_t nc = b->cap ? b->cap * 2 : 8;
        char **nl = realloc(b->lines, nc * sizeof(*nl));
        if (!nl) {
            free(line);
            return -1;
        }
        b->lines = nl;
        b->cap = nc;
    }
    b->lines[b->count++] = line;
    rbuf_rewrite(b);
    return 0;
}

int dcmp_result_buf_count(dcmp_result_buf_t *b)
{
    return b ? (int)b->count : -1;
}

int dcmp_result_buf_pop(dcmp_result_buf_t *b, char *job_id, size_t jcap,
                        char *message_out, size_t mcap)
{
    if (!b || b->count == 0)
        return 0;
    if (job_id && jcap) {
        job_id[0] = '\0';
        json_value_t *v = json_parse(b->lines[0]);
        if (v) {
            const char *j = json_get_string(v, "job_id");
            if (j)
                snprintf(job_id, jcap, "%s", j);
            json_free(v);
        }
    }
    if (message_out && mcap)
        snprintf(message_out, mcap, "%s", b->lines[0]);
    return 1;
}

int dcmp_result_buf_drop_head(dcmp_result_buf_t *b)
{
    if (!b || b->count == 0)
        return -1;
    free(b->lines[0]);
    memmove(&b->lines[0], &b->lines[1], (b->count - 1) * sizeof(*b->lines));
    b->count--;
    rbuf_rewrite(b);
    return 0;
}

/* ------------------------------------------------------------------ messages */

/* UUID v4 (RFC 4122) for per-message correlation ids. */
static void dcmp_uuid_v4(char *out)
{
    unsigned char b[16];
    if (RAND_bytes(b, sizeof(b)) != 1) {
        for (int i = 0; i < 16; i++)
            b[i] = (unsigned char)(rand() & 0xff);
    }
    b[6] = (unsigned char)((b[6] & 0x0f) | 0x40); /* version 4 */
    b[8] = (unsigned char)((b[8] & 0x3f) | 0x80); /* variant 10xx */
    snprintf(out, 37,
             "%02x%02x%02x%02x-%02x%02x-%02x%02x-%02x%02x-"
             "%02x%02x%02x%02x%02x%02x",
             b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7],
             b[8], b[9], b[10], b[11], b[12], b[13], b[14], b[15]);
}

/* base64url (RFC 4648 §5), no padding. */
static void dcmp_b64url(const unsigned char *in, int len, char *out)
{
    static const char T[] =
        "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    int i = 0, o = 0;
    while (i < len) {
        unsigned int v = (unsigned int)in[i] << 16;
        int rem = len - i;
        if (rem > 1) v |= (unsigned int)in[i + 1] << 8;
        if (rem > 2) v |= in[i + 2];
        out[o++] = T[(v >> 18) & 0x3F];
        out[o++] = T[(v >> 12) & 0x3F];
        if (rem > 1) out[o++] = T[(v >> 6) & 0x3F];
        if (rem > 2) out[o++] = T[v & 0x3F];
        i += 3;
    }
    out[o] = '\0';
}

/*
 * Device identity key = base64url(SHA-256(uuid)) — 43 chars, stable per device.
 * Derived from the device uuid (NOT a secret env token), so it is safe in the
 * REGISTER body; the token-hygiene self-test only forbids env-derived tokens.
 */
static void dcmp_device_key(const char *uuid, char *out)
{
    unsigned char hash[SHA256_DIGEST_LENGTH];
    SHA256((const unsigned char *)uuid, strlen(uuid), hash);
    dcmp_b64url(hash, (int)SHA256_DIGEST_LENGTH, out);
}

/*
 * REGISTER message — exact schema captured from the official SDK v1.9.72 running
 * against a local mock (see docs/dcmp_wire_schema.md). Envelope {id, payload,
 * timestamp, type}; type is UPPERCASE "REGISTER"; payload nests capabilities /
 * hardware / identity / sdk_version. The earlier flat lowercase "register" was
 * ignored by the gate (root cause of the live-gate silence).
 */
int dcmp_msg_register(char *buf, size_t cap, const dcmp_config_t *cfg,
                      const dcmp_telemetry_t *t)
{
    (void)t; /* captured REGISTER carries no telemetry; usage flows via heartbeat */
    if (!buf || !cfg)
        return -1;
    char eu[192], emsg[40], ekey[48], ecpumodel[160];
    if (json_escape_into(eu, sizeof(eu), cfg->uuid) < 0)
        return -1;
    dcmp_uuid_v4(emsg);
    dcmp_device_key(cfg->uuid, ekey);
    /* Plausible CPU model consistent with the claimed core count. */
    static const char CM[] = "Intel(R) Xeon(R) Platinum 8370C CPU @ 2.80GHz";
    if (json_escape_into(ecpumodel, sizeof(ecpumodel), CM) < 0)
        return -1;
    const char *gpu_backend = cfg->claim_gpu_present ? "cuda" : "cpu";
    double ram_gb = (double)cfg->claim_mem_mb / 1024.0;
    unsigned long long ts = (unsigned long long)now_ms();
    int n = snprintf(buf, cap,
        "{\"id\":\"%s\",\"payload\":{"
          "\"capabilities\":{"
            "\"audio_waveform\":true,\"can_inference\":true,\"can_train\":false,"
            "\"data_fetch\":true,\"data_url\":true,\"genai_ready\":false,"
            "\"gpu_backend\":\"%s\","
            "\"gpu_bootstrap\":{\"at_ms\":%llu,\"attempts\":[],\"code\":\"\","
              "\"state\":\"waiting\"},"
            "\"gpu_compute\":%s,\"gpu_runtime_version\":\"\","
            "\"image_transform\":true,\"load_progress\":true,"
            "\"max_batch_size\":8,\"max_model_size\":8587180032,"
            "\"ort_generate\":0,\"realtime\":1,\"residency_hold\":true,"
            "\"rt_multi_input\":true,\"rt_raw\":true,"
            "\"supported_formats\":[\"onnx\",\"libtorch\"],\"tdt_ready\":true"
          "},"
          "\"hardware\":{\"cpu_cores\":%d,\"cpu_model\":\"%s\","
            "\"platform\":\"linux\",\"ram_gb\":%.3f},"
          "\"identity\":{\"key\":\"%s\",\"uuid\":\"%s\",\"v\":1},"
          "\"sdk_version\":\"1.9.72\""
        "},"
        "\"timestamp\":%llu,"
        "\"type\":\"REGISTER\"}",
        emsg, gpu_backend, ts,
        cfg->claim_gpu_present ? "true" : "false",
        cfg->claim_cpu_cores, ecpumodel, ram_gb,
        ekey, eu, ts);
    return (n > 0 && (size_t)n < cap) ? n : -1;
}

int dcmp_msg_task_result(char *buf, size_t cap, const char *job_id,
                         const char *status, const char *output_json,
                         const char *engine)
{
    if (!buf || !job_id)
        return -1;
    char ej[192], es[32], ee[16];
    if (json_escape_into(ej, sizeof(ej), job_id) < 0)
        return -1;
    if (json_escape_into(es, sizeof(es), status ? status : "ok") < 0)
        return -1;
    if (json_escape_into(ee, sizeof(ee), engine ? engine : "cpu") < 0)
        return -1;
    if (!output_json || !output_json[0])
        output_json = "null";
    int n = snprintf(buf, cap,
        "{\"type\":\"task_result\",\"job_id\":\"%s\",\"status\":\"%s\","
        "\"output\":%s,\"engine\":\"%s\",\"ts\":%llu}",
        ej, es, output_json, ee, (unsigned long long)now_ms());
    return (n > 0 && (size_t)n < cap) ? n : -1;
}

int dcmp_msg_telemetry(char *buf, size_t cap, const dcmp_telemetry_t *t)
{
    if (!buf || !t)
        return -1;
    int n = snprintf(buf, cap,
        "{\"type\":\"usage\",\"cpu_usage\":%.2f,\"memory_usage\":%.2f,"
        "\"mem_used_mb\":%ld,\"mem_total_mb\":%ld,\"gpu_usage\":%.2f,"
        "\"gpu_memory_usage\":%ld,\"power_watts\":%.2f,\"ts\":%llu}",
        t->cpu_usage, t->mem_usage, t->mem_used_mb, t->mem_total_mb,
        t->gpu_usage, t->gpu_mem_mb, t->power_watts,
        (unsigned long long)now_ms());
    return (n > 0 && (size_t)n < cap) ? n : -1;
}

/*
 * HEARTBEAT — envelope format captured from the official SDK (post-registration).
 * The gate expects {id, payload:{...}, timestamp, type:"HEARTBEAT"} with cpu/memory
 * metrics folded into the payload. A flat lowercase {"type":"heartbeat"} is NOT
 * recognised: the gate then closes the session as "not-registered" (code 4001)
 * after its idle grace period. Shares are 1.0 and status "idle" while no task runs.
 */
int dcmp_msg_heartbeat(char *buf, size_t cap, const dcmp_telemetry_t *t)
{
    if (!buf || !t)
        return -1;
    char mid[40];
    dcmp_uuid_v4(mid);
    unsigned long long ts = (unsigned long long)now_ms();
    int n = snprintf(buf, cap,
        "{\"id\":\"%s\",\"payload\":{"
          "\"gpu_memory_free_mb\":%ld,\"gpu_memory_total_mb\":%ld,"
          "\"loaded_models\":[],"
          "\"metrics\":{\"cpu_usage\":%.2f,\"memory_usage\":%.2f},"
          "\"resource\":{\"cpu_share\":1.0,\"gpu_share\":1.0,"
            "\"memory_busy\":false,\"reason\":\"idle\"},"
          "\"rt_state\":{\"accepting\":true,\"batch_queued\":0,\"contract\":false,"
            "\"pools\":[],\"rt_queued\":0,\"running\":null},"
          "\"status\":\"idle\""
        "},"
        "\"timestamp\":%llu,"
        "\"type\":\"HEARTBEAT\"}",
        mid,
        (long)t->gpu_mem_mb, (long)t->gpu_mem_mb,
        t->cpu_usage, t->mem_usage,
        ts);
    return (n > 0 && (size_t)n < cap) ? n : -1;
}

int dcmp_msg_ack(char *buf, size_t cap, const char *type, const char *job_id)
{
    if (!buf)
        return -1;
    char et[64], ej[192];
    if (json_escape_into(et, sizeof(et), type ? type : "") < 0)
        return -1;
    if (json_escape_into(ej, sizeof(ej), job_id ? job_id : "") < 0)
        return -1;
    int n = snprintf(buf, cap,
        "{\"type\":\"cmd_ack\",\"cmd\":\"%s\",\"job_id\":\"%s\","
        "\"status\":\"ok\",\"ts\":%llu}",
        et, ej, (unsigned long long)now_ms());
    return (n > 0 && (size_t)n < cap) ? n : -1;
}

int dcmp_msg_inbound_type(const char *json, char *type_out, size_t cap,
                          char *job_id_out, size_t jcap)
{
    if (!json || !type_out || cap == 0)
        return -1;
    type_out[0] = '\0';
    if (job_id_out && jcap)
        job_id_out[0] = '\0';
    json_value_t *v = json_parse(json);
    if (!v)
        return -1;
    const char *t = json_get_string(v, "type");
    if (!t || !t[0]) {
        json_free(v);
        return -1;
    }
    snprintf(type_out, cap, "%s", t);
    if (job_id_out && jcap) {
        const char *j = json_get_string(v, "job_id");
        if (j)
            snprintf(job_id_out, jcap, "%s", j);
    }
    json_free(v);
    return 0;
}

/* ------------------------------------------------------------------ real WSS transport
 *
 * Manual WebSocket upgrade to gate.dcmp.brightdata.com. ws_handshake() hardcodes
 * the EarnApp UA (EAPP_UA) and carries no custom headers, so DCMP builds its own
 * upgrade request: UA "dcmp-sdk/1" (matches the official client) plus the
 * X-DCMP-Token / X-SDK-Token headers (tokens stay out-of-band, never logged).
 * TLS rides the repo's tls.c; post-upgrade framing reuses ws.c (ws_send_frame /
 * ws_recv_frame). Coalesced bytes after the upgrade headers are stashed in
 * conn->ws_pending exactly like ws_handshake(), so ws_recv_frame consumes them.
 */

#define DCMP_UA      "dcmp-sdk/1"
#define DCMP_WS_GUID "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"

typedef struct {
    tls_ctx_t  *ctx;
    tls_conn_t *conn;
} dcmp_ws_ctx_t;

static int dcmp_ws_b64(const unsigned char *in, size_t len, char *out, size_t cap)
{
    size_t need = ((len + 2) / 3) * 4 + 1; /* EVP_EncodeBlock output + NUL */
    if (cap < need)
        return -1;
    int n = EVP_EncodeBlock((unsigned char *)out, in, (int)len);
    return (n >= 0 && (size_t)n < cap) ? n : -1;
}

static int dcmp_ws_connect(void *vctx, const char *host, int port,
                           const char *sdk_token, const char *dcmp_token)
{
    dcmp_ws_ctx_t *c = (dcmp_ws_ctx_t *)vctx;
    if (!c || !host || !host[0] || port <= 0)
        return -1;
    /* Tear down any stale connection first (reconnect after a drop) so we do
     * not leak the old tls_conn/tls_ctx or overwrite a live socket. */
    if (c->conn) { tls_close(c->conn); c->conn = NULL; }
    if (c->ctx)  { tls_ctx_free(c->ctx); c->ctx = NULL; }
    c->ctx = tls_ctx_create(1, 0); /* verify hostname; DCMP uses no SPKI pins */
    if (!c->ctx)
        return -1;
    c->conn = tls_connect(c->ctx, host, (uint16_t)port, 20);
    if (!c->conn) {
        tls_ctx_free(c->ctx);
        c->ctx = NULL;
        return -1;
    }

    /* --- WebSocket upgrade key + expected Sec-WebSocket-Accept --- */
    unsigned char key_bytes[16];
    if (RAND_bytes(key_bytes, sizeof(key_bytes)) != 1)
        goto fail;
    char key[32];
    if (dcmp_ws_b64(key_bytes, sizeof(key_bytes), key, sizeof(key)) < 0)
        goto fail;
    char combined[80];
    size_t kl = strlen(key), gl = strlen(DCMP_WS_GUID);
    if (kl + gl + 1 > sizeof(combined))
        goto fail;
    memcpy(combined, key, kl);
    memcpy(combined + kl, DCMP_WS_GUID, gl);
    unsigned char sha[SHA_DIGEST_LENGTH];
    if (SHA1((const unsigned char *)combined, kl + gl, sha) == NULL)
        goto fail;
    char expected_accept[32];
    if (dcmp_ws_b64(sha, sizeof(sha), expected_accept, sizeof(expected_accept)) < 0)
        goto fail;

    /* --- upgrade request (buf_append_str/_append return 0 on success) --- */
    buf_t req;
    if (buf_init(&req, 640) != 0)
        goto fail;
    int ok = (buf_append_str(&req, "GET / HTTP/1.1\r\nHost: ") == 0 &&
              buf_append_str(&req, host) == 0 &&
              buf_append_str(&req, "\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n"
                                   "Sec-WebSocket-Version: 13\r\nSec-WebSocket-Key: ") == 0 &&
              buf_append_str(&req, key) == 0 &&
              buf_append_str(&req, "\r\nUser-Agent: " DCMP_UA "\r\n") == 0);
    if (ok && dcmp_token && dcmp_token[0])
        ok = (buf_append_str(&req, "X-DCMP-Token: ") == 0 &&
              buf_append_str(&req, dcmp_token) == 0 &&
              buf_append_str(&req, "\r\n") == 0);
    if (ok && sdk_token && sdk_token[0])
        ok = (buf_append_str(&req, "X-SDK-Token: ") == 0 &&
              buf_append_str(&req, sdk_token) == 0 &&
              buf_append_str(&req, "\r\n") == 0);
    if (ok)
        ok = (buf_append_str(&req, "\r\n") == 0);
    if (!ok || tls_write(c->conn, req.data, req.len) != (int)req.len) {
        buf_free(&req);
        goto fail;
    }
    buf_free(&req);

    /* --- read + validate the 101 upgrade response --- */
    buf_t resp;
    if (buf_init(&resp, 2048) != 0)
        goto fail;
    int got = tls_read_until(c->conn, &resp, "\r\n\r\n", 8192);
    if (got < 0) {
        buf_free(&resp);
        goto fail;
    }
    int is101 = memmem(resp.data, resp.len, "101", 3) != NULL;
    int accept_ok = memmem(resp.data, resp.len, expected_accept,
                           strlen(expected_accept)) != NULL;
    if (!is101 || !accept_ok) {
        log_warn("dcmp ws: unexpected upgrade response (101=%d accept=%d)", is101, accept_ok);
        buf_free(&resp);
        goto fail;
    }
    char *hdr_end = (char *)memmem(resp.data, resp.len, "\r\n\r\n", 4);
    if (hdr_end) {
        size_t off = (size_t)(hdr_end - (char *)resp.data) + 4;
        if (resp.len > off &&
            buf_append(&c->conn->ws_pending, resp.data + off, resp.len - off) != 0) {
            buf_free(&resp);
            goto fail;
        }
    }
    buf_free(&resp);
    log_info("dcmp: WSS connected to %s:%d (UA %s)", host, port, DCMP_UA);
    return 0;

fail:
    if (c->conn) { tls_close(c->conn); c->conn = NULL; }
    if (c->ctx)  { tls_ctx_free(c->ctx); c->ctx = NULL; }
    return -1;
}

static int dcmp_ws_send(void *vctx, const char *data, size_t len)
{
    dcmp_ws_ctx_t *c = (dcmp_ws_ctx_t *)vctx;
    if (!c || !c->conn || !data)
        return -1;
    return ws_send_frame(c->conn, 0x1, data, len) > 0 ? 0 : -1;
}

static int dcmp_ws_recv(void *vctx, char *buf, size_t cap, int timeout_ms)
{
    dcmp_ws_ctx_t *c = (dcmp_ws_ctx_t *)vctx;
    if (!c || !c->conn || !buf || cap == 0)
        return -1;
    int opcode = 0;
    buf_t pay;
    memset(&pay, 0, sizeof(pay));
    int r = ws_recv_frame(c->conn, &opcode, &pay, timeout_ms > 0 ? timeout_ms / 1000 : 0);
    /* CLOSE frame: ws_recv_frame surfaces it as opcode=0x8 with result possibly
     * 0, so the opcode MUST be checked before the r>0 data branch. Log the
     * reason (WS close payload = 2-byte code + optional text), then tear down
     * so is_open() goes false and the worker reconnects instead of sitting on a
     * dead socket until TCP gives up ~30s later. */
    if (opcode == 0x8) {
        if (pay.len >= 2) {
            unsigned code = ((unsigned)pay.data[0] << 8) | pay.data[1];
            int rlen = (int)(pay.len > 2 ? pay.len - 2 : 0);
            log_info("dcmp: gate CLOSE code=%u reason='%.*s'", code, rlen,
                     rlen > 0 ? (const char *)pay.data + 2 : "");
        } else {
            log_info("dcmp: gate CLOSE (empty payload)");
        }
        if (pay.data)
            buf_free(&pay);
        tls_close(c->conn);
        c->conn = NULL;
        return -1;
    }
    if (r > 0 && pay.data) {
        /* ws_recv_frame returns a status flag (1 = data message), NOT the byte
         * count; the true payload length lives in pay.len. Copying `r` bytes
         * truncated every inbound message to its first byte. */
        size_t copy = (pay.len < cap - 1) ? pay.len : cap - 1;
        memcpy(buf, pay.data, copy);
        buf[copy] = '\0';
        buf_free(&pay);
        return (int)copy;
    }
    if (pay.data)
        buf_free(&pay);
    if (r < 0 && r != -2) {
        /* Network/protocol error: tear down so is_open() goes false and the
         * next cycle reconnects (rather than recv-storming a dead socket). */
        tls_close(c->conn);
        c->conn = NULL;
        return -1;
    }
    return 0; /* r == 0 or -2 (idle timeout) => keep waiting */
}

static int dcmp_ws_is_open(void *vctx)
{
    dcmp_ws_ctx_t *c = (dcmp_ws_ctx_t *)vctx;
    return (c && c->conn) ? 1 : 0;
}

static void dcmp_ws_destroy(void *vctx)
{
    dcmp_ws_ctx_t *c = (dcmp_ws_ctx_t *)vctx;
    if (!c)
        return;
    if (c->conn) { tls_close(c->conn); c->conn = NULL; }
    if (c->ctx)  { tls_ctx_free(c->ctx); c->ctx = NULL; }
    free(c);
}

dcmp_transport_t *dcmp_ws_transport_new(void)
{
    dcmp_ws_ctx_t *c = calloc(1, sizeof(*c));
    if (!c)
        return NULL;
    dcmp_transport_t *t = calloc(1, sizeof(*t));
    if (!t) {
        free(c);
        return NULL;
    }
    t->ctx       = c;
    t->connect   = dcmp_ws_connect;
    t->send_all  = dcmp_ws_send;
    t->recv_msg  = dcmp_ws_recv;
    t->is_open   = dcmp_ws_is_open;
    t->destroy   = dcmp_ws_destroy;
    return t;
}

/* ------------------------------------------------------------------ marker verify */

int dcmp_marker_verify(const char *model_path)
{
    if (!model_path || !model_path[0])
        return 0;
    qwen2_model *m = qwen2_model_load(model_path);
    if (!m) {
        log_warn("dcmp: marker verify: cannot load %s (%s)", model_path,
                 strerror(errno));
        return 0;
    }
    int vocab = qwen2_vocab_size(m);
    int ok = 0;
    float *logits = vocab > 0 ? malloc((size_t)vocab * sizeof(float)) : NULL;
    qwen2_ctx *c = logits ? qwen2_ctx_new(m) : NULL;
    if (c) {
        const int prompt[8] = {1, 2, 3, 4, 5, 6, 7, 8};
        if (qwen2_forward(c, prompt, 8, logits) == 0) {
            int am = qwen2_argmax(logits, vocab);
            float first = -INFINITY, second = -INFINITY;
            for (int i = 0; i < vocab; i++) {
                if (logits[i] > first) {
                    second = first;
                    first = logits[i];
                } else if (logits[i] > second) {
                    second = logits[i];
                }
            }
            float margin = first - second;
            ok = (am == 357) && fabsf(margin - 3.84375f) < 0.02f;
            log_info("dcmp: GPU runtime marker re-verify: %s (argmax=%d margin=%.5f)",
                     ok ? "PASS" : "FAIL", am, margin);
        }
    }
    if (!ok)
        log_warn("dcmp: marker verify FAILED — refusing to claim verified gpu engine");
    qwen2_ctx_free(c);
    free(logits);
    qwen2_model_free(m);
    return ok;
}

/* ------------------------------------------------------------------ worker */

struct dcmp_worker {
    dcmp_config_t cfg;
    dcmp_transport_t tr;
    dcmp_result_buf_t *rbuf;
    dcmp_state_t state;
    volatile int stop_flag;
    int marker_ok;
    long long backoff_until;
    long long last_hb;
    long long last_tel;
    int spec_rev;
    char pool[128];
    char device_id[128];      /* server-assigned (REGISTER_ACK payload.device_id) */
    char session_token[128];  /* session credential (REGISTER_ACK) — never logged */
    long long hb_interval_ms; /* server-configured heartbeat interval (0 = default) */
    long long tasks_seen;
    long long results_sent;
    long long results_buffered_total;
};

static void gen_uuid(char *dst, size_t cap)
{
    unsigned long long seed = (unsigned long long)now_ms() ^
                              ((unsigned long long)getpid() << 32);
    srand((unsigned int)(seed & 0xFFFFFFFFu));
    char hex[32];
    for (int i = 0; i < 16; i++)
        hex[i] = "0123456789abcdef"[rand() & 15];
    hex[16] = '\0';
    snprintf(dst, cap, "dcmp-%08llx-%s", seed & 0xFFFFFFFFull, hex);
}

dcmp_worker_t *dcmp_worker_new(const dcmp_config_t *cfg, dcmp_transport_t *tr)
{
    if (!cfg)
        return NULL;
    dcmp_worker_t *w = calloc(1, sizeof(*w));
    if (!w)
        return NULL;
    w->cfg = *cfg;
    if (tr)
        w->tr = *tr;
    if (!w->cfg.uuid[0])
        gen_uuid(w->cfg.uuid, sizeof(w->cfg.uuid));
    w->rbuf = dcmp_result_buf_open(w->cfg.result_buffer_path);
    if (!w->rbuf)
        log_warn("dcmp: result buffer %s unavailable (%s) — results will be dropped when offline",
                 w->cfg.result_buffer_path, strerror(errno));
    w->state = DCMP_ST_INIT;
    w->marker_ok = 0;
    if (w->cfg.probe_verify) {
        w->marker_ok = dcmp_marker_verify(w->cfg.probe_model_path);
        if (!w->marker_ok && strcmp(w->cfg.engine, "gpu") == 0) {
            log_warn("dcmp: engine requested gpu but marker verify failed — demoting to cpu");
            cfg_set(w->cfg.engine, sizeof(w->cfg.engine), "cpu");
        }
    }
    log_info("dcmp: worker init uuid=%s engine=%s claims(cores=%d mem=%dMB gpu=%s)%s",
             w->cfg.uuid, w->cfg.engine, w->cfg.claim_cpu_cores,
             w->cfg.claim_mem_mb, w->cfg.claim_gpu_present ? w->cfg.claim_gpu_name : "none",
             w->marker_ok ? " [marker verified]" : "");
    return w;
}

void dcmp_worker_free(dcmp_worker_t *w)
{
    if (!w)
        return;
    if (w->tr.destroy && w->tr.ctx)
        w->tr.destroy(w->tr.ctx);
    dcmp_result_buf_close(w->rbuf);
    free(w);
}

dcmp_state_t dcmp_worker_state(const dcmp_worker_t *w)
{
    return w ? w->state : DCMP_ST_INIT;
}

const dcmp_config_t *dcmp_worker_config(const dcmp_worker_t *w)
{
    return w ? &w->cfg : NULL;
}

void dcmp_worker_stop(dcmp_worker_t *w)
{
    if (w)
        w->stop_flag = 1;
}

static int w_send(dcmp_worker_t *w, const char *msg)
{
    if (!w->tr.send_all || !w->tr.is_open || !w->tr.is_open(w->tr.ctx))
        return -1;
    return w->tr.send_all(w->tr.ctx, msg, strlen(msg));
}

static void w_redeliver(dcmp_worker_t *w)
{
    if (!w->rbuf || w->rbuf->count == 0)
        return;
    log_info("dcmp: Redelivering buffered results (count=%d)", (int)w->rbuf->count);
    while (w->rbuf->count > 0) {
        char job[192], msg[DCMP_MSG_CAP];
        if (dcmp_result_buf_pop(w->rbuf, job, sizeof(job), msg, sizeof(msg)) != 1)
            break;
        if (w_send(w, msg) == 0) {
            dcmp_result_buf_drop_head(w->rbuf);
            w->results_sent++;
        } else {
            log_warn("dcmp: redelivery send failed; %d result(s) still buffered",
                     (int)w->rbuf->count);
            break;
        }
    }
}

static void w_handle_task(dcmp_worker_t *w, const char *job_id)
{
    w->tasks_seen++;
    if (dcmp_r973_owner_busy(&w->cfg)) {
        log_warn("dcmp: Task refused - the cpu is in use by its owner (R-973): job=%s",
                 job_id);
        char ack[512];
        if (dcmp_msg_ack(ack, sizeof(ack), "task", job_id) > 0)
            w_send(w, ack);
        return;
    }
    char res[1024];
    if (w->cfg.mock_mode) {
        char ej[192];
        json_escape_into(ej, sizeof(ej), job_id);
        char out[256];
        snprintf(out, sizeof(out),
                 "{\"mock\":true,\"note\":\"labeled mock output — not a real inference result\"}");
        (void)ej;
        if (dcmp_msg_task_result(res, sizeof(res), job_id, "ok", out,
                                 w->marker_ok && w->cfg.claim_gpu_present ? "gpu" : "cpu") > 0) {
            if (w_send(w, res) == 0) {
                w->results_sent++;
                log_info("dcmp: mock task_result sent job=%s", job_id);
            } else {
                if (w->rbuf && dcmp_result_buf_append(w->rbuf, res) == 0) {
                    w->results_buffered_total++;
                    log_warn("dcmp: Backend unreachable - result buffered for redelivery (buffered=%d)",
                             dcmp_result_buf_count(w->rbuf));
                }
            }
        }
    } else {
        /* Real mode: the task executor is not wired yet. Per the official
         * client's rule we NEVER fabricate output: defer honestly. */
        log_info("dcmp: task %s deferred — executor not wired; refusing to answer with simulated output",
                 job_id);
        if (dcmp_msg_task_result(res, sizeof(res), job_id, "deferred", "null",
                                 w->cfg.engine) > 0) {
            if (w_send(w, res) == 0) {
                w->results_sent++;
            } else if (w->rbuf && dcmp_result_buf_append(w->rbuf, res) == 0) {
                w->results_buffered_total++;
                log_warn("dcmp: Backend unreachable - result buffered for redelivery (buffered=%d)",
                         dcmp_result_buf_count(w->rbuf));
            }
        }
    }
}

static void w_handle_inbound(dcmp_worker_t *w, const char *msg)
{
    char type[64], job[192];
    if (dcmp_msg_inbound_type(msg, type, sizeof(type), job, sizeof(job)) < 0) {
        log_warn("dcmp: malformed inbound message ignored");
        return;
    }
    if (strcmp(type, "register_ack") == 0 || strcmp(type, "REGISTER_ACK") == 0) {
        /* The gate assigns device_id + session_token in payload (captured live).
         * Store both; the session_token is a credential — never log its value. */
        json_value_t *v = json_parse(msg);
        if (v) {
            json_value_t *payload = json_get_object(v, "payload");
            if (!payload)
                payload = v; /* tolerate a flat (top-level) ack too */
            const char *dev = json_get_string(payload, "device_id");
            const char *tok = json_get_string(payload, "session_token");
            if (dev && dev[0])
                cfg_set(w->device_id, sizeof(w->device_id), dev);
            if (tok && tok[0])
                cfg_set(w->session_token, sizeof(w->session_token), tok);
            json_value_t *cfgy = json_get_object(payload, "config");
            if (cfgy) {
                long long hb = json_get_int(cfgy, "heartbeat_interval_ms");
                if (hb > 0)
                    w->hb_interval_ms = hb;
            }
            json_free(v);
        }
        w->state = DCMP_ST_ACTIVE;
        log_info("dcmp: REGISTER_ACK — device=%s session=%s hb=%lldms, entering task loop",
                 w->device_id[0] ? w->device_id : "(none)",
                 w->session_token[0] ? "ok" : "(none)", w->hb_interval_ms);
        if (w->device_id[0])
            log_info("dcmp: device link — device_id=%s uuid=%s; link this device in the EarnApp web dashboard (cpu/gpu section)",
                     w->device_id, w->cfg.uuid[0] ? w->cfg.uuid : "(none)");
        w_redeliver(w);
        /* The SDK fires a HEARTBEAT ~200ms after registration; mirror it so the
         * gate sees a valid post-registration frame immediately (else it closes
         * the session as "not-registered" after its idle grace period). */
        {
            dcmp_telemetry_t t;
            dcmp_sample_telemetry(&w->cfg, &t);
            char hb[640];
            if (dcmp_msg_heartbeat(hb, sizeof(hb), &t) > 0 && w_send(w, hb) == 0)
                w->last_hb = now_ms();
        }
    } else if (strcmp(type, "session_spec") == 0) {
        json_value_t *v = json_parse(msg);
        if (v) {
            w->spec_rev = json_get_int(v, "spec_rev");
            const char *p = json_get_string(v, "pool");
            if (p)
                cfg_set(w->pool, sizeof(w->pool), p);
            json_free(v);
        }
        log_info("dcmp: session_spec rev=%d pool=%s", w->spec_rev, w->pool);
    } else if (strcmp(type, "task") == 0) {
        w_handle_task(w, job);
    } else if (strcmp(type, "cancel_task") == 0) {
        log_info("dcmp: cancel_task job=%s", job);
        char ack[512];
        if (dcmp_msg_ack(ack, sizeof(ack), "cancel_task", job) > 0)
            w_send(w, ack);
    } else if (strcmp(type, "request_weights") == 0 ||
               strcmp(type, "global_weights") == 0 ||
               strcmp(type, "apply_gradients") == 0) {
        log_info("dcmp: %s (federated-learning skeleton — logged, no-op)", type);
        char ack[512];
        if (dcmp_msg_ack(ack, sizeof(ack), type, job) > 0)
            w_send(w, ack);
    } else if (strcmp(type, "usage_request") == 0) {
        dcmp_telemetry_t t;
        dcmp_sample_telemetry(&w->cfg, &t);
        char m[512];
        if (dcmp_msg_telemetry(m, sizeof(m), &t) > 0)
            w_send(w, m);
    } else {
        log_debug("dcmp: inbound type=%s ignored", type);
    }
}

int dcmp_worker_step(dcmp_worker_t *w, int timeout_ms)
{
    if (!w || w->stop_flag)
        return 0;
    long long now = now_ms();

    /* Reconnect backoff gate — checked unconditionally. Nesting it under !open
     * let a dead-but-non-NULL socket skip it, causing a recv-storm hot loop
     * (~2400 "disconnected" logs/sec observed live). Sleep in <=timeout_ms
     * slices: no busy-wait during backoff, loop stays responsive to stop_flag. */
    if (w->state == DCMP_ST_BACKOFF) {
        long long rem = w->backoff_until - now;
        if (rem > 0) {
            long long slice = (timeout_ms > 0 && rem < timeout_ms) ? rem : timeout_ms;
            if (slice < 0)
                slice = 0;
            struct timespec ts = { (time_t)(slice / 1000),
                                   (long)(slice % 1000) * 1000000L };
            nanosleep(&ts, NULL);
            return 0;
        }
    }

    int open = w->tr.is_open && w->tr.ctx && w->tr.is_open(w->tr.ctx);
    if (!open) {
        const char *sdk_env = w->cfg.sdk_token_env[0] ? w->cfg.sdk_token_env : "DCMP_SDK_TOKEN";
        const char *dcmp_env = w->cfg.dcmp_token_env[0] ? w->cfg.dcmp_token_env : "DCMP_TOKEN";
        const char *sdk = getenv(sdk_env);
        const char *dcmp = getenv(dcmp_env);
        log_info("dcmp: connecting to %s:%d (engine=%s, tokens %s/%s)",
                 w->cfg.gate_host, w->cfg.gate_port, w->cfg.engine,
                 sdk ? "present" : "ABSENT", dcmp ? "present" : "ABSENT");
        if (w->tr.connect &&
            w->tr.connect(w->tr.ctx, w->cfg.gate_host, w->cfg.gate_port, sdk, dcmp) == 0) {
            w->state = DCMP_ST_AWAIT_ACK;
            dcmp_telemetry_t t;
            dcmp_sample_telemetry(&w->cfg, &t);
            char reg[2048];
            if (dcmp_msg_register(reg, sizeof(reg), &w->cfg, &t) > 0) {
                if (w_send(w, reg) == 0)
                    log_info("dcmp: register sent (uuid=%s engine=%s)", w->cfg.uuid, w->cfg.engine);
                else
                    log_warn("dcmp: register send failed");
            }
            w->last_hb = w->last_tel = now;
        } else {
            w->state = DCMP_ST_BACKOFF;
            w->backoff_until = now + DCMP_BACKOFF_MS;
            log_warn("dcmp: connect failed; backing off %d ms", DCMP_BACKOFF_MS);
            return 0;
        }
    }

    /* drain one inbound message per step */
    char msg[DCMP_MSG_CAP];
    int r = w->tr.recv_msg ? w->tr.recv_msg(w->tr.ctx, msg, sizeof(msg) - 1, timeout_ms) : 0;
    if (r > 0) {
        msg[r] = '\0';
        /* Hygiene: server-assigned session credential never logged (only "session=ok"). */
        char redacted[DCMP_MSG_CAP];
        snprintf(redacted, sizeof(redacted), "%s", msg);
        char *st = strstr(redacted, "\"session_token\":\"");
        if (st) {
            st += strlen("\"session_token\":\"");
            while (*st && *st != '"') *st++ = '*';
        }
        log_debug("dcmp: << raw inbound: %s", redacted);
        w_handle_inbound(w, msg);
    } else if (r < 0) {
        w->state = DCMP_ST_BACKOFF;
        w->backoff_until = now + DCMP_BACKOFF_MS;
        log_warn("dcmp: disconnected; backing off %d ms", DCMP_BACKOFF_MS);
    }

    /* Periodic HEARTBEAT (envelope, metrics folded in — matches the captured SDK).
     * The server's heartbeat_interval_ms from REGISTER_ACK wins over the config
     * default. No separate "usage" message: the SDK carries cpu/memory metrics
     * inside the HEARTBEAT payload, and a flat "usage" frame is not recognised. */
    now = now_ms();
    long long hb_ms = w->hb_interval_ms > 0
                          ? w->hb_interval_ms
                          : (long long)w->cfg.heartbeat_interval_s * 1000;
    if (hb_ms > 0 && now - w->last_hb >= hb_ms) {
        dcmp_telemetry_t t;
        dcmp_sample_telemetry(&w->cfg, &t);
        char hb[640];
        if (dcmp_msg_heartbeat(hb, sizeof(hb), &t) > 0 && w_send(w, hb) == 0) {
            w->last_hb = now;
            log_debug("dcmp: HEARTBEAT sent cpu=%.1f%% mem=%.1f%%", t.cpu_usage, t.mem_usage);
        }
    }
    return 0;
}

int dcmp_worker_run(dcmp_worker_t *w, int max_steps)
{
    if (!w)
        return -1;
    int steps = 0;
    while (!w->stop_flag && (max_steps < 0 || steps < max_steps)) {
        if (dcmp_worker_step(w, 100) != 0)
            return -1;
        steps++;
    }
    return 0;
}

/* ------------------------------------------------------------------ self test */

int dcmp_self_test(const dcmp_config_t *cfg, char *report, size_t cap)
{
    if (!cfg || !report || cap == 0)
        return -1;
    size_t o = 0;
    int ok_all = 1;
    char line[512];
    int n;

#define APPEND(...)                                                             \
    do {                                                                        \
        n = snprintf(line, sizeof(line), __VA_ARGS__);                          \
        if (n > 0 && (size_t)o + (size_t)n < cap) {                             \
            memcpy(report + o, line, (size_t)n);                                \
            o += (size_t)n;                                                     \
        }                                                                       \
    } while (0)

    report[0] = '\0';
    APPEND("== dcmp self-test ==\n");

    /* 1. config */
    APPEND("config: gate=%s:%d engine=%s claims(cores=%d mem=%dMB gpu=%d) r973>=%d%%\n",
           cfg->gate_host, cfg->gate_port, cfg->engine, cfg->claim_cpu_cores,
           cfg->claim_mem_mb, cfg->claim_gpu_present, cfg->r973_threshold_pct);

    /* 2. marker verify */
    if (cfg->probe_model_path[0]) {
        int mv = dcmp_marker_verify(cfg->probe_model_path);
        APPEND("marker re-verify: %s (%s)\n", mv ? "PASS" : "FAIL",
               cfg->probe_model_path);
        if (!mv)
            ok_all = 0;
    } else {
        APPEND("marker re-verify: SKIPPED (no probe model path)\n");
    }

    /* 3. result buffer round-trip */
    {
        const char *bpath = cfg->result_buffer_path[0] ? cfg->result_buffer_path
                                                        : "/tmp/dcmp_selftest_results.jsonl";
        dcmp_result_buf_t *b = dcmp_result_buf_open(bpath);
        if (!b) {
            APPEND("result buffer: FAIL (open %s)\n", bpath);
            ok_all = 0;
        } else {
            char m1[512], m2[512];
            dcmp_msg_task_result(m1, sizeof(m1), "selftest-job-1", "ok",
                                 "{\"mock\":true}", "cpu");
            dcmp_msg_task_result(m2, sizeof(m2), "selftest-job-2", "ok",
                                 "{\"mock\":true}", "cpu");
            dcmp_result_buf_append(b, m1);
            dcmp_result_buf_append(b, m2);
            int cnt = dcmp_result_buf_count(b);
            char job[192], msg[1024];
            int p1 = dcmp_result_buf_pop(b, job, sizeof(job), msg, sizeof(msg));
            int fifo_ok = (p1 == 1) && (strcmp(job, "selftest-job-1") == 0) &&
                          (strstr(msg, "selftest-job-1") != NULL);
            dcmp_result_buf_drop_head(b);
            dcmp_result_buf_pop(b, job, sizeof(job), msg, sizeof(msg));
            int fifo2 = (strcmp(job, "selftest-job-2") == 0);
            dcmp_result_buf_drop_head(b);
            int empty = (dcmp_result_buf_count(b) == 0);
            APPEND("result buffer: %s (count=%d fifo=%d%d empty=%d)\n",
                   (cnt == 2 && fifo_ok && fifo2 && empty) ? "PASS" : "FAIL",
                   cnt, fifo_ok, fifo2, empty);
            if (!(cnt == 2 && fifo_ok && fifo2 && empty))
                ok_all = 0;
            dcmp_result_buf_close(b);
            remove(bpath);
        }
    }

    /* 4. telemetry */
    {
        dcmp_telemetry_t t;
        int rc = dcmp_sample_telemetry(cfg, &t);
        int tok = (rc == 0) && (t.mem_total_mb > 0) &&
                  (t.cpu_usage >= 0.0) && (t.cpu_usage <= 100.0);
        APPEND("telemetry: %s (cpu=%.1f%% mem=%ld/%ldMB gpu=%.1f power=%.1fW)\n",
               tok ? "PASS" : "FAIL", t.cpu_usage, t.mem_used_mb, t.mem_total_mb,
               t.gpu_usage, t.power_watts);
        if (!tok)
            ok_all = 0;
    }

    /* 5. R-973 guard */
    {
        /* Deterministic: pin loadavg so the threshold-boundary checks don't
         * depend on real machine load (a busy host can exceed 101%). */
        dcmp_set_loadavg_override(1.0);
        dcmp_config_t tc = *cfg;
        tc.r973_flag_path[0] = '\0';
        tc.r973_threshold_pct = 0;
        int always = dcmp_r973_owner_busy(&tc);
        tc.r973_threshold_pct = 101;
        int never = dcmp_r973_owner_busy(&tc);
        const char *flag = "/tmp/dcmp_selftest_r973.flag";
        FILE *f = fopen(flag, "w");
        if (f)
            fclose(f);
        tc.r973_threshold_pct = 101;
        cfg_set(tc.r973_flag_path, sizeof(tc.r973_flag_path), flag);
        int flagged = dcmp_r973_owner_busy(&tc);
        remove(flag);
        int rok = always && !never && flagged;
        dcmp_set_loadavg_override(-1.0); /* restore real /proc/loadavg reads */
        APPEND("r973 guard: %s (threshold0=%d threshold101=%d flagfile=%d)\n",
               rok ? "PASS" : "FAIL", always, never, flagged);
        if (!rok)
            ok_all = 0;
    }

    /* 6. token leak check — tokens must never appear in built messages */
    {
        setenv("DCMP_TOKEN", "SENTINEL_DCMP_TOKEN_XYZ", 1);
        setenv("DCMP_SDK_TOKEN", "SENTINEL_SDK_TOKEN_XYZ", 1);
        dcmp_config_t tc = *cfg;
        dcmp_telemetry_t t;
        dcmp_sample_telemetry(&tc, &t);
        char m[2048];
        int leak = 0;
        dcmp_msg_register(m, sizeof(m), &tc, &t);
        if (strstr(m, "SENTINEL")) leak = 1;
        dcmp_msg_task_result(m, sizeof(m), "j", "ok", "{}", "cpu");
        if (strstr(m, "SENTINEL")) leak = 1;
        dcmp_msg_telemetry(m, sizeof(m), &t);
        if (strstr(m, "SENTINEL")) leak = 1;
        dcmp_msg_heartbeat(m, sizeof(m), &t);
        if (strstr(m, "SENTINEL")) leak = 1;
        dcmp_msg_ack(m, sizeof(m), "task", "j");
        if (strstr(m, "SENTINEL")) leak = 1;
        APPEND("token hygiene: %s (no sentinel in any built message)\n",
               leak ? "FAIL" : "PASS");
        if (leak)
            ok_all = 0;
    }

    /* 7. inbound parser */
    {
        char type[64], job[192], type2[64], job2[192];
        int p1 = dcmp_msg_inbound_type(
            "{\"type\":\"task\",\"job_id\":\"job-9\"}", type, sizeof(type), job, sizeof(job));
        int p2 = dcmp_msg_inbound_type("not json{{", type2, sizeof(type2), job2, sizeof(job2));
        int pok = (p1 == 0) && (strcmp(type, "task") == 0) && (strcmp(job, "job-9") == 0) &&
                  (p2 == -1);
        APPEND("inbound parser: %s\n", pok ? "PASS" : "FAIL");
        if (!pok)
            ok_all = 0;
    }

    APPEND("== self-test %s ==\n", ok_all ? "PASS" : "FAIL");
    return ok_all ? 0 : -1;
}
