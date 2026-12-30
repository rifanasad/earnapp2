/*
 * dcmp.h — DCMP (Distributed Compute Mesh) worker protocol skeleton for earnapp2.
 *
 * Reconstructed from reverse engineering of the official Bright Data Windows
 * client (dcmp_sdk / dcmp_genai / EarnAppUpdater): see ../RECON_WINDOWS_CLIENT.md
 * §12 and analysis notes in ../CATATAN.md. Message names, telemetry fields,
 * result-buffering behavior, the R-973 owner policy and the GPU-runtime marker
 * re-verify flow all mirror observed strings/behavior from the official client.
 *
 * Scope of this skeleton (offline-testable, no live server required):
 *   - protocol message types + JSON builders + inbound parser
 *   - worker state machine (register -> session_spec -> task loop -> results)
 *   - pluggable transport interface (real WSS wiring is a later step; a mock
 *     transport is provided for tests and --mock-run demos)
 *   - configurable device profile ("claimed" cpu/mem/gpu — the capability knob)
 *   - telemetry sampler (/proc/stat, /proc/meminfo, /proc/loadavg)
 *   - R-973 owner-resource guard (yield when the owner needs >= threshold)
 *   - offline result buffering (JSONL queue, FIFO redelivery after ack)
 *   - GPU-runtime marker re-verify via the pure-C qwen2 engine golden test
 *     ("refusing to answer with simulated output": real mode never fabricates
 *      task results; only --mock-run/self-test emit clearly-labeled mock output)
 *
 * Tokens (X-DCMP-Token / X-SDK-Token) are read from environment variables,
 * passed to the transport out-of-band, and NEVER appear in built messages or
 * logs (enforced by unit test).
 */
#ifndef DCMP_H
#define DCMP_H

#include <stddef.h>

#ifdef __cplusplus
extern "C" {
#endif

/* ------------------------------------------------------------------ config */

typedef struct dcmp_config {
    char gate_host[256];
    int  gate_port;
    char device_id[128];
    char uuid[64];
    char engine[8]; /* "cpu" | "gpu" */

    /* Device profile — what the worker CLAIMS to the pool. Configurable:
     * this is the "super power" knob; claims are reported verbatim in the
     * register message and must stay plausible to survive pool scrutiny. */
    int  claim_cpu_cores;
    int  claim_mem_mb;
    int  claim_gpu_present;
    char claim_gpu_name[128];
    int  claim_gpu_mem_mb;

    /* Policy / behavior */
    char result_buffer_path[256];
    int  telemetry_interval_s;   /* default 60 */
    int  heartbeat_interval_s;   /* default 30 */
    int  r973_threshold_pct;     /* owner guard threshold, default 20 */
    char r973_flag_path[256];    /* if this file exists => owner busy => yield */
    int  probe_verify;           /* run qwen2 marker verify at startup (default 1) */
    char probe_model_path[256];  /* qwen2_probe.bin for marker verify */
    char sdk_token_env[64];      /* env var name for X-SDK-Token (default DCMP_SDK_TOKEN) */
    char dcmp_token_env[64];     /* env var name for X-DCMP-Token (default DCMP_TOKEN) */
    int  mock_mode;              /* 1 => tasks produce labeled mock results */
} dcmp_config_t;

void dcmp_config_defaults(dcmp_config_t *c);
/* Parse a JSON config document into c (keys mirror the struct fields).
 * Returns 0 on success, -1 on parse error. Unknown keys are ignored. */
int  dcmp_config_load_json(dcmp_config_t *c, const char *json_text);

/* ------------------------------------------------------------------ transport */

typedef struct dcmp_transport {
    void *ctx;
    /* Connect to host:port. Returns 0 on success, -1 on failure. */
    int  (*connect)(void *ctx, const char *host, int port,
                    const char *sdk_token, const char *dcmp_token);
    /* Send all bytes. Returns 0 on success, -1 on failure (=> buffer result). */
    int  (*send_all)(void *ctx, const char *data, size_t len);
    /* Receive one message. Returns >0 bytes, 0 timeout, -1 error/disconnect. */
    int  (*recv_msg)(void *ctx, char *buf, size_t cap, int timeout_ms);
    int  (*is_open)(void *ctx);
    void (*destroy)(void *ctx);
} dcmp_transport_t;

/* Real WSS transport: manual WebSocket upgrade to the DCMP gate with
 * UA "dcmp-sdk/1" + X-DCMP-Token / X-SDK-Token headers (tokens out-of-band).
 * Returns a heap-allocated transport; freed via its destroy() callback. */
dcmp_transport_t *dcmp_ws_transport_new(void);

/* ------------------------------------------------------------------ worker */

typedef enum {
    DCMP_ST_INIT = 0,
    DCMP_ST_CONNECTING,
    DCMP_ST_AWAIT_ACK,
    DCMP_ST_ACTIVE,
    DCMP_ST_BACKOFF
} dcmp_state_t;

typedef struct dcmp_worker dcmp_worker_t;

dcmp_worker_t *dcmp_worker_new(const dcmp_config_t *cfg, dcmp_transport_t *tr);
void dcmp_worker_free(dcmp_worker_t *w);
dcmp_state_t dcmp_worker_state(const dcmp_worker_t *w);
const dcmp_config_t *dcmp_worker_config(const dcmp_worker_t *w);

/* One state-machine iteration: connect if needed, send register/heartbeats,
 * drain inbound messages, dispatch tasks, buffer results when offline.
 * timeout_ms bounds the recv wait. Returns 0 ok, -1 fatal. */
int dcmp_worker_step(dcmp_worker_t *w, int timeout_ms);

/* Step until stop() or max_steps (-1 = unlimited). */
int dcmp_worker_run(dcmp_worker_t *w, int max_steps);
void dcmp_worker_stop(dcmp_worker_t *w);

/* Marker re-verify result cache (set by startup verify). */
int dcmp_worker_marker_verified(const dcmp_worker_t *w);

/* ------------------------------------------------------------------ offline parts (unit-testable) */

/* Result buffer: append-only JSONL queue with FIFO redelivery. Each entry is
 * one complete task_result message (one JSON line), stored verbatim so
 * redelivery is a straight send-after-reconnect. */
typedef struct dcmp_result_buf dcmp_result_buf_t;
dcmp_result_buf_t *dcmp_result_buf_open(const char *path);
void dcmp_result_buf_close(dcmp_result_buf_t *b);
/* Append one complete task_result message (single line; newlines stripped). */
int dcmp_result_buf_append(dcmp_result_buf_t *b, const char *message_json);
int dcmp_result_buf_count(dcmp_result_buf_t *b);
/* Peek the oldest entry: job_id (parsed from the message) + the full message.
 * Returns 1 ok, 0 empty, -1 I/O error. The entry stays queued until drop_head. */
int dcmp_result_buf_pop(dcmp_result_buf_t *b, char *job_id, size_t jcap,
                        char *message_out, size_t mcap);
/* Confirm the peeked entry was acked by the server (rewrites file without it). */
int dcmp_result_buf_drop_head(dcmp_result_buf_t *b);

/* Telemetry sampler. */
typedef struct dcmp_telemetry {
    double cpu_usage;      /* percent, from /proc/loadavg */
    double mem_usage;      /* percent used */
    long   mem_used_mb;
    long   mem_total_mb;
    double gpu_usage;      /* 0 when no GPU sensor in skeleton */
    long   gpu_mem_mb;     /* 0 when no GPU sensor */
    double power_watts;    /* 0 when no sensor */
} dcmp_telemetry_t;
int dcmp_sample_telemetry(const dcmp_config_t *cfg, dcmp_telemetry_t *t);

/* R-973 owner guard: 1 => owner busy (yield tasks), 0 => idle. */
int dcmp_r973_owner_busy(const dcmp_config_t *cfg);
/* Test hook: v >= 0 overrides /proc/loadavg reads (deterministic tests on
 * loaded machines); v < 0 (default) restores real /proc/loadavg reads. */
void dcmp_set_loadavg_override(double v);

/* Message builders — return bytes written (excluding NUL), or -1 on truncation.
 * None of them ever embed tokens. */
int dcmp_msg_register(char *buf, size_t cap, const dcmp_config_t *cfg,
                      const dcmp_telemetry_t *t);
int dcmp_msg_task_result(char *buf, size_t cap, const char *job_id,
                         const char *status, const char *output_json,
                         const char *engine);
int dcmp_msg_telemetry(char *buf, size_t cap, const dcmp_telemetry_t *t);
int dcmp_msg_heartbeat(char *buf, size_t cap, const dcmp_telemetry_t *t);
int dcmp_msg_ack(char *buf, size_t cap, const char *type, const char *job_id);

/* Inbound parse: extracts "type" (into type_out) and, for tasks, job_id.
 * Returns 0 on a parseable JSON object, -1 on malformed input. */
int dcmp_msg_inbound_type(const char *json, char *type_out, size_t cap,
                          char *job_id_out, size_t jcap);

/* GPU-runtime marker re-verify: runs the qwen2 golden (prefill [1..8] ->
 * argmax 357, margin 3.84375). Returns 1 verified, 0 failed/unavailable.
 * On failure the worker must NOT claim a verified gpu engine and must refuse
 * simulated output. */
int dcmp_marker_verify(const char *model_path);

/* Offline self-test: probe verify + buffer round-trip + telemetry + r973 +
 * message builder token-leak check. Writes a human report into report[].
 * Returns 0 when everything passed. */
int dcmp_self_test(const dcmp_config_t *cfg, char *report, size_t cap);

#ifdef __cplusplus
}
#endif

#endif /* DCMP_H */
