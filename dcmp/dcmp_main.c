/*
 * dcmp_main.c — DCMP worker CLI (standalone binary `dcmpd`).
 *
 * Modes:
 *   --self-test          offline self-test (marker verify, result buffer,
 *                        telemetry, R-973, token hygiene, inbound parser)
 *   --mock-run [N]       run N steps against a scripted mock transport
 *                        (demo of the full register->spec->task->result cycle;
 *                        outputs are clearly labeled mock)
 *   (default)            live run — the real WSS transport is not wired yet;
 *                        prints guidance and exits (see CATATAN.md §12)
 *
 * Tokens are read from environment variables (DCMP_TOKEN / DCMP_SDK_TOKEN by
 * default) and handed to the transport out-of-band; they are never logged.
 */
#define _GNU_SOURCE
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "dcmp.h"
#include "eapp.h"

#include <signal.h>

/* Standalone shim: src/common.c's DNS worker polls daemon_shutting_down()
 * (defined in src/worker.c for earnappd). dcmpd has no daemon shutdown flag
 * — it never reports shutting down. Same pattern as tests/test_tunnel.c. */
int daemon_shutting_down(void) { return 0; }

/* Live-mode worker handle for SIGINT/SIGTERM -> graceful stop. */
static dcmp_worker_t *g_live_worker = NULL;
static void dcmp_on_signal(int sig)
{
    (void)sig;
    if (g_live_worker)
        dcmp_worker_stop(g_live_worker);
}

/* ------------------------------------------------------------------ mock transport */

typedef struct {
    const char *resp[8];
    int nresp, idx;
    int open_flag;
    char log[16384];
    size_t loglen;
    int connect_calls;
    int fail_sends; /* when >0, send_all fails (simulates offline backend) */
} mock_t;

static int mock_connect(void *ctx, const char *host, int port,
                        const char *sdk, const char *dcmp)
{
    (void)host; (void)port; (void)sdk; (void)dcmp;
    mock_t *m = ctx;
    m->open_flag = 1;
    m->connect_calls++;
    m->nresp = 3;
    m->resp[0] = "{\"type\":\"register_ack\",\"status\":\"ok\"}";
    m->resp[1] = "{\"type\":\"session_spec\",\"pool\":\"selftest-pool\","
                 "\"spec_rev\":7,\"expires_at\":9999999999}";
    m->resp[2] = "{\"type\":\"task\",\"job_id\":\"mock-job-001\","
                 "\"model\":{\"type\":\"llm\"},\"input\":{\"prompt\":\"hello\"},"
                 "\"max_tokens\":16}";
    m->idx = 0;
    return 0;
}

static int mock_send(void *ctx, const char *data, size_t len)
{
    mock_t *m = ctx;
    if (m->fail_sends > 0) {
        m->fail_sends--;
        return -1;
    }
    if (m->loglen + len + 2 < sizeof(m->log)) {
        memcpy(m->log + m->loglen, data, len);
        m->loglen += len;
        m->log[m->loglen++] = '\n';
        m->log[m->loglen] = '\0';
    }
    return 0;
}

static int mock_recv(void *ctx, char *buf, size_t cap, int timeout_ms)
{
    (void)timeout_ms;
    mock_t *m = ctx;
    if (m->idx < m->nresp) {
        const char *r = m->resp[m->idx++];
        snprintf(buf, cap, "%s", r);
        return (int)strlen(r);
    }
    return 0;
}

static int mock_is_open(void *ctx) { return ((mock_t *)ctx)->open_flag; }
static void mock_destroy(void *ctx) { free(ctx); }

static const dcmp_transport_t MOCK_TRANSPORT = {
    .connect = mock_connect,
    .send_all = mock_send,
    .recv_msg = mock_recv,
    .is_open = mock_is_open,
    .destroy = mock_destroy,
};

/* ------------------------------------------------------------------ CLI */

static void usage(const char *prog)
{
    printf(
        "usage: %s [options]\n"
        "  --config FILE          JSON config (keys mirror dcmp_config_t)\n"
        "  --gate HOST[:PORT]     DCMP gate (default gate.dcmp.brdtnet.com:443)\n"
        "  --device-id ID         stable device id\n"
        "  --uuid ID              worker uuid (auto-generated when empty)\n"
        "  --engine cpu|gpu       engine to report (gpu requires marker verify)\n"
        "  --claim-cores N        claimed cpu cores\n"
        "  --claim-mem MB         claimed memory MB\n"
        "  --claim-gpu NAME       claimed GPU name (sets gpu_compute claim)\n"
        "  --claim-gpu-mem MB     claimed GPU memory MB\n"
        "  --result-buffer PATH   offline result queue (JSONL)\n"
        "  --probe-model PATH     qwen2 bin for GPU marker re-verify\n"
        "  --probe-verify 0|1     marker verify on startup (default 1)\n"
        "  --r973-threshold PCT   owner-guard load threshold (default 20)\n"
        "  --self-test            offline self-test, print report, exit\n"
        "  --mock-run [N]         N steps vs scripted mock transport (default 6)\n"
        "  --verbose              debug logging\n"
        "  -h, --help             this help\n",
        prog);
}

static int read_file_all(const char *path, char *buf, size_t cap)
{
    FILE *f = fopen(path, "rb");
    if (!f)
        return -1;
    size_t n = fread(buf, 1, cap - 1, f);
    fclose(f);
    buf[n] = '\0';
    return 0;
}

int main(int argc, char **argv)
{
    dcmp_config_t cfg;
    dcmp_config_defaults(&cfg);

    const char *config_path = NULL;
    int self_test = 0, mock_run = 0, mock_steps = 6, verbose = 0;

    for (int i = 1; i < argc; i++) {
        const char *a = argv[i];
        if (!strcmp(a, "-h") || !strcmp(a, "--help")) {
            usage(argv[0]);
            return 0;
        } else if (!strcmp(a, "--config")) {
            if (++i >= argc) { fprintf(stderr, "%s: --config needs a value\n", argv[0]); return 2; }
            config_path = argv[i];
        } else if (!strcmp(a, "--gate")) {
            if (++i >= argc) { fprintf(stderr, "%s: --gate needs a value\n", argv[0]); return 2; }
            const char *g = argv[i];
            const char *colon = strrchr(g, ':');
            if (colon && colon != g) {
                snprintf(cfg.gate_host, sizeof(cfg.gate_host), "%.*s", (int)(colon - g), g);
                cfg.gate_port = atoi(colon + 1);
            } else {
                snprintf(cfg.gate_host, sizeof(cfg.gate_host), "%s", g);
            }
        } else if (!strcmp(a, "--device-id")) {
            if (++i >= argc) { fprintf(stderr, "%s: --device-id needs a value\n", argv[0]); return 2; }
            snprintf(cfg.device_id, sizeof(cfg.device_id), "%s", argv[i]);
        } else if (!strcmp(a, "--uuid")) {
            if (++i >= argc) { fprintf(stderr, "%s: --uuid needs a value\n", argv[0]); return 2; }
            snprintf(cfg.uuid, sizeof(cfg.uuid), "%s", argv[i]);
        } else if (!strcmp(a, "--engine")) {
            if (++i >= argc) { fprintf(stderr, "%s: --engine needs a value\n", argv[0]); return 2; }
            snprintf(cfg.engine, sizeof(cfg.engine), "%s", argv[i]);
        } else if (!strcmp(a, "--claim-cores")) {
            if (++i >= argc) { fprintf(stderr, "%s: --claim-cores needs a value\n", argv[0]); return 2; }
            cfg.claim_cpu_cores = atoi(argv[i]);
        } else if (!strcmp(a, "--claim-mem")) {
            if (++i >= argc) { fprintf(stderr, "%s: --claim-mem needs a value\n", argv[0]); return 2; }
            cfg.claim_mem_mb = atoi(argv[i]);
        } else if (!strcmp(a, "--claim-gpu")) {
            if (++i >= argc) { fprintf(stderr, "%s: --claim-gpu needs a value\n", argv[0]); return 2; }
            snprintf(cfg.claim_gpu_name, sizeof(cfg.claim_gpu_name), "%s", argv[i]);
            cfg.claim_gpu_present = 1;
        } else if (!strcmp(a, "--claim-gpu-mem")) {
            if (++i >= argc) { fprintf(stderr, "%s: --claim-gpu-mem needs a value\n", argv[0]); return 2; }
            cfg.claim_gpu_mem_mb = atoi(argv[i]);
        } else if (!strcmp(a, "--result-buffer")) {
            if (++i >= argc) { fprintf(stderr, "%s: --result-buffer needs a value\n", argv[0]); return 2; }
            snprintf(cfg.result_buffer_path, sizeof(cfg.result_buffer_path), "%s", argv[i]);
        } else if (!strcmp(a, "--probe-model")) {
            if (++i >= argc) { fprintf(stderr, "%s: --probe-model needs a value\n", argv[0]); return 2; }
            snprintf(cfg.probe_model_path, sizeof(cfg.probe_model_path), "%s", argv[i]);
        } else if (!strcmp(a, "--probe-verify")) {
            if (++i >= argc) { fprintf(stderr, "%s: --probe-verify needs a value\n", argv[0]); return 2; }
            cfg.probe_verify = atoi(argv[i]);
        } else if (!strcmp(a, "--r973-threshold")) {
            if (++i >= argc) { fprintf(stderr, "%s: --r973-threshold needs a value\n", argv[0]); return 2; }
            cfg.r973_threshold_pct = atoi(argv[i]);
        } else if (!strcmp(a, "--self-test")) {
            self_test = 1;
        } else if (!strcmp(a, "--mock-run")) {
            mock_run = 1;
            if (i + 1 < argc && argv[i + 1][0] != '-' &&
                sscanf(argv[i + 1], "%d", &mock_steps) == 1 && mock_steps > 0)
                i++;
        } else if (!strcmp(a, "--verbose")) {
            verbose = 1;
        } else {
            fprintf(stderr, "%s: unknown option %s\n", argv[0], a);
            usage(argv[0]);
            return 2;
        }
    }

    log_init(verbose ? LOG_DEBUG : LOG_INFO);

    if (config_path) {
        static char jbuf[16384];
        if (read_file_all(config_path, jbuf, sizeof(jbuf)) != 0) {
            fprintf(stderr, "%s: cannot read config %s\n", argv[0], config_path);
            return 2;
        }
        if (dcmp_config_load_json(&cfg, jbuf) != 0) {
            fprintf(stderr, "%s: cannot parse config %s\n", argv[0], config_path);
            return 2;
        }
    }

    if (strcmp(cfg.engine, "cpu") != 0 && strcmp(cfg.engine, "gpu") != 0) {
        fprintf(stderr, "%s: engine must be cpu or gpu (got '%s')\n", argv[0], cfg.engine);
        return 2;
    }

    /* ---- self-test mode ---- */
    if (self_test) {
        static char report[8192];
        int rc = dcmp_self_test(&cfg, report, sizeof(report));
        fputs(report, stdout);
        return rc == 0 ? 0 : 1;
    }

    /* ---- mock-run mode ---- */
    if (mock_run) {
        mock_t *mk = calloc(1, sizeof(*mk));
        if (!mk) { fprintf(stderr, "%s: oom\n", argv[0]); return 1; }
        cfg.mock_mode = 1;
        dcmp_transport_t tr = MOCK_TRANSPORT;
        tr.ctx = mk;
        dcmp_worker_t *w = dcmp_worker_new(&cfg, &tr);
        if (!w) { fprintf(stderr, "%s: worker init failed\n", argv[0]); return 1; }
        dcmp_worker_run(w, mock_steps);
        /* count lines in log */
        int lines = 0;
        for (size_t i = 0; i < mk->loglen; i++)
            if (mk->log[i] == '\n') lines++;
        printf("=== captured outbound (%d message(s), %d connect call(s)) ===\n",
               lines, mk->connect_calls);
        fwrite(mk->log, 1, mk->loglen, stdout);
        printf("=== final state: %d (0=INIT 1=CONNECTING 2=AWAIT_ACK 3=ACTIVE 4=BACKOFF) ===\n",
               (int)dcmp_worker_state(w));
        dcmp_worker_free(w); /* destroys the transport ctx (frees mk) */
        return 0;
    }

    /* ---- live mode: real WSS transport to the DCMP gate ---- */
    dcmp_transport_t *tr = dcmp_ws_transport_new();
    if (!tr) {
        fprintf(stderr, "%s: oom (transport)\n", argv[0]);
        return 1;
    }
    dcmp_worker_t *w = dcmp_worker_new(&cfg, tr);
    if (!w) {
        fprintf(stderr, "%s: worker init failed\n", argv[0]);
        tr->destroy(tr->ctx);
        free(tr);
        return 1;
    }
    g_live_worker = w;
    signal(SIGINT, dcmp_on_signal);
    signal(SIGTERM, dcmp_on_signal);
    signal(SIGPIPE, SIG_IGN); /* a write to a gate-closed socket must not kill us */
    log_info("dcmpd: live — gate %s:%d engine %s claims(cores=%d mem=%dMB gpu=%s); "
             "tokens from env %s/%s (never logged)",
             cfg.gate_host, cfg.gate_port, cfg.engine,
             cfg.claim_cpu_cores, cfg.claim_mem_mb,
             cfg.claim_gpu_present ? cfg.claim_gpu_name : "none",
             cfg.dcmp_token_env[0] ? cfg.dcmp_token_env : "DCMP_TOKEN",
             cfg.sdk_token_env[0] ? cfg.sdk_token_env : "DCMP_SDK_TOKEN");
    dcmp_worker_run(w, -1);
    g_live_worker = NULL;
    dcmp_worker_free(w); /* destroys transport ctx */
    free(tr);
    return 0;
}
