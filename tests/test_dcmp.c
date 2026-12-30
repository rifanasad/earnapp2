/*
 * test_dcmp.c — offline unit tests for the DCMP worker skeleton.
 *
 * No network, no server: every part (config, message builders, result buffer,
 * telemetry, R-973 guard, state machine with a mock transport, marker verify,
 * inbound parser, self-test) is exercised locally.
 *
 * Run from repo root:  ./tests/run_dcmp_tests [tests/data/qwen2_probe.bin]
 */
#define _GNU_SOURCE
#include <math.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#include "dcmp.h"
#include "eapp.h"

/* standalone shim for src/common.c's DNS worker poll (see dcmp_main.c) */
int daemon_shutting_down(void) { return 0; }

static int g_fail = 0;
static int g_pass = 0;

#define CHECK(cond, ...)                                                        \
    do {                                                                        \
        if (cond) {                                                             \
            g_pass++;                                                           \
            printf("  ok  : ");                                                 \
            printf(__VA_ARGS__);                                                \
            printf("\n");                                                       \
        } else {                                                                \
            g_fail++;                                                           \
            printf("  FAIL: ");                                                 \
            printf(__VA_ARGS__);                                                \
            printf("   (%s:%d)\n", __FILE__, __LINE__);                         \
        }                                                                       \
    } while (0)

/* ------------------------------------------------------------------ mock transport (scripted) */

typedef struct {
    const char *resp[8];
    int nresp, idx;
    int open_flag;
    char log[16384];
    size_t loglen;
    int fail_sends;
} mock_t;

static int mock_connect(void *ctx, const char *host, int port,
                        const char *sdk, const char *dcmp)
{
    (void)host; (void)port; (void)sdk; (void)dcmp;
    mock_t *m = ctx;
    m->open_flag = 1;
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
static void mock_destroy(void *ctx) { (void)ctx; }

static const dcmp_transport_t MOCK_TR = {
    .connect = mock_connect,
    .send_all = mock_send,
    .recv_msg = mock_recv,
    .is_open = mock_is_open,
    .destroy = mock_destroy,
};

static void script_default(mock_t *m)
{
    m->nresp = 3;
    m->resp[0] = "{\"type\":\"register_ack\",\"status\":\"ok\"}";
    m->resp[1] = "{\"type\":\"session_spec\",\"pool\":\"test-pool\",\"spec_rev\":42}";
    m->resp[2] = "{\"type\":\"task\",\"job_id\":\"job-001\",\"model\":{\"type\":\"llm\"}}";
    m->idx = 0;
    m->open_flag = 0;
    m->loglen = 0;
    m->log[0] = '\0';
    m->fail_sends = 0;
}

/* ------------------------------------------------------------------ tests */

static void test_config(void)
{
    printf("[config]\n");
    dcmp_config_t c;
    dcmp_config_defaults(&c);
    CHECK(strcmp(c.gate_host, "gate.dcmp.brightdata.com") == 0, "default gate host");
    CHECK(c.gate_port == 443, "default gate port 443");
    CHECK(strcmp(c.engine, "cpu") == 0, "default engine cpu");
    CHECK(c.r973_threshold_pct == 20, "default r973 threshold 20");
    CHECK(c.probe_verify == 1, "default probe_verify on");
    CHECK(strcmp(c.sdk_token_env, "DCMP_SDK_TOKEN") == 0, "default sdk token env");
    CHECK(c.claim_cpu_cores > 0, "default cpu cores > 0 (%d)", c.claim_cpu_cores);

    const char *j = "{\"gate_host\":\"gate.test\",\"gate_port\":8443,"
                    "\"engine\":\"gpu\",\"claim_gpu_present\":true,"
                    "\"claim_gpu_name\":\"NVIDIA X\",\"r973_threshold_pct\":35,"
                    "\"mock_mode\":true,\"unknown_key\":123}";
    CHECK(dcmp_config_load_json(&c, j) == 0, "json load ok");
    CHECK(strcmp(c.gate_host, "gate.test") == 0, "gate_host override");
    CHECK(c.gate_port == 8443, "gate_port override");
    CHECK(strcmp(c.engine, "gpu") == 0, "engine override");
    CHECK(c.claim_gpu_present == 1, "claim_gpu_present bool true");
    CHECK(strcmp(c.claim_gpu_name, "NVIDIA X") == 0, "gpu name override");
    CHECK(c.r973_threshold_pct == 35, "r973 override");
    CHECK(c.mock_mode == 1, "mock_mode bool true");

    CHECK(dcmp_config_load_json(&c, "{{{bad json") == -1, "malformed json rejected");
}

static void test_builders(void)
{
    printf("[message builders]\n");
    setenv("DCMP_TOKEN", "SENTINEL_TOK_1", 1);
    setenv("DCMP_SDK_TOKEN", "SENTINEL_TOK_2", 1);

    dcmp_config_t c;
    dcmp_config_defaults(&c);
    snprintf(c.uuid, sizeof(c.uuid), "test-uuid-1");
    snprintf(c.device_id, sizeof(c.device_id), "dev\"quoted");
    dcmp_telemetry_t t;
    dcmp_sample_telemetry(&c, &t);

    char m[4096];
    int n = dcmp_msg_register(m, sizeof(m), &c, &t);
    CHECK(n > 0, "register built (%d bytes)", n);
    CHECK(strstr(m, "\"type\":\"REGISTER\"") != NULL, "register has type REGISTER");
    CHECK(strstr(m, "test-uuid-1") != NULL, "register has uuid");
    CHECK(strstr(m, "\"sdk_version\":\"1.9.72\"") != NULL, "register has sdk_version");
    CHECK(strstr(m, "SENTINEL") == NULL, "register leaks no token");
    /* built register must be valid JSON with the nested payload schema */
    json_value_t *v = json_parse(m);
    CHECK(v != NULL, "register is valid JSON");
    if (v) {
        const char *ty = json_get_string(v, "type");
        CHECK(ty && strcmp(ty, "REGISTER") == 0, "register type is REGISTER");
        json_value_t *payload = json_get_object(v, "payload");
        CHECK(payload != NULL, "register has payload object");
        if (payload) {
            json_value_t *ident = json_get_object(payload, "identity");
            CHECK(ident != NULL, "payload has identity object");
            if (ident) {
                const char *u = json_get_string(ident, "uuid");
                CHECK(u && strcmp(u, "test-uuid-1") == 0, "identity.uuid round-trip");
                const char *k = json_get_string(ident, "key");
                CHECK(k && strlen(k) == 43, "identity.key is 43-char base64url");
            }
            json_value_t *caps = json_get_object(payload, "capabilities");
            CHECK(caps != NULL, "payload has capabilities object");
            if (caps)
                CHECK(json_get_int(caps, "max_batch_size") == 8,
                      "capabilities.max_batch_size");
            json_value_t *hw = json_get_object(payload, "hardware");
            CHECK(hw != NULL, "payload has hardware object");
            if (hw)
                CHECK(json_get_int(hw, "cpu_cores") == c.claim_cpu_cores,
                      "hardware.cpu_cores present");
        }
        json_free(v);
    }

    n = dcmp_msg_task_result(m, sizeof(m), "job\"x", "ok", "{\"mock\":true}", "cpu");
    CHECK(n > 0, "task_result built");
    CHECK(strstr(m, "\"status\":\"ok\"") != NULL, "task_result status");
    CHECK(strstr(m, "\"output\":{\"mock\":true}") != NULL, "task_result raw output json");
    CHECK(strstr(m, "SENTINEL") == NULL, "task_result leaks no token");
    v = json_parse(m);
    CHECK(v != NULL, "task_result is valid JSON");
    if (v) {
        const char *j = json_get_string(v, "job_id");
        CHECK(j && strcmp(j, "job\"x") == 0, "job_id escape round-trip");
        json_free(v);
    }

    n = dcmp_msg_telemetry(m, sizeof(m), &t);
    CHECK(n > 0 && strstr(m, "\"cpu_usage\"") && strstr(m, "\"memory_usage\"") &&
              strstr(m, "\"gpu_usage\"") && strstr(m, "\"gpu_memory_usage\"") &&
              strstr(m, "\"power_watts\""),
          "telemetry has all 5 official fields");

    n = dcmp_msg_heartbeat(m, sizeof(m), &t);
    CHECK(n > 0 && strstr(m, "\"type\":\"HEARTBEAT\"") != NULL,
          "heartbeat built (envelope, UPPERCASE type)");
    CHECK(strstr(m, "\"payload\"") != NULL && strstr(m, "\"metrics\"") != NULL &&
              strstr(m, "\"rt_state\"") != NULL && strstr(m, "\"status\":\"idle\"") != NULL,
          "heartbeat envelope carries payload/metrics/rt_state/status");

    n = dcmp_msg_ack(m, sizeof(m), "cancel_task", "job-9");
    CHECK(n > 0 && strstr(m, "\"cmd\":\"cancel_task\"") && strstr(m, "job-9"),
          "ack built");

    /* truncation safety */
    char small[16];
    CHECK(dcmp_msg_register(small, sizeof(small), &c, &t) == -1,
          "register refuses truncated buffer");
}

static void test_result_buf(void)
{
    printf("[result buffer]\n");
    const char *path = "/tmp/dcmp_test_results.jsonl";
    remove(path);
    dcmp_result_buf_t *b = dcmp_result_buf_open(path);
    CHECK(b != NULL, "open (fresh)");
    CHECK(dcmp_result_buf_count(b) == 0, "fresh count 0");

    char m1[512], m2[512], m3[512];
    dcmp_msg_task_result(m1, sizeof(m1), "j1", "ok", "{}", "cpu");
    dcmp_msg_task_result(m2, sizeof(m2), "j2", "ok", "{}", "cpu");
    dcmp_msg_task_result(m3, sizeof(m3), "j3", "ok", "{}", "cpu");
    CHECK(dcmp_result_buf_append(b, m1) == 0, "append j1");
    CHECK(dcmp_result_buf_append(b, m2) == 0, "append j2");
    CHECK(dcmp_result_buf_append(b, m3) == 0, "append j3");
    CHECK(dcmp_result_buf_count(b) == 3, "count 3");

    char job[64], msg[1024];
    CHECK(dcmp_result_buf_pop(b, job, sizeof(job), msg, sizeof(msg)) == 1, "pop ok");
    CHECK(strcmp(job, "j1") == 0, "FIFO head j1");
    CHECK(strstr(msg, "j1") != NULL, "pop returns full message");
    CHECK(dcmp_result_buf_drop_head(b) == 0, "drop head");
    dcmp_result_buf_pop(b, job, sizeof(job), msg, sizeof(msg));
    CHECK(strcmp(job, "j2") == 0, "FIFO next j2");
    dcmp_result_buf_drop_head(b);
    dcmp_result_buf_pop(b, job, sizeof(job), msg, sizeof(msg));
    CHECK(strcmp(job, "j3") == 0, "FIFO last j3");
    dcmp_result_buf_drop_head(b);
    CHECK(dcmp_result_buf_count(b) == 0, "count 0 after drains");
    CHECK(dcmp_result_buf_pop(b, job, sizeof(job), msg, sizeof(msg)) == 0,
          "pop on empty returns 0");

    /* persistence across reopen */
    dcmp_result_buf_append(b, m1);
    dcmp_result_buf_append(b, m2);
    dcmp_result_buf_close(b);
    b = dcmp_result_buf_open(path);
    CHECK(b != NULL && dcmp_result_buf_count(b) == 2, "persists across reopen (2)");

    /* corrupt line skipped on open */
    FILE *f = fopen(path, "a");
    if (f) { fputs("{{{corrupt\n", f); fclose(f); }
    dcmp_result_buf_close(b);
    b = dcmp_result_buf_open(path);
    CHECK(b != NULL && dcmp_result_buf_count(b) == 2, "corrupt line skipped (still 2)");
    dcmp_result_buf_close(b);
    remove(path);
}

static void test_telemetry_r973(void)
{
    printf("[telemetry + r973]\n");
    dcmp_config_t c;
    dcmp_config_defaults(&c);
    dcmp_telemetry_t t;
    CHECK(dcmp_sample_telemetry(&c, &t) == 0, "telemetry sample ok");
    CHECK(t.mem_total_mb > 0, "mem_total parsed (%ld MB)", t.mem_total_mb);
    CHECK(t.cpu_usage >= 0.0 && t.cpu_usage <= 100.0, "cpu_usage in range (%.1f)", t.cpu_usage);
    CHECK(t.gpu_usage == 0.0 && t.power_watts == 0.0, "gpu/power honest zeros");

    c.r973_flag_path[0] = '\0';
    c.r973_threshold_pct = 0;
    CHECK(dcmp_r973_owner_busy(&c) == 1, "threshold 0 => always busy");
    c.r973_threshold_pct = 101;
    CHECK(dcmp_r973_owner_busy(&c) == 0, "threshold 101 => never busy");
    const char *flag = "/tmp/dcmp_test_r973.flag";
    remove(flag);
    c.r973_threshold_pct = 101;
    snprintf(c.r973_flag_path, sizeof(c.r973_flag_path), "%s", flag);
    CHECK(dcmp_r973_owner_busy(&c) == 0, "flag absent + low threshold => idle");
    FILE *f = fopen(flag, "w");
    if (f) fclose(f);
    CHECK(dcmp_r973_owner_busy(&c) == 1, "flag present => busy (owner policy wins)");
    remove(flag);
}

static void test_state_machine(void)
{
    printf("[state machine + mock transport]\n");
    dcmp_config_t c;
    dcmp_config_defaults(&c);
    c.probe_verify = 0;               /* model not required here */
    c.mock_mode = 1;
    c.r973_threshold_pct = 101;       /* owner never busy => tasks accepted */
    snprintf(c.result_buffer_path, sizeof(c.result_buffer_path),
             "/tmp/dcmp_test_sm_results.jsonl");
    remove(c.result_buffer_path);

    mock_t mk;
    memset(&mk, 0, sizeof(mk));
    script_default(&mk);
    dcmp_transport_t tr = MOCK_TR;
    tr.ctx = &mk;

    dcmp_worker_t *w = dcmp_worker_new(&c, &tr);
    CHECK(w != NULL, "worker init");
    if (!w) return;
    CHECK(dcmp_worker_state(w) == DCMP_ST_INIT, "starts INIT");

    dcmp_worker_run(w, 4);
    CHECK(dcmp_worker_state(w) == DCMP_ST_ACTIVE, "reaches ACTIVE after register_ack");
    CHECK(strstr(mk.log, "\"type\":\"REGISTER\"") != NULL, "register sent");
    CHECK(strstr(mk.log, "job-001") != NULL, "task processed -> mock result sent");
    CHECK(strstr(mk.log, "\"mock\":true") != NULL, "result labeled mock");
    CHECK(strstr(mk.log, "SENTINEL") == NULL, "no token leak in traffic");
    dcmp_worker_free(w);
    remove(c.result_buffer_path);

    /* R-973 yield path: owner busy => task refused, no result */
    c.r973_threshold_pct = 0; /* always busy */
    memset(&mk, 0, sizeof(mk));
    script_default(&mk);
    w = dcmp_worker_new(&c, &tr);
    dcmp_worker_run(w, 4);
    CHECK(strstr(mk.log, "\"type\":\"REGISTER\"") != NULL, "r973: still registers");
    CHECK(strstr(mk.log, "\"type\":\"task_result\"") == NULL,
          "r973: task refused (no task_result sent)");
    CHECK(strstr(mk.log, "\"cmd\":\"task\"") != NULL, "r973: refusal acked");
    dcmp_worker_free(w);

    /* offline buffering + redelivery */
    c.r973_threshold_pct = 101;
    memset(&mk, 0, sizeof(mk));
    script_default(&mk);
    mk.fail_sends = 99; /* every send fails => results buffered */
    w = dcmp_worker_new(&c, &tr);
    dcmp_worker_run(w, 4);
    dcmp_result_buf_t *b = dcmp_result_buf_open(c.result_buffer_path);
    CHECK(b != NULL && dcmp_result_buf_count(b) >= 1,
          "offline: result buffered (%d)", b ? dcmp_result_buf_count(b) : -1);
    if (b) dcmp_result_buf_close(b);
    dcmp_worker_free(w);

    /* reconnect => redelivery drains the queue */
    memset(&mk, 0, sizeof(mk));
    script_default(&mk);
    w = dcmp_worker_new(&c, &tr);
    dcmp_worker_run(w, 4);
    b = dcmp_result_buf_open(c.result_buffer_path);
    CHECK(b != NULL && dcmp_result_buf_count(b) == 0,
          "reconnect: buffered result redelivered + acked (queue empty)");
    if (b) dcmp_result_buf_close(b);
    dcmp_worker_free(w);
    remove(c.result_buffer_path);
}

static void test_inbound(void)
{
    printf("[inbound parser]\n");
    char type[64], job[192];
    CHECK(dcmp_msg_inbound_type("{\"type\":\"task\",\"job_id\":\"j7\"}", type,
                                sizeof(type), job, sizeof(job)) == 0,
          "parses task");
    CHECK(strcmp(type, "task") == 0 && strcmp(job, "j7") == 0, "type+job extracted");
    CHECK(dcmp_msg_inbound_type("garbage", type, sizeof(type), job, sizeof(job)) == -1,
          "garbage rejected");
    CHECK(dcmp_msg_inbound_type("{\"foo\":1}", type, sizeof(type), job, sizeof(job)) == -1,
          "missing type rejected");
    CHECK(dcmp_msg_inbound_type(NULL, type, sizeof(type), job, sizeof(job)) == -1,
          "NULL rejected");
}

static void test_marker_and_selftest(const char *model_path)
{
    printf("[marker verify + self-test]\n");
    if (access(model_path, R_OK) == 0) {
        CHECK(dcmp_marker_verify(model_path) == 1, "marker verify PASS on golden bin");
    } else {
        printf("  skip: %s not found\n", model_path);
    }
    CHECK(dcmp_marker_verify("/nonexistent.bin") == 0, "marker verify fails on missing file");
    CHECK(dcmp_marker_verify(NULL) == 0, "marker verify fails on NULL");

    /* corrupt model file */
    const char *bad = "/tmp/dcmp_test_bad.bin";
    FILE *f = fopen(bad, "wb");
    if (f) { fwrite("Q2PRxxxx", 1, 8, f); fclose(f); }
    CHECK(dcmp_marker_verify(bad) == 0, "marker verify fails on corrupt bin");
    remove(bad);

    /* full self-test with the golden model */
    dcmp_config_t c;
    dcmp_config_defaults(&c);
    snprintf(c.result_buffer_path, sizeof(c.result_buffer_path),
             "/tmp/dcmp_test_selftest.jsonl");
    snprintf(c.probe_model_path, sizeof(c.probe_model_path), "%s", model_path);
    static char report[8192];
    int rc;
    if (access(model_path, R_OK) == 0) {
        rc = dcmp_self_test(&c, report, sizeof(report));
        CHECK(rc == 0, "self-test PASS (rc=%d)", rc);
        if (rc != 0)
            printf("%s", report);
        CHECK(strstr(report, "marker re-verify: PASS") != NULL, "self-test report has marker PASS");
        CHECK(strstr(report, "token hygiene: PASS") != NULL, "self-test report has token hygiene PASS");
        CHECK(strstr(report, "r973 guard: PASS") != NULL, "self-test report has r973 PASS");
        CHECK(strstr(report, "self-test PASS") != NULL, "self-test report concludes PASS");
    } else {
        printf("  skip: self-test with model (need %s)\n", model_path);
    }
}

int main(int argc, char **argv)
{
    const char *model = (argc > 1) ? argv[1] : "tests/data/qwen2_probe.bin";
    log_init(LOG_WARN); /* keep test output clean */
    /* Deterministic load for r973/telemetry/self-test boundary checks: real
     * /proc/loadavg makes "threshold 101 => never busy" flaky on loaded
     * machines (e.g. a running daemon's 128-thread test phase). */
    dcmp_set_loadavg_override(1.0);
    printf("dcmp offline unit tests — model: %s\n\n", model);

    test_config();
    test_builders();
    test_result_buf();
    test_telemetry_r973();
    test_state_machine();
    test_inbound();
    test_marker_and_selftest(model);

    printf("\n%d passed, %d failed\n", g_pass, g_fail);
    return g_fail ? 1 : 0;
}
