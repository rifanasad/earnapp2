#define _GNU_SOURCE
#include "eapp.h"
#include "mock_server.h"
#include "test_cert.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdarg.h>
#include <stdatomic.h>
#include <unistd.h>
#include <signal.h>
#include <errno.h>
#include <pthread.h>
#include <sys/socket.h>
#include <netinet/in.h>
#include <arpa/inet.h>
#include <openssl/sha.h>
#include <openssl/evp.h>

/* Integration test for the worker control session: a mock TLS WebSocket edge
 * drives the exported session primitives end to end (verified TLS + WS upgrade,
 * cid_set, heartbeat, consent, tunnel_init, status_get, bad connect, unknown
 * call, redirects, decline, close frame, malformed/binary input). */

static pthread_mutex_t g_mu = PTHREAD_MUTEX_INITIALIZER;
static int g_pass = 0;
static int g_fail = 0;

static void check_impl(int ok, const char *file, int line, const char *fmt, ...) {
    va_list ap;
    pthread_mutex_lock(&g_mu);
    if (ok) {
        g_pass++;
    } else {
        g_fail++;
        fprintf(stderr, "FAIL %s:%d: ", file, line);
        va_start(ap, fmt);
        vfprintf(stderr, fmt, ap);
        va_end(ap);
        fputc('\n', stderr);
    }
    pthread_mutex_unlock(&g_mu);
}

#define CHECK(cond, ...) check_impl(!!(cond), __FILE__, __LINE__, __VA_ARGS__)

#define MAX_FRAMES 32
#define FRAME_CAP  2048

typedef struct {
    atomic_int port;
    int hs_ok;
    int accept_count;
    int frame_count;
    int bad_frame;
    char frames[MAX_FRAMES][FRAME_CAP];
} session_scenario_t;

/* ===== Server-side WebSocket helpers ===== */

static int srv_read_exact(SSL *ssl, void *buf, size_t len) {
    unsigned char *p = (unsigned char *)buf;
    size_t off = 0;
    while (off < len) {
        int n = SSL_read(ssl, p + off, (int)(len - off));
        if (n <= 0) {
            if (n < 0 && errno == EINTR) continue;
            return -1;
        }
        off += (size_t)n;
    }
    return 0;
}

/* Read one client frame (masked), unmasking payload. cap includes NUL room. */
static int srv_read_frame(SSL *ssl, int *op, unsigned char *payload,
                          size_t cap, size_t *plen) {
    unsigned char hdr[2];
    if (srv_read_exact(ssl, hdr, 2) != 0) return -1;
    *op = hdr[0] & 0x0F;
    int masked = (hdr[1] & 0x80) != 0;
    uint64_t len = hdr[1] & 0x7F;
    if (len == 126) {
        unsigned char ext[2];
        if (srv_read_exact(ssl, ext, 2) != 0) return -1;
        len = ((uint64_t)ext[0] << 8) | ext[1];
    } else if (len == 127) {
        unsigned char ext[8];
        if (srv_read_exact(ssl, ext, 8) != 0) return -1;
        len = 0;
        for (int i = 0; i < 8; i++) len = (len << 8) | ext[i];
    }
    if (len >= cap) return -1;
    unsigned char mask[4] = {0};
    if (masked && srv_read_exact(ssl, mask, 4) != 0) return -1;
    if (len > 0 && srv_read_exact(ssl, payload, (size_t)len) != 0) return -1;
    if (masked)
        for (size_t i = 0; i < (size_t)len; i++) payload[i] ^= mask[i & 3];
    payload[len] = '\0';
    *plen = (size_t)len;
    return 0;
}

static void worker_edge_handler(void *arg, int fd, SSL *ssl) {
    session_scenario_t *sc = (session_scenario_t *)arg;
    sc->accept_count++;

    char req[4096];
    int n = mock_read_http_request(fd, ssl, req, sizeof(req));
    if (n <= 0) return;

    int port = atomic_load(&sc->port);
    char hosthdr[64];
    snprintf(hosthdr, sizeof(hosthdr), "Host: 127.0.0.1:%d\r\n", port);
    sc->hs_ok = strstr(req, "GET / HTTP/1.1\r\n") != NULL &&
                strstr(req, hosthdr) != NULL &&
                strstr(req, "Upgrade: websocket\r\n") != NULL &&
                strstr(req, "Connection: Upgrade\r\n") != NULL &&
                strstr(req, "Sec-WebSocket-Version: 13\r\n") != NULL &&
                strstr(req, "Sec-WebSocket-Protocol: x-token\r\n") != NULL &&
                strstr(req, "Origin: https://client.earnapp.com\r\n") != NULL &&
                strstr(req, "Sec-WebSocket-Key: ") != NULL;
    if (!sc->hs_ok) return;

    const char *kp = strstr(req, "Sec-WebSocket-Key: ");
    kp += strlen("Sec-WebSocket-Key: ");
    const char *ke = strstr(kp, "\r\n");
    if (!ke) { sc->hs_ok = 0; return; }
    size_t klen = (size_t)(ke - kp);
    if (klen == 0 || klen >= 64) { sc->hs_ok = 0; return; }
    char key[64] = {0};
    memcpy(key, kp, klen);

    unsigned char combined[128];
    const char *guid = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11";
    size_t clen = klen + strlen(guid);
    memcpy(combined, key, klen);
    memcpy(combined + klen, guid, strlen(guid));
    unsigned char sha[SHA_DIGEST_LENGTH];
    SHA1(combined, clen, sha);
    char accept[64] = {0};
    EVP_EncodeBlock((unsigned char *)accept, sha, SHA_DIGEST_LENGTH);

    char resp[512];
    int rlen = snprintf(resp, sizeof(resp),
        "HTTP/1.1 101 Switching Protocols\r\n"
        "Upgrade: websocket\r\n"
        "Connection: Upgrade\r\n"
        "Sec-WebSocket-Accept: %s\r\n\r\n", accept);
    if (rlen <= 0 || rlen >= (int)sizeof(resp) ||
        mock_write_all(fd, ssl, resp, (size_t)rlen) != 0) {
        sc->hs_ok = 0;
        return;
    }

    /* Read client frames until disconnect/EOF; no fixed count so ordering
     * changes in the driver cannot stall the mock server. */
    for (int i = 0; i < MAX_FRAMES; i++) {
        unsigned char payload[FRAME_CAP];
        size_t plen = 0;
        int op = 0;
        if (srv_read_frame(ssl, &op, payload, sizeof(payload), &plen) != 0)
            break;
        if (op == 0x1) {
            if (sc->frame_count < MAX_FRAMES) {
                memcpy(sc->frames[sc->frame_count], payload, plen + 1);
                sc->frame_count++;
            }
        } else if (op == 0x8) {
            break;
        } else {
            sc->bad_frame = 1;
        }
    }
}

/* ===== Test driver ===== */

static int feed_text(worker_t *w, const char *json) {
    buf_t b;
    if (buf_init(&b, strlen(json) + 1) != 0) return -1;
    if (buf_append(&b, json, strlen(json)) != 0) {
        buf_free(&b);
        return -1;
    }
    int r = worker_session_handle_message(w, 0x1, &b);
    buf_free(&b);
    return r;
}

static int has_all(const char *frame, const char *a, const char *b, const char *c) {
    if (!frame || !a || !strstr(frame, a)) return 0;
    if (b && !strstr(frame, b)) return 0;
    if (c && !strstr(frame, c)) return 0;
    return 1;
}

static pthread_mutex_t g_spawn_mu = PTHREAD_MUTEX_INITIALIZER;
static char g_spawn_seen[8][EAPP_MAX_UUID];
static int g_spawn_count = 0;

static void test_spawn_hook(const char *uuid) {
    pthread_mutex_lock(&g_spawn_mu);
    if (g_spawn_count < 8)
        snprintf(g_spawn_seen[g_spawn_count], EAPP_MAX_UUID, "%s", uuid);
    g_spawn_count++;
    pthread_mutex_unlock(&g_spawn_mu);
}

/* Live node pickup: registry watcher calls workers_reconcile_registry_path
 * while the daemon runs. Simulate a -n process promoting another node into
 * nodes.txt (load/add/atomic save) and verify only the new uuid spawns. */
static void test_worker_registry_reconcile(void) {
    const char *path = "tests/tmp_worker_registry.txt";
    unlink(path);
    pthread_mutex_lock(&g_spawn_mu);
    g_spawn_count = 0;
    memset(g_spawn_seen, 0, sizeof(g_spawn_seen));
    pthread_mutex_unlock(&g_spawn_mu);
    workers_set_spawn_test_hook(test_spawn_hook);

    CHECK(workers_reconcile_registry_path(path) == 0 && g_spawn_count == 0,
          "missing registry starts no workers");
    CHECK(workers_reconcile_registry_path(NULL) == 0 &&
          workers_reconcile_registry_path("") == 0,
          "reconcile rejects NULL/empty path without spawning");

    FILE *f = fopen(path, "w");
    CHECK(f != NULL, "write initial registry fixture");
    if (f) {
        fputs("uuid-live-a\nuuid-live-b\nuuid-live-a\n", f);
        fclose(f);
    }
    int added = workers_reconcile_registry_path(path);
    CHECK(added == 2 && g_spawn_count == 2,
          "reconcile starts one worker per active node (added=%d hook=%d)",
          added, g_spawn_count);
    CHECK(g_spawn_count == 2 &&
          strcmp(g_spawn_seen[0], "uuid-live-a") == 0 &&
          strcmp(g_spawn_seen[1], "uuid-live-b") == 0,
          "reconcile reports initial uuids once");
    CHECK(workers_reconcile_registry_path(path) == 0 && g_spawn_count == 2,
          "reconcile does not restart known workers");

    node_registry_t reg = {0};
    CHECK(registry_load(path, &reg) == 0 && reg.count == 2,
          "registry fixture reloads two nodes");
    CHECK(registry_add(&reg, "uuid-live-c") == 0, "add promoted node to registry");
    CHECK(registry_save(path, &reg) == 0, "atomically save promoted registry");
    registry_free(&reg);

    added = workers_reconcile_registry_path(path);
    CHECK(added == 1 && g_spawn_count == 3,
          "reconcile starts worker for promoted node (added=%d hook=%d)",
          added, g_spawn_count);
    CHECK(g_spawn_count == 3 && strcmp(g_spawn_seen[2], "uuid-live-c") == 0,
          "reconcile reports only the new uuid");
    CHECK(workers_reconcile_registry_path(path) == 0 && g_spawn_count == 3,
          "reconcile is idempotent after live pickup");

    workers_set_spawn_test_hook(NULL);
    unlink(path);
}

/* ===== Event-loop control session integration =====
 * Drives worker_loop_start/stop against the mock TLS WebSocket edge on the
 * real epoll loop: async dial + verified TLS + WS upgrade, immediate
 * heartbeat, async command replies, tunnel_redirect reconnect, and the
 * decline cooldown timer. No per-node thread is involved. */

typedef struct {
    atomic_int port;
    atomic_int accept_count;
    atomic_llong first_accept_ms;
    atomic_int reg_done_before_dial;
    int hs_ok;
    int frame_count;
    char frames[MAX_FRAMES][FRAME_CAP];
    eapp_loop_t *loop; /* quit target once the scenario completes */
} loop_scenario_t;

/* Test registration that returns only after the control dial has already
 * connected. A session that waits for /install_device before dialing would
 * deadlock here (and fail on safety timeout). */
static loop_scenario_t *g_reg_scenario = NULL;

static int loop_reg_hook(const char *uuid) {
    (void)uuid;
    loop_scenario_t *sc = g_reg_scenario;
    if (!sc) return -1;
    for (int i = 0; i < 500; i++) {
        if (atomic_load(&sc->accept_count) > 0) return 0;
        sleep_ms(10);
    }
    if (sc->accept_count == 0) atomic_store(&sc->reg_done_before_dial, 1);
    return -1;
}

/* Server-side unmasked text frame (client frames stay masked). */
static int srv_send_text(SSL *ssl, int fd, const char *json) {
    size_t len = strlen(json);
    unsigned char hdr[10];
    size_t hlen = 0;
    hdr[hlen++] = 0x81; /* FIN + text */
    if (len < 126) {
        hdr[hlen++] = (unsigned char)len;
    } else if (len <= 0xFFFF) {
        hdr[hlen++] = 126;
        hdr[hlen++] = (unsigned char)((len >> 8) & 0xFF);
        hdr[hlen++] = (unsigned char)(len & 0xFF);
    } else {
        hdr[hlen++] = 127;
        for (int i = 7; i >= 0; i--)
            hdr[hlen++] = (unsigned char)((len >> (8 * i)) & 0xFF);
    }
    if (mock_write_all(fd, ssl, hdr, hlen) != 0) return -1;
    return mock_write_all(fd, ssl, json, len);
}

static void loop_rec_frame(loop_scenario_t *sc, const unsigned char *payload,
                           size_t plen) {
    if (sc->frame_count < MAX_FRAMES) {
        memcpy(sc->frames[sc->frame_count], payload, plen + 1);
        sc->frame_count++;
    }
}

/* Read one client text frame into the scenario log. Returns 1 on success. */
static int loop_read_text(loop_scenario_t *sc, SSL *ssl, int fd) {
    unsigned char payload[FRAME_CAP];
    size_t plen = 0;
    int op = 0;
    if (srv_read_frame(ssl, &op, payload, sizeof(payload), &plen) != 0)
        return 0;
    if (op == 0x8) return 0;
    if (op != 0x1) return 0;
    loop_rec_frame(sc, payload, plen);
    return 1;
}

static void loop_edge_handler(void *arg, int fd, SSL *ssl) {
    loop_scenario_t *sc = (loop_scenario_t *)arg;
    long long zero = 0;
    atomic_compare_exchange_strong(&sc->first_accept_ms, &zero,
                                   (long long)time_ms());
    int n = atomic_fetch_add(&sc->accept_count, 1) + 1;

    char req[4096];
    int rn = mock_read_http_request(fd, ssl, req, sizeof(req));
    if (rn <= 0) return;

    int port = atomic_load(&sc->port);
    char hosthdr[64];
    snprintf(hosthdr, sizeof(hosthdr), "Host: 127.0.0.1:%d\r\n", port);
    sc->hs_ok = strstr(req, "GET / HTTP/1.1\r\n") != NULL &&
                strstr(req, hosthdr) != NULL &&
                strstr(req, "Upgrade: websocket\r\n") != NULL &&
                strstr(req, "Connection: Upgrade\r\n") != NULL &&
                strstr(req, "Sec-WebSocket-Version: 13\r\n") != NULL &&
                strstr(req, "Sec-WebSocket-Protocol: x-token\r\n") != NULL &&
                strstr(req, "Origin: https://client.earnapp.com\r\n") != NULL &&
                strstr(req, "Sec-WebSocket-Key: ") != NULL;
    if (!sc->hs_ok) return;

    const char *kp = strstr(req, "Sec-WebSocket-Key: ");
    kp += strlen("Sec-WebSocket-Key: ");
    const char *ke = strstr(kp, "\r\n");
    if (!ke) { sc->hs_ok = 0; return; }
    size_t klen = (size_t)(ke - kp);
    if (klen == 0 || klen >= 64) { sc->hs_ok = 0; return; }
    char key[64] = {0};
    memcpy(key, kp, klen);

    unsigned char combined[128];
    const char *guid = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11";
    size_t clen = klen + strlen(guid);
    memcpy(combined, key, klen);
    memcpy(combined + klen, guid, strlen(guid));
    unsigned char sha[SHA_DIGEST_LENGTH];
    SHA1(combined, clen, sha);
    char accept[64] = {0};
    EVP_EncodeBlock((unsigned char *)accept, sha, SHA_DIGEST_LENGTH);

    char resp[512];
    int rlen = snprintf(resp, sizeof(resp),
        "HTTP/1.1 101 Switching Protocols\r\n"
        "Upgrade: websocket\r\n"
        "Connection: Upgrade\r\n"
        "Sec-WebSocket-Accept: %s\r\n\r\n", accept);
    if (rlen <= 0 || rlen >= (int)sizeof(resp) ||
        mock_write_all(fd, ssl, resp, (size_t)rlen) != 0) {
        sc->hs_ok = 0;
        return;
    }

    if (n == 1) {
        /* First connection: heartbeat, cid_set, consent, tunnel_redirect. */
        if (!loop_read_text(sc, ssl, fd)) return; /* immediate heartbeat */
        srv_send_text(ssl, fd,
            "{\"type\":\"ipc_call\",\"cmd\":\"cid_set\",\"cookie\":11,"
            "\"msg\":{\"cid\":\"cid-loop\"}}");
        if (!loop_read_text(sc, ssl, fd)) return; /* cid_set result */
        srv_send_text(ssl, fd,
            "{\"type\":\"ipc_call\",\"cmd\":\"consent\",\"cookie\":12,"
            "\"msg\":{}}");
        if (!loop_read_text(sc, ssl, fd)) return; /* consent result */
        char redir[160];
        snprintf(redir, sizeof(redir),
            "{\"type\":\"ipc_call\",\"cmd\":\"tunnel_redirect\",\"cookie\":13,"
            "\"msg\":{\"host\":\"127.0.0.1:%d\"}}", port);
        srv_send_text(ssl, fd, redir);
        if (!loop_read_text(sc, ssl, fd)) return; /* redirect ack */
        /* The client tears down for the redirect; its read hits EOF. */
        loop_read_text(sc, ssl, fd);
        return;
    }
    if (n == 2) {
        /* Redirected channel: heartbeat, then a decline with cooldown. */
        if (!loop_read_text(sc, ssl, fd)) return;
        srv_send_text(ssl, fd,
            "{\"type\":\"ipc_post\",\"cmd\":\"tunnel_init_decline\","
            "\"msg\":{\"ip\":\"198.51.100.7\",\"reason\":\"test\","
            "\"cooldown_ms\":300}}");
        loop_read_text(sc, ssl, fd); /* EOF after decline teardown */
        return;
    }
    /* n >= 3: post-cooldown reconnect proves the decline timer fired. */
    loop_read_text(sc, ssl, fd);
    if (sc->loop) loop_quit(sc->loop);
}

static void loop_quit_cb(void *arg) {
    eapp_loop_t *loop = (eapp_loop_t *)arg;
    loop_quit(loop);
}

static void test_worker_loop_session(void) {
    /* Self-contained CA setup: the sync session test above already unset
     * SSL_CERT_FILE, so re-arm it for the async dialer's verified TLS. */
    FILE *fp = fopen("tests/tmp_worker_loop_ca.pem", "w");
    CHECK(fp != NULL, "write loop-test CA file");
    if (!fp) return;
    fputs(TEST_CERT_PEM, fp);
    fclose(fp);
    setenv("SSL_CERT_FILE", "tests/tmp_worker_loop_ca.pem", 1);

    loop_scenario_t sc;
    memset(&sc, 0, sizeof(sc));
    atomic_init(&sc.port, 0);
    atomic_init(&sc.accept_count, 0);
    atomic_init(&sc.first_accept_ms, 0);
    atomic_init(&sc.reg_done_before_dial, 0);

    uint16_t port = 0;
    mock_server_t *srv = mock_server_start(1, loop_edge_handler, &sc, &port);
    CHECK(srv != NULL, "loop mock edge start");
    if (!srv) return;
    atomic_store(&sc.port, (int)port);

    static worker_t w;
    memset(&w, 0, sizeof(w));
    snprintf(w.uuid, sizeof(w.uuid), "worker-loop-test");
    w.direct = 1;
    w.conn_fd = -1;
    w.proxy_pool_idx = (size_t)-1;
    /* High id used to delay startup by several seconds in the old stagger;
     * registration now runs while the control dial is already in flight. */
    w.worker_id = 30;
    w.registered = 0;
    pthread_mutex_init(&w.conn_lock, NULL);
    atomic_init(&w.tunnels, 0);
    atomic_init(&w.active_streams, 0);
    atomic_init(&w.tunnel_fails, 0);
    snprintf(w.control_host, sizeof(w.control_host), "127.0.0.1");
    w.control_port = port;

    eapp_loop_t *loop = loop_create();
    CHECK(loop != NULL, "loop create for worker session");
    if (!loop) { mock_server_stop(srv); pthread_mutex_destroy(&w.conn_lock); return; }
    sc.loop = loop;
    g_reg_scenario = &sc;
    workers_set_registration_test_hook(loop_reg_hook);

    uint64_t loop_t0 = time_ms();
    CHECK(worker_loop_start(&w, loop) == 0, "worker_loop_start arms session");
    /* Safety net: never let a stuck scenario hang the suite. */
    loop_timer_once(loop, 15000, loop_quit_cb, loop);
    loop_run(loop);

    long long first_accept = atomic_load(&sc.first_accept_ms);
    CHECK(first_accept > 0 && (uint64_t)first_accept - loop_t0 < 1500,
          "session dials immediately despite high worker_id (delay=%lld ms)",
          first_accept > 0 ? first_accept - (long long)loop_t0 : -1LL);
    CHECK(atomic_load(&sc.reg_done_before_dial) == 0 && w.registered == 1,
          "registration job runs in parallel with control dial (w.registered=%d)",
          w.registered);
    CHECK(strcmp(w.cid, "cid-loop") == 0,
          "loop session processed cid_set (got '%s')", w.cid);
    CHECK(atomic_load(&sc.accept_count) == 3,
          "redirect + decline-cooldown reconnects happened (accepts=%d)",
          atomic_load(&sc.accept_count));
    CHECK(sc.hs_ok, "loop control WS upgrade headers verified");
    CHECK(sc.frame_count >= 6,
          "loop session sent heartbeat + command replies (frames=%d)",
          sc.frame_count);
    if (sc.frame_count >= 6) {
        CHECK(has_all(sc.frames[0], "\"type\":\"ipc_post\"",
                      "\"cmd\":\"status_send\"", NULL),
              "frame0 immediate heartbeat over the loop");
        CHECK(has_all(sc.frames[1], "\"cmd\":\"cid_set\"", "\"cookie\":11",
                      NULL),
              "frame1 cid_set result");
        CHECK(has_all(sc.frames[2], "\"cmd\":\"consent\"", "\"cookie\":12",
                      "\"consent\":true"),
              "frame2 consent result");
        CHECK(has_all(sc.frames[3], "\"cmd\":\"tunnel_redirect\"",
                      "\"cookie\":13", "\"msg\":null"),
              "frame3 redirect acknowledged");
        CHECK(has_all(sc.frames[4], "\"cmd\":\"status_send\"", NULL, NULL),
              "frame4 heartbeat on redirected channel");
        CHECK(has_all(sc.frames[5], "\"cmd\":\"status_send\"", NULL, NULL),
              "frame5 heartbeat after decline cooldown");
    }
    CHECK(w.cooldown_until_ms == 0,
          "decline cooldown consumed by the session timer");

    /* Tear down before stopping the mock so its handler thread unblocks. */
    worker_loop_stop(&w);
    CHECK(w.loop_session == NULL && w.ws_conn == NULL && w.tls_ctx == NULL &&
              w.conn_fd == -1 && w.ws_async == 0,
          "worker_loop_stop clears all session state");
    loop_destroy(loop);
    workers_set_registration_test_hook(NULL);
    g_reg_scenario = NULL;
    mock_server_stop(srv);
    pthread_mutex_destroy(&w.conn_lock);
    unsetenv("SSL_CERT_FILE");
    unlink("tests/tmp_worker_loop_ca.pem");
}

int main(void) {
    signal(SIGPIPE, SIG_IGN);
    unsetenv("EAPP_TLS_SPKI_PINS");
    FILE *fp = fopen("tests/tmp_worker_ca.pem", "w");
    if (!fp) {
        fprintf(stderr, "cannot write test CA file\n");
        return 1;
    }
    fputs(TEST_CERT_PEM, fp);
    fclose(fp);
    setenv("SSL_CERT_FILE", "tests/tmp_worker_ca.pem", 1);

    static worker_t w;
    memset(&w, 0, sizeof(w));
    snprintf(w.uuid, sizeof(w.uuid), "worker-session-test");
    w.direct = 1;
    w.conn_fd = -1;
    w.proxy_pool_idx = (size_t)-1;
    w.worker_id = 0;
    pthread_mutex_init(&w.conn_lock, NULL);
    atomic_init(&w.tunnels, 0);
    atomic_init(&w.active_streams, 0);
    atomic_init(&w.tunnel_fails, 0);

    session_scenario_t sc;
    memset(&sc, 0, sizeof(sc));
    atomic_init(&sc.port, 0);

    uint16_t port = 0;
    mock_server_t *srv = mock_server_start(1, worker_edge_handler, &sc, &port);
    CHECK(srv != NULL, "mock control edge start");
    if (srv) {
        atomic_store(&sc.port, (int)port);
        snprintf(w.control_host, sizeof(w.control_host), "127.0.0.1");
        w.control_port = port;

        int rc = worker_session_connect(&w);
        CHECK(rc == 0, "worker_session_connect succeeds under CA+IP-SAN verify (rc=%d)", rc);
        CHECK(w.ws_conn != NULL && w.tls_ctx != NULL && w.conn_fd >= 0,
              "session owns TLS context, WS connection and socket");

        int action = WORKER_SESSION_CLOSE;
        if (rc == 0 && w.ws_conn) {
            action = feed_text(&w,
                "{\"type\":\"ipc_call\",\"cmd\":\"cid_set\",\"cookie\":1,"
                "\"msg\":{\"cid\":\"cid-abc-123\"}}");
            CHECK(action == WORKER_SESSION_CONTINUE,
                  "cid_set continues session (got %d)", action);
            CHECK(strcmp(w.cid, "cid-abc-123") == 0,
                  "cid_set stores cid (got '%s')", w.cid);

            CHECK(worker_session_send_heartbeat(&w) == 0, "status_send heartbeat sent");

            action = feed_text(&w,
                "{\"type\":\"ipc_call\",\"cmd\":\"consent\",\"cookie\":2,\"msg\":{}}");
            CHECK(action == WORKER_SESSION_CONTINUE,
                  "consent continues session (got %d)", action);

            action = feed_text(&w,
                "{\"type\":\"ipc_call\",\"cmd\":\"tunnel_init\",\"cookie\":3,\"msg\":{}}");
            CHECK(action == WORKER_SESSION_CONTINUE,
                  "tunnel_init continues session (got %d)", action);

            action = feed_text(&w,
                "{\"type\":\"ipc_call\",\"cmd\":\"status_get\",\"cookie\":4,\"msg\":{}}");
            CHECK(action == WORKER_SESSION_CONTINUE,
                  "status_get continues session (got %d)", action);

            action = feed_text(&w,
                "{\"type\":\"ipc_call\",\"cmd\":\"connect\",\"cookie\":5,"
                "\"msg\":{\"host\":\"\",\"port\":0}}");
            CHECK(action == WORKER_SESSION_CONTINUE,
                  "bad connect call continues session (got %d)", action);

            action = feed_text(&w,
                "{\"type\":\"ipc_call\",\"cmd\":\"mystery_cmd\",\"cookie\":6,\"msg\":{}}");
            CHECK(action == WORKER_SESSION_CONTINUE,
                  "unknown call continues session (got %d)", action);

            action = feed_text(&w,
                "{\"type\":\"ipc_call\",\"cmd\":\"tunnel_redirect\",\"cookie\":7,"
                "\"msg\":{\"host\":\"example.com:8443\"}}");
            CHECK(action == WORKER_SESSION_REDIRECT,
                  "valid redirect requests reconnect (got %d)", action);
            CHECK(strcmp(w.control_host, "example.com") == 0 && w.control_port == 8443,
                  "redirect updates target to example.com:8443 (got %s:%u)",
                  w.control_host, (unsigned)w.control_port);

            action = feed_text(&w,
                "{\"type\":\"ipc_call\",\"cmd\":\"tunnel_redirect\",\"cookie\":8,"
                "\"msg\":{\"host\":\"bad host\"}}");
            CHECK(action == WORKER_SESSION_CONTINUE,
                  "invalid redirect keeps session (got %d)", action);
            CHECK(strcmp(w.control_host, "example.com") == 0 && w.control_port == 8443,
                  "invalid redirect leaves target unchanged");

            action = feed_text(&w, "{not json");
            CHECK(action == WORKER_SESSION_CONTINUE,
                  "malformed JSON ignored (got %d)", action);

            buf_t bin;
            buf_init(&bin, 16);
            buf_append(&bin, "binary", 6);
            action = worker_session_handle_message(&w, 0x2, &bin);
            buf_free(&bin);
            CHECK(action == WORKER_SESSION_CONTINUE,
                  "binary frame ignored (got %d)", action);

            action = feed_text(&w, "{\"type\":\"ipc_call\",\"cookie\":9}");
            CHECK(action == WORKER_SESSION_CONTINUE,
                  "message without cmd ignored (got %d)", action);

            action = feed_text(&w,
                "{\"type\":\"ipc_post\",\"cmd\":\"tunnel_init_decline\","
                "\"msg\":{\"ip\":\"198.51.100.7\",\"reason\":\"quality\","
                "\"cooldown_ms\":1500}}");
            CHECK(action == WORKER_SESSION_DECLINE,
                  "decline post returns decline action (got %d)", action);
            CHECK(w.cooldown_until_ms > 0 && w.direct == 1,
                  "decline sets cooldown and keeps direct route");

            buf_t ctl;
            buf_init(&ctl, 8);
            action = worker_session_handle_message(&w, 0x8, &ctl);
            buf_free(&ctl);
            CHECK(action == WORKER_SESSION_CLOSE,
                  "close frame returns close action (got %d)", action);
        }

        worker_session_disconnect(&w);
        CHECK(w.ws_conn == NULL && w.tls_ctx == NULL && w.conn_fd == -1,
              "disconnect clears session state");

        /* Join the handler before reading scenario fields it wrote. */
        mock_server_stop(srv);
        srv = NULL;

        CHECK(sc.accept_count == 1, "edge accepted one session (got %d)", sc.accept_count);
        CHECK(sc.hs_ok, "control WS upgrade request headers verified");
        CHECK(sc.bad_frame == 0, "client sent only text frames");
        CHECK(sc.frame_count == 9, "client sent 9 control frames (got %d)", sc.frame_count);
        if (sc.frame_count == 9) {
            CHECK(has_all(sc.frames[0], "\"type\":\"ipc_result\"",
                          "\"cmd\":\"cid_set\"", "\"cookie\":1"),
                  "frame0 cid_set result");
            CHECK(has_all(sc.frames[1], "\"type\":\"ipc_post\"",
                          "\"cmd\":\"status_send\"", "\"cid\":\"cid-abc-123\""),
                  "frame1 heartbeat carries cid");
            CHECK(has_all(sc.frames[2], "\"cmd\":\"consent\"",
                          "\"consent\":true", "\"cookie\":2"),
                  "frame2 consent result");
            CHECK(has_all(sc.frames[3], "\"cmd\":\"tunnel_init\"",
                          "\"uuid\":\"worker-session-test\"", "\"cookie\":3"),
                  "frame3 tunnel_init result");
            CHECK(has_all(sc.frames[4], "\"cmd\":\"status_get\"",
                          "\"sdk_version\":\"" EAPP_VERSION "\"", "\"cookie\":4"),
                  "frame4 status_get result");
            CHECK(has_all(sc.frames[5], "\"cmd\":\"connect\"",
                          "bad connect request", "\"cookie\":5"),
                  "frame5 bad connect error result");
            CHECK(has_all(sc.frames[6], "\"cmd\":\"mystery_cmd\"",
                          "\"msg\":null", "\"cookie\":6"),
                  "frame6 unknown call replies null");
            CHECK(has_all(sc.frames[7], "\"cmd\":\"tunnel_redirect\"",
                          "\"cookie\":7", "\"msg\":null"),
                  "frame7 valid redirect acknowledged");
            CHECK(has_all(sc.frames[8], "\"cmd\":\"tunnel_redirect\"",
                          "\"cookie\":8", "\"msg\":null"),
                  "frame8 invalid redirect acknowledged");
        }
    }

    pthread_mutex_destroy(&w.conn_lock);
    unsetenv("SSL_CERT_FILE");
    unlink("tests/tmp_worker_ca.pem");

    test_worker_registry_reconcile();
    test_worker_loop_session();

    printf("worker tests: %d passed, %d failed\n", g_pass, g_fail);
    return g_fail == 0 ? 0 : 1;
}
