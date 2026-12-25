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
#include <errno.h>
#include <pthread.h>
#include <poll.h>
#include <signal.h>
#include <sys/socket.h>
#include <netinet/in.h>
#include <arpa/inet.h>
#include <openssl/sha.h>
#include <openssl/evp.h>

/* Integration test for the agent tunnel data plane: a mock TLS WebSocket edge
 * drives `tun` opens, mux data frames, flow-control announcements, DNS calls
 * and closes against a real tun_thread + opener/DNS threads. */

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

/* tunnel.c references these worker-policy hooks; the test provides simple
 * stubs so it can link without the full worker implementation. */
int daemon_shutting_down(void) { return 0; }
int proxy_rotate_for_tunnel(worker_t *w) { (void)w; return 0; }
void worker_stat_tunnel_up(void) {}
void worker_stat_tunnel_down(void) {}

/* ===== Local TCP echo target ===== */

typedef struct {
    int listen_fd;
    uint16_t port;
    volatile int stop;
    pthread_t thread;
} echo_server_t;

static void *echo_thread(void *arg) {
    echo_server_t *es = (echo_server_t *)arg;
    while (!es->stop) {
        struct pollfd pfd = { .fd = es->listen_fd, .events = POLLIN };
        int pr = poll(&pfd, 1, 50);
        if (pr <= 0) continue;
        int cfd = accept(es->listen_fd, NULL, NULL);
        if (cfd < 0) {
            if (errno == EINTR) continue;
            break;
        }
        struct timeval tv = { 5, 0 };
        setsockopt(cfd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
        setsockopt(cfd, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv));
        unsigned char buf[4096];
        for (;;) {
            ssize_t n = recv(cfd, buf, sizeof(buf), 0);
            if (n <= 0) break;
            size_t off = 0;
            while (off < (size_t)n) {
                ssize_t w = send(cfd, buf + off, (size_t)n - off, MSG_NOSIGNAL);
                if (w <= 0) { off = (size_t)n; break; }
                off += (size_t)w;
            }
        }
        close(cfd);
    }
    return NULL;
}

static int echo_start(echo_server_t *es) {
    memset(es, 0, sizeof(*es));
    es->listen_fd = socket(AF_INET, SOCK_STREAM, 0);
    if (es->listen_fd < 0) return -1;
    int one = 1;
    setsockopt(es->listen_fd, SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one));
    struct sockaddr_in addr;
    memset(&addr, 0, sizeof(addr));
    addr.sin_family = AF_INET;
    addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    addr.sin_port = 0;
    socklen_t alen = sizeof(addr);
    if (bind(es->listen_fd, (struct sockaddr *)&addr, sizeof(addr)) != 0 ||
        listen(es->listen_fd, 4) != 0 ||
        getsockname(es->listen_fd, (struct sockaddr *)&addr, &alen) != 0) {
        close(es->listen_fd);
        es->listen_fd = -1;
        return -1;
    }
    es->port = ntohs(addr.sin_port);
    if (pthread_create(&es->thread, NULL, echo_thread, es) != 0) {
        close(es->listen_fd);
        es->listen_fd = -1;
        return -1;
    }
    return 0;
}

static void echo_stop(echo_server_t *es) {
    if (es->listen_fd < 0) return;
    es->stop = 1;
    pthread_join(es->thread, NULL);
    close(es->listen_fd);
    es->listen_fd = -1;
}

/* ===== WebSocket helpers (server side) ===== */

static size_t ws_build_frame(unsigned char *out, int fin, int opcode,
                             const unsigned char *payload, size_t len) {
    size_t p = 0;
    out[p++] = (unsigned char)((fin ? 0x80 : 0) | (opcode & 0x0F));
    if (len < 126) {
        out[p++] = (unsigned char)len;
    } else {
        out[p++] = 126;
        out[p++] = (unsigned char)((len >> 8) & 0xFF);
        out[p++] = (unsigned char)(len & 0xFF);
    }
    if (len > 0) {
        memcpy(out + p, payload, len);
        p += len;
    }
    return p;
}

static int srv_send_text(SSL *ssl, const char *text) {
    unsigned char frame[4096];
    size_t n = ws_build_frame(frame, 1, 0x1, (const unsigned char *)text,
                              strlen(text));
    return mock_write_all(-1, ssl, frame, n);
}

static int srv_send_mux(SSL *ssl, int vfd, const void *payload, size_t len) {
    unsigned char body[65536];
    unsigned char frame[65536];
    uint32_t v = htonl((uint32_t)vfd);
    memcpy(body, &v, 4);
    memset(body + 4, 0, 4);
    memcpy(body + 8, payload, len);
    size_t n = ws_build_frame(frame, 1, 0x2, body, 8 + len);
    return mock_write_all(-1, ssl, frame, n);
}

/* Read one client frame, unmasking it. Returns 0 on success. */
static int srv_read_frame(SSL *ssl, int *op, unsigned char *payload,
                          size_t cap, size_t *plen) {
    unsigned char hdr[2];
    if (SSL_read(ssl, hdr, 2) != 2) return -1;
    int opcode = hdr[0] & 0x0F;
    int masked = (hdr[1] & 0x80) != 0;
    uint64_t len = hdr[1] & 0x7F;
    if (len == 126) {
        unsigned char ext[2];
        if (SSL_read(ssl, ext, 2) != 2) return -1;
        len = ((uint64_t)ext[0] << 8) | ext[1];
    } else if (len == 127) {
        unsigned char ext[8];
        if (SSL_read(ssl, ext, 8) != 8) return -1;
        len = 0;
        for (int i = 0; i < 8; i++) len = (len << 8) | ext[i];
    }
    if (len > cap) return -1;
    unsigned char mask[4] = {0};
    if (masked && SSL_read(ssl, mask, 4) != 4) return -1;
    if (len > 0 && SSL_read(ssl, payload, (int)len) != (int)len) return -1;
    if (masked)
        for (size_t i = 0; i < len; i++) payload[i] ^= mask[i & 3];
    payload[len] = '\0';
    *op = opcode;
    *plen = (size_t)len;
    return 0;
}

static int srv_expect_text(SSL *ssl, const char *needle, const char *needle2) {
    for (int i = 0; i < 32; i++) {
        unsigned char pl[65536];
        size_t n = 0;
        int op = 0;
        if (srv_read_frame(ssl, &op, pl, sizeof(pl) - 1, &n) != 0) return -1;
        if (op != 0x1) continue;
        if (!memmem(pl, n, needle, strlen(needle))) continue;
        if (needle2 && !memmem(pl, n, needle2, strlen(needle2))) continue;
        return 0;
    }
    return -1;
}

static int srv_expect_mux(SSL *ssl, int vfd, const void *payload, size_t len) {
    for (int i = 0; i < 32; i++) {
        unsigned char pl[65536];
        size_t n = 0;
        int op = 0;
        if (srv_read_frame(ssl, &op, pl, sizeof(pl) - 1, &n) != 0) return -1;
        if (op != 0x2 || n < 8) continue;
        uint32_t v = ((uint32_t)pl[0] << 24) | ((uint32_t)pl[1] << 16) |
                     ((uint32_t)pl[2] << 8) | pl[3];
        if ((int)v != vfd || n - 8 != len) continue;
        if (memcmp(pl + 8, payload, len) == 0) return 0;
    }
    return -1;
}

/* ===== Edge scenario ===== */

typedef struct {
    uint16_t echo_port;
    int hs_ok;
    int open_ok;
    int echo_ok;
    int close_ok;
    int dns_ok;
    int bad_req_ok;
    int port25_ok;
    int ack_open_ok;
    int ack_win_ok;
    int ack_echo_ok;
    int ack_fin_ok;
    int ack_close_ok;
} tun_scenario_t;

static void agent_handler(void *arg, int fd, SSL *ssl) {
    tun_scenario_t *sc = (tun_scenario_t *)arg;
    char req[2048];
    int n = mock_read_http_request(fd, ssl, req, sizeof(req));
    if (n <= 0) return;
    sc->hs_ok = strstr(req, "GET / HTTP/1.1") != NULL &&
                strstr(req, "Upgrade: websocket") != NULL &&
                strstr(req, "Sec-WebSocket-Version: 13") != NULL;

    const char *kp = strstr(req, "Sec-WebSocket-Key: ");
    if (!kp) return;
    kp += strlen("Sec-WebSocket-Key: ");
    const char *ke = strstr(kp, "\r\n");
    if (!ke) return;
    char key[64] = {0};
    size_t klen = (size_t)(ke - kp);
    if (klen >= sizeof(key)) return;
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
        "Upgrade: websocket\r\nConnection: Upgrade\r\n"
        "Sec-WebSocket-Accept: %s\r\n\r\n", accept);
    if (mock_write_all(fd, ssl, resp, (size_t)rlen) != 0) return;

    char text[512];
    snprintf(text, sizeof(text),
             "{\"type\":\"ipc_call\",\"cmd\":\"tun\",\"cookie\":7,"
             "\"msg\":{\"host\":\"127.0.0.1\",\"port\":%u,\"vfd\":2}}",
             (unsigned)sc->echo_port);
    if (srv_send_text(ssl, text) != 0) return;
    sc->open_ok = srv_expect_text(ssl, "\"vfd\":2", "ipc_result") == 0;
    if (!sc->open_ok) return;

    if (srv_send_mux(ssl, 2, "hello-tunnel", 12) != 0) return;
    sc->echo_ok = srv_expect_mux(ssl, 2, "hello-tunnel", 12) == 0;
    if (!sc->echo_ok) return;

    if (srv_send_text(ssl, "{\"type\":\"ipc_call\",\"cmd\":\"tun_close\","
                           "\"cookie\":9,\"msg\":{\"vfd\":2}}") != 0) return;
    sc->close_ok = srv_expect_text(ssl, "\"cookie\":9", "ipc_result") == 0;

    if (srv_send_text(ssl, "{\"type\":\"ipc_call\",\"cmd\":\"dns\",\"cookie\":11,"
                           "\"msg\":{\"domain\":\"127.0.0.1\","
                           "\"resolve_type\":\"resolve4\"}}") != 0) return;
    sc->dns_ok = srv_expect_text(ssl, "\"cmd\":\"dns\"", "127.0.0.1") == 0;

    if (srv_send_text(ssl, "{\"type\":\"ipc_call\",\"cmd\":\"tun\",\"cookie\":10,"
                           "\"msg\":{\"host\":\"127.0.0.1\"}}") != 0) return;
    sc->bad_req_ok = srv_expect_text(ssl, "bad tun request", NULL) == 0;

    if (srv_send_text(ssl, "{\"type\":\"ipc_call\",\"cmd\":\"tun\",\"cookie\":12,"
                           "\"msg\":{\"host\":\"127.0.0.1\",\"port\":25,"
                           "\"vfd\":4}}") != 0) return;
    sc->port25_ok = srv_expect_text(ssl, "Blocked port 25", NULL) == 0;

    /* use_ack stream: announcement, data, fin on close. */
    snprintf(text, sizeof(text),
             "{\"type\":\"ipc_call\",\"cmd\":\"tun\",\"cookie\":13,"
             "\"msg\":{\"host\":\"127.0.0.1\",\"port\":%u,\"vfd\":3,"
             "\"stream_opt\":{\"use_ack\":true,\"win_size\":1048576}}}",
             (unsigned)sc->echo_port);
    if (srv_send_text(ssl, text) != 0) return;
    sc->ack_open_ok = srv_expect_text(ssl, "\"vfd\":3", "sock_opt") == 0;
    if (!sc->ack_open_ok) return;

    if (srv_send_mux(ssl, 3, "ack-data", 8) != 0) return;
    sc->ack_win_ok = srv_expect_text(ssl, "\"vfd\":3", "\"win_size\":1048576") == 0;
    sc->ack_echo_ok = srv_expect_mux(ssl, 3, "ack-data", 8) == 0;
    if (!sc->ack_win_ok || !sc->ack_echo_ok) return;

    if (srv_send_text(ssl, "{\"type\":\"ipc_call\",\"cmd\":\"tun_close\","
                           "\"cookie\":14,\"msg\":{\"vfd\":3}}") != 0) return;
    sc->ack_fin_ok = srv_expect_text(ssl, "{\"vfd\":3,\"fin\":1}", NULL) == 0;
    sc->ack_close_ok = srv_expect_text(ssl, "\"cookie\":14", "ipc_result") == 0;

    unsigned char closef[16];
    static const unsigned char close_code[2] = { 0x03, 0xe8 };
    size_t cfp = ws_build_frame(closef, 1, 0x8, close_code, 2);
    (void)mock_write_all(fd, ssl, closef, cfp);
}

/* ===== Test driver ===== */

static int wait_tunnels_done(worker_t *w, int timeout_ms) {
    for (int waited = 0; waited < timeout_ms; waited += 20) {
        if (atomic_load(&w->tunnels) == 0) return 0;
        sleep_ms(20);
    }
    return -1;
}

int main(void) {
    signal(SIGPIPE, SIG_IGN);
    unsetenv("EAPP_TLS_SPKI_PINS");
    tunnel_set_allow_loopback(1);
    FILE *fp = fopen("tests/tmp_tunnel_ca.pem", "w");
    if (!fp) {
        fprintf(stderr, "cannot write test CA file\n");
        return 1;
    }
    fputs(TEST_CERT_PEM, fp);
    fclose(fp);
    setenv("SSL_CERT_FILE", "tests/tmp_tunnel_ca.pem", 1);

    echo_server_t echo;
    CHECK(echo_start(&echo) == 0, "echo target start");

    tun_scenario_t sc;
    memset(&sc, 0, sizeof(sc));
    sc.echo_port = echo.port;

    uint16_t edge_port = 0;
    mock_server_t *srv = mock_server_start(1, agent_handler, &sc, &edge_port);
    CHECK(srv != NULL, "mock edge start");

    if (srv) {
        /* Static so a detached tunnel thread outliving a failed wait never
         * touches a dead stack frame; the mutex is only destroyed once the
         * tunnel confirms it has exited. */
        static worker_t w;
        memset(&w, 0, sizeof(w));
        snprintf(w.uuid, sizeof(w.uuid), "tunnel-test-node");
        w.direct = 1;
        pthread_mutex_init(&w.conn_lock, NULL);
        atomic_init(&w.tunnels, 0);
        atomic_init(&w.active_streams, 0);
        atomic_init(&w.tunnel_fails, 0);

        tunnel_start(&w, "127.0.0.1", (int)edge_port, "localhost");
        int finished = wait_tunnels_done(&w, 15000) == 0;
        CHECK(finished, "tunnel thread finished (tunnels=%d)",
              atomic_load(&w.tunnels));

        /* Join the mock handler before reading fields it wrote. */
        mock_server_stop(srv);
        srv = NULL;

        CHECK(sc.hs_ok, "agent WS upgrade request");
        CHECK(sc.open_ok, "tun open result carries vfd/timeline/sock_opt");
        CHECK(sc.echo_ok, "binary mux payload echoed through target");
        CHECK(sc.close_ok, "tun_close answered");
        CHECK(sc.dns_ok, "async dns call answered");
        CHECK(sc.bad_req_ok, "missing port rejected as bad tun request");
        CHECK(sc.port25_ok, "port 25 blocked");
        CHECK(sc.ack_open_ok, "use_ack stream opened");
        CHECK(sc.ack_win_ok, "win_size announced on first peer data");
        CHECK(sc.ack_echo_ok, "use_ack stream data echoed");
        CHECK(sc.ack_fin_ok, "mux fin sent on use_ack close");
        CHECK(sc.ack_close_ok, "use_ack close answered");

        if (finished) {
            CHECK(atomic_load(&w.active_streams) == 0,
                  "all streams released (active=%d)",
                  atomic_load(&w.active_streams));
            pthread_mutex_destroy(&w.conn_lock);
        } else {
            wait_tunnels_done(&w, 3000);
        }
    }

    echo_stop(&echo);
    unlink("tests/tmp_tunnel_ca.pem");

    printf("tunnel tests: %d passed, %d failed\n", g_pass, g_fail);
    return g_fail == 0 ? 0 : 1;
}
