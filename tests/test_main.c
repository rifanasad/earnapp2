#define _GNU_SOURCE
#include "eapp.h"
#include "mock_server.h"
#include "test_cert.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdarg.h>
#include <unistd.h>
#include <pthread.h>
#include <signal.h>
#include <errno.h>
#include <sys/socket.h>
#include <netinet/in.h>
#include <arpa/inet.h>
#include <openssl/sha.h>
#include <openssl/evp.h>
#include <openssl/pem.h>
#include <openssl/x509.h>
#include <openssl/crypto.h>

/* ===== Test bookkeeping ===== */

static pthread_mutex_t g_mu = PTHREAD_MUTEX_INITIALIZER;
static int g_pass = 0;
static int g_fail = 0;

static void report(int ok, const char *file, int line, const char *fmt, va_list ap) {
    pthread_mutex_lock(&g_mu);
    if (ok) {
        g_pass++;
    } else {
        g_fail++;
        fprintf(stderr, "FAIL %s:%d: ", file, line);
        vfprintf(stderr, fmt, ap);
        fputc('\n', stderr);
    }
    pthread_mutex_unlock(&g_mu);
}

static void check_impl(int ok, const char *file, int line, const char *fmt, ...) {
    va_list ap;
    va_start(ap, fmt);
    report(ok, file, line, fmt, ap);
    va_end(ap);
}

#define CHECK(cond, ...) check_impl(!!(cond), __FILE__, __LINE__, __VA_ARGS__)

/* proxy.c/tls.c/ws.c reference this worker-owned shutdown predicate. */
static int g_test_shutdown = 0;
int daemon_shutting_down(void) { return g_test_shutdown; }

/* ===== Local socket helpers ===== */

static int connect_local(uint16_t port) {
    int fd = socket(AF_INET, SOCK_STREAM, 0);
    if (fd < 0) return -1;
    struct sockaddr_in addr = {0};
    addr.sin_family = AF_INET;
    addr.sin_port = htons(port);
    inet_pton(AF_INET, "127.0.0.1", &addr.sin_addr);
    if (connect(fd, (struct sockaddr *)&addr, sizeof(addr)) != 0) {
        close(fd);
        return -1;
    }
    struct timeval tv = { 4, 0 };
    setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
    setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv));
    return fd;
}

/* ===== Buffer tests ===== */

static void test_buffers(void) {
    buf_t b;
    CHECK(buf_init(&b, 4) == 0, "buf_init");
    CHECK(buf_append(&b, "abcd", 4) == 0, "append exact cap");
    CHECK(b.len == 4 && b.capacity >= 4, "len after append");
    CHECK(b.data[4] == '\0', "NUL invariant at capacity edge");
    CHECK(strcmp(buf_cstr(&b), "abcd") == 0, "cstr");
    CHECK(buf_append(&b, "e", 1) == 0, "append grows");
    CHECK(strcmp(buf_cstr(&b), "abcde") == 0 && b.data[b.len] == '\0', "grow preserves data");
    CHECK(buf_append(&b, NULL, 3) != 0, "append NULL payload rejected");
    CHECK(buf_append(&b, "x", 0) == 0 && b.len == 5, "zero-length append is no-op");
    CHECK(buf_append_str(&b, NULL) == 0, "append_str(NULL) no-op");
    CHECK(buf_append_str(&b, "12345678901234567890") == 0, "append_str large");
    CHECK(b.len == 25 && b.data[25] == '\0', "large append NUL");
    buf_clear_drop(&b);
    CHECK(b.len == 0 && strcmp(buf_cstr(&b), "") == 0, "clear_drop");
    buf_free(&b);
    CHECK(b.data == NULL && b.len == 0 && b.capacity == 0, "buf_free resets");

    buf_t z = {0};
    CHECK(strcmp(buf_cstr(&z), "") == 0, "buf_cstr on zeroed struct");
    CHECK(buf_append(&z, "", 0) == 0 && z.data != NULL, "zero append allocates");
    CHECK(z.data && z.data[0] == '\0', "zero append NUL");
    buf_free(&z);
}

/* ===== JSON tests ===== */

static void test_json(void) {
    const char *doc =
        "{\"s\":\"he\\\"llo\\n\",\"t\":true,\"f\":false,\"n\":-12.5,\"i\":42,"
        "\"arr\":[1,\"x\",null],\"o\":{\"k\":true},\"e\":\"\",\"ns\":\"7.5\"}";
    json_value_t *v = json_parse(doc);
    CHECK(v != NULL, "parse valid doc");
    if (v) {
        CHECK(strcmp(json_get_string(v, "s"), "he\"llo\n") == 0, "escaped string");
        CHECK(json_get_bool(v, "t") == 1, "bool true native");
        CHECK(json_get_bool(v, "f") == 0, "bool false native");
        CHECK(json_get_bool(v, "s") == 0, "bool on string is false");
        CHECK(json_get_number(v, "n", 0) == -12.5, "number");
        CHECK(json_get_number(v, "ns", 0) == 7.5, "number string");
        CHECK(json_get_number(v, "t", 9.0) == 9.0, "number fallback on bool");
        CHECK(json_get_number(v, "missing", 3.5) == 3.5, "number fallback missing");
        CHECK(json_get_int(v, "i") == 42, "int");
        CHECK(json_get_string(v, "missing") == NULL, "missing string");
        CHECK(strcmp(json_get_string(v, "e"), "") == 0, "empty string");
        json_value_t *arr = json_get_array(v, "arr");
        CHECK(json_array_size(arr) == 3, "array size");
        CHECK(json_array_get(arr, 1) && json_array_get(arr, 1)->type == JSON_STRING, "array item");
        CHECK(json_array_get(arr, 3) == NULL, "array OOB");
        json_value_t *o = json_get_object(v, "o");
        CHECK(o && json_get_bool(o, "k") == 1, "nested object");
        CHECK(json_get_object(v, "missing") == NULL, "missing object");

        char *s = json_stringify(v);
        CHECK(s != NULL, "stringify");
        if (s) {
            json_value_t *v2 = json_parse(s);
            CHECK(v2 != NULL, "reparse stringified");
            if (v2) {
                CHECK(strcmp(json_get_string(v2, "s"), "he\"llo\n") == 0, "round-trip string");
                CHECK(json_get_number(v2, "n", 0) == -12.5, "round-trip number");
                CHECK(json_get_bool(v2, "t") == 1, "round-trip bool");
                json_free(v2);
            }
            free(s);
        }
        json_free(v);
    }

    /* Unicode escapes and surrogate pairs. */
    json_value_t *u = json_parse("{\"u\":\"\\u00e9\\ud83d\\ude00\"}");
    CHECK(u != NULL, "parse unicode");
    if (u) {
        const char *s = json_get_string(u, "u");
        static const unsigned char expect[] = { 0xC3, 0xA9, 0xF0, 0x9F, 0x98, 0x80, 0 };
        CHECK(s && memcmp(s, expect, sizeof(expect)) == 0, "utf8 encode");
        json_free(u);
    }

    /* Control character must be escaped on stringify, not emitted raw. */
    json_value_t *c = json_parse("{\"a\":\"\\u0001x\"}");
    CHECK(c != NULL, "parse control escape");
    if (c) {
        char *s = json_stringify(c);
        CHECK(s && strstr(s, "\\u0001") != NULL, "stringify escapes control char: %s", s ? s : "(null)");
        free(s);
        json_free(c);
    }

    /* Escaped string builder used for server-supplied IPC command echo. */
    buf_t esc;
    CHECK(buf_init(&esc, 32) == 0, "esc buf init");
    CHECK(json_append_string(&esc, "a\"b\\c\n\x01") == 0, "json_append_string");
    CHECK(strcmp(buf_cstr(&esc), "\"a\\\"b\\\\c\\n\\u0001\"") == 0,
          "json_append_string escapes quotes/control: %s", buf_cstr(&esc));
    CHECK(json_append_string(&esc, NULL) != 0, "json_append_string rejects NULL");
    buf_free(&esc);

    /* Malformed inputs must all be rejected. */
    const char *bad[] = {
        "", "{", "}", "{\"a\":}", "{\"a\":1,}", "[1,]", "{\"a\":01}",
        "{\"a\":1", "{\"a\":1} x", "\"\\uD800\"", "\"\\uDC00\"",
        "\"\\uD800\\u0041\"", "\"a\nb\"", "\"\\q\"", "{\"a\" 1}",
        "{\"a\":1,\"a\"}", "[", "tru", "nul", "\"\\u12\"", "01", "-", ".5", "+1"
    };
    for (size_t i = 0; i < sizeof(bad) / sizeof(bad[0]); i++) {
        json_value_t *bv = json_parse(bad[i]);
        CHECK(bv == NULL, "malformed rejected: %s", bad[i]);
        json_free(bv);
    }

    /* Deep nesting beyond the depth cap is rejected, not a stack overflow. */
    char deep[512];
    size_t pos = 0;
    for (int i = 0; i < 100; i++) deep[pos++] = '[';
    for (int i = 0; i < 100; i++) deep[pos++] = ']';
    deep[pos] = '\0';
    json_value_t *dv = json_parse(deep);
    CHECK(dv == NULL, "nesting depth limit");
    json_free(dv);

    /* Depth 10 is valid. */
    char shallow[64];
    pos = 0;
    for (int i = 0; i < 10; i++) shallow[pos++] = '[';
    for (int i = 0; i < 10; i++) shallow[pos++] = ']';
    shallow[pos] = '\0';
    dv = json_parse(shallow);
    CHECK(dv != NULL, "nesting depth 10 accepted");
    json_free(dv);
}

/* ===== DNS parser tests ===== */

static size_t dns_put16(unsigned char *p, size_t off, uint16_t v) {
    p[off++] = (unsigned char)(v >> 8);
    p[off++] = (unsigned char)(v & 0xFF);
    return off;
}

static size_t dns_put32(unsigned char *p, size_t off, uint32_t v) {
    p[off++] = (unsigned char)(v >> 24);
    p[off++] = (unsigned char)((v >> 16) & 0xFF);
    p[off++] = (unsigned char)((v >> 8) & 0xFF);
    p[off++] = (unsigned char)(v & 0xFF);
    return off;
}

static size_t dns_put_name(unsigned char *p, size_t off, const char *name) {
    const char *s = name;
    while (*s) {
        const char *dot = strchr(s, '.');
        size_t n = dot ? (size_t)(dot - s) : strlen(s);
        p[off++] = (unsigned char)n;
        memcpy(p + off, s, n);
        off += n;
        s += n;
        if (*s == '.') s++;
    }
    p[off++] = 0;
    return off;
}

static size_t dns_build_answer(unsigned char *p, uint16_t rcode, int an_count,
                               const unsigned char addrs[][4], const uint32_t ttls[]) {
    size_t off = 0;
    off = dns_put16(p, off, 0x1234);            /* tid */
    off = dns_put16(p, off, (uint16_t)(0x8180 | rcode)); /* QR + RD + RA + rcode */
    off = dns_put16(p, off, 1);                 /* qd */
    off = dns_put16(p, off, (uint16_t)an_count);/* an */
    off = dns_put16(p, off, 0);                 /* ns */
    off = dns_put16(p, off, 0);                 /* ar */
    off = dns_put_name(p, off, "example.com");
    off = dns_put16(p, off, 1);
    off = dns_put16(p, off, 1);
    for (int i = 0; i < an_count; i++) {
        off = dns_put16(p, off, 0xC00C);        /* compressed name -> question */
        off = dns_put16(p, off, 1);             /* A */
        off = dns_put16(p, off, 1);             /* IN */
        off = dns_put32(p, off, ttls[i]);
        off = dns_put16(p, off, 4);
        memcpy(p + off, addrs[i], 4);
        off += 4;
    }
    return off;
}

static void test_dns_parser(void) {
    unsigned char pkt[512];
    char ips[8][16];
    size_t count = 99;
    uint32_t ttl = 0;

    const unsigned char addrs[2][4] = { {1, 2, 3, 4}, {5, 6, 7, 8} };
    const uint32_t ttls[2] = { 300, 60 };
    size_t len = dns_build_answer(pkt, 0, 2, addrs, ttls);
    CHECK(dns_parse_response(pkt, len, 0x1234, ips, 8, &count, &ttl) == 0, "parse 2 A records");
    CHECK(count == 2, "count=2 (got %zu)", count);
    CHECK(strcmp(ips[0], "1.2.3.4") == 0 && strcmp(ips[1], "5.6.7.8") == 0, "ip order");
    CHECK(ttl == 60, "min ttl (got %u)", ttl);

    CHECK(dns_parse_response(pkt, len, 0x9999, ips, 8, &count, &ttl) == -1, "wrong tid rejected");

    size_t l2 = dns_build_answer(pkt, 3, 0, NULL, NULL);
    CHECK(dns_parse_response(pkt, l2, 0x1234, ips, 8, &count, &ttl) == -1, "NXDOMAIN rejected");

    l2 = dns_build_answer(pkt, 0, 0, NULL, NULL);
    CHECK(dns_parse_response(pkt, l2, 0x1234, ips, 8, &count, &ttl) == -1, "no answers rejected");

    /* Truncated packet: cut the last address short. */
    len = dns_build_answer(pkt, 0, 2, addrs, ttls);
    CHECK(dns_parse_response(pkt, len - 2, 0x1234, ips, 8, &count, &ttl) == -1, "truncated rejected");

    /* TC bit set -> reject so caller retries. */
    len = dns_build_answer(pkt, 0, 2, addrs, ttls);
    pkt[2] |= 0x02;
    CHECK(dns_parse_response(pkt, len, 0x1234, ips, 8, &count, &ttl) == -1, "TC bit rejected");

    /* Compression loop must not hang. */
    unsigned char loop_pkt[64];
    memset(loop_pkt, 0, sizeof(loop_pkt));
    size_t lo = 0;
    lo = dns_put16(loop_pkt, lo, 0x1234);
    lo = dns_put16(loop_pkt, lo, 0x8180);
    lo = dns_put16(loop_pkt, lo, 1);
    lo = dns_put16(loop_pkt, lo, 0);
    lo = dns_put16(loop_pkt, lo, 0);
    lo = dns_put16(loop_pkt, lo, 0);
    loop_pkt[lo++] = 0xC0; loop_pkt[lo++] = 0x0C; /* pointer to itself */
    lo = dns_put16(loop_pkt, lo, 1);
    lo = dns_put16(loop_pkt, lo, 1);
    CHECK(dns_parse_response(loop_pkt, lo, 0x1234, ips, 8, &count, &ttl) == -1, "compression loop rejected");
}

/* ===== SOCKS5 / HTTP CONNECT tests ===== */

typedef struct {
    int mode;      /* 0 ok, 1 socks reject, 2 socks truncated, 3 http 200, 4 http 407 */
    int req_ok;
} net_scenario_t;

static void net_handler(void *arg, int fd, SSL *ssl) {
    net_scenario_t *sc = (net_scenario_t *)arg;
    (void)ssl;
    unsigned char buf[1024];

    if (sc->mode <= 2) {
        if (recv(fd, buf, 3, MSG_WAITALL) != 3 || buf[0] != 5 || buf[1] != 1 || buf[2] != 0)
            return;
        if (sc->mode == 1) {
            unsigned char rej[2] = { 5, 0xFF };
            send(fd, rej, 2, 0);
            return;
        }
        unsigned char ok[2] = { 5, 0 };
        send(fd, ok, 2, 0);
        unsigned char head[4];
        if (recv(fd, head, 4, MSG_WAITALL) != 4 || head[0] != 5 || head[1] != 1) return;
        /* Our client sends ATYP=3 (domain) for "example.com". */
        if (head[3] != 3) return;
        unsigned char dlen = 0;
        if (recv(fd, &dlen, 1, MSG_WAITALL) != 1) return;
        char host[256];
        if (recv(fd, host, dlen, MSG_WAITALL) != dlen) return;
        unsigned char portb[2];
        if (recv(fd, portb, 2, MSG_WAITALL) != 2) return;
        uint16_t port = (uint16_t)((portb[0] << 8) | portb[1]);
        if (dlen == 11 && memcmp(host, "example.com", 11) == 0 && port == 443)
            sc->req_ok = 1;
        if (sc->mode == 2) {
            unsigned char part[2] = { 5, 0 };
            send(fd, part, 2, 0);
            return; /* close: client must fail reading rest of reply */
        }
        unsigned char rep[10] = { 5, 0, 0, 1, 127, 0, 0, 1, 0x1F, 0x90 };
        send(fd, rep, sizeof(rep), 0);
    } else {
        char req[1024];
        int n = mock_read_http_request(fd, NULL, req, sizeof(req));
        if (n > 0 && strstr(req, "CONNECT example.com:443 HTTP/1.1") &&
            strstr(req, "Host: example.com:443"))
            sc->req_ok = 1;
        if (sc->mode == 3) {
            const char *r = "HTTP/1.1 200 Connection established\r\n\r\n";
            mock_write_all(fd, NULL, r, strlen(r));
        } else {
            const char *r = "HTTP/1.1 407 Proxy Authentication Required\r\nContent-Length: 0\r\n\r\n";
            mock_write_all(fd, NULL, r, strlen(r));
        }
    }
}

static void test_net_handshakes(void) {
    int modes[] = { 0, 1, 2, 3, 4 };
    for (size_t i = 0; i < sizeof(modes) / sizeof(modes[0]); i++) {
        net_scenario_t sc = { .mode = modes[i], .req_ok = 0 };
        uint16_t port = 0;
        mock_server_t *srv = mock_server_start(0, net_handler, &sc, &port);
        CHECK(srv != NULL, "net mock server start mode %d", modes[i]);
        if (!srv) continue;
        int fd = connect_local(port);
        CHECK(fd >= 0, "connect mode %d", modes[i]);
        int r = -99;
        if (fd >= 0) {
            if (modes[i] <= 2)
                r = socks5_handshake(fd, "example.com", 443, 3);
            else
                r = http_connect_handshake(fd, "example.com", 443, 3);
            close(fd);
        }
        mock_server_stop(srv);
        int expect = (modes[i] == 0 || modes[i] == 3) ? 1 : 0;
        CHECK(r == expect, "handshake mode %d returned %d", modes[i], r);
        /* Mode 1 rejects at method selection, before any CONNECT request. */
        if (modes[i] != 1)
            CHECK(sc.req_ok, "handshake mode %d request parsed by server", modes[i]);
    }
}

/* ===== TLS / HTTP tests ===== */

typedef struct {
    const char *resp;
    size_t len;
    int split_at;       /* if > 0, pause after this many bytes before sending rest */
} tls_http_scenario_t;

static void tls_http_handler(void *arg, int fd, SSL *ssl) {
    tls_http_scenario_t *sc = (tls_http_scenario_t *)arg;
    char req[2048];
    mock_read_http_request(fd, ssl, req, sizeof(req));
    if (sc->split_at > 0 && (size_t)sc->split_at < sc->len) {
        mock_write_all(fd, ssl, sc->resp, (size_t)sc->split_at);
        usleep(30000);
        mock_write_all(fd, ssl, sc->resp + sc->split_at, sc->len - (size_t)sc->split_at);
    } else {
        mock_write_all(fd, ssl, sc->resp, sc->len);
    }
}

static void test_http_response(const char *label, const char *raw, int split_at,
                               int expect_rc, int expect_status,
                               const char *expect_body, size_t expect_len) {
    tls_http_scenario_t sc = { raw, strlen(raw), split_at };
    uint16_t port = 0;
    mock_server_t *srv = mock_server_start(1, tls_http_handler, &sc, &port);
    if (!srv) { CHECK(0, "%s: server start", label); return; }

    tls_ctx_t *ctx = tls_ctx_create(0, 0);
    tls_conn_t *conn = ctx ? tls_connect(ctx, "127.0.0.1", port, 5) : NULL;
    if (!conn) {
        CHECK(0, "%s: tls_connect failed", label);
        mock_server_stop(srv);
        if (ctx) tls_ctx_free(ctx);
        return;
    }

    http_resp_t resp;
    int rc = http_request(conn, "GET", "/path", "example.com", NULL, NULL, 0, "test-ua", &resp);
    CHECK(rc == expect_rc, "%s: rc=%d (want %d)", label, rc, expect_rc);
    if (rc == 0 && expect_rc == 0) {
        CHECK(resp.status_code == expect_status, "%s: status=%d (want %d)",
              label, resp.status_code, expect_status);
        CHECK(resp.body.len == expect_len &&
              (expect_len == 0 || memcmp(resp.body.data, expect_body, expect_len) == 0),
              "%s: body len=%zu (want %zu) data=%.60s",
              label, resp.body.len, expect_len, buf_cstr(&resp.body));
    }
    http_resp_free(&resp);
    tls_close(conn);
    tls_ctx_free(ctx);
    mock_server_stop(srv);
}

static void test_http_client(void) {
    test_http_response("content-length",
        "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: 5\r\n\r\nhello",
        0, 0, 200, "hello", 5);

    test_http_response("lowercase content-length",
        "HTTP/1.1 200 OK\r\ncontent-length: 4\r\n\r\nbody",
        0, 0, 200, "body", 4);

    test_http_response("chunked with trailer",
        "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n"
        "4\r\nWiki\r\n6;p=1\r\npedia \r\n0\r\nX-Trailer: yes\r\n\r\n",
        40, 0, 200, "Wikipedia ", 10);

    test_http_response("chunked lowercase header",
        "HTTP/1.1 200 OK\r\ntransfer-encoding: chunked\r\n\r\n"
        "3\r\nabc\r\n0\r\n\r\n",
        0, 0, 200, "abc", 3);

    test_http_response("close-delimited",
        "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\n\r\nclose-body",
        0, 0, 200, "close-body", 10);

    test_http_response("status 404",
        "HTTP/1.1 404 Not Found\r\nContent-Length: 9\r\n\r\nnot found",
        0, 0, 404, "not found", 9);

    test_http_response("truncated content-length",
        "HTTP/1.1 200 OK\r\nContent-Length: 10\r\n\r\nabc",
        0, -1, 0, NULL, 0);

    test_http_response("malformed status line",
        "HTTP/1.1 ABC Nope\r\nContent-Length: 0\r\n\r\n",
        0, -1, 0, NULL, 0);

    test_http_response("malformed chunk size",
        "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\nZZ\r\nabc\r\n",
        0, -1, 0, NULL, 0);

    test_http_response("not HTTP at all",
        "SSH-2.0-OpenSSH\r\n\r\n",
        0, -1, 0, NULL, 0);

    /* Header limit: tls_read_until boundary is exercised below too. */
    test_http_response("empty body 204",
        "HTTP/1.1 204 No Content\r\nContent-Length: 0\r\n\r\n",
        0, 0, 204, "", 0);
}

/* ===== Keep-alive HTTP reuse ===== */

typedef struct {
    const char *resp;
    int requests;
    int saw_keepalive;
    int saw_second;
} http_keepalive_scenario_t;

static void http_keepalive_handler(void *arg, int fd, SSL *ssl) {
    http_keepalive_scenario_t *sc = (http_keepalive_scenario_t *)arg;
    char req[2048];
    for (int i = 0; i < sc->requests; i++) {
        int n = mock_read_http_request(fd, ssl, req, sizeof(req));
        if (n <= 0) return;
        if (i == 0 && strstr(req, "Connection: keep-alive\r\n") &&
            strstr(req, "GET /one HTTP/1.1"))
            sc->saw_keepalive = 1;
        if (i == 1 && strstr(req, "GET /two HTTP/1.1"))
            sc->saw_second = 1;
        if (mock_write_all(fd, ssl, sc->resp, strlen(sc->resp)) != 0) return;
    }
}

static void test_http_keepalive(void) {
    http_keepalive_scenario_t sc = {
        "HTTP/1.1 200 OK\r\nContent-Length: 5\r\nConnection: keep-alive\r\n\r\nhello",
        2, 0, 0
    };
    uint16_t port = 0;
    mock_server_t *srv = mock_server_start(1, http_keepalive_handler, &sc, &port);
    CHECK(srv != NULL, "keepalive server start");
    if (srv) {
        tls_ctx_t *ctx = tls_ctx_create(0, 0);
        tls_conn_t *conn = ctx ? tls_connect(ctx, "127.0.0.1", port, 5) : NULL;
        CHECK(conn != NULL, "keepalive connect");
        if (conn) {
            http_resp_t r1, r2;
            int reusable1 = 0, reusable2 = 0;
            int rc1 = http_request_keepalive(conn, "GET", "/one", "example.com",
                                             NULL, NULL, 0, "test-ua",
                                             &reusable1, &r1);
            CHECK(rc1 == 0 && reusable1 == 1 && r1.status_code == 200 &&
                  r1.body.len == 5 && memcmp(r1.body.data, "hello", 5) == 0,
                  "keepalive first request reusable (rc=%d reusable=%d)",
                  rc1, reusable1);
            http_resp_free(&r1);

            int rc2 = http_request_keepalive(conn, "GET", "/two", "example.com",
                                             NULL, NULL, 0, "test-ua",
                                             &reusable2, &r2);
            CHECK(rc2 == 0 && reusable2 == 1 && r2.status_code == 200 &&
                  r2.body.len == 5 && memcmp(r2.body.data, "hello", 5) == 0,
                  "keepalive second request on same TLS socket (rc=%d reusable=%d)",
                  rc2, reusable2);
            http_resp_free(&r2);
            CHECK(sc.saw_keepalive, "keepalive request sent Connection: keep-alive");
            CHECK(sc.saw_second, "second request arrived on the reused connection");
            tls_close(conn);
        }
        if (ctx) tls_ctx_free(ctx);
        mock_server_stop(srv);
    }

    static const struct {
        const char *label;
        const char *raw;
        int expect_rc;
        int expect_reusable;
    } cases[] = {
        { "peer connection close",
          "HTTP/1.1 200 OK\r\nConnection: close\r\nContent-Length: 2\r\n\r\nok",
          0, 0 },
        { "token list with close",
          "HTTP/1.1 200 OK\r\nConnection: keep-alive, close\r\nContent-Length: 2\r\n\r\nok",
          0, 0 },
        { "http/1.0 defaults to close",
          "HTTP/1.0 200 OK\r\nContent-Length: 2\r\n\r\nok",
          0, 0 },
        { "close-delimited has no framing",
          "HTTP/1.1 200 OK\r\n\r\nok",
          0, 0 },
        { "chunked keepalive reusable",
          "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n2\r\nok\r\n0\r\n\r\n",
          0, 1 },
    };
    for (size_t i = 0; i < sizeof(cases) / sizeof(cases[0]); i++) {
        http_keepalive_scenario_t cs = { cases[i].raw, 1, 0, 0 };
        uint16_t cport = 0;
        mock_server_t *csrv = mock_server_start(1, http_keepalive_handler, &cs, &cport);
        if (!csrv) { CHECK(0, "%s: server start", cases[i].label); continue; }
        tls_ctx_t *cctx = tls_ctx_create(0, 0);
        tls_conn_t *cconn = cctx ? tls_connect(cctx, "127.0.0.1", cport, 5) : NULL;
        if (!cconn) {
            CHECK(0, "%s: connect", cases[i].label);
        } else {
            http_resp_t resp;
            int reusable = -1;
            int rc = http_request_keepalive(cconn, "GET", "/one", "example.com",
                                            NULL, NULL, 0, "test-ua",
                                            &reusable, &resp);
            CHECK(rc == cases[i].expect_rc,
                  "%s: rc=%d (want %d)", cases[i].label, rc, cases[i].expect_rc);
            CHECK(reusable == cases[i].expect_reusable,
                  "%s: reusable=%d (want %d)", cases[i].label, reusable,
                  cases[i].expect_reusable);
            if (rc == 0) http_resp_free(&resp);
            tls_close(cconn);
        }
        if (cctx) tls_ctx_free(cctx);
        mock_server_stop(csrv);
    }
}

/* ===== tls_read_until boundary tests ===== */

typedef struct {
    const char *data;
} raw_scenario_t;

static void raw_send_handler(void *arg, int fd, SSL *ssl) {
    raw_scenario_t *sc = (raw_scenario_t *)arg;
    mock_write_all(fd, ssl, sc->data, strlen(sc->data));
}

static void test_tls_read_until_boundary(void) {
    raw_scenario_t sc = { "ABCDEFGH\r\n\r\nTAIL" }; /* marker ends at offset 12 */
    uint16_t port = 0;
    mock_server_t *srv = mock_server_start(1, raw_send_handler, &sc, &port);
    CHECK(srv != NULL, "read_until server start");
    if (srv) {
        tls_ctx_t *ctx = tls_ctx_create(0, 0);
        tls_conn_t *conn = ctx ? tls_connect(ctx, "127.0.0.1", port, 5) : NULL;
        CHECK(conn != NULL, "read_until connect");
        if (conn) {
            buf_t b;
            buf_init(&b, 64);
            int off = tls_read_until(conn, &b, "\r\n\r\n", 12);
            CHECK(off == 12, "marker ending exactly at max_len accepted (got %d)", off);
            CHECK(b.len >= 12 && memmem(b.data, b.len, "TAIL", 4) != NULL,
                  "trailing bytes preserved");
            buf_free(&b);
            tls_close(conn);
        }
        if (ctx) tls_ctx_free(ctx);
        mock_server_stop(srv);
    }

    raw_scenario_t sc2 = { "ABCDEFGHIJKLMNOPQRST\r\n\r\n" }; /* marker ends at offset 24 */
    uint16_t port2 = 0;
    srv = mock_server_start(1, raw_send_handler, &sc2, &port2);
    CHECK(srv != NULL, "read_until limit server start");
    if (srv) {
        tls_ctx_t *ctx = tls_ctx_create(0, 0);
        tls_conn_t *conn = ctx ? tls_connect(ctx, "127.0.0.1", port2, 5) : NULL;
        CHECK(conn != NULL, "read_until limit connect");
        if (conn) {
            buf_t b;
            buf_init(&b, 64);
            int off = tls_read_until(conn, &b, "\r\n\r\n", 12);
            CHECK(off == -1, "marker past max_len rejected (got %d)", off);
            buf_free(&b);
            tls_close(conn);
        }
        if (ctx) tls_ctx_free(ctx);
        mock_server_stop(srv);
    }
}

/* ===== TLS verification (CA store + hostname / IP SAN) ===== */

typedef struct {
    atomic_int accepted;
} tls_verify_scenario_t;

static void tls_drain_handler(void *arg, int fd, SSL *ssl) {
    tls_verify_scenario_t *sc = (tls_verify_scenario_t *)arg;
    atomic_fetch_add(&sc->accepted, 1);
    if (ssl) {
        char buf[256];
        while (SSL_read(ssl, buf, sizeof(buf)) > 0) { }
    }
    (void)fd;
}

static void test_tls_verify(void) {
    FILE *fp = fopen("tests/tmp_verify_ca.pem", "w");
    CHECK(fp != NULL, "write verify CA temp file");
    if (!fp) return;
    fputs(TEST_CERT_PEM, fp);
    fclose(fp);
    setenv("SSL_CERT_FILE", "tests/tmp_verify_ca.pem", 1);

    tls_verify_scenario_t sc;
    atomic_init(&sc.accepted, 0);
    uint16_t port = 0;
    mock_server_t *srv = mock_server_start(1, tls_drain_handler, &sc, &port);
    CHECK(srv != NULL, "tls verify mock server start");
    if (srv) {
        tls_ctx_t *ctx = tls_ctx_create(1, 0);
        CHECK(ctx != NULL, "verified TLS ctx create");
        if (ctx) {
            tls_conn_t *conn = tls_connect_sni(ctx, "127.0.0.1", "127.0.0.1", port, 5);
            CHECK(conn != NULL, "verified TLS accepts matching IP SAN");
            if (conn) tls_close(conn);

            conn = tls_connect_sni(ctx, "127.0.0.1", "localhost", port, 5);
            CHECK(conn != NULL, "verified TLS accepts matching DNS SAN");
            if (conn) tls_close(conn);

            conn = tls_connect_sni(ctx, "127.0.0.1", "wrong.invalid", port, 5);
            CHECK(conn == NULL, "verified TLS rejects hostname mismatch");
            if (conn) tls_close(conn);

            tls_ctx_free(ctx);
        }
        mock_server_stop(srv);
        CHECK(atomic_load(&sc.accepted) >= 2,
              "verified handshakes reached mock handler (got %d)",
              atomic_load(&sc.accepted));
    }
    unsetenv("SSL_CERT_FILE");
    unlink("tests/tmp_verify_ca.pem");
}

/* ===== Async resolver pool ===== */

typedef struct {
    int result;
} dns_thread_arg_t;

static void *dns_lookup_thread(void *arg) {
    dns_thread_arg_t *a = (dns_thread_arg_t *)arg;
    dns_addr_t addrs[4];
    a->result = dns_resolve_addrs("localhost", NULL, AF_INET, SOCK_STREAM,
                                  addrs, 4, 2000, 0);
    return NULL;
}

static void test_dns_async_resolver(void) {
    dns_addr_t addrs[4];
    dns_cache_clear();

    CHECK(dns_resolve_addrs(NULL, NULL, AF_INET, SOCK_STREAM, addrs, 4,
                            1000, 0) == -1 && errno == EINVAL,
          "resolver rejects NULL host");
    char longhost[300];
    memset(longhost, 'a', sizeof(longhost) - 1);
    longhost[sizeof(longhost) - 1] = '\0';
    CHECK(dns_resolve_addrs(longhost, NULL, AF_INET, SOCK_STREAM, addrs, 4,
                            1000, 0) == -1 && errno == EINVAL,
          "resolver rejects overlong host");
    CHECK(dns_resolve_addrs("localhost", NULL, AF_INET, SOCK_STREAM, addrs, 0,
                            1000, 0) == -1 && errno == EINVAL,
          "resolver rejects zero max_addrs");
    CHECK(dns_resolve_addrs("localhost", "1234567890123456", AF_INET,
                            SOCK_STREAM, addrs, 4, 1000, 0) == -1 &&
          errno == EINVAL, "resolver rejects overlong service");

    int n = dns_resolve_addrs("127.0.0.1", NULL, AF_INET, SOCK_STREAM,
                              addrs, 4, 1000, 0);
    CHECK(n == 1, "resolver returns numeric IPv4 (n=%d)", n);
    if (n == 1) {
        CHECK(addrs[0].family == AF_INET &&
              addrs[0].addrlen == sizeof(struct sockaddr_in),
              "numeric result address family/len");
        const struct sockaddr_in *sin =
            (const struct sockaddr_in *)&addrs[0].addr;
        char ip[INET_ADDRSTRLEN] = {0};
        inet_ntop(AF_INET, &sin->sin_addr, ip, sizeof(ip));
        CHECK(strcmp(ip, "127.0.0.1") == 0, "numeric result roundtrip (%s)", ip);
    }

    n = dns_resolve_addrs("localhost", "80", AF_UNSPEC, SOCK_STREAM,
                          addrs, 4, 2000, 0);
    CHECK(n >= 1, "resolver resolves localhost with service (n=%d)", n);
    if (n >= 1) {
        int ok_families = 1;
        for (int i = 0; i < n; i++) {
            if (addrs[i].family != AF_INET && addrs[i].family != AF_INET6)
                ok_families = 0;
            if (addrs[i].addrlen == 0 ||
                addrs[i].addrlen > sizeof(addrs[i].addr))
                ok_families = 0;
        }
        CHECK(ok_families, "resolver result families/lengths valid");
    }

    n = dns_resolve_addrs("localhost", NULL, AF_INET, SOCK_STREAM,
                          addrs, 4, 2000, DNS_RESOLVE_LOW_PRIORITY);
    CHECK(n >= 1, "resolver low-priority lookup succeeds (n=%d)", n);

    /* A one-millisecond budget must still return promptly (success if the
     * lookup won the race, ETIMEDOUT otherwise), never block for long. */
    uint64_t t0 = time_ms();
    n = dns_resolve_addrs("localhost", NULL, AF_INET, SOCK_STREAM,
                          addrs, 4, 1, 0);
    uint64_t elapsed = time_ms() - t0;
    CHECK((n > 0 || (n == -1 && errno == ETIMEDOUT)) && elapsed < 500,
          "resolver short timeout bounded (n=%d errno=%d %llu ms)",
          n, errno, (unsigned long long)elapsed);

    /* Concurrent identical lookups share one in-flight job and all succeed. */
    enum { NTHREADS = 8 };
    pthread_t tids[NTHREADS];
    dns_thread_arg_t args[NTHREADS];
    for (int i = 0; i < NTHREADS; i++) args[i].result = 0;
    int started = 0;
    for (int i = 0; i < NTHREADS; i++) {
        if (pthread_create(&tids[i], NULL, dns_lookup_thread, &args[i]) == 0)
            started++;
        else args[i].result = -1000 - i;
    }
    CHECK(started == NTHREADS, "resolver concurrency threads started (%d)", started);
    for (int i = 0; i < started; i++) pthread_join(tids[i], NULL);
    int all_ok = 1;
    for (int i = 0; i < NTHREADS; i++)
        if (args[i].result <= 0) all_ok = 0;
    CHECK(all_ok, "concurrent resolver lookups all succeed");

    /* Pool remains healthy after the burst. */
    n = dns_resolve_addrs("localhost", NULL, AF_INET, SOCK_STREAM,
                          addrs, 4, 2000, 0);
    CHECK(n >= 1, "resolver pool healthy after burst (n=%d)", n);

    char ip[16] = {0};
    CHECK(dns_resolve_a("localhost", ip, sizeof(ip)) == 0 &&
          strcmp(ip, "127.0.0.1") == 0,
          "dns_resolve_a localhost caches IPv4 (%s)", ip);
    CHECK(dns_cache_size() >= 1, "dns cache populated by dns_resolve_a");

    /* Direct resolver API must short-circuit on shutdown without enqueuing. */
    g_test_shutdown = 1;
    t0 = time_ms();
    n = dns_resolve_addrs("shutdown-check.invalid", NULL, AF_INET,
                          SOCK_STREAM, addrs, 4, 1000, 0);
    elapsed = time_ms() - t0;
    CHECK(n == -1 && errno == ESHUTDOWN && elapsed < 200,
          "resolver aborts on shutdown (n=%d errno=%d %llu ms)",
          n, errno, (unsigned long long)elapsed);
    g_test_shutdown = 0;
    dns_cache_clear();
}

/* ===== Local SPKI pin enforcement ===== */

static const char TEST_ZERO_PIN[] =
    "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=";

static int test_cert_spki_pin(char *out, size_t outsz) {
    if (!out || outsz < 45) return -1;
    BIO *bio = BIO_new_mem_buf(TEST_CERT_PEM, -1);
    X509 *x = bio ? PEM_read_bio_X509(bio, NULL, NULL, NULL) : NULL;
    if (bio) BIO_free(bio);
    if (!x) return -1;
    EVP_PKEY *pk = X509_get0_pubkey(x);
    int len = pk ? i2d_PUBKEY(pk, NULL) : -1;
    int ok = 0;
    if (len > 0 && len <= 8192) {
        unsigned char *der = malloc((size_t)len);
        if (der) {
            unsigned char *p = der;
            ok = (i2d_PUBKEY(pk, &p) == len);
            unsigned char dig[32];
            if (ok) SHA256(der, (size_t)len, dig);
            free(der);
            if (ok && EVP_EncodeBlock((unsigned char *)out, dig, 32) == 44) {
                out[44] = '\0';
                ok = 1;
            }
        }
    }
    X509_free(x);
    return ok ? 0 : -1;
}

static void pin_env_connect(uint16_t port, const char *env, const char *sni,
                            int expect_conn, const char *label) {
    if (env) setenv("EAPP_TLS_SPKI_PINS", env, 1);
    else unsetenv("EAPP_TLS_SPKI_PINS");
    tls_ctx_t *ctx = tls_ctx_create(1, 1);
    CHECK(ctx != NULL, "pin ctx create: %s", label);
    if (ctx) {
        tls_conn_t *conn = tls_connect_sni(ctx, "127.0.0.1", sni, port, 5);
        CHECK((conn != NULL) == (expect_conn != 0), "pin connect: %s", label);
        if (conn) tls_close(conn);
        tls_ctx_free(ctx);
    }
    unsetenv("EAPP_TLS_SPKI_PINS");
}

static void pin_env_reject(const char *env, const char *label) {
    setenv("EAPP_TLS_SPKI_PINS", env, 1);
    tls_ctx_t *ctx = tls_ctx_create(1, 1);
    CHECK(ctx == NULL, "pin ctx rejects: %s", label);
    if (ctx) tls_ctx_free(ctx);
    unsetenv("EAPP_TLS_SPKI_PINS");
}

static void pin_env_attach(uint16_t port, const char *env, int expect_conn,
                           const char *label) {
    setenv("EAPP_TLS_SPKI_PINS", env, 1);
    tls_ctx_t *ctx = tls_ctx_create(1, 1);
    CHECK(ctx != NULL, "pin attach ctx: %s", label);
    if (ctx) {
        int sock = tcp_connect_host("127.0.0.1", port, 5);
        CHECK(sock >= 0, "pin attach socket: %s", label);
        if (sock >= 0) {
            tls_conn_t *conn = tls_attach_socket(ctx, sock, NULL, 5);
            CHECK((conn != NULL) == (expect_conn != 0), "pin attach: %s", label);
            if (conn) tls_close(conn);
        }
        tls_ctx_free(ctx);
    }
    unsetenv("EAPP_TLS_SPKI_PINS");
}

static void test_tls_spki_pins(void) {
    char pin[45] = {0};
    CHECK(test_cert_spki_pin(pin, sizeof(pin)) == 0,
          "compute test cert SPKI pin");
    if (!pin[0]) return;
    CHECK(strlen(TEST_ZERO_PIN) == 44, "zero pin fixture length");

    FILE *fp = fopen("tests/tmp_spki_ca.pem", "w");
    CHECK(fp != NULL, "write spki CA temp file");
    if (!fp) return;
    fputs(TEST_CERT_PEM, fp);
    fclose(fp);
    setenv("SSL_CERT_FILE", "tests/tmp_spki_ca.pem", 1);

    tls_verify_scenario_t sc;
    atomic_init(&sc.accepted, 0);
    uint16_t port = 0;
    mock_server_t *srv = mock_server_start(1, tls_drain_handler, &sc, &port);
    CHECK(srv != NULL, "spki mock server start");

    if (srv) {
        /* Fail-closed configuration parsing. */
        pin_env_reject("localhost", "missing '='");
        pin_env_reject("=notempty", "empty host");
        pin_env_reject("localhost=", "empty pin list");
        pin_env_reject("localhost=abc", "bad pin length");
        char nopad[45];
        memcpy(nopad, pin, 43);
        nopad[43] = '\0';
        char env[256];
        snprintf(env, sizeof(env), "localhost=%s", nopad);
        pin_env_reject(env, "unpadded pin");
        char nc[45];
        memcpy(nc, TEST_ZERO_PIN, 44);
        nc[42] = 'B';
        nc[44] = '\0';
        snprintf(env, sizeof(env), "localhost=%s", nc);
        pin_env_reject(env, "non-canonical pin");
        snprintf(env, sizeof(env), "localhost=%s,", pin);
        pin_env_reject(env, "trailing comma");
        snprintf(env, sizeof(env), "localhost=%s,,%s", pin, TEST_ZERO_PIN);
        pin_env_reject(env, "empty pin entry");

        char many_pins[600];
        snprintf(many_pins, sizeof(many_pins), "localhost=");
        for (int i = 0; i < 9; i++) {
            if (i) strncat(many_pins, ",", sizeof(many_pins) - strlen(many_pins) - 1);
            strncat(many_pins, TEST_ZERO_PIN, sizeof(many_pins) - strlen(many_pins) - 1);
        }
        pin_env_reject(many_pins, "too many pins");

        char many_rules[2200];
        many_rules[0] = '\0';
        for (int i = 0; i < 33; i++) {
            char rule[80];
            snprintf(rule, sizeof(rule), "%sh%d=%s", i ? ";" : "", i, TEST_ZERO_PIN);
            strncat(many_rules, rule, sizeof(many_rules) - strlen(many_rules) - 1);
        }
        pin_env_reject(many_rules, "too many rules");

        char *big = malloc(9000);
        if (big) {
            memset(big, 'a', 8999);
            big[8999] = '\0';
            pin_env_reject(big, "env too long");
            free(big);
        }

        setenv("EAPP_TLS_SPKI_PINS", "localhost", 1);
        tls_ctx_t *insecure = tls_ctx_create(0, 1);
        CHECK(insecure == NULL, "pin_certs requires verify_hostname");
        if (insecure) tls_ctx_free(insecure);
        tls_ctx_t *nopin = tls_ctx_create(1, 0);
        CHECK(nopin != NULL, "pin_certs=0 ignores malformed env");
        if (nopin) tls_ctx_free(nopin);
        unsetenv("EAPP_TLS_SPKI_PINS");

        /* Unset/empty env: pinning is a no-op, CA + SAN still enforced. */
        pin_env_connect(port, NULL, "localhost", 1, "no env");
        pin_env_connect(port, "", "localhost", 1, "empty env");

        /* Exact host, case-insensitive, whitespace, newline rules. */
        snprintf(env, sizeof(env), "localhost=%s", pin);
        pin_env_connect(port, env, "localhost", 1, "exact host match");
        snprintf(env, sizeof(env), "LOCALHOST=%s", pin);
        pin_env_connect(port, env, "localhost", 1, "case-insensitive host");
        snprintf(env, sizeof(env), "  localhost = %s  ", pin);
        pin_env_connect(port, env, "localhost", 1, "whitespace trimmed");
        snprintf(env, sizeof(env), "localhost=%s\n127.0.0.1=%s\n", pin, pin);
        pin_env_connect(port, env, "localhost", 1, "newline rule localhost");
        pin_env_connect(port, env, "127.0.0.1", 1, "newline rule IP SAN");

        /* Duplicate host rules merge pins. */
        snprintf(env, sizeof(env), "localhost=%s;localhost=%s",
                 TEST_ZERO_PIN, pin);
        pin_env_connect(port, env, "localhost", 1, "duplicate host merges");

        /* Wrong pin fails closed; unlisted host keeps CA + SAN only. */
        snprintf(env, sizeof(env), "localhost=%s", TEST_ZERO_PIN);
        pin_env_connect(port, env, "localhost", 0, "wrong pin rejected");
        snprintf(env, sizeof(env), "127.0.0.1=%s", TEST_ZERO_PIN);
        pin_env_connect(port, env, "127.0.0.1", 0, "wrong IP pin rejected");
        snprintf(env, sizeof(env), "localhost=%s", pin);
        pin_env_connect(port, env, "127.0.0.1", 1, "unlisted host not pinned");

        /* Wildcard fallback and exact-over-wildcard precedence. */
        snprintf(env, sizeof(env), "*=%s", pin);
        pin_env_connect(port, env, "localhost", 1, "wildcard match localhost");
        pin_env_connect(port, env, "127.0.0.1", 1, "wildcard match IP");
        snprintf(env, sizeof(env), "*=%s", TEST_ZERO_PIN);
        pin_env_connect(port, env, "localhost", 0, "wildcard mismatch");
        snprintf(env, sizeof(env), "*=%s;localhost=%s",
                 TEST_ZERO_PIN, pin);
        pin_env_connect(port, env, "localhost", 1, "exact beats wildcard");
        pin_env_connect(port, env, "127.0.0.1", 0, "wildcard applies to other host");

        /* Wildcard also covers an absent SNI host. */
        snprintf(env, sizeof(env), "*=%s", pin);
        pin_env_attach(port, env, 1, "wildcard no-SNI match");
        snprintf(env, sizeof(env), "*=%s", TEST_ZERO_PIN);
        pin_env_attach(port, env, 0, "wildcard no-SNI mismatch");

        CHECK(atomic_load(&sc.accepted) >= 10,
              "pin scenarios reached mock handler (got %d)",
              atomic_load(&sc.accepted));
    }
    mock_server_stop(srv);
    unsetenv("SSL_CERT_FILE");
    unlink("tests/tmp_spki_ca.pem");
}

/* ===== WebSocket tests ===== */

static size_t ws_build_frame(unsigned char *out, int fin, int opcode,
                             const unsigned char *payload, size_t len,
                             int masked, const unsigned char mask[4]) {
    size_t p = 0;
    out[p++] = (unsigned char)((fin ? 0x80 : 0) | (opcode & 0x0F));
    if (len < 126) {
        out[p++] = (unsigned char)((masked ? 0x80 : 0) | len);
    } else {
        out[p++] = (unsigned char)((masked ? 0x80 : 0) | 126);
        out[p++] = (unsigned char)((len >> 8) & 0xFF);
        out[p++] = (unsigned char)(len & 0xFF);
    }
    if (masked) {
        memcpy(out + p, mask, 4);
        p += 4;
        for (size_t i = 0; i < len; i++)
            out[p + i] = payload[i] ^ mask[i & 3];
        p += len;
    } else if (len > 0) {
        memcpy(out + p, payload, len);
        p += len;
    }
    return p;
}

typedef struct {
    int saw_first;
    int saw_second_ok;
    int handshake_ok;
    int pong_ok;
    int fake_accept;
} ws_scenario_t;

static void ws_handler(void *arg, int fd, SSL *ssl) {
    ws_scenario_t *sc = (ws_scenario_t *)arg;
    char req[2048];
    int n = mock_read_http_request(fd, ssl, req, sizeof(req));
    if (n <= 0) return;
    sc->handshake_ok = strstr(req, "GET /ws HTTP/1.1") != NULL &&
                       strstr(req, "Upgrade: websocket") != NULL &&
                       strstr(req, "Sec-WebSocket-Version: 13") != NULL &&
                       strstr(req, "Origin:") == NULL &&
                       strstr(req, "Sec-WebSocket-Protocol:") == NULL;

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
        "Sec-WebSocket-Accept: %s\r\n\r\n",
        sc->fake_accept ? "AAAAinvalidacceptkeyAAAA=" : accept);
    if (mock_write_all(fd, ssl, resp, (size_t)rlen) != 0) return;
    if (sc->fake_accept) return;

    /* Coalesce the first fragmented message, a ping, and a following text
     * frame into direct back-to-back writes so they arrive together. */
    unsigned char frames[256];
    size_t fp = 0;
    fp += ws_build_frame(frames + fp, 0, 0x1, (const unsigned char *)"Hello", 5, 0, NULL);
    fp += ws_build_frame(frames + fp, 0, 0x0, (const unsigned char *)" ", 1, 0, NULL);
    fp += ws_build_frame(frames + fp, 1, 0x0, (const unsigned char *)"world", 5, 0, NULL);
    fp += ws_build_frame(frames + fp, 1, 0x9, (const unsigned char *)"p", 1, 0, NULL);
    fp += ws_build_frame(frames + fp, 1, 0x1, (const unsigned char *)"after-ping", 10, 0, NULL);
    if (mock_write_all(fd, ssl, frames, fp) != 0) return;

    /* Read two client frames: auto-pong for "p", then the explicit text. Each
     * client frame must be masked. */
    for (int i = 0; i < 2; i++) {
        unsigned char hdr[2];
        if (SSL_read(ssl, hdr, 2) != 2) return;
        int op = hdr[0] & 0x0F;
        int masked = (hdr[1] & 0x80) != 0;
        size_t len = hdr[1] & 0x7F;
        unsigned char mask[4];
        if (SSL_read(ssl, mask, 4) != 4) return;
        unsigned char payload[64];
        if (len >= sizeof(payload)) return;
        if (SSL_read(ssl, payload, (int)len) != (int)len) return;
        for (size_t k = 0; k < len; k++) payload[k] ^= mask[k & 3];
        if (i == 0) {
            sc->pong_ok = masked && op == 0xA && len == 1 && payload[0] == 'p';
        } else {
            sc->saw_second_ok = masked && op == 0x1 && len == 11 &&
                                memcmp(payload, "from-client", 11) == 0;
        }
    }

    unsigned char closef[32];
    size_t cfp = ws_build_frame(closef, 1, 0x8, (const unsigned char *)"bye", 3, 0, NULL);
    mock_write_all(fd, ssl, closef, cfp);
    sc->saw_first = 1;
}

static void test_websocket(void) {
    ws_scenario_t sc;
    memset(&sc, 0, sizeof(sc));
    uint16_t port = 0;
    mock_server_t *srv = mock_server_start(1, ws_handler, &sc, &port);
    CHECK(srv != NULL, "ws server start");
    if (srv) {
        tls_ctx_t *ctx = tls_ctx_create(0, 0);
        tls_conn_t *conn = ctx ? tls_connect(ctx, "127.0.0.1", port, 5) : NULL;
        CHECK(conn != NULL, "ws connect");
        if (conn) {
            int hs = ws_handshake(conn, "127.0.0.1", "/ws", NULL, NULL);
            CHECK(hs == 1, "ws handshake with coalesced first frames");
            if (hs == 1) {
                int op = -1;
                buf_t pl;
                buf_init(&pl, 64);
                int r = ws_recv_frame(conn, &op, &pl, 5);
                CHECK(r == 1 && op == 0x1 && pl.len == 11 &&
                      memcmp(pl.data, "Hello world", 11) == 0,
                      "fragmented text reassembled (r=%d op=%d len=%zu)",
                      r, op, pl.len);
                /* The ping queued behind the completed message is processed on
                 * the next read: client answers pong then yields "after-ping". */
                buf_clear_drop(&pl);
                r = ws_recv_frame(conn, &op, &pl, 5);
                CHECK(r == 1 && op == 0x1 && pl.len == 10 &&
                      memcmp(pl.data, "after-ping", 10) == 0,
                      "message after ping (r=%d op=%d len=%zu)", r, op, pl.len);
                CHECK(ws_send_frame(conn, 0x1, "from-client", 11) == 1, "ws send masked text");
                buf_clear_drop(&pl);
                r = ws_recv_frame(conn, &op, &pl, 5);
                CHECK(r == 0 && op == 0x8 && pl.len == 3 &&
                      memcmp(pl.data, "bye", 3) == 0,
                      "ws close frame (r=%d op=%d len=%zu)", r, op, pl.len);
                buf_free(&pl);
            }
            tls_close(conn);
        }
        if (ctx) tls_ctx_free(ctx);
        mock_server_stop(srv);
        CHECK(sc.handshake_ok, "ws request headers/plain upgrade");
        CHECK(sc.pong_ok, "client auto-pong masked");
        CHECK(sc.saw_second_ok, "client text frame masked");
    }

    /* Wrong Sec-WebSocket-Accept must be rejected. */
    memset(&sc, 0, sizeof(sc));
    sc.fake_accept = 1;
    port = 0;
    srv = mock_server_start(1, ws_handler, &sc, &port);
    CHECK(srv != NULL, "ws bad-accept server start");
    if (srv) {
        tls_ctx_t *ctx = tls_ctx_create(0, 0);
        tls_conn_t *conn = ctx ? tls_connect(ctx, "127.0.0.1", port, 5) : NULL;
        CHECK(conn != NULL, "ws bad-accept connect");
        if (conn) {
            CHECK(ws_handshake(conn, "127.0.0.1", "/ws", NULL, NULL) == 0,
                  "ws handshake rejects bad accept key");
            tls_close(conn);
        }
        if (ctx) tls_ctx_free(ctx);
        mock_server_stop(srv);
    }
}

/* ===== Status module tests (configurable thresholds, JSON builders) ===== */

static void test_status_module(void) {
    device_status_t st;
    status_sample(&st);
    CHECK(st.cpu_usage >= 0.0 && st.cpu_usage <= 100.0, "status cpu in range");
    CHECK(st.mem_usage >= 0.0 && st.mem_usage <= 100.0, "status mem in range");
    CHECK(st.bw > 0.0, "status bw positive");
    CHECK(st.idle == 0 || st.idle == 1, "status idle bool");

    /* First call primes; immediate second call must be served from cache
     * (fast and consistent). */
    uint64_t t0 = time_ms();
    for (int i = 0; i < 100; i++) status_sample(&st);
    uint64_t dt = time_ms() - t0;
    CHECK(dt < 250, "100 cached status samples took %llu ms", (unsigned long long)dt);

    status_configure(1, 1, 0.0);
    status_sample(&st);
    /* With impossible thresholds idle must be false regardless of current cpu. */
    CHECK(st.idle == 0, "threshold configure lowers idle gate");

    status_configure(100, 100, 0.0);
    status_sample(&st);
    CHECK(st.idle == 1, "threshold configure raises idle gate");

    status_configure(70, 90, 0.2);

    char out[2048];
    memset(&st, 0, sizeof(st));
    st.idle = 1;
    st.cpu_usage = 12.3;
    st.mem_usage = 45.6;
    st.bw = 2048.0;
    st.raw_bw = 1024.0;
    st.battery_level = 1.0;
    st.wifi_connected = 1;
    st.ipv6_supported = 1;
    CHECK(status_build_get_reply(&st, out, sizeof(out)) == 0, "status get reply builds");
    json_value_t *j = json_parse(out);
    CHECK(j != NULL, "status get reply is valid JSON");
    if (j) {
        CHECK(json_get_bool(j, "idle") == 1, "status JSON idle native bool");
        CHECK(json_get_bool(j, "wifi_connected") == 1, "status JSON bool fields");
        json_free(j);
    }

    CHECK(status_build_send_body(&st, "cid\"needle", out, sizeof(out)) == 0, "status send body builds");
    j = json_parse(out);
    CHECK(j != NULL, "status send body is valid JSON even with quote in cid");
    if (j) {
        CHECK(strcmp(json_get_string(j, "cid"), "cid\"needle") == 0, "cid escaped");
        json_free(j);
    }
    CHECK(status_build_get_reply(&st, out, 10) == -1, "status truncation detected");
}


/* ===== Proxy validation & country policy ===== */

static void test_proxy_validation(void) {
    char out[3] = {0};
    CHECK(proxy_validate_country("us", out) == 0 && strcmp(out, "US") == 0,
          "country lower-case normalized");
    CHECK(proxy_validate_country(" ID ", out) == 0 && strcmp(out, "ID") == 0,
          "country trims whitespace");
    CHECK(proxy_validate_country("USA", out) == -1, "country rejects 3 letters");
    CHECK(proxy_validate_country("U1", out) == -1, "country rejects digit");
    CHECK(proxy_validate_country("ZZ", out) == -1, "country rejects non-ISO code");
    CHECK(proxy_validate_country("", out) == -1, "country rejects empty");
    CHECK(proxy_validate_country(NULL, out) == -1, "country rejects NULL");

    CHECK(proxy_host_valid("1.2.3.4") == 1, "host IPv4 literal");
    CHECK(proxy_host_valid("proxy.example.com") == 1, "host hostname");
    CHECK(proxy_host_valid("a-b.c1.net") == 1, "host hyphens/digits");
    CHECK(proxy_host_valid("256.1.1.1") == 0, "host rejects malformed IPv4");
    CHECK(proxy_host_valid("1.2.3") == 0, "host rejects dotted numeric");
    CHECK(proxy_host_valid("host:80") == 0, "host rejects port suffix");
    CHECK(proxy_host_valid("http://x") == 0, "host rejects scheme");
    CHECK(proxy_host_valid("-bad.com") == 0, "host rejects leading hyphen");
    CHECK(proxy_host_valid("a..b") == 0, "host rejects empty label");
    CHECK(proxy_host_valid("") == 0, "host rejects empty");
    CHECK(proxy_host_valid(NULL) == 0, "host rejects NULL");

    CHECK(proxy_country_blocked("US") == 0, "default policy allows US");
    CHECK(proxy_country_blocked("ID") == 1, "default policy blocks ID");
    CHECK(proxy_set_only_country("sg") == 0, "only-country set lower-case");
    CHECK(proxy_only_country_active() == 1, "only-country active");
    CHECK(proxy_country_blocked("US") == 1, "only-country blocks others");
    CHECK(proxy_country_blocked("SG") == 0, "only-country accepts match");
    CHECK(proxy_set_only_country("id") == 0 && proxy_country_blocked("ID") == 1,
          "default suspend list still blocks ID in allow-list mode");
    CHECK(proxy_set_only_country("nope") == -1, "only-country rejects invalid");
    CHECK(proxy_country_blocked("US") == 1, "invalid set preserves policy");
    CHECK(proxy_set_only_country(NULL) == 0, "only-country clears");
    CHECK(proxy_only_country_active() == 0, "only-country cleared");
    CHECK(proxy_country_blocked("US") == 0, "default policy restored after clear");
}

/* ===== Proxy pool file/parse/save/ban/rank ops ===== */

static int write_text_file(const char *path, const char *text) {
    FILE *f = fopen(path, "w");
    if (!f) return -1;
    int ok = fputs(text, f) >= 0;
    fclose(f);
    return ok ? 0 : -1;
}

static int count_lines(const char *path) {
    char *data = NULL;
    size_t len = 0;
    if (file_read_all(path, &data, &len) != 0) return -1;
    int lines = 0;
    for (size_t i = 0; i < len; i++)
        if (data[i] == '\n') lines++;
    free(data);
    return lines;
}

static void test_proxy_pool_ops(void) {
    char saved_cwd[512];
    if (!getcwd(saved_cwd, sizeof(saved_cwd))) { CHECK(0, "getcwd failed"); return; }
    char tmpl[] = "tests/tmp_proxy_XXXXXX";
    char *dir = mkdtemp(tmpl);
    CHECK(dir != NULL, "mkdtemp for proxy pool tests");
    if (!dir) return;
    if (chdir(dir) != 0) { CHECK(0, "chdir temp dir"); return; }

    CHECK(write_text_file("pool.txt",
        "# comment line\n"
        "\n"
        "http://1.2.3.4:8080\n"
        "socks5://proxy.example.com:1080\n"
        "socks4://5.6.7.8:1080\n"
        "http://user:pass@9.9.9.9:3128\n"
        "http://10.0.0.1:0\n"
        "http://10.0.0.2:99999\n"
        "http://bad host:80\n"
        "http://1.2.3.4:notaport\n"
        "198.51.100.7:8888\n") == 0, "write pool fixture");
    CHECK(write_text_file("proxies_banned.txt", "198.51.100.7:8888\n") == 0,
          "write ban fixture");

    proxy_pool_t pool = {0};
    int n = proxy_pool_load("pool.txt", &pool);
    CHECK(n == 3 && pool.count == 3, "pool load keeps only valid 3 entries (got %d)", n);
    int saw_http = 0, saw_socks5 = 0, saw_default = 0;
    for (size_t i = 0; i < pool.count; i++) {
        proxy_t *p = &pool.proxies[i];
        if (strcmp(p->host, "1.2.3.4") == 0 && p->port == 8080) saw_http = (p->type == PROXY_HTTP);
        if (strcmp(p->host, "proxy.example.com") == 0 && p->port == 1080) saw_socks5 = (p->type == PROXY_SOCKS5);
        if (strcmp(p->host, "198.51.100.7") == 0 && p->port == 8888) {
            saw_default = (p->type == PROXY_HTTP && p->banned == 1 && p->alive == 0);
        }
    }
    CHECK(saw_http, "http proxy parsed");
    CHECK(saw_socks5, "socks5 proxy parsed with scheme");
    CHECK(saw_default, "bare host:port parsed as http and banned from file");
    CHECK(proxy_pool_is_banned("198.51.100.7", 8888) == 1, "ban file lookup true");
    CHECK(proxy_pool_is_banned("1.2.3.4", 8080) == 0, "ban file lookup false");

    CHECK(proxy_pool_add(&pool, PROXY_HTTP, "bad host", 80) == -1, "pool add rejects bad host");
    CHECK(proxy_pool_add(&pool, PROXY_HTTP, "1.2.3.4", 0) == -1, "pool add rejects port 0");
    CHECK(pool.count == 3, "rejected adds leave pool count");

    int saved = proxy_pool_save("out.txt", &pool);
    CHECK(saved == 2, "pool save writes only alive non-banned (got %d)", saved);
    proxy_pool_t reload = {0};
    CHECK(proxy_pool_load("out.txt", &reload) == 2, "saved pool reloads 2 entries");
    proxy_pool_free(&reload);

    proxy_pool_ban(&pool, "1.2.3.4", 8080);
    CHECK(proxy_pool_is_banned("1.2.3.4", 8080) == 1, "ban persists new proxy");
    proxy_pool_ban(&pool, "1.2.3.4", 8080);
    CHECK(count_lines("proxies_banned.txt") == 2, "re-ban does not duplicate entry");
    proxy_pool_free(&pool);

    /* Rank + keep_max actually trims the pool */
    proxy_pool_t ranked = {0};
    CHECK(proxy_pool_add(&ranked, PROXY_HTTP, "10.1.1.1", 80) == 0, "rank add a");
    CHECK(proxy_pool_add(&ranked, PROXY_HTTP, "10.1.1.2", 80) == 0, "rank add b");
    CHECK(proxy_pool_add(&ranked, PROXY_HTTP, "10.1.1.3", 80) == 0, "rank add c");
    ranked.proxies[0].latency = 50;
    ranked.proxies[1].latency = 10;
    ranked.proxies[2].latency = 30;
    unlink("proxies_banned.txt");
    int kept = proxy_pool_rank_and_save(&ranked, 1);
    int alive = 0;
    for (size_t i = 0; i < ranked.count; i++)
        if (ranked.proxies[i].alive) alive++;
    CHECK(kept == 1 && alive == 1, "rank keep_max=1 keeps one alive (kept=%d alive=%d)", kept, alive);
    CHECK(strcmp(ranked.proxies[0].host, "10.1.1.2") == 0, "rank keeps lowest latency");
    proxy_pool_t top = {0};
    CHECK(proxy_pool_load("proxies.txt", &top) == 1, "rank saved only kept proxy");
    proxy_pool_free(&top);
    proxy_pool_free(&ranked);

    if (chdir(saved_cwd) != 0) CHECK(0, "restore cwd");
    unlink("pool.txt");
    unlink("out.txt");
    unlink("proxies.txt");
    unlink("proxies_banned.txt");
    unlink(saved_cwd); /* harmless failure: saved_cwd is not inside temp dir */
    {
        char pathbuf[600];
        snprintf(pathbuf, sizeof(pathbuf), "%s/pool.txt", dir); unlink(pathbuf);
        snprintf(pathbuf, sizeof(pathbuf), "%s/out.txt", dir); unlink(pathbuf);
        snprintf(pathbuf, sizeof(pathbuf), "%s/proxies.txt", dir); unlink(pathbuf);
        snprintf(pathbuf, sizeof(pathbuf), "%s/proxies_banned.txt", dir); unlink(pathbuf);
    }
    rmdir(dir);
}

/* ===== Pass 6: country-aware source URLs, bounded test_all, bootstrap ===== */

static void test_proxy_country_url(void) {
    char out[640];
    const char *url;

    /* No allow-list: every source passes through untouched. */
    proxy_set_only_country(NULL);
    url = "https://api.proxyscrape.com/v2/?request=getproxies&protocol=http&timeout=10000&country=all&ssl=all&anonymity=all";
    proxy_source_url_for_country(url, out, sizeof(out));
    CHECK(strcmp(out, url) == 0, "no allow-list leaves URL untouched");

    CHECK(proxy_set_only_country("US") == 0, "set allow-list US");

    /* proxyscrape: country=all -> country=US; the socks5 marker survives so
     * fetch_worker still infers the proxy type. */
    url = "https://api.proxyscrape.com/v2/?request=getproxies&protocol=socks5&timeout=10000&country=all&ssl=all&anonymity=all";
    proxy_source_url_for_country(url, out, sizeof(out));
    CHECK(strstr(out, "country=US") != NULL && strstr(out, "protocol=socks5") != NULL &&
          strstr(out, "country=all") == NULL,
          "proxyscrape country injected, socks5 marker preserved");

    /* geonode: real query param is country=US (filter[country] is ignored). */
    url = "https://proxylist.geonode.com/api/proxy-list?limit=500&page=1&sort_by=lastChecked&sort_type=desc&protocols=http";
    proxy_source_url_for_country(url, out, sizeof(out));
    CHECK(strstr(out, "country=US") != NULL && strstr(out, "filter[country]") == NULL,
          "geonode country injected");
    url = "https://proxylist.geonode.com/api/proxy-list?limit=500&country=US&protocols=http";
    proxy_source_url_for_country(url, out, sizeof(out));
    CHECK(strcmp(out, url) == 0, "geonode existing country untouched");

    /* hproxy API: country appended so the API itself filters. */
    url = "https://hproxy.com/api/proxy-list?format=json";
    proxy_source_url_for_country(url, out, sizeof(out));
    CHECK(strstr(out, "format=json") != NULL && strstr(out, "country=US") != NULL,
          "hproxy country appended");
    url = "https://hproxy.com/api/proxy-list?format=json&country=US";
    proxy_source_url_for_country(url, out, sizeof(out));
    CHECK(strcmp(out, url) == 0, "hproxy existing country untouched");

    /* A source with no country parameter is left unchanged. */
    url = "https://raw.githubusercontent.com/TheSpeedX/PROXY-List/master/http.txt";
    proxy_source_url_for_country(url, out, sizeof(out));
    CHECK(strcmp(out, url) == 0, "non-country source unchanged under allow-list");

    /* proxy-list.download: country appended (and not duplicated). */
    url = "https://www.proxy-list.download/api/v1/get?type=http";
    proxy_source_url_for_country(url, out, sizeof(out));
    CHECK(strstr(out, "type=http") != NULL && strstr(out, "country=US") != NULL,
          "proxy-list.download country appended");
    url = "https://www.proxy-list.download/api/v1/get?type=http&country=US";
    proxy_source_url_for_country(url, out, sizeof(out));
    CHECK(strcmp(out, url) == 0, "proxy-list.download existing country untouched");

    /* Clearing the allow-list restores pass-through. */
    proxy_set_only_country("");
    url = "https://api.proxyscrape.com/v2/?request=getproxies&protocol=http&country=all";
    proxy_source_url_for_country(url, out, sizeof(out));
    CHECK(strcmp(out, url) == 0, "cleared allow-list leaves URL untouched");
}

static void test_proxy_test_deadline_sweep(void) {
    proxy_pool_t pool;
    memset(&pool, 0, sizeof(pool));
    g_test_shutdown = 0;
    CHECK(proxy_pool_add(&pool, PROXY_HTTP, "192.0.2.10", 8080) == 0, "deadline fixture http");
    CHECK(proxy_pool_add(&pool, PROXY_SOCKS5, "192.0.2.11", 1080) == 0, "deadline fixture socks5");

    /* A deadline in the past stops probing before any network call; the
     * post-join sweep must then mark both never-probed proxies dead. */
    uint64_t now = time_ms();
    uint64_t past = now > 2000 ? now - 2000 : 1;
    int alive = proxy_pool_test_all(&pool, 2, 1, 0, past);
    CHECK(alive == 0, "past-deadline test_all validates nothing (got %d)", alive);
    CHECK(pool.proxies[0].alive == 0 && pool.proxies[1].alive == 0,
          "never-probed proxies swept dead (last_check==0)");
    proxy_pool_free(&pool);
}

static void test_proxy_bootstrap_shutdown(void) {
    proxy_pool_t pool;
    memset(&pool, 0, sizeof(pool));
    g_test_shutdown = 1;
    uint64_t t0 = time_ms();
    int got = proxy_pool_bootstrap(&pool, 5);
    uint64_t elapsed = time_ms() - t0;
    g_test_shutdown = 0;
    CHECK(got == 0, "bootstrap short-circuits on shutdown (got %d)", got);
    CHECK(elapsed < 500, "bootstrap shutdown abort is prompt (%llu ms)",
          (unsigned long long)elapsed);
    proxy_pool_free(&pool);
}

/* Pool maintenance paths must bail out without network calls once shutdown is
 * requested, and leave pool entries untouched. */
static void test_shutdown_predicates(void) {
    proxy_pool_t pool = {0};
    CHECK(proxy_pool_add(&pool, PROXY_HTTP, "127.0.0.1", 1) == 0, "shutdown fixture add");
    g_test_shutdown = 1;
    CHECK(proxy_pool_test_all(&pool, 2, 1, 0, 0) == 0, "test_all short-circuits on shutdown");
    CHECK(proxy_pool_filter_countries(&pool) == 0, "filter_countries short-circuits on shutdown");
    CHECK(proxy_pool_fetch_sources(&pool) == 0, "fetch_sources short-circuits on shutdown");
    CHECK(proxy_pool_fetch_api_sources(&pool) == 0, "fetch_api_sources short-circuits on shutdown");
    int sv[2];
    if (socketpair(AF_UNIX, SOCK_STREAM, 0, sv) == 0) {
        CHECK(socks5_handshake(sv[0], "example.com", 443, 3) == 0,
              "socks5 handshake aborts on shutdown");
        CHECK(http_connect_handshake(sv[0], "example.com", 443, 3) == 0,
              "http connect handshake aborts on shutdown");
        close(sv[0]);
        close(sv[1]);
    }
    CHECK(pool.proxies[0].alive == 1, "shutdown path leaves pool untouched");
    /* DNS must short-circuit once shutdown is requested, without waiting on
     * resolvers or blocking on getaddrinfo. */
    dns_cache_clear();
    char dns_ip[16] = {0};
    uint64_t dns_t0 = time_ms();
    int dns_rc = dns_resolve_a("shutdown-check.invalid", dns_ip, sizeof(dns_ip));
    uint64_t dns_elapsed = time_ms() - dns_t0;
    CHECK(dns_rc == -1, "dns_resolve_a aborts on shutdown (rc=%d)", dns_rc);
    CHECK(dns_elapsed < 500, "shutdown DNS abort is prompt (%llu ms)",
          (unsigned long long)dns_elapsed);
    g_test_shutdown = 0;
    proxy_pool_free(&pool);
}

/* ===== File helpers, registry, cloud-config decode ===== */

static void test_files_registry_config(void) {
    CHECK(file_write_all("tests/tmp_file_ops.txt", "one\ntwo\n", 8) == 0, "file_write_all writes");
    char *data = NULL;
    size_t len = 0;
    CHECK(file_read_all("tests/tmp_file_ops.txt", &data, &len) == 0, "file_read_all reads");
    CHECK(len == 8 && data && memcmp(data, "one\ntwo\n", 8) == 0, "file contents roundtrip");
    free(data);
    CHECK(file_append_line("tests/tmp_file_ops.txt", "three") == 0, "file_append_line");
    CHECK(file_append_line("tests/tmp_file_ops.txt", "four") == 0, "file_append_line second");
    data = NULL; len = 0;
    CHECK(file_read_all("tests/tmp_file_ops.txt", &data, &len) == 0, "read after append");
    CHECK(data && strcmp(data, "one\ntwo\nthree\nfour\n") == 0, "append preserves lines");
    free(data);
    CHECK(file_read_all("tests/tmp_missing_file_xyz.txt", &data, &len) != 0 && data == NULL,
          "file_read_all fails on missing file");
    unlink("tests/tmp_file_ops.txt");

    node_registry_t reg = {0};
    CHECK(registry_add(&reg, "sdk-node-a") == 0, "registry_add first");
    CHECK(registry_add(&reg, "sdk-node-a") == 0 && reg.count == 1, "registry_add dedupes");
    CHECK(registry_add(&reg, "sdk-node-b") == 0 && reg.count == 2, "registry_add second");
    CHECK(registry_add(&reg, "") == -1, "registry_add rejects empty");
    CHECK(registry_save("tests/tmp_nodes.txt", &reg) == 0, "registry_save");
    registry_free(&reg);
    node_registry_t loaded = {0};
    CHECK(registry_load("tests/tmp_nodes.txt", &loaded) == 0 && loaded.count == 2,
          "registry_load reloads two");
    CHECK(loaded.count == 2 && strcmp(loaded.nodes[0].uuid, "sdk-node-a") == 0 &&
          strcmp(loaded.nodes[1].uuid, "sdk-node-b") == 0, "registry preserves order");
    registry_free(&loaded);
    unlink("tests/tmp_nodes.txt");
    node_registry_t missing = {0};
    CHECK(registry_load("tests/tmp_missing_nodes.txt", &missing) == 0 && missing.count == 0,
          "registry_load missing file is empty success");
    registry_free(&missing);

    char *dec = config_decode_cloud("sbG8aGV=");
    CHECK(dec != NULL && strcmp(dec, "hello") == 0, "cloud decode simple shift");
    free(dec);
    dec = config_decode_cloud("hIjoxfQeyJ==");
    CHECK(dec != NULL && strcmp(dec, "{\"a\":1}") == 0, "cloud decode JSON shift");
    free(dec);
    dec = config_decode_cloud("sbG8\naG V=");
    CHECK(dec != NULL && strcmp(dec, "hello") == 0, "cloud decode strips whitespace");
    free(dec);
    CHECK(config_decode_cloud("") == NULL, "cloud decode rejects empty");
    CHECK(config_decode_cloud(NULL) == NULL, "cloud decode rejects NULL");
    CHECK(config_decode_cloud("!!!!") == NULL, "cloud decode rejects bad alphabet");
    CHECK(config_decode_cloud("sbG8aGV") == NULL, "cloud decode rejects non-multiple-of-4");
    CHECK(config_decode_cloud("====") == NULL, "cloud decode rejects all padding");
}

/* ===== Pass 6b: parallel registration_wait_linked pool ===== */

static atomic_int g_lw_active;
static atomic_int g_lw_max;
static atomic_int g_lw_calls;

static int lw_test_hook(const char *uuid) {
    (void)uuid;
    atomic_fetch_add(&g_lw_calls, 1);
    int cur = atomic_fetch_add(&g_lw_active, 1) + 1;
    int mx = atomic_load(&g_lw_max);
    while (mx < cur &&
           !atomic_compare_exchange_weak(&g_lw_max, &mx, cur)) { }
    /* Hold all three queries until they overlap (bounded for the rare case
     * worker threads could not be created) so they report linked together and
     * exercise serialized promotion plus the exact goal cap. */
    for (int i = 0; i < 300 && atomic_load(&g_lw_calls) < 3; i++)
        usleep(10000);
    atomic_fetch_sub(&g_lw_active, 1);
    return 1;
}

static void test_registration_wait_linked_pool(void) {
    char saved_cwd[512];
    if (!getcwd(saved_cwd, sizeof(saved_cwd))) {
        CHECK(0, "getcwd before link-wait test");
        return;
    }
    char tmpl[] = "tests/tmp_linkwait_XXXXXX";
    char *dir = mkdtemp(tmpl);
    CHECK(dir != NULL, "mkdtemp for link-wait test");
    if (!dir) return;
    if (chdir(dir) != 0) {
        rmdir(dir);
        CHECK(0, "chdir into link-wait temp dir");
        return;
    }

    static const char PENDING[] =
        "https://earnapp.com/r/sdk-node-link-a\n"
        "https://earnapp.com/r/sdk-node-link-b\n"
        "https://earnapp.com/r/sdk-node-link-c\n";
    CHECK(file_write_all("wait_for_linked.txt", PENDING, sizeof(PENDING) - 1) == 0,
          "seed wait_for_linked for pool test");
    CHECK(file_write_all("nodes.txt", "", 0) == 0,
          "seed empty nodes for pool test");

    char *uuids[3] = {
        "sdk-node-link-a", "sdk-node-link-b", "sdk-node-link-c"
    };
    atomic_store(&g_lw_active, 0);
    atomic_store(&g_lw_max, 0);
    atomic_store(&g_lw_calls, 0);
    registration_set_link_test_hook(lw_test_hook);
    int rc = registration_wait_linked(uuids, 3, 2);
    registration_set_link_test_hook(NULL);

    CHECK(rc == 0, "wait_linked reaches goal 2 (rc=%d)", rc);
    CHECK(atomic_load(&g_lw_max) >= 3,
          "wait_linked queries run in parallel (max_active=%d)",
          atomic_load(&g_lw_max));
    CHECK(atomic_load(&g_lw_calls) == 3,
          "wait_linked checked all overlapping nodes before goal cap (calls=%d)",
          atomic_load(&g_lw_calls));

    node_registry_t reg = {0};
    CHECK(registry_load("nodes.txt", &reg) == 0 && reg.count == 2,
          "wait_linked promotes exactly goal=2 nodes (count=%zu)", reg.count);
    char *pend = NULL;
    size_t plen = 0;
    CHECK(file_read_all("wait_for_linked.txt", &pend, &plen) == 0 && pend,
          "read wait_for_linked after pool test");
    size_t lines = 0;
    if (pend) {
        for (size_t i = 0; i < plen; i++)
            if (pend[i] == '\n') lines++;
        CHECK(lines == 1, "unpromoted node remains pending (lines=%zu)", lines);
    }
    free(pend);
    registry_free(&reg);

    unlink("wait_for_linked.txt");
    unlink("nodes.txt");
    chdir(saved_cwd);
    rmdir(dir);
}

/* ===== Pass 7: state path resolution + legacy migration =====
 * eapp_state_init() flips a process-global and cannot be undone, so this runs
 * LAST — after every test that depends on the CWD-relative fallback accessors.
 * EAPP_STATE_DIR (relative, inside a tests/ temp tree we chdir into) keeps it
 * entirely away from the real ~/.earnapp, so it is safe alongside live state. */
static void test_eapp_state_paths(void) {
    char saved_cwd[512];
    if (!getcwd(saved_cwd, sizeof(saved_cwd))) return;
    char tmpl[] = "tests/tmp_eapp_state_XXXXXX";
    char *dir = mkdtemp(tmpl);
    if (!dir) return;
    if (chdir(dir) != 0) { rmdir(dir); return; }

    static const char FIXTURE[] = "node-a\nnode-b\n";
    const size_t FIXLEN = sizeof(FIXTURE) - 1;             /* 14 bytes */
    file_write_all("nodes.txt", FIXTURE, FIXLEN);          /* legacy CWD state */
    setenv("EAPP_STATE_DIR", "state", 1);                  /* relative to dir  */

    CHECK(eapp_state_init(NULL, NULL) == 0, "state init resolves default dir");
    CHECK(strcmp(eapp_nodes_file(), "state/nodes.txt") == 0,
          "nodes path under state dir");
    CHECK(strcmp(eapp_wait_linked_file(), "state/wait_for_linked.txt") == 0,
          "pending urls path renamed to wait_for_linked.txt");
    CHECK(eapp_proxy_user_provided() == 0, "no -pf => proxy not user-provided");

    eapp_state_migrate_legacy(0, 0);
    char *data = NULL;
    size_t len = 0;
    CHECK(file_read_all("state/nodes.txt", &data, &len) == 0 && data &&
          len == FIXLEN && memcmp(data, FIXTURE, FIXLEN) == 0,
          "legacy nodes.txt migrated into state dir");
    free(data);

    /* Old state-dir new_node_urls.txt is moved to wait_for_linked.txt. */
    static const char OLD_PENDING[] =
        "https://earnapp.com/r/sdk-node-promo\n"
        "https://earnapp.com/r/sdk-node-stillpending\n"
        "https://earnapp.com/r/sdk-node-promo\n";   /* duplicate line removed too */
    CHECK(file_write_all("state/new_node_urls.txt", OLD_PENDING,
                         sizeof(OLD_PENDING) - 1) == 0,
          "seed old-name pending file");
    eapp_state_migrate_legacy(0, 0);
    CHECK(access("state/wait_for_linked.txt", F_OK) == 0,
          "old pending file renamed to wait_for_linked.txt");
    CHECK(access("state/new_node_urls.txt", F_OK) != 0,
          "old pending file name is gone after rename");

    /* Promotion is the ONLY path into nodes.txt: linked uuid is added and its
     * pending claim URL is removed; other pending URLs stay. */
    CHECK(registration_promote_linked("sdk-node-promo") == 0,
          "promote linked uuid succeeds");
    CHECK(registration_promote_linked("sdk-node-promo") == 0,
          "promote is idempotent (no duplicate)");
    node_registry_t promo = {0};
    CHECK(registry_load("state/nodes.txt", &promo) == 0 && promo.count == 3,
          "nodes.txt has existing two + one promoted linked node");
    int found_promo = 0;
    for (size_t i = 0; i < promo.count; i++)
        if (strcmp(promo.nodes[i].uuid, "sdk-node-promo") == 0) found_promo = 1;
    CHECK(found_promo, "promoted uuid present in nodes.txt");
    registry_free(&promo);
    char *pend = NULL;
    size_t plen = 0;
    CHECK(file_read_all("state/wait_for_linked.txt", &pend, &plen) == 0 && pend &&
          strstr(pend, "sdk-node-promo") == NULL &&
          strstr(pend, "sdk-node-stillpending") != NULL,
          "promoted uuid removed from wait_for_linked.txt; unlinked stays");
    free(pend);

    CHECK(eapp_state_init(NULL, "myproxies.txt") == 0, "state init with -pf override");
    CHECK(eapp_proxy_user_provided() == 1, "-pf marks proxy user-provided");
    CHECK(strcmp(eapp_proxy_file(), "myproxies.txt") == 0, "-pf proxy path honored");

    setenv("EAPP_STATE_DIR", "", 1);
    if (chdir(saved_cwd) != 0) return;
    /* Remove the temp tree (dir is repo-relative: tests/tmp_eapp_state_XXXXXX). */
    char p[600];
    snprintf(p, sizeof(p), "%s/nodes.txt", dir);              unlink(p);
    snprintf(p, sizeof(p), "%s/state/nodes.txt", dir);        unlink(p);
    snprintf(p, sizeof(p), "%s/state/wait_for_linked.txt", dir); unlink(p);
    snprintf(p, sizeof(p), "%s/state/new_node_urls.txt", dir); unlink(p);
    snprintf(p, sizeof(p), "%s/state", dir);                  rmdir(p);
    snprintf(p, sizeof(p), "%s", dir);                        rmdir(p);
}

int main(void) {
    signal(SIGPIPE, SIG_IGN);
    unsetenv("EAPP_TLS_SPKI_PINS");
    test_buffers();
    test_json();
    test_dns_parser();
    test_dns_async_resolver();
    test_net_handshakes();
    test_http_client();
    test_http_keepalive();
    test_tls_read_until_boundary();
    test_tls_verify();
    test_tls_spki_pins();
    test_websocket();
    test_status_module();
    test_proxy_validation();
    test_proxy_pool_ops();
    test_proxy_country_url();
    test_proxy_test_deadline_sweep();
    test_proxy_bootstrap_shutdown();
    test_shutdown_predicates();
    test_files_registry_config();
    test_registration_wait_linked_pool();
    test_eapp_state_paths();   /* last: flips the global state-path switch */

    printf("tests: %d passed, %d failed\n", g_pass, g_fail);
    return g_fail == 0 ? 0 : 1;
}
