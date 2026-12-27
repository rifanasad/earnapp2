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
#include <poll.h>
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

/* ===== Extended proxy dialect handshakes =====
 * Every transport the pool can hold gets a positive and a negative exchange,
 * with credentials where the dialect supports them. */

enum { DP_SOCKS5 = 1, DP_SOCKS4, DP_SOCKS4A, DP_HTTP };

typedef struct {
    int proto;
    int mode;          /* 0 success, 1 rejected, 2 truncated reply */
    int force_method;  /* SOCKS5: reply method 0x02 even when none offered */
    const char *host;
    uint16_t port;
    const char *user;  /* expected credentials; NULL/"" = none */
    const char *pass;
    int greeting_ok;
    int auth_sent;
    int auth_ok;
    int req_ok;
} dialect_scenario_t;

static int dh_read_exact(int fd, void *buf, size_t len) {
    unsigned char *p = (unsigned char *)buf;
    size_t got = 0;
    while (got < len) {
        ssize_t n = recv(fd, p + got, len - got, 0);
        if (n > 0) { got += (size_t)n; continue; }
        if (n < 0 && errno == EINTR) continue;
        return -1;
    }
    return 0;
}

static int dh_read_cstr(int fd, char *out, size_t cap) {
    size_t pos = 0;
    while (pos + 1 < cap) {
        char c = 0;
        if (dh_read_exact(fd, &c, 1) != 0) return -1;
        out[pos++] = c;
        if (c == '\0') return (int)pos;
    }
    return -1;
}

static void dialect_handler(void *arg, int fd, SSL *ssl) {
    dialect_scenario_t *sc = (dialect_scenario_t *)arg;
    (void)ssl;
    int want_auth = sc->user && sc->user[0];

    if (sc->proto == DP_SOCKS5) {
        unsigned char hello[3];
        if (dh_read_exact(fd, hello, 3) != 0) return;
        if (hello[0] != 5 || hello[1] != 1) return;
        if (hello[2] != (want_auth ? 0x02 : 0x00)) return;
        sc->greeting_ok = 1;
        if (sc->force_method == 2 && !want_auth) {
            unsigned char m[2] = { 5, 0x02 };
            send(fd, m, 2, 0);
            return;
        }
        if (want_auth) {
            unsigned char m[2] = { 5, 0x02 };
            if (send(fd, m, 2, 0) != 2) return;
            unsigned char sub[2];
            if (dh_read_exact(fd, sub, 2) != 0 || sub[0] != 1) return;
            char u[256] = {0}, p[256] = {0};
            if (dh_read_exact(fd, u, sub[1]) != 0) return;
            unsigned char plen = 0;
            if (dh_read_exact(fd, &plen, 1) != 0) return;
            if (plen && dh_read_exact(fd, p, plen) != 0) return;
            sc->auth_sent = 1;
            int match = strcmp(u, sc->user) == 0 &&
                        strcmp(p, sc->pass ? sc->pass : "") == 0;
            sc->auth_ok = match;
            if (sc->mode == 1 || !match) {
                unsigned char bad[2] = { 1, 1 };
                send(fd, bad, 2, 0);
                return;
            }
            unsigned char ok[2] = { 1, 0 };
            if (send(fd, ok, 2, 0) != 2) return;
        } else {
            unsigned char m[2] = { 5, 0x00 };
            if (send(fd, m, 2, 0) != 2) return;
            sc->auth_ok = 1;
        }
        unsigned char head[4];
        if (dh_read_exact(fd, head, 4) != 0) return;
        if (head[0] != 5 || head[1] != 1 || head[3] != 0x03) return;
        unsigned char dlen = 0;
        if (dh_read_exact(fd, &dlen, 1) != 0 || dlen == 0) return;
        char host[256] = {0};
        if (dh_read_exact(fd, host, dlen) != 0) return;
        unsigned char pb[2];
        if (dh_read_exact(fd, pb, 2) != 0) return;
        uint16_t port = (uint16_t)((pb[0] << 8) | pb[1]);
        if (strcmp(host, sc->host) == 0 && port == sc->port)
            sc->req_ok = 1;
        if (sc->mode == 1) {
            unsigned char rej[10] = { 5, 5, 0, 1, 0, 0, 0, 0, 0, 0 };
            send(fd, rej, 10, 0);
        } else if (sc->mode == 2) {
            unsigned char part[2] = { 5, 0 };
            send(fd, part, 2, 0);
        } else {
            unsigned char rep[10] = { 5, 0, 0, 1, 127, 0, 0, 1, 0x1F, 0x90 };
            send(fd, rep, 10, 0);
        }
        return;
    }

    if (sc->proto == DP_SOCKS4 || sc->proto == DP_SOCKS4A) {
        unsigned char head[8];
        if (dh_read_exact(fd, head, 8) != 0) return;
        if (head[0] != 4 || head[1] != 1) return;
        uint16_t port = (uint16_t)((head[2] << 8) | head[3]);
        int remote = head[4] == 0 && head[5] == 0 &&
                     head[6] == 0 && head[7] == 1;
        if ((sc->proto == DP_SOCKS4A) != remote) return;
        unsigned char want4[4] = {0};
        int host_is_ip = inet_pton(AF_INET, sc->host, want4) == 1;
        if (!remote && (!host_is_ip || memcmp(head + 4, want4, 4) != 0))
            return;
        char user[256] = {0}, dom[256] = {0};
        if (dh_read_cstr(fd, user, sizeof(user)) < 0) return;
        if (remote && dh_read_cstr(fd, dom, sizeof(dom)) < 0) return;
        sc->auth_sent = user[0] != '\0';
        sc->auth_ok = strcmp(user, sc->user ? sc->user : "") == 0;
        if (port == sc->port &&
            (remote ? strcmp(dom, sc->host) == 0 : 1))
            sc->req_ok = 1;
        unsigned char rep[8] = { 0, (unsigned char)(sc->mode == 1 ? 0x5B : 0x5A),
                                 0, 0, 0, 0, 0, 0 };
        if (sc->mode == 2) send(fd, rep, 4, 0);
        else send(fd, rep, 8, 0);
        return;
    }

    if (sc->proto == DP_HTTP) {
        char req[2048];
        int n = mock_read_http_request(fd, NULL, req, sizeof(req));
        if (n <= 0) return;
        char line[320], hostline[320];
        snprintf(line, sizeof(line), "CONNECT %s:%u HTTP/1.1\r\n",
                 sc->host, (unsigned)sc->port);
        snprintf(hostline, sizeof(hostline), "Host: %s:%u\r\n",
                 sc->host, (unsigned)sc->port);
        if (strstr(req, line) && strstr(req, hostline))
            sc->req_ok = 1;
        if (want_auth) {
            char up[256], authline[640];
            unsigned char b64[512];
            snprintf(up, sizeof(up), "%s:%s", sc->user,
                     sc->pass ? sc->pass : "");
            int bn = EVP_EncodeBlock(b64, (const unsigned char *)up,
                                     (int)strlen(up));
            if (bn > 0 && bn < (int)sizeof(b64)) {
                b64[bn] = '\0';
                snprintf(authline, sizeof(authline),
                         "Proxy-Authorization: Basic %s\r\n", b64);
                sc->auth_sent = strstr(req, "Proxy-Authorization:") != NULL;
                sc->auth_ok = strstr(req, authline) != NULL;
            }
        } else {
            sc->auth_sent = strstr(req, "Proxy-Authorization:") != NULL;
            sc->auth_ok = !sc->auth_sent;
        }
        if (sc->mode == 1) {
            const char *r = "HTTP/1.1 407 Proxy Authentication Required\r\n"
                            "Content-Length: 0\r\n\r\n";
            mock_write_all(fd, NULL, r, strlen(r));
        } else if (sc->mode == 2) {
            const char *r = "HTTP/1.1 200 OK\r\n";
            mock_write_all(fd, NULL, r, strlen(r));
        } else {
            const char *r = "HTTP/1.1 200 Connection established\r\n\r\n";
            mock_write_all(fd, NULL, r, strlen(r));
        }
        return;
    }
}

static int dh_run(dialect_scenario_t *sc, proxy_type_t type,
                  const char *host, uint16_t port,
                  const char *user, const char *pass) {
    uint16_t srvport = 0;
    mock_server_t *srv = mock_server_start(0, dialect_handler, sc, &srvport);
    if (!srv) return -99;
    int fd = connect_local(srvport);
    int rc = -98;
    if (fd >= 0) {
        rc = proxy_handshake(fd, type, host, port, user, pass, 3);
        close(fd);
    }
    mock_server_stop(srv);
    return rc;
}

static int dh_fails_without_sending(proxy_type_t type, const char *host,
                                    uint16_t port, const char *user,
                                    const char *pass) {
    int sv[2];
    if (socketpair(AF_UNIX, SOCK_STREAM, 0, sv) != 0) return -1;
    int rc = proxy_handshake(sv[0], type, host, port, user, pass, 2);
    char byte = 0;
    ssize_t n = recv(sv[1], &byte, 1, MSG_DONTWAIT);
    close(sv[0]);
    close(sv[1]);
    return (rc == 0 && n <= 0) ? 0 : -1;
}

static void test_proxy_handshakes_more(void) {
    dialect_scenario_t sc;
    int rc;

    /* SOCKS5h with RFC 1929 user/pass + domain CONNECT. */
    sc = (dialect_scenario_t){ .proto = DP_SOCKS5, .mode = 0,
        .host = "example.com", .port = 443,
        .user = "alice", .pass = "s3cret" };
    rc = dh_run(&sc, PROXY_SOCKS5H, "example.com", 443, "alice", "s3cret");
    CHECK(rc == 1, "socks5h auth handshake succeeds (rc=%d)", rc);
    CHECK(sc.greeting_ok && sc.auth_sent && sc.auth_ok && sc.req_ok,
          "socks5h greeting, RFC1929 credentials and domain CONNECT verified");

    /* Wrong password fails at auth and never reaches CONNECT. */
    sc = (dialect_scenario_t){ .proto = DP_SOCKS5, .mode = 0,
        .host = "example.com", .port = 443, .user = "alice", .pass = "s3cret" };
    rc = dh_run(&sc, PROXY_SOCKS5, "example.com", 443, "alice", "wrong");
    CHECK(rc == 0, "socks5 wrong password rejected (rc=%d)", rc);
    CHECK(sc.greeting_ok && sc.auth_sent && !sc.auth_ok && !sc.req_ok,
          "socks5 wrong password fails during RFC1929 auth");

    /* Server demands user/pass when client configured none. */
    sc = (dialect_scenario_t){ .proto = DP_SOCKS5, .force_method = 2,
        .host = "example.com", .port = 443 };
    rc = dh_run(&sc, PROXY_SOCKS5, "example.com", 443, NULL, NULL);
    CHECK(rc == 0 && sc.greeting_ok,
          "socks5 server requiring auth rejected without creds (rc=%d)", rc);

    /* CONNECT rejected after successful negotiation. */
    sc = (dialect_scenario_t){ .proto = DP_SOCKS5, .mode = 1,
        .host = "example.com", .port = 443 };
    rc = dh_run(&sc, PROXY_SOCKS5, "example.com", 443, NULL, NULL);
    CHECK(rc == 0 && sc.req_ok, "socks5 CONNECT rejection fails (rc=%d)", rc);

    /* Truncated CONNECT reply. */
    sc = (dialect_scenario_t){ .proto = DP_SOCKS5, .mode = 2,
        .host = "example.com", .port = 443 };
    rc = dh_run(&sc, PROXY_SOCKS5, "example.com", 443, NULL, NULL);
    CHECK(rc == 0 && sc.req_ok, "socks5 truncated reply fails (rc=%d)", rc);

    /* SOCKS4 with IPv4 target and userid. */
    sc = (dialect_scenario_t){ .proto = DP_SOCKS4, .mode = 0,
        .host = "93.184.216.34", .port = 443, .user = "alice" };
    rc = dh_run(&sc, PROXY_SOCKS4, "93.184.216.34", 443, "alice", NULL);
    CHECK(rc == 1, "socks4 userid handshake succeeds (rc=%d)", rc);
    CHECK(sc.req_ok && sc.auth_sent && sc.auth_ok,
          "socks4 IPv4/port/userid request verified");

    sc = (dialect_scenario_t){ .proto = DP_SOCKS4, .mode = 1,
        .host = "93.184.216.34", .port = 443, .user = "alice" };
    rc = dh_run(&sc, PROXY_SOCKS4, "93.184.216.34", 443, "alice", NULL);
    CHECK(rc == 0 && sc.req_ok, "socks4 rejected request fails (rc=%d)", rc);

    sc = (dialect_scenario_t){ .proto = DP_SOCKS4, .mode = 2,
        .host = "93.184.216.34", .port = 443 };
    rc = dh_run(&sc, PROXY_SOCKS4, "93.184.216.34", 443, NULL, NULL);
    CHECK(rc == 0 && sc.req_ok, "socks4 truncated reply fails (rc=%d)", rc);

    /* SOCKS4a passes the domain to the proxy (0.0.0.1 marker). */
    sc = (dialect_scenario_t){ .proto = DP_SOCKS4A, .mode = 0,
        .host = "example.com", .port = 80, .user = "alice" };
    rc = dh_run(&sc, PROXY_SOCKS4A, "example.com", 80, "alice", NULL);
    CHECK(rc == 1, "socks4a remote DNS handshake succeeds (rc=%d)", rc);
    CHECK(sc.req_ok && sc.auth_sent && sc.auth_ok,
          "socks4a 0.0.0.1 marker + userid + domain verified");

    sc = (dialect_scenario_t){ .proto = DP_SOCKS4A, .mode = 1,
        .host = "example.com", .port = 80 };
    rc = dh_run(&sc, PROXY_SOCKS4A, "example.com", 80, NULL, NULL);
    CHECK(rc == 0 && sc.req_ok, "socks4a rejected request fails (rc=%d)", rc);

    /* HTTP CONNECT with and without Basic credentials. */
    sc = (dialect_scenario_t){ .proto = DP_HTTP, .mode = 0,
        .host = "example.com", .port = 443,
        .user = "alice", .pass = "s3cret" };
    rc = dh_run(&sc, PROXY_HTTP, "example.com", 443, "alice", "s3cret");
    CHECK(rc == 1, "http CONNECT Basic auth succeeds (rc=%d)", rc);
    CHECK(sc.req_ok && sc.auth_sent && sc.auth_ok,
          "http CONNECT request and Basic auth header verified");

    sc = (dialect_scenario_t){ .proto = DP_HTTP, .mode = 0,
        .host = "example.com", .port = 443 };
    rc = dh_run(&sc, PROXY_HTTP, "example.com", 443, NULL, NULL);
    CHECK(rc == 1 && sc.req_ok && !sc.auth_sent && sc.auth_ok,
          "http CONNECT anonymous sends no auth header (rc=%d)", rc);

    sc = (dialect_scenario_t){ .proto = DP_HTTP, .mode = 1,
        .host = "example.com", .port = 443, .user = "alice", .pass = "s3cret" };
    rc = dh_run(&sc, PROXY_HTTP, "example.com", 443, "alice", "s3cret");
    CHECK(rc == 0 && sc.req_ok && sc.auth_sent && sc.auth_ok,
          "http CONNECT 407 fails after sending valid auth (rc=%d)", rc);

    sc = (dialect_scenario_t){ .proto = DP_HTTP, .mode = 2,
        .host = "example.com", .port = 443 };
    rc = dh_run(&sc, PROXY_HTTP, "example.com", 443, NULL, NULL);
    CHECK(rc == 0 && sc.req_ok,
          "http CONNECT truncated response fails (rc=%d)", rc);

    /* Fail-closed before any bytes hit the wire. */
    CHECK(dh_fails_without_sending(PROXY_HTTPS, "example.com", 443,
                                   NULL, NULL) == 0,
          "https scheme refused on a raw socket before I/O");
    CHECK(dh_fails_without_sending(PROXY_SOCKS4, "example.com", 80,
                                   NULL, NULL) == 0,
          "socks4 refuses hostname without local IP before I/O");
    CHECK(dh_fails_without_sending(PROXY_HTTP, "example.com", 443,
                                   "bad user", NULL) == 0,
          "http invalid credentials fail before I/O");
    CHECK(dh_fails_without_sending(PROXY_SOCKS5, "example.com", 443,
                                   "user", "bad pass") == 0,
          "socks5 invalid credentials fail before I/O");
    CHECK(dh_fails_without_sending(PROXY_SOCKS4A, "example.com", 80,
                                   "bad@user", NULL) == 0,
          "socks4a invalid userid fails before I/O");
}

/* ===== HTTPS proxy: TLS-to-proxy, CONNECT, nested target TLS ===== */

typedef struct {
    SSL *outer;
} srv_nest_ctx_t;

static int srv_nest_bio_create(BIO *b) {
    srv_nest_ctx_t *nc = calloc(1, sizeof(*nc));
    if (!nc) return 0;
    BIO_set_data(b, nc);
    BIO_set_init(b, 1);
    return 1;
}

static int srv_nest_bio_destroy(BIO *b) {
    free(BIO_get_data(b));
    BIO_set_data(b, NULL);
    return 1;
}

static int srv_nest_bio_read(BIO *b, char *out, int outl) {
    srv_nest_ctx_t *nc = (srv_nest_ctx_t *)BIO_get_data(b);
    BIO_clear_retry_flags(b);
    if (!nc || !nc->outer || outl <= 0) return 0;
    int n = SSL_read(nc->outer, out, outl);
    if (n > 0) return n;
    int err = SSL_get_error(nc->outer, n);
    if (err == SSL_ERROR_WANT_READ || err == SSL_ERROR_WANT_WRITE) {
        BIO_set_retry_read(b);
        return -1;
    }
    return 0;
}

static int srv_nest_bio_write(BIO *b, const char *in, int inl) {
    srv_nest_ctx_t *nc = (srv_nest_ctx_t *)BIO_get_data(b);
    BIO_clear_retry_flags(b);
    if (!nc || !nc->outer || inl <= 0) return 0;
    int off = 0;
    while (off < inl) {
        int n = SSL_write(nc->outer, in + off, inl - off);
        if (n > 0) { off += n; continue; }
        int err = SSL_get_error(nc->outer, n);
        if (err == SSL_ERROR_WANT_READ || err == SSL_ERROR_WANT_WRITE) {
            BIO_set_retry_write(b);
            return off > 0 ? off : -1;
        }
        return off > 0 ? off : -1;
    }
    return off;
}

static long srv_nest_bio_ctrl(BIO *b, int cmd, long num, void *ptr) {
    (void)b; (void)num; (void)ptr;
    if (cmd == BIO_CTRL_FLUSH || cmd == BIO_CTRL_RESET) return 1;
    return 0;
}

static BIO_METHOD *g_srv_nest_method;

static void srv_nest_method_init(void) {
    BIO_METHOD *m = BIO_meth_new(BIO_TYPE_MEM, "test-server-nested-tls");
    if (!m) return;
    BIO_meth_set_create(m, srv_nest_bio_create);
    BIO_meth_set_destroy(m, srv_nest_bio_destroy);
    BIO_meth_set_ctrl(m, srv_nest_bio_ctrl);
    BIO_meth_set_read(m, srv_nest_bio_read);
    BIO_meth_set_write(m, srv_nest_bio_write);
    g_srv_nest_method = m;
}

static BIO_METHOD *srv_nest_method(void) {
    static pthread_once_t once = PTHREAD_ONCE_INIT;
    pthread_once(&once, srv_nest_method_init);
    return g_srv_nest_method;
}

static SSL_CTX *test_tls_server_ctx(void) {
    SSL_CTX *ctx = SSL_CTX_new(TLS_server_method());
    if (!ctx) return NULL;
    BIO *cbio = BIO_new_mem_buf(TEST_CERT_PEM, -1);
    X509 *cert = cbio ? PEM_read_bio_X509(cbio, NULL, NULL, NULL) : NULL;
    if (cbio) BIO_free(cbio);
    BIO *kbio = BIO_new_mem_buf(TEST_KEY_PEM, -1);
    EVP_PKEY *key = kbio ? PEM_read_bio_PrivateKey(kbio, NULL, NULL, NULL) : NULL;
    if (kbio) BIO_free(kbio);
    if (!cert || !key || SSL_CTX_use_certificate(ctx, cert) != 1 ||
        SSL_CTX_use_PrivateKey(ctx, key) != 1 ||
        SSL_CTX_check_private_key(ctx) != 1) {
        SSL_CTX_free(ctx);
        ctx = NULL;
    }
    X509_free(cert);
    EVP_PKEY_free(key);
    return ctx;
}

typedef struct {
    int mode; /* 0 nested TLS echo, 1 407 reject, 2 raw echo inside proxy TLS */
    const char *connect_target;
    const char *user;
    const char *pass;
    int connect_ok;
    int auth_ok;
    int inner_ok;
    int echo_ok;
} https_proxy_scenario_t;

static void https_proxy_handler(void *arg, int fd, SSL *ssl) {
    https_proxy_scenario_t *sc = (https_proxy_scenario_t *)arg;
    if (!ssl) return;
    char req[2048];
    int n = mock_read_http_request(fd, ssl, req, sizeof(req));
    if (n <= 0) return;
    char line[320], hostline[320];
    snprintf(line, sizeof(line), "CONNECT %s HTTP/1.1\r\n", sc->connect_target);
    snprintf(hostline, sizeof(hostline), "Host: %s\r\n", sc->connect_target);
    sc->connect_ok = strstr(req, line) && strstr(req, hostline) ? 1 : 0;

    if (sc->user && sc->user[0]) {
        char up[256], authline[640];
        unsigned char b64[512];
        snprintf(up, sizeof(up), "%s:%s", sc->user, sc->pass ? sc->pass : "");
        int bn = EVP_EncodeBlock(b64, (const unsigned char *)up, (int)strlen(up));
        if (bn > 0 && bn < (int)sizeof(b64)) {
            b64[bn] = '\0';
            snprintf(authline, sizeof(authline),
                     "Proxy-Authorization: Basic %s\r\n", b64);
            sc->auth_ok = strstr(req, authline) != NULL;
        }
    } else {
        sc->auth_ok = strstr(req, "Proxy-Authorization:") == NULL;
    }

    if (sc->mode == 1) {
        const char *r = "HTTP/1.1 407 Proxy Authentication Required\r\n"
                        "Content-Length: 0\r\n\r\n";
        mock_write_all(fd, ssl, r, strlen(r));
        return;
    }
    const char *okline = "HTTP/1.1 200 Connection established\r\n\r\n";
    if (mock_write_all(fd, ssl, okline, strlen(okline)) != 0) return;

    if (sc->mode == 2) {
        char buf[16];
        int r = SSL_read(ssl, buf, sizeof(buf));
        if (r == 4 && memcmp(buf, "ping", 4) == 0 &&
            mock_write_all(fd, ssl, "pong", 4) == 0)
            sc->echo_ok = 1;
        return;
    }

    SSL_CTX *sctx = test_tls_server_ctx();
    if (!sctx) return;
    SSL *inner = SSL_new(sctx);
    BIO *rbio = inner ? BIO_new(srv_nest_method()) : NULL;
    BIO *wbio = rbio ? BIO_new(srv_nest_method()) : NULL;
    if (!inner || !rbio || !wbio) {
        if (rbio) BIO_free(rbio);
        if (wbio) BIO_free(wbio);
        if (inner) SSL_free(inner);
        SSL_CTX_free(sctx);
        return;
    }
    ((srv_nest_ctx_t *)BIO_get_data(rbio))->outer = ssl;
    ((srv_nest_ctx_t *)BIO_get_data(wbio))->outer = ssl;
    SSL_set_bio(inner, rbio, wbio);
    if (SSL_accept(inner) == 1) {
        sc->inner_ok = 1;
        char buf[4];
        int got = 0;
        while (got < 4) {
            int r = SSL_read(inner, buf + got, (int)(sizeof(buf) - (size_t)got));
            if (r <= 0) break;
            got += r;
        }
        if (got == 4 && memcmp(buf, "ping", 4) == 0 &&
            SSL_write(inner, "pong", 4) == 4)
            sc->echo_ok = 1;
        SSL_shutdown(inner);
    }
    SSL_free(inner);
    SSL_CTX_free(sctx);
}

static int test_tls_read_exact(tls_conn_t *conn, char *out, size_t len,
                               int timeout_ms) {
    size_t got = 0;
    uint64_t deadline = time_ms() + (uint64_t)timeout_ms;
    while (got < len) {
        int n = tls_read(conn, out + got, len - got);
        if (n > 0) { got += (size_t)n; continue; }
        if (n < 0) return -1;
        uint64_t now = time_ms();
        if (now >= deadline) return -1;
        int slice = (deadline - now > 250) ? 250 : (int)(deadline - now);
        struct pollfd pfd = { .fd = tls_poll_fd(conn), .events = POLLIN };
        int pr = poll(&pfd, 1, slice);
        if (pr < 0 && errno == EINTR) continue;
        if (pr < 0) return -1;
    }
    return 0;
}

static int test_stream_read_exact(eapp_stream_t *s, char *out, size_t len,
                                  int timeout_ms) {
    size_t got = 0;
    uint64_t deadline = time_ms() + (uint64_t)timeout_ms;
    while (got < len) {
        ssize_t n = eapp_stream_recv(s, out + got, len - got);
        if (n > 0) { got += (size_t)n; continue; }
        if (n < 0) return -1;
        uint64_t now = time_ms();
        if (now >= deadline) return -1;
        int fd = eapp_stream_fd_of(s);
        if (fd < 0) return -1;
        int slice = (deadline - now > 250) ? 250 : (int)(deadline - now);
        struct pollfd pfd = { .fd = fd, .events = POLLIN };
        int pr = poll(&pfd, 1, slice);
        if (pr < 0 && errno == EINTR) continue;
        if (pr < 0) return -1;
    }
    return 0;
}

static void test_https_proxy_nested_tls(void) {
    FILE *fp = fopen("tests/tmp_https_proxy_ca.pem", "w");
    CHECK(fp != NULL, "write https proxy test CA file");
    if (!fp) return;
    fputs(TEST_CERT_PEM, fp);
    fclose(fp);
    setenv("SSL_CERT_FILE", "tests/tmp_https_proxy_ca.pem", 1);

    /* TLS to proxy -> CONNECT (with Basic auth) -> TLS to target inside it. */
    https_proxy_scenario_t sc = {
        .mode = 0, .connect_target = "127.0.0.1:443",
        .user = "alice", .pass = "s3cret"
    };
    uint16_t port = 0;
    mock_server_t *srv = mock_server_start(1, https_proxy_handler, &sc, &port);
    CHECK(srv != NULL, "https proxy nested TLS server start");
    if (srv) {
        proxy_route_t route = {
            .type = PROXY_HTTPS, .host = "127.0.0.1", .port = port,
            .user = "alice", .pass = "s3cret"
        };
        tls_ctx_t *ctx = tls_ctx_create(1, 1);
        CHECK(ctx != NULL, "https proxy client TLS ctx");
        tls_conn_t *conn = ctx ? proxy_tls_dial(ctx, &route, "localhost",
                                                "localhost", 443, 5) : NULL;
        CHECK(conn != NULL, "https proxy nested TLS dial succeeds");
        if (conn) {
            CHECK(tls_write(conn, "ping", 4) == 4, "nested TLS writes ping");
            char buf[8] = {0};
            int rr = test_tls_read_exact(conn, buf, 4, 5000);
            CHECK(rr == 0 && memcmp(buf, "pong", 4) == 0,
                  "nested TLS reads pong through proxy tunnel (rr=%d)", rr);
            tls_close(conn);
        }
        if (ctx) tls_ctx_free(ctx);
        mock_server_stop(srv);
        CHECK(sc.connect_ok && sc.auth_ok && sc.inner_ok && sc.echo_ok,
              "https proxy CONNECT/auth/nested TLS echo verified (%d/%d/%d/%d)",
              sc.connect_ok, sc.auth_ok, sc.inner_ok, sc.echo_ok);
    }

    /* Proxy rejecting CONNECT with 407 fails closed and releases the socket. */
    sc = (https_proxy_scenario_t){
        .mode = 1, .connect_target = "127.0.0.1:443",
        .user = "alice", .pass = "s3cret"
    };
    srv = mock_server_start(1, https_proxy_handler, &sc, &port);
    CHECK(srv != NULL, "https proxy 407 server start");
    if (srv) {
        proxy_route_t route = {
            .type = PROXY_HTTPS, .host = "127.0.0.1", .port = port,
            .user = "alice", .pass = "wrong"
        };
        tls_ctx_t *ctx = tls_ctx_create(1, 1);
        tls_conn_t *conn = ctx ? proxy_tls_dial(ctx, &route, "localhost",
                                                "localhost", 443, 5) : NULL;
        CHECK(conn == NULL, "https proxy 407 fails closed");
        if (conn) tls_close(conn);
        if (ctx) tls_ctx_free(ctx);
        mock_server_stop(srv);
        CHECK(sc.connect_ok && !sc.auth_ok,
              "https proxy 407 observed after mismatch auth");
    }

    /* Data-plane stream over an https proxy: CONNECT then raw bytes inside
     * the proxy TLS session, exposed as an eapp_stream_t. */
    sc = (https_proxy_scenario_t){
        .mode = 2, .connect_target = "127.0.0.1:9000",
        .user = "alice", .pass = "s3cret"
    };
    srv = mock_server_start(1, https_proxy_handler, &sc, &port);
    CHECK(srv != NULL, "https proxy stream server start");
    if (srv) {
        proxy_route_t route = {
            .type = PROXY_HTTPS, .host = "127.0.0.1", .port = port,
            .user = "alice", .pass = "s3cret"
        };
        char errmsg[128] = {0};
        eapp_stream_t *st = proxy_stream_dial(&route, "127.0.0.1", 9000, 5,
                                              errmsg, sizeof(errmsg));
        CHECK(st != NULL, "https proxy stream dial succeeds (%s)", errmsg);
        if (st) {
            CHECK(eapp_stream_fd_of(st) >= 0, "https stream exposes poll fd");
            CHECK(eapp_stream_send(st, "ping", 4) == 4,
                  "https stream sends bytes inside proxy TLS");
            char buf[8] = {0};
            int rr = test_stream_read_exact(st, buf, 4, 5000);
            CHECK(rr == 0 && memcmp(buf, "pong", 4) == 0,
                  "https stream reads echo inside proxy TLS (rr=%d)", rr);
            eapp_stream_destroy(st);
        }
        mock_server_stop(srv);
        CHECK(sc.connect_ok && sc.auth_ok && sc.echo_ok,
              "https stream CONNECT/auth/echo verified (%d/%d/%d)",
              sc.connect_ok, sc.auth_ok, sc.echo_ok);
    }

    /* Nested target certificate is verified against its own SNI host. */
    sc = (https_proxy_scenario_t){
        .mode = 0, .connect_target = "127.0.0.1:443",
        .user = "alice", .pass = "s3cret"
    };
    srv = mock_server_start(1, https_proxy_handler, &sc, &port);
    CHECK(srv != NULL, "https proxy bad-SNI server start");
    if (srv) {
        proxy_route_t route = {
            .type = PROXY_HTTPS, .host = "127.0.0.1", .port = port,
            .user = "alice", .pass = "s3cret"
        };
        tls_ctx_t *ctx = tls_ctx_create(1, 1);
        tls_conn_t *conn = ctx ? proxy_tls_dial(ctx, &route, "localhost",
                                                "wrong.invalid", 443, 5) : NULL;
        CHECK(conn == NULL, "nested TLS hostname mismatch rejected");
        if (conn) tls_close(conn);
        if (ctx) tls_ctx_free(ctx);
        mock_server_stop(srv);
        CHECK(sc.connect_ok && sc.auth_ok,
              "nested mismatch still reached CONNECT before failing");
    }

    unsetenv("SSL_CERT_FILE");
    unlink("tests/tmp_https_proxy_ca.pem");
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

/* ===== Async WebSocket helper tests ===== */

/* Raw (possibly fragmented/control) frame builder with full length widths. */
static size_t ws_raw_frame(unsigned char *out, int fin, int opcode,
                           const void *payload, size_t len, int masked,
                           const unsigned char mask[4]) {
    size_t p = 0;
    out[p++] = (unsigned char)((fin ? 0x80 : 0) | (opcode & 0x0F));
    if (len < 126) {
        out[p++] = (unsigned char)((masked ? 0x80 : 0) | len);
    } else if (len <= 0xFFFF) {
        out[p++] = (unsigned char)((masked ? 0x80 : 0) | 126);
        out[p++] = (unsigned char)((len >> 8) & 0xFF);
        out[p++] = (unsigned char)(len & 0xFF);
    } else {
        out[p++] = (unsigned char)((masked ? 0x80 : 0) | 127);
        uint64_t l = (uint64_t)len;
        for (int i = 7; i >= 0; i--)
            out[p++] = (unsigned char)((l >> (i * 8)) & 0xFF);
    }
    if (masked) {
        memcpy(out + p, mask, 4);
        p += 4;
        const unsigned char *src = (const unsigned char *)payload;
        for (size_t i = 0; i < len; i++)
            out[p + i] = src[i] ^ mask[i & 3];
        p += len;
    } else if (len > 0) {
        memcpy(out + p, payload, len);
        p += len;
    }
    return p;
}

static void ws_parser_expect(ws_parser_t *p, int op, const void *data,
                             size_t len, const char *label) {
    int got_op = -1;
    buf_t pl;
    memset(&pl, 0, sizeof(pl));
    int r = ws_parser_next(p, &got_op, &pl);
    size_t got_len = pl.len;
    int ok = r == 1 && got_op == op && got_len == len &&
             (len == 0 || (pl.data && memcmp(pl.data, data, len) == 0));
    CHECK(ok, "%s (r=%d op=%d len=%zu want %zu)", label, r, got_op, got_len, len);
    buf_free(&pl);
}

static int ws_parser_expect_none(ws_parser_t *p, const char *label) {
    int got_op = -1;
    buf_t pl;
    memset(&pl, 0, sizeof(pl));
    int r = ws_parser_next(p, &got_op, &pl);
    int ok = r == 0;
    CHECK(ok, "%s (r=%d)", label, r);
    buf_free(&pl);
    return ok;
}

static void test_ws_async_helpers(void) {
    /* ws_encode_frame produces masked client frames parseable chunk-by-chunk. */
    {
        buf_t frame;
        memset(&frame, 0, sizeof(frame));
        CHECK(ws_encode_frame(0x1, "hello", 5, &frame) == 0, "ws_encode_frame text");
        CHECK(frame.len == 11 && ((unsigned char)frame.data[0] & 0x80) &&
              (((unsigned char)frame.data[0]) & 0x0F) == 0x1 &&
              ((unsigned char)frame.data[1] & 0x80),
              "encoded client frame FIN=1 MASK=1 opcode=1");
        ws_parser_t *p = ws_parser_new();
        CHECK(p != NULL, "ws_parser_new");
        if (p) {
            for (size_t i = 0; i < frame.len; i++) {
                CHECK(ws_parser_feed(p, frame.data + i, 1) == 0,
                      "feed byte %zu accepted", i);
                int r = 0;
                int op = -1;
                buf_t pl;
                memset(&pl, 0, sizeof(pl));
                r = ws_parser_next(p, &op, &pl);
                if (i + 1 == frame.len) {
                    CHECK(r == 1 && op == 0x1 && pl.len == 5 &&
                          memcmp(pl.data, "hello", 5) == 0,
                          "bytewise frame completes on last byte");
                } else {
                    CHECK(r == 0, "no frame before last byte (i=%zu r=%d)", i, r);
                }
                buf_free(&pl);
            }
            ws_parser_expect_none(p, "parser empty after single frame");
            ws_parser_free(p);
        }
        buf_free(&frame);
    }

    /* Fragmented masked message with interleaved control frames in arbitrary
     * feed chunks; control frames surface in arrival order ahead of the
     * completed fragmented message. */
    {
        unsigned char raw[256];
        size_t rl = 0;
        const unsigned char mask[4] = { 0x11, 0x22, 0x33, 0x44 };
        rl += ws_raw_frame(raw + rl, 0, 0x1, "Hel", 3, 1, mask);
        rl += ws_raw_frame(raw + rl, 1, 0x9, "p", 1, 0, NULL);
        rl += ws_raw_frame(raw + rl, 1, 0xA, "q", 1, 1, mask);
        rl += ws_raw_frame(raw + rl, 1, 0x0, "lo", 2, 1, mask);
        ws_parser_t *p = ws_parser_new();
        CHECK(p != NULL, "ws_parser_new fragmented");
        if (p) {
            for (size_t off = 0; off < rl; off += 3) {
                size_t n = rl - off > 3 ? 3 : rl - off;
                CHECK(ws_parser_feed(p, raw + off, n) == 0,
                      "fragment chunk feed at %zu", off);
            }
            ws_parser_expect(p, 0x9, "p", 1, "ping surfaced while fragmented");
            ws_parser_expect(p, 0xA, "q", 1, "pong surfaced while fragmented");
            ws_parser_expect(p, 0x1, "Hello", 5, "fragmented text reassembled");
            ws_parser_expect_none(p, "no extra frames");
            ws_parser_free(p);
        }
    }

    /* Zero-length binary frame and extended lengths (16-bit and 64-bit). */
    {
        unsigned char z[4];
        size_t zl = ws_raw_frame(z, 1, 0x2, NULL, 0, 0, NULL);
        ws_parser_t *p = ws_parser_new();
        CHECK(p != NULL, "ws_parser_new zero");
        if (p) {
            CHECK(ws_parser_feed(p, z, zl) == 0, "zero-length binary feed");
            ws_parser_expect(p, 0x2, NULL, 0, "zero-length binary parsed");
            ws_parser_free(p);
        }

        unsigned char payload[300];
        for (size_t i = 0; i < sizeof(payload); i++)
            payload[i] = (unsigned char)(i * 7 + 1);

        buf_t f126;
        memset(&f126, 0, sizeof(f126));
        CHECK(ws_encode_frame(0x2, payload, 130, &f126) == 0,
              "ws_encode_frame 16-bit length");
        CHECK(f126.len == 2 + 2 + 4 + 130 &&
              ((unsigned char)f126.data[1] & 0x7F) == 126,
              "16-bit length header layout");
        p = ws_parser_new();
        if (p) {
            CHECK(ws_parser_feed(p, f126.data, f126.len) == 0,
                  "feed 130-byte frame");
            ws_parser_expect(p, 0x2, payload, 130, "130-byte payload roundtrip");
            ws_parser_free(p);
        }
        buf_free(&f126);

        size_t big_len = 70000;
        unsigned char *big = malloc(big_len);
        CHECK(big != NULL, "alloc big payload");
        if (big) {
            for (size_t i = 0; i < big_len; i++)
                big[i] = (unsigned char)((i * 13) ^ (i >> 8));
            buf_t f64;
            memset(&f64, 0, sizeof(f64));
            CHECK(ws_encode_frame(0x1, big, big_len, &f64) == 0,
                  "ws_encode_frame 64-bit length");
            CHECK(f64.len == 2 + 8 + 4 + big_len &&
                  ((unsigned char)f64.data[1] & 0x7F) == 127,
                  "64-bit length header layout");
            p = ws_parser_new();
            if (p) {
                CHECK(ws_parser_feed(p, f64.data, f64.len / 2) == 0,
                      "feed first half of 64-bit frame");
                ws_parser_expect_none(p, "64-bit frame incomplete after half");
                CHECK(ws_parser_feed(p, f64.data + f64.len / 2,
                                     f64.len - f64.len / 2) == 0,
                      "feed second half of 64-bit frame");
                ws_parser_expect(p, 0x1, big, big_len,
                                 "70000-byte payload roundtrip");
                ws_parser_free(p);
            }
            buf_free(&f64);
            free(big);
        }
    }

    /* Protocol violations are rejected and leave the parser in sticky error. */
    {
        struct bad_case {
            const char *name;
            unsigned char bytes[16];
            size_t len;
        };
        unsigned char rsv[8];
        size_t rsv_l = ws_raw_frame(rsv, 1, 0x1, "x", 1, 0, NULL);
        rsv[0] |= 0x40; /* RSV1 */
        unsigned char unk[8];
        size_t unk_l = ws_raw_frame(unk, 1, 0x3, "x", 1, 0, NULL);
        unsigned char frag_ctl[8];
        size_t fc_l = ws_raw_frame(frag_ctl, 0, 0x9, "x", 1, 0, NULL);
        unsigned char bad_cont[8];
        size_t bc_l = ws_raw_frame(bad_cont, 1, 0x0, "x", 1, 0, NULL);
        unsigned char ctl126[16];
        memset(ctl126, 0, sizeof(ctl126));
        ctl126[0] = 0x89; /* FIN ping */
        ctl126[1] = 126;
        ctl126[2] = 0;
        ctl126[3] = 126;
        unsigned char len64hi[16] = { 0x82, 127, 0x80, 0, 0, 0, 0, 0, 0, 0 };
        unsigned char huge[16] = { 0x82, 127, 0, 0, 0, 0, 0, 0x40, 0, 0x01 };
        struct bad_case cases[] = {
            { "RSV bit rejected", {0}, 0 },
            { "unknown opcode rejected", {0}, 0 },
            { "fragmented control rejected", {0}, 0 },
            { "continuation without start rejected", {0}, 0 },
            { "control payload >125 rejected", {0}, 0 },
            { "64-bit length high bit rejected", {0}, 0 },
            { "message >4MiB rejected", {0}, 0 },
        };
        memcpy(cases[0].bytes, rsv, rsv_l); cases[0].len = rsv_l;
        memcpy(cases[1].bytes, unk, unk_l); cases[1].len = unk_l;
        memcpy(cases[2].bytes, frag_ctl, fc_l); cases[2].len = fc_l;
        memcpy(cases[3].bytes, bad_cont, bc_l); cases[3].len = bc_l;
        memcpy(cases[4].bytes, ctl126, 4); cases[4].len = 4;
        memcpy(cases[5].bytes, len64hi, 10); cases[5].len = 10;
        memcpy(cases[6].bytes, huge, 10); cases[6].len = 10;
        for (size_t i = 0; i < sizeof(cases) / sizeof(cases[0]); i++) {
            ws_parser_t *p = ws_parser_new();
            int r = p ? ws_parser_feed(p, cases[i].bytes, cases[i].len) : -9;
            CHECK(r == -1, "%s (feed=%d)", cases[i].name, r);
            if (p) {
                CHECK(ws_parser_feed(p, "x", 1) == -1,
                      "%s: sticky error on later feed", cases[i].name);
                buf_t pl;
                memset(&pl, 0, sizeof(pl));
                int op = -1;
                CHECK(ws_parser_next(p, &op, &pl) == -1,
                      "%s: next fails after error", cases[i].name);
                buf_free(&pl);
                ws_parser_free(p);
            }
        }

        /* A data frame while a fragmented message is in progress. */
        unsigned char seq[32];
        size_t sl = ws_raw_frame(seq, 0, 0x1, "a", 1, 0, NULL);
        sl += ws_raw_frame(seq + sl, 1, 0x1, "b", 1, 0, NULL);
        ws_parser_t *p = ws_parser_new();
        CHECK(p != NULL, "ws_parser_new interleaved data");
        if (p) {
            CHECK(ws_parser_feed(p, seq, sl) == -1,
                  "new data frame during fragmented message rejected");
            ws_parser_free(p);
        }
        /* NULL/argument validation. */
        p = ws_parser_new();
        if (p) {
            CHECK(ws_parser_feed(p, NULL, 1) == -1, "parser feed NULL data rejected");
            CHECK(ws_parser_feed(p, NULL, 0) == 0, "parser feed NULL len 0 ok");
            CHECK(ws_parser_next(p, NULL, NULL) == -1, "parser next NULL args rejected");
            ws_parser_free(p);
        }
        CHECK(ws_parser_feed(NULL, "x", 1) == -1, "parser feed NULL parser rejected");
        ws_parser_free(NULL);
    }

    /* ws_encode_frame validation. */
    {
        buf_t out;
        memset(&out, 0, sizeof(out));
        CHECK(ws_encode_frame(0x3, "x", 1, &out) == -1, "encode rejects opcode 3");
        CHECK(ws_encode_frame(0x1, NULL, 1, &out) == -1, "encode rejects NULL data");
        CHECK(ws_encode_frame(0x1, "x", 1, NULL) == -1, "encode rejects NULL out");
        CHECK(ws_encode_frame(0x1, "x", 0, &out) == 0, "encode empty text ok");
        CHECK(out.len == 6, "empty frame header+mask length 6 (got %zu)", out.len);
        buf_free(&out);
        CHECK(ws_encode_frame(0x2, "x", (4u * 1024u * 1024u) + 1u, &out) == -1,
              "encode rejects >4MiB");
        buf_free(&out);
        /* ws_encode_frame appends rather than replacing. */
        CHECK(ws_encode_frame(0x9, "p", 1, &out) == 0, "encode ping");
        size_t first = out.len;
        CHECK(ws_encode_frame(0xA, "q", 1, &out) == 0, "encode pong appends");
        CHECK(out.len == first + 7, "encode appended second frame (len=%zu)", out.len);
        buf_free(&out);
    }

    /* ws_build_upgrade / ws_validate_upgrade_response. */
    {
        buf_t req;
        memset(&req, 0, sizeof(req));
        char accept[32] = {0};
        CHECK(ws_build_upgrade("example.com", "/ws",
                               "https://client.earnapp.com", "x-token",
                               &req, accept) == 0, "ws_build_upgrade full");
        CHECK(strstr(req.data, "GET /ws HTTP/1.1\r\nHost: example.com\r\n") != NULL,
              "upgrade request line + Host");
        CHECK(strstr(req.data, "Upgrade: websocket\r\nConnection: Upgrade\r\n"
                               "Sec-WebSocket-Version: 13\r\n"
                               "Sec-WebSocket-Key: ") != NULL,
              "upgrade standard headers");
        CHECK(strstr(req.data, "Sec-WebSocket-Protocol: x-token") != NULL,
              "upgrade subprotocol header");
        CHECK(strstr(req.data, "Origin: https://client.earnapp.com") != NULL,
              "upgrade Origin header");
        CHECK(req.len >= 4 && strcmp(req.data + req.len - 4, "\r\n\r\n") == 0,
              "upgrade terminates with CRLFCRLF");
        CHECK(strlen(accept) == 28 && accept[27] == '=',
              "expected accept is base64 SHA1 (%s)", accept);

        /* Recompute accept from the request key to verify correctness. */
        const char *kp = strstr(req.data, "Sec-WebSocket-Key: ");
        if (kp) {
            kp += strlen("Sec-WebSocket-Key: ");
            const char *ke = strstr(kp, "\r\n");
            CHECK(ke != NULL, "upgrade key header terminated");
            if (ke) {
                size_t klen = (size_t)(ke - kp);
                char combined[128];
                const char *guid = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11";
                memcpy(combined, kp, klen);
                memcpy(combined + klen, guid, strlen(guid));
                unsigned char sha[SHA_DIGEST_LENGTH];
                SHA1((const unsigned char *)combined, klen + strlen(guid), sha);
                char expect_b64[64] = {0};
                EVP_EncodeBlock((unsigned char *)expect_b64, sha, SHA_DIGEST_LENGTH);
                CHECK(strcmp(expect_b64, accept) == 0,
                      "expected accept matches SHA1(key+GUID)");
            }
        }

        char resp[512];
        int n = snprintf(resp, sizeof(resp),
            "HTTP/1.1 101 Switching Protocols\r\n"
            "Upgrade: websocket\r\nConnection: Upgrade\r\n"
            "Sec-WebSocket-Accept: %s\r\n\r\nEARLY", accept);
        CHECK(n > 0 && n < (int)sizeof(resp), "build upgrade response");
        size_t hend = 0;
        size_t total = (size_t)n;
        CHECK(ws_validate_upgrade_response(resp, total, accept, &hend) == 1,
              "validate 101 + accept + trailing bytes");
        CHECK(hend == total - 5, "header_end excludes trailing bytes (hend=%zu)",
              hend);
        CHECK(ws_validate_upgrade_response(resp, hend, accept, &hend) == 1,
              "validate exact header bytes");
        CHECK(ws_validate_upgrade_response(resp, total - 5, accept, NULL) == 1,
              "validate with NULL header_end out");

        /* Header name match is case-insensitive and whitespace tolerant. */
        char resp2[512];
        snprintf(resp2, sizeof(resp2),
            "HTTP/1.1 101 Switching Protocols\r\n"
            "sec-websocket-accept:   %s\t \r\n\r\n", accept);
        CHECK(ws_validate_upgrade_response(resp2, strlen(resp2), accept, &hend) == 1,
              "case-insensitive accept header with whitespace");

        char bad_accept[32];
        snprintf(bad_accept, sizeof(bad_accept), "AAAAAAAAAAAAAAAAAAAAAAAAAAA=");
        CHECK(ws_validate_upgrade_response(resp, total, bad_accept, &hend) == 0,
              "mismatched accept rejected");
        const char *r200 = "HTTP/1.1 200 OK\r\nUpgrade: websocket\r\n\r\n";
        CHECK(ws_validate_upgrade_response(r200, strlen(r200), accept, &hend) == 0,
              "non-101 status rejected");
        const char *r_noacc = "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\n\r\n";
        CHECK(ws_validate_upgrade_response(r_noacc, strlen(r_noacc), accept, &hend) == 0,
              "missing accept header rejected");
        CHECK(ws_validate_upgrade_response("HTTP/1.1 101 Switching", 20, accept, &hend) == 0,
              "incomplete headers rejected");
        CHECK(ws_validate_upgrade_response(NULL, 10, accept, &hend) == 0,
              "validate NULL resp rejected");
        CHECK(ws_validate_upgrade_response(resp, total, "", &hend) == 0,
              "validate empty expected accept rejected");

        /* Plain upgrade omits Origin and subprotocol headers when NULL/empty. */
        buf_free(&req);
        CHECK(ws_build_upgrade("h.example", "/", NULL, NULL, &req, accept) == 0,
              "ws_build_upgrade plain");
        CHECK(strstr(req.data, "Host: h.example\r\n") != NULL &&
              strstr(req.data, "Origin:") == NULL &&
              strstr(req.data, "Sec-WebSocket-Protocol:") == NULL,
              "plain upgrade omits origin/subprotocol headers");
        buf_free(&req);
        CHECK(ws_build_upgrade("h.example", "/", "", "", &req, accept) == 0,
              "ws_build_upgrade empty strings");
        CHECK(strstr(req.data, "Origin:") == NULL &&
              strstr(req.data, "Sec-WebSocket-Protocol:") == NULL,
              "empty strings omit headers");
        buf_free(&req);
        CHECK(ws_build_upgrade(NULL, "/", NULL, NULL, &req, accept) == -1,
              "ws_build_upgrade rejects NULL host");
        CHECK(ws_build_upgrade("", "/", NULL, NULL, &req, accept) == -1,
              "ws_build_upgrade rejects empty host");
        CHECK(ws_build_upgrade("h", "/", NULL, NULL, NULL, accept) == -1,
              "ws_build_upgrade rejects NULL req");
        CHECK(ws_build_upgrade("h", "/", NULL, NULL, &req, NULL) == -1,
              "ws_build_upgrade rejects NULL accept out");
        buf_free(&req);
    }
}

/* ===== Async control-plane dialer tests (event-loop driven) ===== */

enum { AD_DIRECT = 0, AD_HTTP, AD_SOCKS4, AD_SOCKS4A, AD_SOCKS5, AD_HTTPS };

typedef struct {
    int proto;                  /* AD_DIRECT uses TLS mock server directly */
    char expect_user[64];
    char expect_pass[64];
    int expect_atyp;            /* SOCKS: 1 IPv4, 3 domain */
    char expect_target[64];     /* IPv4 literal or domain expected at proxy */
    uint16_t expect_port;
    int expect_remote_dns;      /* SOCKS4a 0.0.0.1 marker */
    char expect_origin[128];
    char expect_proto[64];
    char expect_ws_host[128];
    char extra[64];
    int wrong_accept;
    int hold_ms;
    int proxy_ok;
    int auth_ok;
    int tls_ok;
    int ws_ok;
} async_dial_scenario_t;

static int ad_basic_auth_matches(const char *req, const char *user,
                                 const char *pass) {
    char up[260], authline[640];
    unsigned char b64[512];
    snprintf(up, sizeof(up), "%s:%s", user, pass ? pass : "");
    int bn = EVP_EncodeBlock(b64, (const unsigned char *)up, (int)strlen(up));
    if (bn <= 0 || bn >= (int)sizeof(b64)) return 0;
    b64[bn] = '\0';
    snprintf(authline, sizeof(authline),
             "Proxy-Authorization: Basic %s\r\n", b64);
    return strstr(req, authline) != NULL;
}

static void ad_ws_terminate(int fd, SSL *ssl, async_dial_scenario_t *sc) {
    char req[4096];
    int n = mock_read_http_request(fd, ssl, req, sizeof(req));
    if (n <= 0) return;
    int ok = strstr(req, "GET / HTTP/1.1\r\n") != NULL;
    char hdr[256];
    snprintf(hdr, sizeof(hdr), "Host: %s\r\n", sc->expect_ws_host);
    if (!strstr(req, hdr)) ok = 0;
    if (sc->expect_origin[0]) {
        snprintf(hdr, sizeof(hdr), "Origin: %s\r\n", sc->expect_origin);
        if (!strstr(req, hdr)) ok = 0;
    } else if (strstr(req, "Origin:")) {
        ok = 0;
    }
    if (sc->expect_proto[0]) {
        snprintf(hdr, sizeof(hdr), "Sec-WebSocket-Protocol: %s\r\n",
                 sc->expect_proto);
        if (!strstr(req, hdr)) ok = 0;
    } else if (strstr(req, "Sec-WebSocket-Protocol:")) {
        ok = 0;
    }
    sc->ws_ok = ok;

    const char *kp = strstr(req, "Sec-WebSocket-Key: ");
    if (!kp) return;
    kp += strlen("Sec-WebSocket-Key: ");
    const char *ke = strstr(kp, "\r\n");
    if (!ke) return;
    size_t klen = (size_t)(ke - kp);
    if (klen >= 64) return;
    char key[64];
    memcpy(key, kp, klen);
    key[klen] = '\0';

    const char *guid = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11";
    char combined[128];
    memcpy(combined, key, klen);
    memcpy(combined + klen, guid, strlen(guid));
    unsigned char sha[SHA_DIGEST_LENGTH];
    SHA1((const unsigned char *)combined, klen + strlen(guid), sha);
    char accept[64] = {0};
    EVP_EncodeBlock((unsigned char *)accept, sha, SHA_DIGEST_LENGTH);
    if (sc->wrong_accept)
        snprintf(accept, sizeof(accept), "AAAAAAAAAAAAAAAAAAAAAAAAAAA=");

    if (sc->hold_ms > 0) usleep((useconds_t)sc->hold_ms * 1000u);
    char resp[1024];
    int rlen = snprintf(resp, sizeof(resp),
        "HTTP/1.1 101 Switching Protocols\r\n"
        "Upgrade: websocket\r\nConnection: Upgrade\r\n"
        "Sec-WebSocket-Accept: %s\r\n\r\n%s",
        accept, sc->extra);
    if (rlen <= 0 || rlen >= (int)sizeof(resp)) return;
    mock_write_all(fd, ssl, resp, (size_t)rlen);
}

static void ad_ws_target_handler(void *arg, int fd, SSL *ssl) {
    async_dial_scenario_t *sc = (async_dial_scenario_t *)arg;
    if (!ssl) return;
    sc->tls_ok = 1;
    ad_ws_terminate(fd, ssl, sc);
}

static void ad_garbage_handler(void *arg, int fd, SSL *ssl) {
    (void)arg;
    (void)ssl;
    const char *junk = "not-a-tls-server";
    mock_write_all(fd, NULL, junk, strlen(junk));
}

static void ad_plain_target_tls(int fd, async_dial_scenario_t *sc) {
    SSL_CTX *sctx = test_tls_server_ctx();
    if (!sctx) return;
    SSL *ssl = SSL_new(sctx);
    if (!ssl) { SSL_CTX_free(sctx); return; }
    SSL_set_fd(ssl, fd);
    if (SSL_accept(ssl) == 1) {
        sc->tls_ok = 1;
        ad_ws_terminate(fd, ssl, sc);
        SSL_shutdown(ssl);
    }
    SSL_free(ssl);
    SSL_CTX_free(sctx);
}

static void ad_nested_target_tls(int fd, SSL *outer, async_dial_scenario_t *sc) {
    (void)fd;
    SSL_CTX *sctx = test_tls_server_ctx();
    if (!sctx) return;
    SSL *inner = SSL_new(sctx);
    BIO *rbio = inner ? BIO_new(srv_nest_method()) : NULL;
    BIO *wbio = rbio ? BIO_new(srv_nest_method()) : NULL;
    if (!inner || !rbio || !wbio) {
        if (rbio) BIO_free(rbio);
        if (wbio) BIO_free(wbio);
        if (inner) SSL_free(inner);
        SSL_CTX_free(sctx);
        return;
    }
    ((srv_nest_ctx_t *)BIO_get_data(rbio))->outer = outer;
    ((srv_nest_ctx_t *)BIO_get_data(wbio))->outer = outer;
    SSL_set_bio(inner, rbio, wbio);
    if (SSL_accept(inner) == 1) {
        sc->tls_ok = 1;
        ad_ws_terminate(fd, inner, sc);
        SSL_shutdown(inner);
    }
    SSL_free(inner);
    SSL_CTX_free(sctx);
}

static void ad_proxy_handler(void *arg, int fd, SSL *ssl) {
    async_dial_scenario_t *sc = (async_dial_scenario_t *)arg;
    int want_auth = sc->expect_user[0] != '\0';

    if (sc->proto == AD_HTTP || sc->proto == AD_HTTPS) {
        char req[2048];
        int n = mock_read_http_request(fd, sc->proto == AD_HTTPS ? ssl : NULL,
                                       req, sizeof(req));
        if (n <= 0) return;
        char line[256];
        snprintf(line, sizeof(line), "CONNECT %s:%u HTTP/1.1\r\n",
                 sc->expect_target, (unsigned)sc->expect_port);
        sc->proxy_ok = strstr(req, line) != NULL;
        if (want_auth) {
            sc->auth_ok = ad_basic_auth_matches(req, sc->expect_user,
                                                sc->expect_pass);
        } else {
            sc->auth_ok = strstr(req, "Proxy-Authorization:") == NULL;
        }
        SSL *out_ssl = sc->proto == AD_HTTPS ? ssl : NULL;
        if (!sc->proxy_ok || !sc->auth_ok) {
            const char *rej = "HTTP/1.1 407 Proxy Authentication Required\r\n"
                              "Content-Length: 0\r\n\r\n";
            /* Only auth failures get 407; malformed requests just close. */
            if (sc->auth_ok == 0 && want_auth)
                mock_write_all(fd, out_ssl, rej, strlen(rej));
            return;
        }
        const char *okline = "HTTP/1.1 200 Connection established\r\n\r\n";
        if (mock_write_all(fd, out_ssl, okline, strlen(okline)) != 0) return;
        if (sc->proto == AD_HTTPS)
            ad_nested_target_tls(fd, ssl, sc);
        else
            ad_plain_target_tls(fd, sc);
        return;
    }

    if (sc->proto == AD_SOCKS4 || sc->proto == AD_SOCKS4A) {
        unsigned char head[8];
        if (dh_read_exact(fd, head, 8) != 0) return;
        if (head[0] != 4 || head[1] != 1) return;
        uint16_t port = (uint16_t)((head[2] << 8) | head[3]);
        int remote = head[4] == 0 && head[5] == 0 && head[6] == 0 && head[7] == 1;
        char user[256] = {0}, domain[256] = {0};
        if (dh_read_cstr(fd, user, sizeof(user)) < 0) return;
        if (remote && dh_read_cstr(fd, domain, sizeof(domain)) < 0) return;
        int host_ok = 0;
        if (remote) {
            host_ok = sc->expect_remote_dns && strcmp(domain, sc->expect_target) == 0;
        } else {
            unsigned char want4[4];
            host_ok = !sc->expect_remote_dns && !remote &&
                      inet_pton(AF_INET, sc->expect_target, want4) == 1 &&
                      memcmp(head + 4, want4, 4) == 0;
        }
        sc->auth_ok = strcmp(user, sc->expect_user) == 0;
        sc->proxy_ok = port == sc->expect_port && host_ok && sc->auth_ok;
        unsigned char rep[8] = { 0, (unsigned char)(sc->proxy_ok ? 0x5A : 0x5B),
                                 0, 0, 0, 0, 0, 0 };
        if (send(fd, rep, sizeof(rep), 0) != (ssize_t)sizeof(rep)) return;
        if (!sc->proxy_ok) return;
        ad_plain_target_tls(fd, sc);
        return;
    }

    if (sc->proto == AD_SOCKS5) {
        unsigned char hello[3];
        if (dh_read_exact(fd, hello, 3) != 0) return;
        unsigned char want_method = (unsigned char)(want_auth ? 0x02 : 0x00);
        if (hello[0] != 5 || hello[1] != 1 || hello[2] != want_method) return;
        unsigned char method[2] = { 5, want_method };
        if (send(fd, method, 2, 0) != 2) return;
        if (want_auth) {
            unsigned char sub[2];
            if (dh_read_exact(fd, sub, 2) != 0 || sub[0] != 1) return;
            char user[256] = {0}, pass[256] = {0};
            if (dh_read_exact(fd, user, sub[1]) != 0) return;
            unsigned char plen = 0;
            if (dh_read_exact(fd, &plen, 1) != 0 ||
                dh_read_exact(fd, pass, plen) != 0) return;
            sc->auth_ok = strcmp(user, sc->expect_user) == 0 &&
                          strcmp(pass, sc->expect_pass) == 0;
            unsigned char ar[2] = { 1, (unsigned char)(sc->auth_ok ? 0 : 1) };
            if (send(fd, ar, 2, 0) != 2 || !sc->auth_ok) return;
        } else {
            sc->auth_ok = 1;
        }
        unsigned char head[4];
        if (dh_read_exact(fd, head, 4) != 0) return;
        if (head[0] != 5 || head[1] != 1 || head[2] != 0) return;
        int atyp = head[3];
        int addr_ok = 0;
        if (atyp == 1) {
            unsigned char a4[4], want4[4];
            if (dh_read_exact(fd, a4, 4) != 0) return;
            addr_ok = sc->expect_atyp == 1 &&
                      inet_pton(AF_INET, sc->expect_target, want4) == 1 &&
                      memcmp(a4, want4, 4) == 0;
        } else if (atyp == 3) {
            unsigned char dlen = 0;
            char dom[256] = {0};
            if (dh_read_exact(fd, &dlen, 1) != 0 ||
                dh_read_exact(fd, dom, dlen) != 0) return;
            addr_ok = sc->expect_atyp == 3 && strcmp(dom, sc->expect_target) == 0;
        } else {
            return;
        }
        unsigned char pb[2];
        if (dh_read_exact(fd, pb, 2) != 0) return;
        uint16_t port = (uint16_t)((pb[0] << 8) | pb[1]);
        sc->proxy_ok = addr_ok && port == sc->expect_port;
        if (!sc->proxy_ok) {
            unsigned char rej[10] = { 5, 5, 0, 1, 0, 0, 0, 0, 0, 0 };
            send(fd, rej, sizeof(rej), 0);
            return;
        }
        unsigned char rep[10] = { 5, 0, 0, 1, 127, 0, 0, 1, 0, 0 };
        if (send(fd, rep, sizeof(rep), 0) != (ssize_t)sizeof(rep)) return;
        ad_plain_target_tls(fd, sc);
    }
}

typedef struct {
    eapp_loop_t *loop;
    int calls;
    dial_result_t result;
    tls_conn_t *conn;
    char pending[64];
    size_t pending_len;
} async_dial_cb_t;

static void ad_done(void *arg, tls_conn_t *conn, dial_result_t result) {
    async_dial_cb_t *c = (async_dial_cb_t *)arg;
    c->calls++;
    c->result = result;
    c->conn = conn;
    if (conn && conn->ws_pending.data && conn->ws_pending.len > 0) {
        size_t n = conn->ws_pending.len;
        if (n >= sizeof(c->pending)) n = sizeof(c->pending) - 1;
        memcpy(c->pending, conn->ws_pending.data, n);
        c->pending_len = n;
    }
    if (c->loop) loop_quit(c->loop);
}

static void ad_watchdog(void *arg) { loop_quit((eapp_loop_t *)arg); }

typedef struct {
    eapp_loop_t *loop;
    eapp_dial_t *dial;
    int cancel_fired;
} ad_cancel_ctx_t;

static void ad_cancel_timer(void *arg) {
    ad_cancel_ctx_t *c = (ad_cancel_ctx_t *)arg;
    c->cancel_fired = 1;
    if (c->dial) dial_cancel(c->dial);
    loop_quit(c->loop);
}

static void ad_proxy_route(proxy_route_t *r, proxy_type_t type, uint16_t port,
                           const char *user, const char *pass) {
    memset(r, 0, sizeof(*r));
    r->type = type;
    r->host = "127.0.0.1";
    r->port = port;
    r->user = user;
    r->pass = pass;
}

/* Configure the successful-WS expectations shared by every scenario. */
static void ad_scenario_ws_defaults(async_dial_scenario_t *sc,
                                    const char *ws_host,
                                    const char *extra) {
    snprintf(sc->expect_ws_host, sizeof(sc->expect_ws_host), "%s", ws_host);
    snprintf(sc->expect_origin, sizeof(sc->expect_origin),
             "https://client.earnapp.com");
    snprintf(sc->expect_proto, sizeof(sc->expect_proto), "x-token");
    if (extra) snprintf(sc->extra, sizeof(sc->extra), "%s", extra);
}

static void ad_expect_ok(const char *label, mock_server_t *srv,
                         async_dial_scenario_t *sc, async_dial_cb_t *cb,
                         tls_ctx_t *ctx, eapp_loop_t *loop,
                         const char *extra, int check_proxy) {
    (void)srv; (void)ctx; (void)loop;
    CHECK(cb->calls == 1, "%s: callback called once (calls=%d)", label, cb->calls);
    CHECK(cb->result == DIAL_OK, "%s: result DIAL_OK (got %d)", label,
          (int)cb->result);
    CHECK(cb->conn != NULL, "%s: connected tls_conn returned", label);
    if (extra && extra[0]) {
        CHECK(cb->pending_len == strlen(extra) &&
              memcmp(cb->pending, extra, cb->pending_len) == 0,
              "%s: leftover ws_pending '%s' (got len=%zu)", label, extra,
              cb->pending_len);
    } else {
        CHECK(cb->pending_len == 0, "%s: no leftover ws_pending (got %zu)",
              label, cb->pending_len);
    }
    CHECK(sc->tls_ok, "%s: target TLS handshake reached server", label);
    CHECK(sc->ws_ok, "%s: upgrade request headers verified", label);
    if (check_proxy) {
        CHECK(sc->proxy_ok, "%s: proxy request verified", label);
        CHECK(sc->auth_ok, "%s: proxy auth verified", label);
    }
    if (cb->conn) tls_close(cb->conn);
}

static void test_async_dialer(void) {
    FILE *fp = fopen("tests/tmp_dial_ca.pem", "w");
    CHECK(fp != NULL, "write dial test CA file");
    if (!fp) return;
    fputs(TEST_CERT_PEM, fp);
    fclose(fp);
    setenv("SSL_CERT_FILE", "tests/tmp_dial_ca.pem", 1);

    /* Invalid arguments return NULL without touching the loop. */
    {
        eapp_loop_t *loop = loop_create();
        tls_ctx_t *ctx = tls_ctx_create(1, 1);
        async_dial_cb_t cb;
        memset(&cb, 0, sizeof(cb));
        CHECK(dial_control_start(NULL, ctx, NULL, "127.0.0.1", 443, NULL, NULL,
                                 3, NULL, 0, ad_done, &cb) == NULL,
              "dial rejects NULL loop");
        CHECK(dial_control_start(loop, NULL, NULL, "127.0.0.1", 443, NULL, NULL,
                                 3, NULL, 0, ad_done, &cb) == NULL,
              "dial rejects NULL ctx");
        CHECK(dial_control_start(loop, ctx, NULL, "127.0.0.1", 443, NULL, NULL,
                                 3, NULL, 0, NULL, &cb) == NULL,
              "dial rejects NULL callback");
        CHECK(dial_control_start(loop, ctx, NULL, "", 443, NULL, NULL,
                                 3, NULL, 0, ad_done, &cb) == NULL,
              "dial rejects empty host");
        CHECK(dial_control_start(loop, ctx, NULL, "127.0.0.1", 0, NULL, NULL,
                                 3, NULL, 0, ad_done, &cb) == NULL,
              "dial rejects zero port");
        proxy_route_t bad;
        memset(&bad, 0, sizeof(bad));
        bad.type = (proxy_type_t)99;
        bad.host = "127.0.0.1";
        bad.port = 8080;
        CHECK(dial_control_start(loop, ctx, &bad, "127.0.0.1", 443, NULL, NULL,
                                 3, NULL, 0, ad_done, &cb) == NULL,
              "dial rejects invalid proxy type");
        if (ctx) tls_ctx_free(ctx);
        loop_destroy(loop);
    }

    /* Direct TLS + WS upgrade, with Origin/subprotocol and coalesced bytes. */
    {
        async_dial_scenario_t sc;
        memset(&sc, 0, sizeof(sc));
        uint16_t port = 0;
        mock_server_t *srv = mock_server_start(1, ad_ws_target_handler, &sc, &port);
        CHECK(srv != NULL, "direct dial mock start");
        eapp_loop_t *loop = loop_create();
        tls_ctx_t *ctx = tls_ctx_create(1, 1);
        CHECK(loop && ctx, "direct dial loop/ctx");
        if (srv && loop && ctx) {
            ad_scenario_ws_defaults(&sc, "", "EARLY");
            char ws_host[64];
            snprintf(ws_host, sizeof(ws_host), "127.0.0.1:%u", (unsigned)port);
            snprintf(sc.expect_ws_host, sizeof(sc.expect_ws_host), "%s", ws_host);
            async_dial_cb_t cb;
            memset(&cb, 0, sizeof(cb));
            cb.loop = loop;
            char proxy_ip[64] = "KEEP";
            eapp_dial_t *d = dial_control_start(loop, ctx, NULL, "127.0.0.1",
                port, "https://client.earnapp.com", "x-token", 5,
                proxy_ip, sizeof(proxy_ip), ad_done, &cb);
            CHECK(d != NULL, "direct dial start");
            if (d) {
                loop_timer_once(loop, 8000, ad_watchdog, loop);
                CHECK(loop_run(loop) == 0, "direct dial loop_run");
                ad_expect_ok("direct TLS+WS", srv, &sc, &cb, ctx, loop,
                             "EARLY", 0);
                CHECK(strcmp(proxy_ip, "KEEP") == 0,
                      "direct dial leaves proxy_ip_out untouched (%s)", proxy_ip);
            }
        }
        if (ctx) tls_ctx_free(ctx);
        if (loop) loop_destroy(loop);
        if (srv) mock_server_stop(srv);
    }

    /* Direct dial with plain upgrade (no Origin/subprotocol, no extra bytes). */
    {
        async_dial_scenario_t sc;
        memset(&sc, 0, sizeof(sc));
        uint16_t port = 0;
        mock_server_t *srv = mock_server_start(1, ad_ws_target_handler, &sc, &port);
        CHECK(srv != NULL, "direct plain dial mock start");
        eapp_loop_t *loop = loop_create();
        tls_ctx_t *ctx = tls_ctx_create(1, 1);
        if (srv && loop && ctx) {
            snprintf(sc.expect_ws_host, sizeof(sc.expect_ws_host),
                     "127.0.0.1:%u", (unsigned)port);
            async_dial_cb_t cb;
            memset(&cb, 0, sizeof(cb));
            cb.loop = loop;
            eapp_dial_t *d = dial_control_start(loop, ctx, NULL, "127.0.0.1",
                port, NULL, NULL, 5, NULL, 0, ad_done, &cb);
            CHECK(d != NULL, "direct plain dial start");
            if (d) {
                loop_timer_once(loop, 8000, ad_watchdog, loop);
                loop_run(loop);
                ad_expect_ok("direct plain WS", srv, &sc, &cb, ctx, loop,
                             NULL, 0);
            }
        }
        if (ctx) tls_ctx_free(ctx);
        if (loop) loop_destroy(loop);
        if (srv) mock_server_stop(srv);
    }

    /* Wrong WS accept -> DIAL_ERR_WS. */
    {
        async_dial_scenario_t sc;
        memset(&sc, 0, sizeof(sc));
        uint16_t port = 0;
        mock_server_t *srv = mock_server_start(1, ad_ws_target_handler, &sc, &port);
        eapp_loop_t *loop = loop_create();
        tls_ctx_t *ctx = tls_ctx_create(1, 1);
        if (srv && loop && ctx) {
            sc.wrong_accept = 1;
            snprintf(sc.expect_ws_host, sizeof(sc.expect_ws_host),
                     "127.0.0.1:%u", (unsigned)port);
            async_dial_cb_t cb;
            memset(&cb, 0, sizeof(cb));
            cb.loop = loop;
            eapp_dial_t *d = dial_control_start(loop, ctx, NULL, "127.0.0.1",
                port, NULL, NULL, 5, NULL, 0, ad_done, &cb);
            CHECK(d != NULL, "bad-accept dial start");
            if (d) {
                loop_timer_once(loop, 8000, ad_watchdog, loop);
                loop_run(loop);
                CHECK(cb.calls == 1 && cb.result == DIAL_ERR_WS && !cb.conn,
                      "bad WS accept -> DIAL_ERR_WS (calls=%d res=%d conn=%p)",
                      cb.calls, (int)cb.result, (void *)cb.conn);
            }
        }
        if (ctx) tls_ctx_free(ctx);
        if (loop) loop_destroy(loop);
        if (srv) mock_server_stop(srv);
    }

    /* Non-TLS peer -> DIAL_ERR_TLS. */
    {
        uint16_t port = 0;
        mock_server_t *srv = mock_server_start(0, ad_garbage_handler, NULL, &port);
        eapp_loop_t *loop = loop_create();
        tls_ctx_t *ctx = tls_ctx_create(1, 1);
        if (srv && loop && ctx) {
            async_dial_cb_t cb;
            memset(&cb, 0, sizeof(cb));
            cb.loop = loop;
            eapp_dial_t *d = dial_control_start(loop, ctx, NULL, "127.0.0.1",
                port, NULL, NULL, 5, NULL, 0, ad_done, &cb);
            CHECK(d != NULL, "garbage dial start");
            if (d) {
                loop_timer_once(loop, 8000, ad_watchdog, loop);
                loop_run(loop);
                CHECK(cb.calls == 1 && cb.result == DIAL_ERR_TLS && !cb.conn,
                      "non-TLS peer -> DIAL_ERR_TLS (calls=%d res=%d)",
                      cb.calls, (int)cb.result);
            }
        }
        if (ctx) tls_ctx_free(ctx);
        if (loop) loop_destroy(loop);
        if (srv) mock_server_stop(srv);
    }

    /* Every proxy dialect carries the full TLS+WS control dial. */
    struct proxy_case {
        const char *label;
        int proto;
        proxy_type_t type;
        int use_outer_tls;
        const char *user;
        const char *pass;
        int expect_atyp;
        const char *expect_target;
        int expect_remote_dns;
    } pcs[] = {
        { "async HTTP proxy", AD_HTTP, PROXY_HTTP, 0,
          "alice", "s3cret", 0, "127.0.0.1", 0 },
        { "async HTTPS nested proxy", AD_HTTPS, PROXY_HTTPS, 1,
          "alice", "s3cret", 0, "127.0.0.1", 0 },
        { "async SOCKS4 proxy", AD_SOCKS4, PROXY_SOCKS4, 0,
          "alice", NULL, 0, "127.0.0.1", 0 },
        { "async SOCKS4A remote DNS proxy", AD_SOCKS4A, PROXY_SOCKS4A, 0,
          "alice", NULL, 0, "localhost", 1 },
        { "async SOCKS5 auth proxy", AD_SOCKS5, PROXY_SOCKS5, 0,
          "alice", "s3cret", 1, "127.0.0.1", 0 },
        { "async SOCKS5H remote DNS auth proxy", AD_SOCKS5, PROXY_SOCKS5H, 0,
          "alice", "s3cret", 3, "localhost", 0 },
    };
    for (size_t i = 0; i < sizeof(pcs) / sizeof(pcs[0]); i++) {
        struct proxy_case *pc = &pcs[i];
        async_dial_scenario_t sc;
        memset(&sc, 0, sizeof(sc));
        sc.proto = pc->proto;
        snprintf(sc.expect_user, sizeof(sc.expect_user), "%s",
                 pc->user ? pc->user : "");
        snprintf(sc.expect_pass, sizeof(sc.expect_pass), "%s",
                 pc->pass ? pc->pass : "");
        sc.expect_atyp = pc->expect_atyp;
        snprintf(sc.expect_target, sizeof(sc.expect_target), "%s",
                 pc->expect_target);
        sc.expect_port = 443;
        sc.expect_remote_dns = pc->expect_remote_dns;
        /* WS Host for target "localhost" on default port 443 is bare host. */
        ad_scenario_ws_defaults(&sc, "localhost", "PEND");
        uint16_t pport = 0;
        mock_handler_fn handler = pc->proto == AD_HTTP || pc->proto == AD_HTTPS
            ? ad_proxy_handler : ad_proxy_handler;
        mock_server_t *srv = mock_server_start(pc->use_outer_tls, handler,
                                               &sc, &pport);
        CHECK(srv != NULL, "%s: mock start", pc->label);
        eapp_loop_t *loop = loop_create();
        tls_ctx_t *ctx = tls_ctx_create(1, 1);
        CHECK(loop && ctx, "%s: loop/ctx", pc->label);
        if (srv && loop && ctx) {
            proxy_route_t route;
            ad_proxy_route(&route, pc->type, pport, pc->user, pc->pass);
            async_dial_cb_t cb;
            memset(&cb, 0, sizeof(cb));
            cb.loop = loop;
            char proxy_ip[64] = "";
            eapp_dial_t *d = dial_control_start(loop, ctx, &route, "localhost",
                443, "https://client.earnapp.com", "x-token", 6,
                proxy_ip, sizeof(proxy_ip), ad_done, &cb);
            CHECK(d != NULL, "%s: dial start", pc->label);
            if (d) {
                loop_timer_once(loop, 10000, ad_watchdog, loop);
                loop_run(loop);
                ad_expect_ok(pc->label, srv, &sc, &cb, ctx, loop, "PEND", 1);
                CHECK(strcmp(proxy_ip, "127.0.0.1") == 0,
                      "%s: proxy_ip_out records resolved proxy (%s)",
                      pc->label, proxy_ip);
            }
        }
        if (ctx) tls_ctx_free(ctx);
        if (loop) loop_destroy(loop);
        if (srv) mock_server_stop(srv);
    }

    /* Wrong proxy credentials fail closed with DIAL_ERR_PROXY before target TLS. */
    {
        async_dial_scenario_t sc;
        memset(&sc, 0, sizeof(sc));
        sc.proto = AD_SOCKS5;
        snprintf(sc.expect_user, sizeof(sc.expect_user), "alice");
        snprintf(sc.expect_pass, sizeof(sc.expect_pass), "s3cret");
        sc.expect_atyp = 1;
        snprintf(sc.expect_target, sizeof(sc.expect_target), "127.0.0.1");
        sc.expect_port = 443;
        uint16_t pport = 0;
        mock_server_t *srv = mock_server_start(0, ad_proxy_handler, &sc, &pport);
        eapp_loop_t *loop = loop_create();
        tls_ctx_t *ctx = tls_ctx_create(1, 1);
        if (srv && loop && ctx) {
            proxy_route_t route;
            ad_proxy_route(&route, PROXY_SOCKS5, pport, "alice", "wrong");
            async_dial_cb_t cb;
            memset(&cb, 0, sizeof(cb));
            cb.loop = loop;
            eapp_dial_t *d = dial_control_start(loop, ctx, &route, "localhost",
                443, NULL, NULL, 5, NULL, 0, ad_done, &cb);
            CHECK(d != NULL, "proxy bad-auth dial start");
            if (d) {
                loop_timer_once(loop, 8000, ad_watchdog, loop);
                loop_run(loop);
                CHECK(cb.calls == 1 && cb.result == DIAL_ERR_PROXY && !cb.conn,
                      "bad socks5 creds -> DIAL_ERR_PROXY (calls=%d res=%d)",
                      cb.calls, (int)cb.result);
                CHECK(!sc.auth_ok && !sc.tls_ok && !sc.ws_ok,
                      "bad creds never reach TLS/WS (auth=%d tls=%d ws=%d)",
                      sc.auth_ok, sc.tls_ok, sc.ws_ok);
            }
        }
        if (ctx) tls_ctx_free(ctx);
        if (loop) loop_destroy(loop);
        if (srv) mock_server_stop(srv);
    }

    /* Stalled WS response hits the overall dial timeout. */
    {
        async_dial_scenario_t sc;
        memset(&sc, 0, sizeof(sc));
        sc.hold_ms = 1400;
        uint16_t port = 0;
        mock_server_t *srv = mock_server_start(1, ad_ws_target_handler, &sc, &port);
        eapp_loop_t *loop = loop_create();
        tls_ctx_t *ctx = tls_ctx_create(1, 1);
        if (srv && loop && ctx) {
            snprintf(sc.expect_ws_host, sizeof(sc.expect_ws_host),
                     "127.0.0.1:%u", (unsigned)port);
            async_dial_cb_t cb;
            memset(&cb, 0, sizeof(cb));
            cb.loop = loop;
            uint64_t t0 = time_ms();
            eapp_dial_t *d = dial_control_start(loop, ctx, NULL, "127.0.0.1",
                port, NULL, NULL, 1, NULL, 0, ad_done, &cb);
            CHECK(d != NULL, "timeout dial start");
            if (d) {
                loop_timer_once(loop, 6000, ad_watchdog, loop);
                loop_run(loop);
                uint64_t dt = time_ms() - t0;
                CHECK(cb.calls == 1 && cb.result == DIAL_ERR_TIMEOUT && !cb.conn,
                      "stalled WS -> DIAL_ERR_TIMEOUT (calls=%d res=%d)",
                      cb.calls, (int)cb.result);
                CHECK(dt >= 900 && dt < 3000,
                      "timeout fired near 1s (elapsed=%llu ms)",
                      (unsigned long long)dt);
            }
        }
        if (ctx) tls_ctx_free(ctx);
        if (loop) loop_destroy(loop);
        if (srv) mock_server_stop(srv);
    }

    /* dial_cancel() during the handshake suppresses the callback entirely. */
    {
        async_dial_scenario_t sc;
        memset(&sc, 0, sizeof(sc));
        sc.hold_ms = 400;
        uint16_t port = 0;
        mock_server_t *srv = mock_server_start(1, ad_ws_target_handler, &sc, &port);
        eapp_loop_t *loop = loop_create();
        tls_ctx_t *ctx = tls_ctx_create(1, 1);
        if (srv && loop && ctx) {
            snprintf(sc.expect_ws_host, sizeof(sc.expect_ws_host),
                     "127.0.0.1:%u", (unsigned)port);
            async_dial_cb_t cb;
            memset(&cb, 0, sizeof(cb));
            cb.loop = loop;
            ad_cancel_ctx_t cc = { .loop = loop, .dial = NULL, .cancel_fired = 0 };
            eapp_dial_t *d = dial_control_start(loop, ctx, NULL, "127.0.0.1",
                port, NULL, NULL, 5, NULL, 0, ad_done, &cb);
            CHECK(d != NULL, "cancel dial start");
            if (d) {
                cc.dial = d;
                loop_timer_once(loop, 120, ad_cancel_timer, &cc);
                loop_timer_once(loop, 4000, ad_watchdog, loop);
                loop_run(loop);
                CHECK(cc.cancel_fired, "cancel timer fired");
                CHECK(cb.calls == 0, "dial_cancel suppresses callback (calls=%d)",
                      cb.calls);
            }
        }
        if (ctx) tls_ctx_free(ctx);
        if (loop) loop_destroy(loop);
        if (srv) mock_server_stop(srv);
    }

    /* Immediate cancel (while the DNS job may still be in flight) is safe and
     * never invokes the callback, even as the work pool drains. */
    {
        async_dial_scenario_t sc;
        memset(&sc, 0, sizeof(sc));
        uint16_t port = 0;
        mock_server_t *srv = mock_server_start(1, ad_ws_target_handler, &sc, &port);
        eapp_loop_t *loop = loop_create();
        tls_ctx_t *ctx = tls_ctx_create(1, 1);
        if (loop && ctx) {
            async_dial_cb_t cb;
            memset(&cb, 0, sizeof(cb));
            cb.loop = loop;
            eapp_dial_t *d = dial_control_start(loop, ctx, NULL, "localhost",
                port, NULL, NULL, 5, NULL, 0, ad_done, &cb);
            CHECK(d != NULL, "immediate cancel dial start");
            if (d) dial_cancel(d);
            loop_timer_once(loop, 100, ad_watchdog, loop);
            loop_run(loop);
            CHECK(cb.calls == 0, "immediate cancel never calls callback (calls=%d)",
                  cb.calls);
        }
        if (ctx) tls_ctx_free(ctx);
        if (loop) loop_destroy(loop);
        if (srv) mock_server_stop(srv);
    }

    unsetenv("SSL_CERT_FILE");
    unlink("tests/tmp_dial_ca.pem");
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

/* ===== Exit geo verification (hook-based, offline) ===== */

static int g_egv_hook_calls;

static int egv_mock_lookup(proxy_t *p, char cc[3], char ip[46]) {
    g_egv_hook_calls++;
    if (strstr(p->host, "us-ok"))       { snprintf(cc, 3, "US"); snprintf(ip, 46, "203.0.113.1"); return 0; }
    if (strstr(p->host, "id-exit"))     { snprintf(cc, 3, "ID"); snprintf(ip, 46, "203.0.113.2"); return 0; }
    if (strstr(p->host, "sg-mismatch")) { snprintf(cc, 3, "SG"); snprintf(ip, 46, "203.0.113.3"); return 0; }
    return -1; /* unverifiable */
}

static void egv_reset_pool(proxy_t *arr, proxy_pool_t *pool) {
    memset(arr, 0, sizeof(proxy_t) * 5);
    memset(pool, 0, sizeof(*pool));
    pool->proxies = arr;
    pool->count = 5;
    static const char *hosts[5] = {
        "us-ok.example", "id-exit.example", "sg-mismatch.example",
        "verif.example", "banned.example",
    };
    for (int i = 0; i < 5; i++) {
        snprintf(arr[i].host, sizeof(arr[i].host), "%s", hosts[i]);
        arr[i].port = 8080;
        arr[i].alive = 1;
        arr[i].banned = (i == 4);
    }
}

static void test_exit_geo_verification(void) {
    /* 1. body parser */
    char cc[3] = {0}, ip[46] = {0};
    CHECK(proxy_exit_geo_parse_body(
            "{\"status\":\"success\",\"country\":\"United States\","
            "\"countryCode\":\"US\",\"query\":\"8.8.8.8\"}", cc, ip) == 0 &&
          strcmp(cc, "US") == 0 && strcmp(ip, "8.8.8.8") == 0,
          "parses ip-api success payload");
    CHECK(proxy_exit_geo_parse_body(
            "{\"status\":\"fail\",\"message\":\"reserved range\",\"query\":\"\"}",
            cc, ip) == -1,
          "rejects status=fail");
    CHECK(proxy_exit_geo_parse_body("garbage{", cc, ip) == -1, "rejects garbage");
    CHECK(proxy_exit_geo_parse_body(NULL, cc, ip) == -1, "rejects NULL");
    CHECK(proxy_exit_geo_parse_body(
            "{\"status\":\"success\",\"countryCode\":\"XX\",\"query\":\"1.2.3.4\"}",
            cc, ip) == -1,
          "rejects non-ISO country");

    /* 2. pool pass under allow-list US (fail-closed) */
    static proxy_t arr[5];
    proxy_pool_t pool;
    egv_reset_pool(arr, &pool);
    g_egv_hook_calls = 0;
    proxy_set_exit_geo_test_hook(egv_mock_lookup);
    CHECK(proxy_set_only_country("US") == 0, "allow-list US set");
    int dropped = proxy_pool_verify_exit_geo(&pool, 0);
    CHECK(dropped == 3,
          "allow-list: dropped id-exit + sg-mismatch + unverifiable (got %d)", dropped);
    CHECK(arr[0].alive == 1 && arr[0].exit_verified == 1 &&
          strcmp(arr[0].exit_ip, "203.0.113.1") == 0,
          "US exit kept + verified + exit_ip recorded");
    CHECK(arr[1].alive == 0 && arr[1].exit_verified == 0,
          "blocked-country exit dropped");
    CHECK(arr[2].alive == 0, "allow-list mismatch dropped (fail-closed)");
    CHECK(arr[3].alive == 0, "unverifiable exit dropped (fail-closed)");
    CHECK(arr[4].alive == 1 && arr[4].banned == 1, "banned entry untouched");
    CHECK(g_egv_hook_calls == 4,
          "hook called once per alive non-banned proxy (got %d)", g_egv_hook_calls);

    /* 3. best-effort without allow-list */
    egv_reset_pool(arr, &pool);
    g_egv_hook_calls = 0;
    CHECK(proxy_set_only_country(NULL) == 0, "allow-list cleared");
    dropped = proxy_pool_verify_exit_geo(&pool, 0);
    CHECK(arr[0].alive == 1 && arr[0].exit_verified == 1, "US exit verified");
    CHECK(arr[1].alive == 0, "blocked ID exit still dropped (best-effort)");
    CHECK(arr[2].alive == 1 && arr[2].exit_verified == 1,
          "SG mismatch kept when no allow-list");
    CHECK(arr[3].alive == 1 && arr[3].exit_verified == 0,
          "unverifiable kept (best-effort)");
    CHECK(dropped == 1, "best-effort: only the blocked exit dropped (got %d)", dropped);

    proxy_set_exit_geo_test_hook(NULL);
    CHECK(proxy_only_country_active() == 0, "policy clean after tests");
}

/* ===== Proxy URL parsing and credential encoding ===== */

static void test_proxy_url_parse(void) {
    struct {
        const char *line;
        proxy_type_t type;
        const char *host;
        uint16_t port;
        const char *user;
        const char *pass;
    } ok[] = {
        { "http://1.2.3.4:8080", PROXY_HTTP, "1.2.3.4", 8080, "", "" },
        { "HTTPS://Proxy.Example.com:443", PROXY_HTTPS, "Proxy.Example.com", 443, "", "" },
        { "socks4://5.6.7.8:1080", PROXY_SOCKS4, "5.6.7.8", 1080, "", "" },
        { "socks4a://proxy.example.com:1080", PROXY_SOCKS4A, "proxy.example.com", 1080, "", "" },
        { "socks5://proxy.example.com:1080", PROXY_SOCKS5, "proxy.example.com", 1080, "", "" },
        { "socks5h://us%3Aer:p%2Bss%25word@proxy.example.com:1080", PROXY_SOCKS5H,
          "proxy.example.com", 1080, "us:er", "p+ss%word" },
        { "http://user@host.example.com:3128", PROXY_HTTP, "host.example.com", 3128, "user", "" },
        { "  socks4://1.2.3.4:1080 \r\n", PROXY_SOCKS4, "1.2.3.4", 1080, "", "" },
        { "10.0.0.5:8080", PROXY_HTTP, "10.0.0.5", 8080, "", "" },
    };
    for (size_t i = 0; i < sizeof(ok) / sizeof(ok[0]); i++) {
        proxy_type_t type = (proxy_type_t)99;
        char host[EAPP_MAX_HOSTNAME] = "x", user[128] = "x", pass[128] = "x";
        uint16_t port = 0;
        int rc = proxy_parse_url(ok[i].line, &type, host, sizeof(host), &port,
                                 user, sizeof(user), pass, sizeof(pass));
        CHECK(rc == 0 && type == ok[i].type && strcmp(host, ok[i].host) == 0 &&
              port == ok[i].port && strcmp(user, ok[i].user) == 0 &&
              strcmp(pass, ok[i].pass) == 0,
              "parse URL case %zu (%s): rc=%d type=%d host=%s port=%u user=%s pass=%s",
              i, ok[i].line, rc, (int)type, host, (unsigned)port, user, pass);
    }

    static const char *bad[] = {
        "ftp://1.2.3.4:21",
        "socks://1.2.3.4:1080",
        "http://1.2.3.4:8080/path",
        "http://1.2.3.4:8080?x=1",
        "http://1.2.3.4:8080#frag",
        "http://1.2.3.4",
        "http://1.2.3.4:0",
        "http://1.2.3.4:65536",
        "http://bad host:80",
        "http://1.2.3.4:80 x",
        "http://user:pa%20ss@1.2.3.4:80",
        "http://us%40er:pass@1.2.3.4:80",
        "http://%GG:pass@1.2.3.4:80",
        "http://:pass@1.2.3.4:80",
        "http://user:pass@1.2.3.4:80/",
        "http://[::1]:80",
        "http://[::1",
        "bad host:80",
        "1.2.3.4:notaport",
        "1.2.3.4",
        "",
        "   ",
        "http://1.2.3.4:80\rbad",
    };
    for (size_t i = 0; i < sizeof(bad) / sizeof(bad[0]); i++) {
        proxy_type_t type = (proxy_type_t)99;
        char host[EAPP_MAX_HOSTNAME], user[128], pass[128];
        uint16_t port = 0;
        CHECK(proxy_parse_url(bad[i], &type, host, sizeof(host), &port,
                              user, sizeof(user), pass, sizeof(pass)) == -1,
              "parse URL rejects case %zu (%s)", i, bad[i]);
    }

    char longline[1100];
    strcpy(longline, "http://");
    memset(longline + 7, 'a', 1070);
    longline[1077] = '\0';
    proxy_type_t lt = PROXY_HTTP;
    char lh[EAPP_MAX_HOSTNAME], lu[128], lp[128];
    uint16_t lport = 0;
    CHECK(proxy_parse_url(longline, &lt, lh, sizeof(lh), &lport,
                          lu, sizeof(lu), lp, sizeof(lp)) == -1,
          "parse URL rejects overly long line");
    CHECK(proxy_parse_url(NULL, &lt, lh, sizeof(lh), &lport,
                          lu, sizeof(lu), lp, sizeof(lp)) == -1,
          "parse URL rejects NULL line");

    proxy_type_t t = PROXY_HTTP;
    char small[4];
    CHECK(proxy_parse_url("http://1.2.3.4:80", &t, small, sizeof(small), &lport,
                          lu, sizeof(lu), lp, sizeof(lp)) == -1,
          "parse URL rejects truncated host buffer");
    CHECK(proxy_parse_url("http://user:pass@1.2.3.4:80", &t, lh, sizeof(lh),
                          &lport, small, sizeof(small), lp, sizeof(lp)) == -1,
          "parse URL rejects truncated user buffer");
    CHECK(proxy_parse_url("http://user:pass@1.2.3.4:80", &t, lh, sizeof(lh),
                          &lport, lu, sizeof(lu), small, sizeof(small)) == -1,
          "parse URL rejects truncated pass buffer");

    char enc[128];
    CHECK(proxy_urlencode_creds("us:er", enc, sizeof(enc)) == enc &&
          strcmp(enc, "us%3Aer") == 0, "credential encode colon");
    CHECK(proxy_urlencode_creds("p+ss%word", enc, sizeof(enc)) == enc &&
          strcmp(enc, "p%2Bss%25word") == 0, "credential encode plus/percent");
    CHECK(proxy_urlencode_creds("AZaz09-._~", enc, sizeof(enc)) == enc &&
          strcmp(enc, "AZaz09-._~") == 0, "credential encode keeps unreserved");
    CHECK(proxy_urlencode_creds(NULL, enc, sizeof(enc)) == enc &&
          enc[0] == '\0', "credential encode NULL gives empty");
    CHECK(proxy_urlencode_creds("us:er", enc, 5) == NULL,
          "credential encode rejects tiny buffer");
    CHECK(proxy_urlencode_creds("u", NULL, 10) == NULL,
          "credential encode rejects NULL output");
}

/* ===== Provider metadata must never reject candidates ===== */

static void test_provider_metadata_kept(void) {
    g_test_shutdown = 0;
    proxy_set_only_country(NULL);
    const char *doc =
        "["
        "{\"ip\":\"198.51.100.20\",\"port\":8080,\"protocols\":[\"http\"],"
        "\"is_datacenter\":true,\"tls_intercepted\":true,\"datacenter\":true,"
        "\"hosting\":true,\"proxy\":true,\"transparent\":true,"
        "\"anonymity\":\"transparent\",\"status\":\"dead\",\"country_code\":\"US\"},"
        "{\"ip\":\"198.51.100.21\",\"port\":1080,\"protocol\":\"socks5\","
        "\"https\":false,\"countryCode\":\"DE\"},"
        "{\"ip\":\"198.51.100.22\",\"port\":8443,\"protocols\":[\"https\"],"
        "\"country\":\"FR\"},"
        "{\"proxy\":\"socks4a://user:pass@198.51.100.23:1080\","
        "\"is_datacenter\":true,\"tls_intercepted\":true,\"country_code\":\"US\"},"
        "{\"ip\":\"198.51.100.24\",\"port\":3128,\"https\":true,"
        "\"geolocation\":{\"country\":\"US\"}},"
        "{\"ip\":\"198.51.100.25\",\"port\":99999,\"country_code\":\"US\"},"
        "{\"ip\":\"bad host\",\"port\":80,\"country_code\":\"US\"},"
        "{\"ip\":\"198.51.100.26\",\"port\":80,\"country_code\":\"ID\"}"
        "]";
    json_value_t *arr = json_parse(doc);
    CHECK(arr && arr->type == JSON_ARRAY, "provider metadata JSON parses");
    if (arr) {
        proxy_pool_t pool = {0};
        int added = proxy_pool_add_api_items(&pool, arr);
        CHECK(added == 5 && pool.count == 5,
              "provider metadata never rejects; only invalid/blocked skipped "
              "(added=%d count=%zu)", added, pool.count);
        if (pool.count == 5) {
            proxy_t *p = &pool.proxies[0];
            CHECK(strcmp(p->host, "198.51.100.20") == 0 && p->port == 8080 &&
                  p->type == PROXY_HTTP,
                  "is_datacenter/tls_intercepted/hosting/transparent entry kept");
            CHECK(p->alive == 1, "metadata entry starts alive for real probes");
            p = &pool.proxies[1];
            CHECK(strcmp(p->host, "198.51.100.21") == 0 &&
                  p->type == PROXY_SOCKS5,
                  "string protocol label mapped to socks5");
            p = &pool.proxies[2];
            CHECK(strcmp(p->host, "198.51.100.22") == 0 &&
                  p->type == PROXY_HTTPS,
                  "https protocol label mapped to https");
            p = &pool.proxies[3];
            CHECK(strcmp(p->host, "198.51.100.23") == 0 &&
                  p->port == 1080 && p->type == PROXY_SOCKS4A &&
                  strcmp(p->user, "user") == 0 && strcmp(p->pass, "pass") == 0,
                  "proxy URL field preserves dialect and credentials");
            p = &pool.proxies[4];
            CHECK(strcmp(p->host, "198.51.100.24") == 0 &&
                  p->type == PROXY_HTTPS,
                  "https boolean and nested geolocation country accepted");
            int saw_blocked = 0;
            for (size_t i = 0; i < pool.count; i++)
                if (strcmp(pool.proxies[i].host, "198.51.100.26") == 0)
                    saw_blocked = 1;
            CHECK(!saw_blocked, "country-blocked provider entry still skipped");
        }
        CHECK(proxy_pool_add_api_items(&pool, NULL) == 0,
              "provider item add rejects NULL array");
        proxy_pool_free(&pool);
    }
    json_free(arr);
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

    static const struct {
        const char *host;
        uint16_t port;
        proxy_type_t type;
        const char *user;
        const char *pass;
        int banned;
        int alive;
    } expect[7] = {
        { "1.2.3.4", 8080, PROXY_HTTP, "", "", 0, 1 },
        { "secure.example.com", 8443, PROXY_HTTPS, "", "", 0, 1 },
        { "5.6.7.8", 1080, PROXY_SOCKS4, "", "", 0, 1 },
        { "proxy4a.example.com", 1080, PROXY_SOCKS4A, "", "", 0, 1 },
        { "proxy.example.com", 1080, PROXY_SOCKS5, "", "", 0, 1 },
        { "proxy5h.example.com", 1080, PROXY_SOCKS5H, "us:er", "p+ss%word", 0, 1 },
        { "9.9.9.9", 3128, PROXY_HTTP, "user", "pass", 0, 1 },
    };

    CHECK(write_text_file("pool.txt",
        "# comment line\n"
        "\n"
        "http://1.2.3.4:8080\n"
        "https://secure.example.com:8443\n"
        "socks4://5.6.7.8:1080\n"
        "socks4a://proxy4a.example.com:1080\n"
        "socks5://proxy.example.com:1080\n"
        "socks5h://us%3Aer:p%2Bss%25word@proxy5h.example.com:1080\n"
        "http://user:pass@9.9.9.9:3128\n"
        "http://10.0.0.1:0\n"
        "http://10.0.0.2:99999\n"
        "http://bad host:80\n"
        "http://1.2.3.4:notaport\n"
        "198.51.100.7:8888\n") == 0, "write pool fixture");
    /* A comment longer than the old 512-byte line buffer used to be split,
     * turning the continuation (a URL text) into a phantom proxy entry. */
    {
        FILE *lf = fopen("pool.txt", "a");
        CHECK(lf != NULL, "open pool fixture for long-line append");
        if (lf) {
            fputc('#', lf);
            for (int li = 0; li < 510; li++) fputc('x', lf);
            fputs("http://6.6.6.6:8080\n", lf);
            for (int li = 0; li < 2200; li++) fputc('z', lf);
            fputc('\n', lf);
            fclose(lf);
        }
    }
    CHECK(write_text_file("proxies_banned.txt", "198.51.100.7:8888\n") == 0,
          "write ban fixture");

    proxy_pool_t pool = {0};
    int n = proxy_pool_load("pool.txt", &pool);
    CHECK(n == 8 && pool.count == 8,
          "pool load keeps all valid schemes plus banned entry (got %d/%zu)",
          n, pool.count);
    if (pool.count == 8) {
        for (size_t i = 0; i < 7; i++) {
            proxy_t *p = &pool.proxies[i];
            CHECK(strcmp(p->host, expect[i].host) == 0 &&
                  p->port == expect[i].port &&
                  p->type == expect[i].type &&
                  strcmp(p->user, expect[i].user) == 0 &&
                  strcmp(p->pass, expect[i].pass) == 0 &&
                  p->banned == expect[i].banned &&
                  p->alive == expect[i].alive,
                  "pool entry %zu (%s:%u %s) parsed",
                  i, expect[i].host, (unsigned)expect[i].port,
                  proxy_type_name(expect[i].type));
        }
        proxy_t *banp = &pool.proxies[7];
        CHECK(strcmp(banp->host, "198.51.100.7") == 0 && banp->port == 8888 &&
              banp->type == PROXY_HTTP && banp->banned == 1 && banp->alive == 0,
              "bare host:port parsed as http and banned from file");
    }
    CHECK(proxy_pool_is_banned("198.51.100.7", 8888) == 1, "ban file lookup true");
    CHECK(proxy_pool_is_banned("1.2.3.4", 8080) == 0, "ban file lookup false");

    size_t before = pool.count;
    CHECK(proxy_pool_add(&pool, PROXY_HTTP, "bad host", 80) == -1,
          "pool add rejects bad host");
    CHECK(proxy_pool_add(&pool, PROXY_HTTP, "1.2.3.4", 0) == -1,
          "pool add rejects port 0");
    CHECK(proxy_pool_add_ex(&pool, (proxy_type_t)99, "1.2.3.4", 80,
                            NULL, NULL) == -1,
          "pool add rejects out-of-range dialect");
    CHECK(proxy_pool_add_ex(&pool, PROXY_HTTP, "1.2.3.4", 80,
                            NULL, "secret") == -1,
          "pool add rejects password without user");
    CHECK(pool.count == before, "rejected adds leave pool count");

    int saved = proxy_pool_save("out.txt", &pool);
    CHECK(saved == 7, "pool save writes all alive non-banned entries (got %d)", saved);
    char *saved_data = NULL;
    size_t saved_len = 0;
    CHECK(file_read_all("out.txt", &saved_data, &saved_len) == 0 && saved_data,
          "read saved pool file");
    if (saved_data) {
        CHECK(strstr(saved_data, "https://secure.example.com:8443\n") != NULL,
              "saved pool keeps https scheme");
        CHECK(strstr(saved_data, "socks4a://proxy4a.example.com:1080\n") != NULL,
              "saved pool keeps socks4a scheme");
        CHECK(strstr(saved_data,
              "socks5h://us%3Aer:p%2Bss%25word@proxy5h.example.com:1080\n") != NULL,
              "saved socks5h entry percent-encodes credentials");
        CHECK(strstr(saved_data, "198.51.100.7") == NULL,
              "saved pool omits banned entry");
        free(saved_data);
    }

    proxy_pool_t reload = {0};
    int rn = proxy_pool_load("out.txt", &reload);
    CHECK(rn == 7 && reload.count == 7,
          "saved pool reloads 7 entries (got %d/%zu)", rn, reload.count);
    if (reload.count == 7) {
        for (size_t i = 0; i < 7; i++) {
            proxy_t *p = &reload.proxies[i];
            CHECK(strcmp(p->host, expect[i].host) == 0 &&
                  p->port == expect[i].port &&
                  p->type == expect[i].type &&
                  strcmp(p->user, expect[i].user) == 0 &&
                  strcmp(p->pass, expect[i].pass) == 0 &&
                  p->alive == 1,
                  "reloaded entry %zu (%s:%u %s) round-trips type/creds",
                  i, expect[i].host, (unsigned)expect[i].port,
                  proxy_type_name(expect[i].type));
        }
    }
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

static void test_proxy_pool_merge_alive(void) {
    char saved_cwd[512];
    if (!getcwd(saved_cwd, sizeof(saved_cwd))) { CHECK(0, "getcwd failed"); return; }
    char tmpl[] = "tests/tmp_merge_XXXXXX";
    char *dir = mkdtemp(tmpl);
    CHECK(dir != NULL, "mkdtemp for merge test");
    if (!dir) return;
    if (chdir(dir) != 0) { CHECK(0, "chdir temp merge dir"); return; }

    proxy_pool_t dest = {0};
    proxy_pool_t cand = {0};
    CHECK(proxy_pool_add_ex(&dest, PROXY_HTTP, "192.0.2.1", 8080,
                            NULL, NULL) == 0, "merge dest alive entry");
    CHECK(proxy_pool_add_ex(&dest, PROXY_HTTP, "192.0.2.2", 8080,
                            "olduser", "oldpass") == 0, "merge dest dead entry");
    CHECK(proxy_pool_add_ex(&dest, PROXY_SOCKS5, "192.0.2.3", 1080,
                            NULL, NULL) == 0, "merge dest banned entry");
    if (dest.count == 3) {
        dest.proxies[1].alive = 0;
        dest.proxies[2].banned = 1;
        dest.proxies[2].alive = 0;
    }

    CHECK(proxy_pool_add_ex(&cand, PROXY_SOCKS4, "192.0.2.1", 8080,
                            "dup", "dup") == 0, "merge cand alive duplicate");
    CHECK(proxy_pool_add_ex(&cand, PROXY_SOCKS5H, "192.0.2.2", 8080,
                            "us:er", "p+ss%word") == 0, "merge cand revive");
    CHECK(proxy_pool_add_ex(&cand, PROXY_HTTP, "192.0.2.3", 1080,
                            NULL, NULL) == 0, "merge cand banned duplicate");
    CHECK(proxy_pool_add_ex(&cand, PROXY_HTTPS, "192.0.2.4", 443,
                            "newuser", "newpass") == 0, "merge cand new");
    CHECK(proxy_pool_add_ex(&cand, PROXY_HTTP, "192.0.2.5", 80,
                            NULL, NULL) == 0, "merge cand dead");
    if (cand.count == 5) {
        cand.proxies[1].geo_ok = 1;
        cand.proxies[3].geo_ok = 1;
        cand.proxies[4].alive = 0;
    }

    int merged = proxy_pool_merge_alive(&dest, &cand, 0, "proxies.txt");
    CHECK(merged == 2 && dest.count == 4,
          "merge counts revived+new and keeps banned/dead out (merged=%d count=%zu)",
          merged, dest.count);
    if (dest.count == 4) {
        proxy_t *p = &dest.proxies[0];
        CHECK(p->alive == 1 && p->type == PROXY_HTTP &&
              p->user[0] == '\0' && p->pass[0] == '\0',
              "merge leaves alive duplicate untouched");
        p = &dest.proxies[1];
        CHECK(p->alive == 1 && p->type == PROXY_SOCKS5H &&
              strcmp(p->user, "us:er") == 0 &&
              strcmp(p->pass, "p+ss%word") == 0 && p->last_check > 0 &&
              p->geo_ok == 1,
              "merge revives dead duplicate with candidate dialect/creds");
        p = &dest.proxies[2];
        CHECK(p->banned == 1 && p->alive == 0,
              "merge never revives banned duplicate");
        p = &dest.proxies[3];
        CHECK(strcmp(p->host, "192.0.2.4") == 0 && p->port == 443 &&
              p->type == PROXY_HTTPS && p->alive == 1 &&
              strcmp(p->user, "newuser") == 0 &&
              strcmp(p->pass, "newpass") == 0 && p->geo_ok == 1,
              "merge appends new alive candidate with geo metadata flag");
        int saw_dead_cand = 0;
        for (size_t i = 0; i < dest.count; i++)
            if (strcmp(dest.proxies[i].host, "192.0.2.5") == 0)
                saw_dead_cand = 1;
        CHECK(!saw_dead_cand, "merge skips dead candidate");
    }

    char *saved_data = NULL;
    size_t saved_len = 0;
    CHECK(file_read_all("proxies.txt", &saved_data, &saved_len) == 0 &&
          saved_data != NULL, "merge saves proxies.txt on first fill");
    if (saved_data) {
        CHECK(strstr(saved_data, "http://192.0.2.1:8080\n") != NULL,
              "saved merge includes existing alive proxy");
        CHECK(strstr(saved_data,
              "socks5h://us%3Aer:p%2Bss%25word@192.0.2.2:8080\n") != NULL,
              "saved merge includes revived proxy with encoded creds");
        CHECK(strstr(saved_data,
              "https://newuser:newpass@192.0.2.4:443\n") != NULL,
              "saved merge includes appended proxy");
        CHECK(strstr(saved_data, "192.0.2.3") == NULL &&
              strstr(saved_data, "192.0.2.5") == NULL,
              "saved merge omits banned and dead entries");
        free(saved_data);
    }

    /* A later top-up with a cap persists only the entries it actually added. */
    proxy_pool_t top = {0};
    CHECK(proxy_pool_add_ex(&top, PROXY_HTTP, "192.0.2.6", 80,
                            NULL, NULL) == 0, "merge top-up one");
    CHECK(proxy_pool_add_ex(&top, PROXY_HTTP, "192.0.2.7", 80,
                            NULL, NULL) == 0, "merge top-up two");
    int m2 = proxy_pool_merge_alive(&dest, &top, 1, "proxies.txt");
    CHECK(m2 == 1 && dest.count == 5,
          "merge max_merge caps additions (m2=%d count=%zu)", m2, dest.count);
    int saw6 = 0, saw7 = 0;
    for (size_t i = 0; i < dest.count; i++) {
        if (strcmp(dest.proxies[i].host, "192.0.2.6") == 0) saw6 = 1;
        if (strcmp(dest.proxies[i].host, "192.0.2.7") == 0) saw7 = 1;
    }
    CHECK(saw6 && !saw7, "merge max_merge keeps first candidate only");
    proxy_pool_t reload = {0};
    CHECK(proxy_pool_load("proxies.txt", &reload) == 4 && reload.count == 4,
          "top-up merge rewrites proxies.txt with new entry (got %zu)", reload.count);
    int saved_saw6 = 0, saved_saw7 = 0;
    for (size_t i = 0; i < reload.count; i++) {
        if (strcmp(reload.proxies[i].host, "192.0.2.6") == 0) saved_saw6 = 1;
        if (strcmp(reload.proxies[i].host, "192.0.2.7") == 0) saved_saw7 = 1;
    }
    CHECK(saved_saw6 && !saved_saw7, "saved top-up contains added entry only");
    proxy_pool_free(&reload);
    proxy_pool_free(&top);

    /* NULL save path merges in memory without touching the file. */
    proxy_pool_t mem = {0};
    CHECK(proxy_pool_add_ex(&mem, PROXY_SOCKS4A, "192.0.2.8", 1080,
                            NULL, NULL) == 0, "merge memory entry");
    int m3 = proxy_pool_merge_alive(&dest, &mem, 0, NULL);
    CHECK(m3 == 1 && dest.count == 6,
          "merge NULL save path updates only memory (m3=%d count=%zu)",
          m3, dest.count);
    proxy_pool_t after_mem = {0};
    CHECK(proxy_pool_load("proxies.txt", &after_mem) == 4 && after_mem.count == 4,
          "NULL save path leaves saved file at 4 entries");
    proxy_pool_free(&after_mem);
    proxy_pool_free(&mem);

    CHECK(proxy_pool_merge_alive(NULL, &cand, 0, NULL) == 0,
          "merge rejects NULL destination");
    CHECK(proxy_pool_merge_alive(&dest, NULL, 0, NULL) == 0,
          "merge rejects NULL candidates");

    proxy_pool_free(&dest);
    proxy_pool_free(&cand);
    unlink("proxies.txt");
    if (chdir(saved_cwd) != 0) CHECK(0, "restore cwd after merge test");
    rmdir(tmpl);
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

static void test_proxy_geo_filter_deadline(void) {
    proxy_pool_t pool;
    memset(&pool, 0, sizeof(pool));
    g_test_shutdown = 0;
    CHECK(proxy_pool_add(&pool, PROXY_HTTP, "192.0.2.20", 8080) == 0,
          "geo deadline fixture add http");
    CHECK(proxy_pool_add(&pool, PROXY_SOCKS5, "192.0.2.21", 1080) == 0,
          "geo deadline fixture add socks5");

    /* A deadline already in the past must not call ip-api and must drop every
     * alive entry that was never positively verified. */
    uint64_t now = time_ms();
    uint64_t past = now > 2000 ? now - 2000 : 1;
    uint64_t t0 = time_ms();
    int removed = proxy_pool_filter_countries_deadline(&pool, past);
    uint64_t elapsed = time_ms() - t0;
    CHECK(elapsed < 500, "geo filter past deadline returns promptly (%llu ms)",
          (unsigned long long)elapsed);
    CHECK(removed == 2, "geo filter deadline drops unverified entries (removed=%d)", removed);
    CHECK(pool.proxies[0].alive == 0 && pool.proxies[1].alive == 0,
          "geo filter deadline leaves no unverified alive proxies");
    proxy_pool_free(&pool);

    /* Shutdown still short-circuits the deadline variant without touching flags. */
    memset(&pool, 0, sizeof(pool));
    CHECK(proxy_pool_add(&pool, PROXY_HTTP, "192.0.2.22", 8080) == 0,
          "geo deadline shutdown fixture add");
    g_test_shutdown = 1;
    CHECK(proxy_pool_filter_countries_deadline(&pool, 0) == 0,
          "geo filter deadline short-circuits on shutdown");
    CHECK(pool.proxies[0].alive == 1, "geo filter shutdown leaves pool untouched");
    g_test_shutdown = 0;
    proxy_pool_free(&pool);
}

static int geo_test_hook_region(const char *const *ips, size_t count,
                                char (*cc_out)[3], uint64_t deadline_ms) {
    (void)deadline_ms;
    int resolved = 0;
    for (size_t i = 0; i < count; i++) {
        cc_out[i][0] = '\0';
        const char *dot = strrchr(ips[i], '.');
        int octet = dot ? atoi(dot + 1) : -1;
        const char *cc = NULL;
        if (octet == 30) cc = "US";
        else if (octet == 31) cc = "ID";
        else if (octet == 32) cc = "DE";
        if (cc) {
            memcpy(cc_out[i], cc, 3);
            resolved++;
        }
    }
    return resolved;
}

static int geo_test_hook_outage(const char *const *ips, size_t count,
                                char (*cc_out)[3], uint64_t deadline_ms) {
    (void)ips;
    (void)deadline_ms;
    for (size_t i = 0; i < count; i++) cc_out[i][0] = '\0';
    return 0;
}

static void test_proxy_geo_filter_providers(void) {
    proxy_pool_t pool;
    g_test_shutdown = 0;
    proxy_set_only_country(NULL);
    proxy_set_geo_resolver_test_hook(geo_test_hook_region);

    /* No allow-list: allowed countries kept, hard-blocked ID dropped */
    memset(&pool, 0, sizeof(pool));
    CHECK(proxy_pool_add(&pool, PROXY_HTTP, "192.0.2.30", 8080) == 0, "geo provider fixture US");
    CHECK(proxy_pool_add(&pool, PROXY_HTTP, "192.0.2.31", 8080) == 0, "geo provider fixture ID");
    CHECK(proxy_pool_add(&pool, PROXY_HTTP, "192.0.2.32", 8080) == 0, "geo provider fixture DE");
    CHECK(proxy_pool_add(&pool, PROXY_HTTP, "192.0.2.33", 8080) == 0, "geo provider fixture unverified");
    int removed = proxy_pool_filter_countries_deadline(&pool, 0);
    CHECK(removed == 2, "blocked + unresolved dropped without allow-list (removed=%d)", removed);
    CHECK(pool.proxies[0].alive == 1 && pool.proxies[1].alive == 0 &&
          pool.proxies[2].alive == 1 && pool.proxies[3].alive == 0,
          "no-allow-list keeps US/DE, drops ID/unresolved");
    CHECK(pool.proxies[0].geo_ok == 1 && pool.proxies[1].geo_ok == 0 &&
          pool.proxies[2].geo_ok == 1,
          "resolved countries marked geo_ok on kept entries");
    proxy_pool_free(&pool);

    /* Allow-list US: only the US exit survives (ID/DE are blocked by the
     * allow-list itself, unresolved cannot be proven). */
    CHECK(proxy_set_only_country("US") == 0, "geo provider set allow-list US");
    memset(&pool, 0, sizeof(pool));
    CHECK(proxy_pool_add(&pool, PROXY_HTTP, "192.0.2.30", 8080) == 0, "allow US fixture");
    CHECK(proxy_pool_add(&pool, PROXY_HTTP, "192.0.2.31", 8080) == 0, "allow ID fixture");
    CHECK(proxy_pool_add(&pool, PROXY_HTTP, "192.0.2.32", 8080) == 0, "allow DE fixture");
    CHECK(proxy_pool_add(&pool, PROXY_HTTP, "192.0.2.33", 8080) == 0, "allow unresolved fixture");
    removed = proxy_pool_filter_countries_deadline(&pool, 0);
    CHECK(removed == 3, "allow-list keeps only allowed country (removed=%d)", removed);
    CHECK(pool.proxies[0].alive == 1 && pool.proxies[1].alive == 0 &&
          pool.proxies[2].alive == 0 && pool.proxies[3].alive == 0,
          "allow-list leaves only the US proxy alive");
    proxy_pool_free(&pool);

    /* Hostname exits cannot be proven in allow-list mode. */
    memset(&pool, 0, sizeof(pool));
    CHECK(proxy_pool_add(&pool, PROXY_HTTP, "192.0.2.30", 8080) == 0, "hostname fixture IPv4");
    CHECK(proxy_pool_add(&pool, PROXY_HTTP, "proxy.example.com", 8080) == 0,
          "hostname fixture domain");
    removed = proxy_pool_filter_countries_deadline(&pool, 0);
    CHECK(removed == 1 && pool.proxies[0].alive == 1 && pool.proxies[1].alive == 0,
          "allow-list drops hostname exit, keeps verified IPv4");
    proxy_pool_free(&pool);

    proxy_set_geo_resolver_test_hook(NULL);
    proxy_set_only_country(NULL);
}

static void test_proxy_geo_filter_outage(void) {
    proxy_pool_t pool;
    g_test_shutdown = 0;
    proxy_set_geo_resolver_test_hook(geo_test_hook_outage);

    /* Total lookup outage in allow-list mode with no metadata: the alive IPv4
     * pool is kept as a last resort instead of leaving every node offline. */
    CHECK(proxy_set_only_country("US") == 0, "outage set allow-list US");
    memset(&pool, 0, sizeof(pool));
    CHECK(proxy_pool_add(&pool, PROXY_HTTP, "192.0.2.40", 8080) == 0, "outage fixture 1");
    CHECK(proxy_pool_add(&pool, PROXY_HTTP, "192.0.2.41", 8080) == 0, "outage fixture 2");
    int removed = proxy_pool_filter_countries_deadline(&pool, 0);
    CHECK(removed == 0 && pool.proxies[0].alive == 1 && pool.proxies[1].alive == 1,
          "allow-list lookup outage keeps IPv4 pool as last resort");
    proxy_pool_free(&pool);

    /* Metadata geo_ok is a soft fallback when lookups fail: matching exits are
     * retained, unverified ones are still dropped. */
    memset(&pool, 0, sizeof(pool));
    CHECK(proxy_pool_add(&pool, PROXY_HTTP, "192.0.2.40", 8080) == 0, "metadata fixture 1");
    CHECK(proxy_pool_add(&pool, PROXY_HTTP, "192.0.2.41", 8080) == 0, "metadata fixture 2");
    pool.proxies[0].geo_ok = 1;
    removed = proxy_pool_filter_countries_deadline(&pool, 0);
    CHECK(removed == 1 && pool.proxies[0].alive == 1 && pool.proxies[1].alive == 0,
          "metadata geo_ok kept, unverified dropped during outage");
    proxy_pool_free(&pool);

    /* Last resort still never admits an unverifiable hostname exit. */
    memset(&pool, 0, sizeof(pool));
    CHECK(proxy_pool_add(&pool, PROXY_HTTP, "192.0.2.40", 8080) == 0, "outage IPv4 fixture");
    CHECK(proxy_pool_add(&pool, PROXY_HTTP, "proxy.example.com", 8080) == 0,
          "outage hostname fixture");
    removed = proxy_pool_filter_countries_deadline(&pool, 0);
    CHECK(removed == 1 && pool.proxies[0].alive == 1 && pool.proxies[1].alive == 0,
          "allow-list outage last resort keeps IPv4 only");
    proxy_pool_free(&pool);

    /* Without an allow-list a total lookup outage defers to EarnApp's gate. */
    proxy_set_only_country(NULL);
    memset(&pool, 0, sizeof(pool));
    CHECK(proxy_pool_add(&pool, PROXY_HTTP, "192.0.2.40", 8080) == 0, "defer fixture 1");
    CHECK(proxy_pool_add(&pool, PROXY_HTTP, "192.0.2.41", 8080) == 0, "defer fixture 2");
    removed = proxy_pool_filter_countries_deadline(&pool, 0);
    CHECK(removed == 0 && pool.proxies[0].alive == 1 && pool.proxies[1].alive == 1,
          "no-allow-list outage defers unverified exits");
    proxy_pool_free(&pool);

    proxy_set_geo_resolver_test_hook(NULL);
}

static void test_proxy_geo_metadata_capture(void) {
    g_test_shutdown = 0;
    CHECK(proxy_set_only_country("US") == 0, "metadata capture set allow-list US");
    const char *doc =
        "["
        "{\"ip\":\"198.51.100.60\",\"port\":8080,\"protocol\":\"http\","
        "\"country_code\":\"US\"},"
        "{\"ip\":\"198.51.100.61\",\"port\":8080,\"protocol\":\"http\"},"
        "{\"ip\":\"198.51.100.62\",\"port\":8080,\"protocol\":\"http\","
        "\"country_code\":\"DE\"}"
        "]";
    json_value_t *arr = json_parse(doc);
    CHECK(arr && arr->type == JSON_ARRAY, "geo metadata JSON parses");
    if (arr) {
        proxy_pool_t pool = {0};
        int added = proxy_pool_add_api_items(&pool, arr);
        CHECK(added == 2 && pool.count == 2,
              "allow-list keeps US/no-metadata, drops other-country (added=%d)", added);
        if (pool.count == 2) {
            CHECK(strcmp(pool.proxies[0].host, "198.51.100.60") == 0 &&
                  pool.proxies[0].geo_ok == 1,
                  "matching provider country recorded as geo_ok");
            CHECK(strcmp(pool.proxies[1].host, "198.51.100.61") == 0 &&
                  pool.proxies[1].geo_ok == 0,
                  "missing provider country leaves geo_ok unset");
        }
        proxy_pool_free(&pool);
    }
    json_free(arr);
    proxy_set_only_country(NULL);
}

static void test_https_get_deadline(void) {
    FILE *fp = fopen("tests/tmp_geo_ca.pem", "w");
    CHECK(fp != NULL, "write geo test CA file");
    if (!fp) return;
    fputs(TEST_CERT_PEM, fp);
    fclose(fp);
    setenv("SSL_CERT_FILE", "tests/tmp_geo_ca.pem", 1);

    const char *body_json = "{\"country\":\"US\"}";
    const char *resp = "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n"
                       "Content-Length: 16\r\n\r\n{\"country\":\"US\"}";
    tls_http_scenario_t sc = { resp, strlen(resp), 0 };
    uint16_t port = 0;
    mock_server_t *srv = mock_server_start(1, tls_http_handler, &sc, &port);
    CHECK(srv != NULL, "geo https mock server start");
    if (srv) {
        buf_t out;
        CHECK(buf_init(&out, 64) == 0, "geo https buf init");
        int rc = https_get_deadline("localhost", port,
                                    "/v1/ip/country/8.8.8.8.json", &out,
                                    time_ms() + 5000);
        CHECK(rc == 0 && out.len == strlen(body_json) &&
              strcmp(out.data, body_json) == 0,
              "https_get_deadline decodes Content-Length response (rc=%d body=%.40s)",
              rc, out.data ? out.data : "");
        buf_free(&out);
        mock_server_stop(srv);
    }

    const char *chunked = "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n"
                          "5\r\nhello\r\n0\r\n\r\n";
    sc.resp = chunked;
    sc.len = strlen(chunked);
    srv = mock_server_start(1, tls_http_handler, &sc, &port);
    if (srv) {
        buf_t out;
        buf_init(&out, 32);
        int rc = https_get_deadline("localhost", port, "/chunk", &out,
                                    time_ms() + 5000);
        CHECK(rc == 0 && out.len == 5 && memcmp(out.data, "hello", 5) == 0,
              "https_get_deadline decodes chunked response");
        buf_free(&out);
        mock_server_stop(srv);
    }

    const char *notfound = "HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\n\r\n";
    sc.resp = notfound;
    sc.len = strlen(notfound);
    srv = mock_server_start(1, tls_http_handler, &sc, &port);
    if (srv) {
        buf_t out;
        buf_init(&out, 32);
        int rc = https_get_deadline("localhost", port, "/missing", &out,
                                    time_ms() + 5000);
        CHECK(rc == 1 && out.len == 0,
              "https_get_deadline reports non-200 status distinctly (rc=%d)", rc);
        buf_free(&out);
        mock_server_stop(srv);
    }

    buf_t out;
    buf_init(&out, 32);
    uint64_t now = time_ms();
    uint64_t past = now > 100 ? now - 100 : 1;
    int rc = https_get_deadline("localhost", port, "/late", &out, past);
    CHECK(rc == -1 && out.len == 0, "https_get_deadline rejects past deadline");
    buf_free(&out);

    unsetenv("SSL_CERT_FILE");
    unlink("tests/tmp_geo_ca.pem");
}

static void test_proxy_fetch_deadlines(void) {
    proxy_pool_t pool;
    memset(&pool, 0, sizeof(pool));
    g_test_shutdown = 0;
    uint64_t now = time_ms();
    uint64_t past = now > 2000 ? now - 2000 : 1;

    /* A past deadline must stop before any source request is started. */
    CHECK(proxy_pool_fetch_api_sources_deadline(&pool, past) == 0,
          "API fetch past deadline returns 0");
    CHECK(proxy_pool_fetch_sources_deadline(&pool, past) == 0,
          "raw fetch past deadline returns 0");
    CHECK(pool.count == 0, "past-deadline fetches add no candidates");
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

/* ===== Event loop tests ===== */

typedef struct {
    eapp_loop_t *loop;
    int pfd[2];
    int pipe_reads;
    int pipe_bytes;
    uint64_t rep_id;
    int rep_count;
    int deferred_count;
    int timer_seq[4];
    int timer_seq_len;
    int write_timer_fired;
} loop_test_ctx_t;

static void lt_deferred_quit(void *arg) {
    loop_test_ctx_t *c = (loop_test_ctx_t *)arg;
    c->deferred_count++;
    loop_quit(c->loop);
}

static void lt_pipe_read_defer(int fd, int events, void *arg) {
    loop_test_ctx_t *c = (loop_test_ctx_t *)arg;
    (void)events;
    char buf[64];
    ssize_t n = read(fd, buf, sizeof(buf));
    if (n > 0) {
        c->pipe_reads++;
        c->pipe_bytes += (int)n;
        if (loop_defer(c->loop, lt_deferred_quit, c) != 0) loop_quit(c->loop);
    }
}

static void lt_rep_timer(void *arg) {
    loop_test_ctx_t *c = (loop_test_ctx_t *)arg;
    c->rep_count++;
    if (c->rep_count == 3) loop_timer_cancel(c->loop, c->rep_id);
}

typedef struct {
    loop_test_ctx_t *ctx;
    int which;
} lt_order_arg_t;

static void lt_order_timer(void *arg) {
    lt_order_arg_t *o = (lt_order_arg_t *)arg;
    loop_test_ctx_t *c = o->ctx;
    if (c->timer_seq_len < 4) c->timer_seq[c->timer_seq_len++] = o->which;
}

static void lt_write_timer(void *arg) {
    loop_test_ctx_t *c = (loop_test_ctx_t *)arg;
    c->write_timer_fired = 1;
    char b = 'z';
    ssize_t r = write(c->pfd[1], &b, 1);
    (void)r;
}

static void lt_watchdog(void *arg) {
    loop_test_ctx_t *c = (loop_test_ctx_t *)arg;
    loop_quit(c->loop);
}

typedef struct {
    eapp_loop_t *loop;
    int deferred_count;
    int quit;
    int do_quit;
} lt_thread_ctx_t;

static void lt_destroy_work(void *arg) { *(int *)arg = 42; }

static void lt_destroy_done(void *arg) { *(int *)arg += 1; }

static void lt_thread_defer_cb(void *arg) {
    lt_thread_ctx_t *c = (lt_thread_ctx_t *)arg;
    c->deferred_count++;
    loop_quit(c->loop);
}

static void *lt_defer_thread(void *arg) {
    lt_thread_ctx_t *c = (lt_thread_ctx_t *)arg;
    usleep(30000);
    if (loop_defer(c->loop, lt_thread_defer_cb, c) != 0) loop_quit(c->loop);
    return NULL;
}

static void *lt_quit_thread(void *arg) {
    lt_thread_ctx_t *c = (lt_thread_ctx_t *)arg;
    usleep(30000);
    loop_quit(c->loop);
    return NULL;
}

static void test_event_loop(void) {
    /* Timer ordering, repeating timer cancel, fd readiness + deferred work. */
    {
        eapp_loop_t *loop = loop_create();
        CHECK(loop != NULL, "loop_create");
        loop_test_ctx_t c;
        memset(&c, 0, sizeof(c));
        c.loop = loop;
        if (pipe(c.pfd) != 0) {
            CHECK(0, "loop test pipe");
            loop_destroy(loop);
            return;
        }
        CHECK(loop_add_fd(loop, c.pfd[0], LOOP_READ, lt_pipe_read_defer, &c) == 0,
              "loop_add_fd read end");
        CHECK(loop_add_fd(loop, c.pfd[0], LOOP_READ, lt_pipe_read_defer, &c) != 0,
              "loop_add_fd rejects duplicate fd");

        c.rep_id = loop_timer_every(loop, 10, lt_rep_timer, &c);
        CHECK(c.rep_id != 0, "loop_timer_every id");
        CHECK(loop_timer_every(loop, 0, lt_rep_timer, &c) == 0,
              "loop_timer_every rejects zero period");
        lt_order_arg_t oarg2 = { &c, 2 }, oarg1 = { &c, 1 }, oarg3 = { &c, 3 },
                        oarg9 = { &c, 9 };
        uint64_t order_b = loop_timer_once(loop, 40, lt_order_timer, &oarg2);
        uint64_t order_a = loop_timer_once(loop, 20, lt_order_timer, &oarg1);
        uint64_t order_c = loop_timer_once(loop, 60, lt_order_timer, &oarg3);
        CHECK(order_a && order_b && order_c, "loop_timer_once ids");
        uint64_t cancel_id = loop_timer_once(loop, 15, lt_order_timer, &oarg9);
        CHECK(cancel_id != 0, "timer to cancel id");
        loop_timer_cancel(loop, cancel_id);
        loop_timer_cancel(loop, cancel_id); /* double cancel is a no-op */
        uint64_t write_id = loop_timer_once(loop, 120, lt_write_timer, &c);
        CHECK(write_id != 0, "write timer id");
        uint64_t wd = loop_timer_once(loop, 3000, lt_watchdog, &c);
        (void)wd;

        uint64_t t0 = time_ms();
        int rc = loop_run(loop);
        uint64_t elapsed = time_ms() - t0;
        CHECK(rc == 0, "loop_run returns 0 on quit (rc=%d)", rc);
        CHECK(loop_quitting(loop) == 1, "loop reports quitting");
        CHECK(elapsed >= 100 && elapsed < 1500,
              "loop ran until write timer (~120ms), elapsed=%llu", (unsigned long long)elapsed);
        CHECK(c.write_timer_fired == 1, "write timer fired");
        CHECK(c.pipe_reads == 1 && c.pipe_bytes == 1, "pipe read callback fired once");
        CHECK(c.deferred_count == 1, "deferred callback ran after fd event");
        CHECK(c.rep_count == 3, "repeating timer fired 3 times then cancelled (got %d)",
              c.rep_count);
        CHECK(c.timer_seq_len == 3 && c.timer_seq[0] == 1 && c.timer_seq[1] == 2 &&
              c.timer_seq[2] == 3,
              "timers fired in deadline order (len=%d %d,%d,%d)", c.timer_seq_len,
              c.timer_seq[0], c.timer_seq[1], c.timer_seq[2]);

        /* fd removal stops callbacks; a second loop_run quit flag is sticky. */
        CHECK(loop_del_fd(loop, c.pfd[0]) == 0, "loop_del_fd");
        CHECK(loop_del_fd(loop, c.pfd[0]) != 0, "loop_del_fd second fails");
        CHECK(loop_mod_fd(loop, c.pfd[0], LOOP_READ) != 0,
              "loop_mod_fd on removed fd fails");
        close(c.pfd[0]);
        close(c.pfd[1]);
        loop_destroy(loop);
    }

    /* Cross-thread loop_defer wakes epoll_wait and runs on loop thread. */
    {
        eapp_loop_t *loop = loop_create();
        CHECK(loop != NULL, "loop_create for defer");
        lt_thread_ctx_t c = { .loop = loop };
        pthread_t th;
        CHECK(pthread_create(&th, NULL, lt_defer_thread, &c) == 0, "defer thread");
        uint64_t t0 = time_ms();
        int rc = loop_run(loop);
        uint64_t elapsed = time_ms() - t0;
        pthread_join(th, NULL);
        CHECK(rc == 0 && c.deferred_count == 1, "cross-thread defer ran");
        CHECK(elapsed >= 20 && elapsed < 1000,
              "cross-thread defer woke loop promptly (elapsed=%llu)",
              (unsigned long long)elapsed);
        loop_destroy(loop);
    }

    /* Cross-thread loop_quit wakes a long epoll_wait immediately. */
    {
        eapp_loop_t *loop = loop_create();
        CHECK(loop != NULL, "loop_create for quit");
        lt_thread_ctx_t c = { .loop = loop, .quit = 1 };
        loop_timer_once(loop, 5000, lt_watchdog, &(loop_test_ctx_t){ .loop = loop });
        pthread_t th;
        CHECK(pthread_create(&th, NULL, lt_quit_thread, &c) == 0, "quit thread");
        uint64_t t0 = time_ms();
        int rc = loop_run(loop);
        uint64_t elapsed = time_ms() - t0;
        pthread_join(th, NULL);
        CHECK(rc == 0, "loop_run exited via cross-thread quit");
        CHECK(elapsed >= 20 && elapsed < 500,
              "cross-thread loop_quit woke promptly (elapsed=%llu)",
              (unsigned long long)elapsed);
        loop_destroy(loop);
    }

    /* loop_destroy joins work threads and drains deferred completions queued
     * by background jobs even when loop_run never ran. */
    {
        eapp_loop_t *loop = loop_create();
        CHECK(loop != NULL, "loop_create for deferred drain");
        int v = 0;
        CHECK(loop_submit(loop, lt_destroy_work, lt_destroy_done, &v) == 0,
              "loop_submit for deferred drain");
        loop_destroy(loop);
        CHECK(v == 43, "loop_destroy drained deferred work completion (v=%d)", v);
        /* Multiple queued jobs all complete and release state on destroy. */
        loop = loop_create();
        int vals[4] = { 0, 0, 0, 0 };
        int submitted = 0;
        for (int i = 0; i < 4; i++)
            if (loop_submit(loop, lt_destroy_work, lt_destroy_done, &vals[i]) == 0)
                submitted++;
        CHECK(submitted == 4, "loop_submit multiple jobs (%d)", submitted);
        loop_destroy(loop);
        int all_done = 1;
        for (int i = 0; i < 4; i++)
            if (vals[i] != 43) all_done = 0;
        CHECK(all_done, "loop_destroy drained all deferred completions");
    }
}

static void test_proxy_proven_scores(void) {
    const char *path = "tests/tmp_proven_scores.txt";
    remove(path);

    proxy_pool_t pool;
    memset(&pool, 0, sizeof(pool));
    CHECK(proxy_pool_add_ex(&pool, PROXY_HTTP, "198.51.100.10", 8080,
                            NULL, NULL) == 0, "add pool exit a");
    CHECK(proxy_pool_add_ex(&pool, PROXY_SOCKS5, "198.51.100.11", 1080,
                            NULL, NULL) == 0, "add pool exit b");
    pool.proxies[0].success = 3;
    CHECK(proxy_proven_save(path, &pool) == 0, "proven save");

    /* A fresh pool (like a new bootstrap) attaches the saved scores. */
    proxy_pool_t fresh;
    memset(&fresh, 0, sizeof(fresh));
    CHECK(proxy_pool_add_ex(&fresh, PROXY_HTTP, "198.51.100.10", 8080,
                            NULL, NULL) == 0, "add fresh a");
    CHECK(proxy_pool_add_ex(&fresh, PROXY_SOCKS5, "198.51.100.11", 1080,
                            NULL, NULL) == 0, "add fresh b");
    CHECK(proxy_pool_add_ex(&fresh, PROXY_HTTP, "203.0.113.7", 3128,
                            NULL, NULL) == 0, "add fresh c");
    CHECK(proxy_proven_load(path, &fresh) == 1, "proven load attaches one");
    CHECK(fresh.proxies[0].success == 3, "score attached");
    CHECK(fresh.proxies[1].success == 0, "unproven stays zero");
    CHECK(fresh.proxies[2].success == 0, "unmatched stays zero");

    /* Malformed lines are skipped; missing file is not an error. */
    FILE *f = fopen(path, "w");
    CHECK(f != NULL, "reopen proven file");
    if (f) {
        fputs("garbage\n", f);
        fputs("198.51.100.10 8080 5\n", f);
        fputs("198.51.100.10 8080\n", f);
        fputs("198.51.100.11 abc 2\n", f);
        fputs("198.51.100.11 99999999 2\n", f);
        fclose(f);
    }
    proxy_pool_t p2;
    memset(&p2, 0, sizeof(p2));
    CHECK(proxy_pool_add_ex(&p2, PROXY_HTTP, "198.51.100.10", 8080,
                            NULL, NULL) == 0, "add p2 a");
    CHECK(proxy_pool_add_ex(&p2, PROXY_SOCKS5, "198.51.100.11", 1080,
                            NULL, NULL) == 0, "add p2 b");
    CHECK(proxy_proven_load(path, &p2) == 1, "malformed skipped");
    CHECK(p2.proxies[0].success == 5, "valid score attached");
    CHECK(p2.proxies[1].success == 0, "bad port line skipped");
    remove(path);
    CHECK(proxy_proven_load(path, &p2) == 0, "missing file loads zero");

    remove(path);
    proxy_pool_free(&pool);
    proxy_pool_free(&fresh);
    proxy_pool_free(&p2);
}

int main(void) {
    signal(SIGPIPE, SIG_IGN);
    unsetenv("EAPP_TLS_SPKI_PINS");
    test_buffers();
    test_json();
    test_dns_parser();
    test_dns_async_resolver();
    test_net_handshakes();
    test_proxy_handshakes_more();
    test_https_proxy_nested_tls();
    test_http_client();
    test_https_get_deadline();
    test_http_keepalive();
    test_tls_read_until_boundary();
    test_tls_verify();
    test_tls_spki_pins();
    test_websocket();
    test_ws_async_helpers();
    test_async_dialer();
    test_status_module();
    test_proxy_validation();
    test_exit_geo_verification();
    test_proxy_url_parse();
    test_provider_metadata_kept();
    test_proxy_pool_ops();
    test_proxy_pool_merge_alive();
    test_proxy_proven_scores();
    test_proxy_country_url();
    test_proxy_test_deadline_sweep();
    test_proxy_geo_filter_deadline();
    test_proxy_geo_filter_providers();
    test_proxy_geo_filter_outage();
    test_proxy_geo_metadata_capture();
    test_proxy_fetch_deadlines();
    test_proxy_bootstrap_shutdown();
    test_shutdown_predicates();
    test_files_registry_config();
    test_registration_wait_linked_pool();
    test_event_loop();
    test_eapp_state_paths();   /* last: flips the global state-path switch */

    printf("tests: %d passed, %d failed\n", g_pass, g_fail);
    return g_fail == 0 ? 0 : 1;
}
