/* dial.c — event-loop-driven control-plane dialer.
 *
 * Performs the complete asynchronous connect sequence without blocking the
 * loop: DNS resolution on the bounded work pool, nonblocking multi-address
 * TCP connect, proxy protocol handshakes for all six dialects, verified TLS
 * (including nested TLS for https:// proxies), and the WebSocket upgrade.
 * Every check from the synchronous path (proxy credentials, CA/hostname/SPKI
 * verification, WS accept key) is enforced identically. Completion runs on the
 * loop thread; on DIAL_OK the callback owns the connected tls_conn_t. */

#define _GNU_SOURCE
#include "eapp.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <ctype.h>
#include <errno.h>
#include <unistd.h>
#include <fcntl.h>
#include <sys/socket.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <arpa/inet.h>
#include <openssl/evp.h>

#define DIAL_DEFAULT_TIMEOUT_S 10
#define DIAL_MAX_TIMEOUT_S     300
#define DIAL_HTTP_CAP          4096u
#define DIAL_WS_HANDSHAKE_CAP  16384u

typedef enum {
    DPH_START = 0,
    DPH_DNS_JOB,
    DPH_CONNECT,
    DPH_RAW_HS,
    DPH_PROXY_TLS_HS,
    DPH_HTTPS_SEND,
    DPH_HTTPS_RECV,
    DPH_TARGET_TLS_HS,
    DPH_WS_SEND,
    DPH_WS_RECV,
    DPH_DONE
} dial_phase_t;

typedef enum {
    DNS_NONE = 0,
    DNS_CONNECT,
    DNS_TARGET_LOCAL
} dial_dns_kind_t;

typedef enum {
    HS_NONE = 0,
    HS_HTTP_SEND, HS_HTTP_RECV,
    HS_S4_SEND, HS_S4_RECV,
    HS_S5_METHOD_SEND, HS_S5_METHOD_RECV,
    HS_S5_AUTH_SEND, HS_S5_AUTH_RECV,
    HS_S5_CONNECT_SEND, HS_S5_CONNECT_HEAD,
    HS_S5_CONNECT_DLEN, HS_S5_CONNECT_BODY
} dial_hs_stage_t;

typedef struct dial_dns_job dial_dns_job_t;

struct eapp_dial {
    eapp_loop_t *loop;
    tls_ctx_t *ctx;
    dial_done_cb cb;
    void *arg;

    char host[EAPP_MAX_HOSTNAME];
    uint16_t port;
    char origin[2048];
    char subprotocol[512];
    char *proxy_ip_out;
    size_t proxy_ip_sz;

    int have_proxy;
    proxy_type_t proxy_type;
    char proxy_host[EAPP_MAX_HOSTNAME];
    uint16_t proxy_port;
    char proxy_user[512];
    char proxy_pass[512];

    char target_literal[EAPP_MAX_HOSTNAME];
    char expected_accept[32];

    dial_phase_t phase;
    dial_dns_kind_t dns_kind;
    dial_dns_job_t *dns_job;

    dns_addr_t addrs[DNS_MAX_ADDRS];
    int naddrs;
    int addr_next;
    int connecting;
    dns_addr_t attempt_addr;

    int sock;                /* raw TCP socket while handshaking */
    tls_conn_t *tls;         /* live TLS session (proxy outer or target) */
    tls_ctx_t *proxy_tls_ctx;/* owned outer https:// proxy context */

    dial_hs_stage_t hs_stage;
    int hs_need;
    int hs_have_auth;

    buf_t tx;
    size_t tx_off;
    buf_t rx;

    int reg_fd;
    int reg_events;
    int reg_valid;

    uint64_t timer_id;
    uint64_t deadline_ms;
    int done;
    int cancelled;
};

struct dial_dns_job {
    eapp_dial_t *d;          /* loop-thread only; NULL when detached */
    dial_dns_kind_t kind;
    char host[EAPP_MAX_HOSTNAME];
    char port_str[16];
    int family;
    int timeout_ms;
    dns_addr_t addrs[DNS_MAX_ADDRS];
    int naddrs;
    int err;
};

static void dial_dispatch(eapp_dial_t *d);

/* ===== Small helpers ===== */

static int dial_any_literal(const char *host) {
    struct in_addr a4;
    struct in6_addr a6;
    return inet_pton(AF_INET, host, &a4) == 1 ||
           inet_pton(AF_INET6, host, &a6) == 1;
}

static int dial_copy_str(char *dst, size_t cap, const char *src) {
    if (!dst || cap == 0) return -1;
    if (!src) { dst[0] = '\0'; return 0; }
    size_t n = strlen(src);
    if (n >= cap) return -1;
    memcpy(dst, src, n + 1);
    return 0;
}

static void dial_clear_timer(eapp_dial_t *d) {
    if (d->timer_id) {
        loop_timer_cancel(d->loop, d->timer_id);
        d->timer_id = 0;
    }
}

static void dial_unregister_fd(eapp_dial_t *d) {
    if (d->reg_valid && d->reg_fd >= 0)
        loop_del_fd(d->loop, d->reg_fd);
    d->reg_valid = 0;
    d->reg_fd = -1;
    d->reg_events = 0;
}

/* Forward declaration for the fd callback. */
static void dial_on_fd(int fd, int events, void *arg);

static int dial_arm_fd(eapp_dial_t *d, int fd, int events) {
    if (fd < 0) return -1;
    events &= (LOOP_READ | LOOP_WRITE);
    if (events == 0) events = LOOP_READ;
    if (d->reg_valid && d->reg_fd == fd) {
        if (d->reg_events != events) {
            if (loop_mod_fd(d->loop, fd, events) != 0) return -1;
            d->reg_events = events;
        }
        return 0;
    }
    if (d->reg_valid) dial_unregister_fd(d);
    if (loop_add_fd(d->loop, fd, events, dial_on_fd, d) != 0) return -1;
    d->reg_fd = fd;
    d->reg_events = events;
    d->reg_valid = 1;
    return 0;
}

static int dial_shutdown_requested(eapp_dial_t *d) {
    return daemon_shutting_down() || loop_quitting(d->loop);
}

static int dial_http_status_is_200(const char *buf, size_t got) {
    if (!buf || got < 12 || strncmp(buf, "HTTP/", 5) != 0) return 0;
    const char *sp = memchr(buf, ' ', got);
    if (!sp) return 0;
    const char *code = sp + 1;
    if ((size_t)(code - buf) + 3 > got) return 0;
    if (code[0] != '2' || code[1] != '0' || code[2] != '0') return 0;
    return code + 3 < buf + got &&
           (code[3] == ' ' || code[3] == '\r' || code[3] == '\n');
}

/* ===== Target authority / credentials / handshake request builders ===== */

static void dial_target_authority(const char *host, uint16_t port, char *out,
                                  size_t outsz) {
    int is_v6 = strchr(host, ':') != NULL;
    if (is_v6) {
        if (port != 443) snprintf(out, outsz, "[%s]:%u", host, (unsigned)port);
        else snprintf(out, outsz, "[%s]", host);
    } else {
        if (port != 443) snprintf(out, outsz, "%s:%u", host, (unsigned)port);
        else snprintf(out, outsz, "%s", host);
    }
}

static int dial_cred_ok(const char *s, size_t maxlen) {
    if (!s) return 1;
    size_t n = strlen(s);
    if (n == 0) return 1;
    if (n > maxlen) return 0;
    for (size_t i = 0; i < n; i++) {
        unsigned char c = (unsigned char)s[i];
        if (c < 0x20 || c == 0x7f) return 0;
        if (c == '@' || c == '/' || c == '?' || c == '#' ||
            c == '[' || c == ']' || c == ' ')
            return 0;
    }
    return 1;
}

static int dial_build_http_connect(eapp_dial_t *d, const char *target_host,
                                   uint16_t target_port) {
    const char *user = d->proxy_user;
    const char *pass = d->proxy_pass;
    if (!dial_cred_ok(user, 127) || !dial_cred_ok(pass, 127)) return -1;

    char auth[640] = {0};
    if (user && user[0]) {
        char up[256];
        size_t ul = strlen(user);
        size_t pl = pass ? strlen(pass) : 0;
        if (ul > 127 || pl > 127) return -1;
        /* Explicit copy instead of snprintf("%s%s%s"): the length checks
         * above bound the result to 255+NUL, and GCC's format-truncation
         * analysis cannot infer that through %s arguments. */
        memcpy(up, user, ul);
        up[ul] = '\0';
        if (pl) {
            up[ul] = ':';
            memcpy(up + ul + 1, pass, pl);
            up[ul + 1 + pl] = '\0';
        }
        char b64[512];
        int n = EVP_EncodeBlock((unsigned char *)b64,
                                (const unsigned char *)up, (int)strlen(up));
        if (n <= 0 || n >= (int)sizeof(b64)) return -1;
        b64[n] = '\0';
        int an = snprintf(auth, sizeof(auth),
                          "Proxy-Authorization: Basic %s\r\n", b64);
        if (an <= 0 || an >= (int)sizeof(auth)) return -1;
    }

    char authority[EAPP_MAX_HOSTNAME + 16];
    int is_v6 = strchr(target_host, ':') != NULL;
    int al = is_v6
        ? snprintf(authority, sizeof(authority), "[%s]:%u", target_host,
                   (unsigned)target_port)
        : snprintf(authority, sizeof(authority), "%s:%u", target_host,
                   (unsigned)target_port);
    if (al <= 0 || al >= (int)sizeof(authority)) return -1;

    char req[2048];
    int len;
    if (auth[0]) {
        len = snprintf(req, sizeof(req),
            "CONNECT %s HTTP/1.1\r\n"
            "Host: %s\r\n"
            "%s"
            "Proxy-Connection: keep-alive\r\n"
            "\r\n",
            authority, authority, auth);
    } else {
        len = snprintf(req, sizeof(req),
            "CONNECT %s HTTP/1.1\r\n"
            "Host: %s\r\n"
            "Proxy-Connection: keep-alive\r\n"
            "\r\n",
            authority, authority);
    }
    if (len <= 0 || len >= (int)sizeof(req)) return -1;

    buf_clear_drop(&d->tx);
    d->tx.len = 0;
    d->tx_off = 0;
    return buf_append(&d->tx, req, (size_t)len);
}

static int dial_build_socks4(eapp_dial_t *d, const char *target_host,
                             uint16_t target_port, int remote_dns) {
    const char *user = d->proxy_user;
    if (!dial_cred_ok(user, 127)) return -1;
    if (!user) user = "";
    size_t uid_len = strlen(user);
    size_t host_len = strlen(target_host);

    unsigned char addr4[4];
    int have_ip = inet_pton(AF_INET, target_host, addr4) == 1;
    if (!have_ip && remote_dns) {
        if (host_len == 0 || host_len > 255) return -1;
    } else if (!have_ip) {
        return -1;
    }

    unsigned char req[8 + 128 + 256 + 2];
    size_t pos = 0;
    req[pos++] = 0x04;
    req[pos++] = 0x01;
    req[pos++] = (unsigned char)((target_port >> 8) & 0xFF);
    req[pos++] = (unsigned char)(target_port & 0xFF);
    if (have_ip) {
        memcpy(req + pos, addr4, 4);
        pos += 4;
    } else {
        req[pos++] = 0x00;
        req[pos++] = 0x00;
        req[pos++] = 0x00;
        req[pos++] = 0x01;
    }
    memcpy(req + pos, user, uid_len);
    pos += uid_len;
    req[pos++] = 0x00;
    if (!have_ip) {
        memcpy(req + pos, target_host, host_len);
        pos += host_len;
        req[pos++] = 0x00;
    }
    buf_clear_drop(&d->tx);
    d->tx.len = 0;
    d->tx_off = 0;
    return buf_append(&d->tx, req, pos);
}

static int dial_build_socks5_connect(eapp_dial_t *d, const char *target_host,
                                     uint16_t target_port) {
    size_t host_len = strlen(target_host);
    unsigned char req[4 + 1 + 255 + 2];
    size_t pos = 0;
    req[pos++] = 0x05;
    req[pos++] = 0x01;
    req[pos++] = 0x00;
    unsigned char addr4[4], addr6[16];
    if (inet_pton(AF_INET, target_host, addr4) == 1) {
        req[pos++] = 0x01;
        memcpy(req + pos, addr4, 4);
        pos += 4;
    } else if (inet_pton(AF_INET6, target_host, addr6) == 1) {
        req[pos++] = 0x04;
        memcpy(req + pos, addr6, 16);
        pos += 16;
    } else {
        if (host_len == 0 || host_len > 255) return -1;
        req[pos++] = 0x03;
        req[pos++] = (unsigned char)host_len;
        memcpy(req + pos, target_host, host_len);
        pos += host_len;
    }
    req[pos++] = (unsigned char)((target_port >> 8) & 0xFF);
    req[pos++] = (unsigned char)(target_port & 0xFF);
    buf_clear_drop(&d->tx);
    d->tx.len = 0;
    d->tx_off = 0;
    return buf_append(&d->tx, req, pos);
}

static int dial_build_socks5_auth(eapp_dial_t *d) {
    const char *user = d->proxy_user;
    const char *pass = d->proxy_pass;
    size_t ulen = user ? strlen(user) : 0;
    size_t plen = pass ? strlen(pass) : 0;
    if (ulen > 255 || plen > 255) return -1;
    unsigned char sub[2 + 255 + 2 + 255];
    size_t p = 0;
    sub[p++] = 0x01;
    sub[p++] = (unsigned char)ulen;
    if (ulen) { memcpy(sub + p, user, ulen); p += ulen; }
    sub[p++] = (unsigned char)plen;
    if (plen) { memcpy(sub + p, pass, plen); p += plen; }
    buf_clear_drop(&d->tx);
    d->tx.len = 0;
    d->tx_off = 0;
    return buf_append(&d->tx, sub, p);
}

/* ===== Completion / failure ===== */

static void dial_finish(eapp_dial_t *d, dial_result_t result) {
    if (!d || d->done || d->cancelled) return;
    d->done = 1;
    d->phase = DPH_DONE;
    dial_clear_timer(d);
    dial_unregister_fd(d);
    if (d->dns_job) {
        d->dns_job->d = NULL;
        d->dns_job = NULL;
    }

    tls_conn_t *conn = NULL;
    if (result == DIAL_OK && d->tls) {
        conn = d->tls;
        d->tls = NULL;
    }
    if (d->tls) { tls_close(d->tls); d->tls = NULL; }
    if (d->proxy_tls_ctx) {
        tls_ctx_free(d->proxy_tls_ctx);
        d->proxy_tls_ctx = NULL;
    }
    if (d->sock >= 0) { close(d->sock); d->sock = -1; }

    dial_done_cb cb = d->cb;
    void *arg = d->arg;
    buf_free(&d->tx);
    buf_free(&d->rx);
    free(d);
    if (cb) cb(arg, conn, result);
}

static void dial_fail(eapp_dial_t *d, dial_result_t result) {
    dial_finish(d, result);
}

static void dial_succeed(eapp_dial_t *d) {
    dial_finish(d, DIAL_OK);
}

/* ===== DNS work-pool jobs ===== */

static void dial_dns_work(void *arg) {
    dial_dns_job_t *job = (dial_dns_job_t *)arg;
    int n = dns_resolve_addrs(job->host, job->port_str, job->family,
                              SOCK_STREAM, job->addrs, DNS_MAX_ADDRS,
                              job->timeout_ms, 0);
    job->naddrs = n > 0 ? n : 0;
    job->err = n > 0 ? 0 : errno;
}

static void dial_format_sockaddr(const struct sockaddr *sa, char *out,
                                 size_t outsz) {
    if (!sa || !out || outsz == 0) return;
    out[0] = '\0';
    if (sa->sa_family == AF_INET) {
        const struct sockaddr_in *sin = (const struct sockaddr_in *)sa;
        if (!inet_ntop(AF_INET, &sin->sin_addr, out, (socklen_t)outsz))
            out[0] = '\0';
    } else if (sa->sa_family == AF_INET6) {
        const struct sockaddr_in6 *sin6 = (const struct sockaddr_in6 *)sa;
        if (!inet_ntop(AF_INET6, &sin6->sin6_addr, out, (socklen_t)outsz))
            out[0] = '\0';
    }
}

static void dial_set_proxy_ip_buf(eapp_dial_t *d, const char *ip) {
    if (!d->proxy_ip_out || d->proxy_ip_sz == 0 || !ip || !ip[0]) return;
    snprintf(d->proxy_ip_out, d->proxy_ip_sz, "%s", ip);
}

static void dial_set_proxy_ip_hint(eapp_dial_t *d) {
    if (!d->proxy_ip_out || d->proxy_ip_sz == 0) return;
    char ip[64] = {0};
    /* Prefer IPv4 so the recorded value matches the synchronous dns_resolve_a
     * behavior and common proxy telemetry expectations. */
    for (int i = 0; i < d->naddrs; i++) {
        if (d->addrs[i].family == AF_INET) {
            dial_format_sockaddr((struct sockaddr *)&d->addrs[i].addr, ip,
                                 sizeof(ip));
            if (ip[0]) { dial_set_proxy_ip_buf(d, ip); return; }
        }
    }
    for (int i = 0; i < d->naddrs; i++) {
        if (d->addrs[i].family == AF_INET6) {
            dial_format_sockaddr((struct sockaddr *)&d->addrs[i].addr, ip,
                                 sizeof(ip));
            if (ip[0]) { dial_set_proxy_ip_buf(d, ip); return; }
        }
    }
}

static void dial_record_connected_proxy_ip(eapp_dial_t *d, int fd) {
    if (!d->have_proxy || !d->proxy_ip_out || d->proxy_ip_sz == 0) return;
    struct sockaddr_storage ss;
    socklen_t slen = sizeof(ss);
    if (getpeername(fd, (struct sockaddr *)&ss, &slen) == 0) {
        char ip[64] = {0};
        dial_format_sockaddr((struct sockaddr *)&ss, ip, sizeof(ip));
        if (ip[0]) { dial_set_proxy_ip_buf(d, ip); return; }
    }
    char ip[64] = {0};
    dial_format_sockaddr((struct sockaddr *)&d->attempt_addr.addr, ip,
                         sizeof(ip));
    if (ip[0]) dial_set_proxy_ip_buf(d, ip);
}

static void dial_connect_begin(eapp_dial_t *d);
static void dial_on_tcp_connected(eapp_dial_t *d, int fd);

static void dial_dns_done(void *arg) {
    dial_dns_job_t *job = (dial_dns_job_t *)arg;
    if (!job) return;
    eapp_dial_t *d = job->d;
    if (!d) {
        free(job);
        return;
    }
    d->dns_job = NULL;
    dial_dns_kind_t kind = job->kind;

    if (d->done || d->cancelled) {
        free(job);
        return;
    }
    if (dial_shutdown_requested(d)) {
        free(job);
        dial_fail(d, DIAL_ERR_SHUTDOWN);
        return;
    }
    if (job->naddrs <= 0) {
        int err = job->err;
        free(job);
        if (daemon_shutting_down() || loop_quitting(d->loop) || err == ESHUTDOWN)
            dial_fail(d, DIAL_ERR_SHUTDOWN);
        else if (time_ms() >= d->deadline_ms)
            dial_fail(d, DIAL_ERR_TIMEOUT);
        else
            dial_fail(d, DIAL_ERR_DNS);
        return;
    }

    if (kind == DNS_CONNECT) {
        int n = job->naddrs;
        if (n > DNS_MAX_ADDRS) n = DNS_MAX_ADDRS;
        memcpy(d->addrs, job->addrs, (size_t)n * sizeof(dns_addr_t));
        d->naddrs = n;
        free(job);
        if (d->have_proxy) dial_set_proxy_ip_hint(d);

        /* Local-IP proxy dialects need the target host resolved before the
         * proxy request is built. Domain targets that are already IP literals
         * were copied into target_literal at start. */
        if (d->have_proxy && proxy_type_needs_local_ip(d->proxy_type) &&
            d->target_literal[0] == '\0') {
            int remain = (int)(d->deadline_ms > time_ms()
                                   ? d->deadline_ms - time_ms() : 1);
            if (remain <= 0) remain = 1;
            if (remain > 60000) remain = 60000;
            dial_dns_job_t *tj = calloc(1, sizeof(*tj));
            if (!tj) { dial_fail(d, DIAL_ERR_DNS); return; }
            tj->d = d;
            tj->kind = DNS_TARGET_LOCAL;
            tj->family = AF_INET;
            tj->timeout_ms = remain;
            snprintf(tj->host, sizeof(tj->host), "%s", d->host);
            snprintf(tj->port_str, sizeof(tj->port_str), "%u",
                     (unsigned)d->port);
            if (loop_submit(d->loop, dial_dns_work, dial_dns_done, tj) != 0) {
                free(tj);
                dial_fail(d, DIAL_ERR_DNS);
                return;
            }
            d->dns_job = tj;
            d->dns_kind = DNS_TARGET_LOCAL;
            d->phase = DPH_DNS_JOB;
            return;
        }
        dial_connect_begin(d);
        return;
    }

    if (kind == DNS_TARGET_LOCAL) {
        char lit[64] = {0};
        for (int i = 0; i < job->naddrs && i < DNS_MAX_ADDRS; i++) {
            if (job->addrs[i].family != AF_INET) continue;
            dial_format_sockaddr((struct sockaddr *)&job->addrs[i].addr, lit,
                                 sizeof(lit));
            if (lit[0]) break;
        }
        free(job);
        if (!lit[0] || strlen(lit) >= sizeof(d->target_literal)) {
            dial_fail(d, DIAL_ERR_DNS);
            return;
        }
        snprintf(d->target_literal, sizeof(d->target_literal), "%s", lit);
        dial_connect_begin(d);
        return;
    }

    free(job);
    dial_fail(d, DIAL_ERR_DNS);
}

static int dial_submit_dns(eapp_dial_t *d, dial_dns_kind_t kind,
                           const char *host, uint16_t port, int family) {
    dial_dns_job_t *job = calloc(1, sizeof(*job));
    if (!job) return -1;
    job->d = d;
    job->kind = kind;
    job->family = family;
    if (dial_copy_str(job->host, sizeof(job->host), host) != 0) {
        free(job);
        return -1;
    }
    snprintf(job->port_str, sizeof(job->port_str), "%u", (unsigned)port);
    int remain = (int)(d->deadline_ms > time_ms()
                           ? d->deadline_ms - time_ms() : 1);
    if (remain <= 0) remain = 1;
    if (remain > 60000) remain = 60000;
    job->timeout_ms = remain;
    if (loop_submit(d->loop, dial_dns_work, dial_dns_done, job) != 0) {
        free(job);
        return -1;
    }
    d->dns_job = job;
    d->dns_kind = kind;
    d->phase = DPH_DNS_JOB;
    return 0;
}

/* ===== TCP connect ===== */

static void dial_try_next_addr(eapp_dial_t *d) {
    while (d->addr_next < d->naddrs) {
        if (dial_shutdown_requested(d)) {
            dial_fail(d, DIAL_ERR_SHUTDOWN);
            return;
        }
        dns_addr_t *a = &d->addrs[d->addr_next++];
        int fd = socket(a->family, a->socktype, a->protocol);
        if (fd < 0) continue;
        int fl = fcntl(fd, F_GETFL, 0);
        if (fl < 0 || fcntl(fd, F_SETFL, fl | O_NONBLOCK) < 0) {
            close(fd);
            continue;
        }
        fcntl(fd, F_SETFD, FD_CLOEXEC);
        d->attempt_addr = *a;
        int rc = connect(fd, (struct sockaddr *)&a->addr, a->addrlen);
        if (rc == 0) {
            d->sock = fd;
            d->connecting = 0;
            dial_on_tcp_connected(d, fd);
            return;
        }
        if (errno == EINPROGRESS || errno == EINTR) {
            d->sock = fd;
            d->connecting = 1;
            if (dial_arm_fd(d, fd, LOOP_WRITE) != 0) {
                dial_unregister_fd(d);
                close(fd);
                d->sock = -1;
                d->connecting = 0;
                continue;
            }
            return;
        }
        close(fd);
    }
    if (dial_shutdown_requested(d)) dial_fail(d, DIAL_ERR_SHUTDOWN);
    else dial_fail(d, DIAL_ERR_CONNECT);
}

static void dial_connect_begin(eapp_dial_t *d) {
    if (dial_shutdown_requested(d)) {
        dial_fail(d, DIAL_ERR_SHUTDOWN);
        return;
    }
    d->phase = DPH_CONNECT;
    d->addr_next = 0;
    d->connecting = 0;
    dial_try_next_addr(d);
}

static void dial_connect_event(eapp_dial_t *d) {
    if (d->sock < 0 || !d->connecting) return;
    int err = 0;
    socklen_t elen = sizeof(err);
    if (getsockopt(d->sock, SOL_SOCKET, SO_ERROR, &err, &elen) != 0)
        err = errno;
    if (err == 0) {
        d->connecting = 0;
        dial_on_tcp_connected(d, d->sock);
        return;
    }
    int fd = d->sock;
    dial_unregister_fd(d);
    d->sock = -1;
    d->connecting = 0;
    close(fd);
    if (dial_shutdown_requested(d)) dial_fail(d, DIAL_ERR_SHUTDOWN);
    else dial_try_next_addr(d);
}

/* ===== Raw proxy handshake state machine ===== */

static int dial_raw_send_pending(eapp_dial_t *d) {
    int fd = d->sock;
    while (d->tx_off < d->tx.len) {
        ssize_t n = send(fd, d->tx.data + d->tx_off, d->tx.len - d->tx_off,
                         MSG_NOSIGNAL);
        if (n > 0) { d->tx_off += (size_t)n; continue; }
        if (n < 0 && errno == EINTR) continue;
        if (n < 0 && (errno == EAGAIN || errno == EWOULDBLOCK)) {
            if (dial_arm_fd(d, fd, LOOP_WRITE) != 0) return -1;
            return 0; /* blocked, fd armed */
        }
        return -1;
    }
    return 1; /* all sent */
}

static void dial_raw_hs_progress(eapp_dial_t *d);

static void dial_raw_hs_success(eapp_dial_t *d) {
    if (dial_shutdown_requested(d)) {
        dial_fail(d, DIAL_ERR_SHUTDOWN);
        return;
    }
    dial_unregister_fd(d);
    int fd = d->sock;
    d->sock = -1;
    tls_conn_t *t = tls_attach_socket_async(d->ctx, fd, d->host);
    if (!t) {
        dial_fail(d, DIAL_ERR_TLS);
        return;
    }
    d->tls = t;
    d->hs_stage = HS_NONE;
    buf_clear_drop(&d->tx);
    d->tx.len = 0;
    d->tx_off = 0;
    buf_clear_drop(&d->rx);
    d->rx.len = 0;
    d->phase = DPH_TARGET_TLS_HS;
    dial_dispatch(d);
}

static void dial_raw_hs_progress(eapp_dial_t *d) {
    if (dial_shutdown_requested(d)) {
        dial_fail(d, DIAL_ERR_SHUTDOWN);
        return;
    }
    int fd = d->sock;
    if (fd < 0) { dial_fail(d, DIAL_ERR_PROXY); return; }

    for (;;) {
        switch (d->hs_stage) {
        case HS_HTTP_SEND:
        case HS_S4_SEND:
        case HS_S5_METHOD_SEND:
        case HS_S5_AUTH_SEND:
        case HS_S5_CONNECT_SEND: {
            int s = dial_raw_send_pending(d);
            if (s < 0) { dial_fail(d, DIAL_ERR_PROXY); return; }
            if (s == 0) return; /* armed */
            buf_clear_drop(&d->rx);
            d->rx.len = 0;
            d->hs_need = 0;
            if (d->hs_stage == HS_HTTP_SEND) {
                d->hs_stage = HS_HTTP_RECV;
            } else if (d->hs_stage == HS_S4_SEND) {
                d->hs_stage = HS_S4_RECV;
                d->hs_need = 8;
            } else if (d->hs_stage == HS_S5_METHOD_SEND) {
                d->hs_stage = HS_S5_METHOD_RECV;
                d->hs_need = 2;
            } else if (d->hs_stage == HS_S5_AUTH_SEND) {
                d->hs_stage = HS_S5_AUTH_RECV;
                d->hs_need = 2;
            } else {
                d->hs_stage = HS_S5_CONNECT_HEAD;
                d->hs_need = 4;
            }
            break; /* continue at top (now a recv stage) */
        }

        case HS_HTTP_RECV: {
            for (;;) {
                if (d->rx.len >= 4) {
                    char *marker = memmem(d->rx.data, d->rx.len,
                                          "\r\n\r\n", 4);
                    if (marker) {
                        size_t hlen = (size_t)(marker - d->rx.data) + 4;
                        if (!dial_http_status_is_200(d->rx.data, hlen)) {
                            dial_fail(d, DIAL_ERR_PROXY);
                            return;
                        }
                        dial_raw_hs_success(d);
                        return;
                    }
                }
                if (d->rx.len >= DIAL_HTTP_CAP) {
                    dial_fail(d, DIAL_ERR_PROXY);
                    return;
                }
                char tmp[1024];
                size_t want = DIAL_HTTP_CAP - d->rx.len;
                if (want > sizeof(tmp)) want = sizeof(tmp);
                ssize_t n = recv(fd, tmp, want, 0);
                if (n > 0) {
                    if (buf_append(&d->rx, tmp, (size_t)n) != 0) {
                        dial_fail(d, DIAL_ERR_PROXY);
                        return;
                    }
                    continue;
                }
                if (n == 0) { dial_fail(d, DIAL_ERR_PROXY); return; }
                if (errno == EINTR) continue;
                if (errno == EAGAIN || errno == EWOULDBLOCK) {
                    if (dial_arm_fd(d, fd, LOOP_READ) != 0) {
                        dial_fail(d, DIAL_ERR_PROXY);
                        return;
                    }
                    return;
                }
                dial_fail(d, DIAL_ERR_PROXY);
                return;
            }
        }

        case HS_S4_RECV:
        case HS_S5_METHOD_RECV:
        case HS_S5_AUTH_RECV:
        case HS_S5_CONNECT_HEAD:
        case HS_S5_CONNECT_DLEN:
        case HS_S5_CONNECT_BODY: {
            while ((int)d->rx.len < d->hs_need) {
                char tmp[512];
                size_t want = (size_t)(d->hs_need - (int)d->rx.len);
                if (want > sizeof(tmp)) want = sizeof(tmp);
                ssize_t n = recv(fd, tmp, want, 0);
                if (n > 0) {
                    if (buf_append(&d->rx, tmp, (size_t)n) != 0) {
                        dial_fail(d, DIAL_ERR_PROXY);
                        return;
                    }
                    continue;
                }
                if (n == 0) { dial_fail(d, DIAL_ERR_PROXY); return; }
                if (errno == EINTR) continue;
                if (errno == EAGAIN || errno == EWOULDBLOCK) {
                    if (dial_arm_fd(d, fd, LOOP_READ) != 0) {
                        dial_fail(d, DIAL_ERR_PROXY);
                        return;
                    }
                    return;
                }
                dial_fail(d, DIAL_ERR_PROXY);
                return;
            }

            unsigned char *r = (unsigned char *)d->rx.data;
            if (d->hs_stage == HS_S4_RECV) {
                if (d->rx.len != 8 || r[0] != 0x00 || r[1] != 0x5A) {
                    dial_fail(d, DIAL_ERR_PROXY);
                    return;
                }
                dial_raw_hs_success(d);
                return;
            }
            if (d->hs_stage == HS_S5_METHOD_RECV) {
                if (r[0] != 0x05 || r[1] == 0xFF) {
                    dial_fail(d, DIAL_ERR_PROXY);
                    return;
                }
                if (r[1] == 0x02) {
                    if (!d->hs_have_auth ||
                        dial_build_socks5_auth(d) != 0) {
                        dial_fail(d, DIAL_ERR_PROXY);
                        return;
                    }
                    d->tx_off = 0;
                    d->hs_stage = HS_S5_AUTH_SEND;
                    break;
                }
                if (r[1] != 0x00) {
                    dial_fail(d, DIAL_ERR_PROXY);
                    return;
                }
                if (dial_build_socks5_connect(d, d->target_literal,
                                              d->port) != 0) {
                    dial_fail(d, DIAL_ERR_PROXY);
                    return;
                }
                d->tx_off = 0;
                d->hs_stage = HS_S5_CONNECT_SEND;
                break;
            }
            if (d->hs_stage == HS_S5_AUTH_RECV) {
                if (r[0] != 0x01 || r[1] != 0x00) {
                    dial_fail(d, DIAL_ERR_PROXY);
                    return;
                }
                if (dial_build_socks5_connect(d, d->target_literal,
                                              d->port) != 0) {
                    dial_fail(d, DIAL_ERR_PROXY);
                    return;
                }
                d->tx_off = 0;
                d->hs_stage = HS_S5_CONNECT_SEND;
                break;
            }
            if (d->hs_stage == HS_S5_CONNECT_HEAD) {
                if (r[0] != 0x05 || r[1] != 0x00) {
                    dial_fail(d, DIAL_ERR_PROXY);
                    return;
                }
                unsigned char atyp = r[3];
                buf_clear_drop(&d->rx);
                d->rx.len = 0;
                if (atyp == 0x01) {
                    d->hs_stage = HS_S5_CONNECT_BODY;
                    d->hs_need = 4 + 2;
                } else if (atyp == 0x04) {
                    d->hs_stage = HS_S5_CONNECT_BODY;
                    d->hs_need = 16 + 2;
                } else if (atyp == 0x03) {
                    d->hs_stage = HS_S5_CONNECT_DLEN;
                    d->hs_need = 1;
                } else {
                    dial_fail(d, DIAL_ERR_PROXY);
                    return;
                }
                break;
            }
            if (d->hs_stage == HS_S5_CONNECT_DLEN) {
                unsigned char dlen = r[0];
                buf_clear_drop(&d->rx);
                d->rx.len = 0;
                d->hs_stage = HS_S5_CONNECT_BODY;
                d->hs_need = (int)dlen + 2;
                break;
            }
            /* HS_S5_CONNECT_BODY */
            dial_raw_hs_success(d);
            return;
        }

        default:
            dial_fail(d, DIAL_ERR_PROXY);
            return;
        }
    }
}

static void dial_start_raw_hs(eapp_dial_t *d) {
    if (dial_shutdown_requested(d)) {
        dial_fail(d, DIAL_ERR_SHUTDOWN);
        return;
    }
    buf_clear_drop(&d->rx);
    d->rx.len = 0;
    buf_clear_drop(&d->tx);
    d->tx.len = 0;
    d->tx_off = 0;
    d->hs_need = 0;
    d->hs_stage = HS_NONE;

    int rc = 0;
    if (d->proxy_type == PROXY_HTTP) {
        rc = dial_build_http_connect(d, d->target_literal, d->port);
        d->hs_stage = HS_HTTP_SEND;
    } else if (d->proxy_type == PROXY_SOCKS4 ||
               d->proxy_type == PROXY_SOCKS4A) {
        rc = dial_build_socks4(d, d->target_literal, d->port,
                               d->proxy_type == PROXY_SOCKS4A ? 1 : 0);
        d->hs_stage = HS_S4_SEND;
    } else if (d->proxy_type == PROXY_SOCKS5 ||
               d->proxy_type == PROXY_SOCKS5H) {
        if (!dial_cred_ok(d->proxy_user, 127) ||
            !dial_cred_ok(d->proxy_pass, 127)) {
            rc = -1;
        } else {
            d->hs_have_auth = d->proxy_user[0] != '\0';
            unsigned char hello[3] = { 0x05, 0x01,
                                       (unsigned char)(d->hs_have_auth ? 0x02 : 0x00) };
            buf_clear_drop(&d->tx);
            d->tx.len = 0;
            d->tx_off = 0;
            rc = buf_append(&d->tx, hello, sizeof(hello));
            d->hs_stage = HS_S5_METHOD_SEND;
        }
    } else {
        rc = -1;
    }
    if (rc != 0) {
        dial_fail(d, DIAL_ERR_PROXY);
        return;
    }
    d->phase = DPH_RAW_HS;
    dial_raw_hs_progress(d);
}

/* ===== TLS handshake / send / receive phases ===== */

static void dial_start_ws(eapp_dial_t *d) {
    if (dial_shutdown_requested(d)) {
        dial_fail(d, DIAL_ERR_SHUTDOWN);
        return;
    }
    char authority[EAPP_MAX_HOSTNAME + 16];
    dial_target_authority(d->host, d->port, authority, sizeof(authority));
    buf_clear_drop(&d->tx);
    d->tx.len = 0;
    d->tx_off = 0;
    buf_clear_drop(&d->rx);
    d->rx.len = 0;
    char expected[32];
    if (ws_build_upgrade(authority, "/",
                         d->origin[0] ? d->origin : NULL,
                         d->subprotocol[0] ? d->subprotocol : NULL,
                         &d->tx, expected) != 0) {
        dial_fail(d, DIAL_ERR_WS);
        return;
    }
    memcpy(d->expected_accept, expected, sizeof(expected));
    d->expected_accept[sizeof(d->expected_accept) - 1] = '\0';
    d->tx_off = 0;
    d->phase = DPH_WS_SEND;
    dial_dispatch(d);
}

static void dial_https_recv_progress(eapp_dial_t *d);

static void dial_tls_send_progress(eapp_dial_t *d) {
    int err_res = (d->phase == DPH_WS_SEND) ? DIAL_ERR_WS : DIAL_ERR_PROXY;
    for (;;) {
        if (dial_shutdown_requested(d)) {
            dial_fail(d, DIAL_ERR_SHUTDOWN);
            return;
        }
        if (d->tx_off < d->tx.len) {
            int wait = 0;
            int n = tls_write_events(d->tls, d->tx.data + d->tx_off,
                                     d->tx.len - d->tx_off, &wait);
            if (n < 0) { dial_fail(d, (dial_result_t)err_res); return; }
            if (n > 0) { d->tx_off += (size_t)n; continue; }
            int fd = tls_poll_fd(d->tls);
            if (fd < 0 ||
                dial_arm_fd(d, fd, wait ? wait : LOOP_WRITE) != 0) {
                dial_fail(d, (dial_result_t)err_res);
                return;
            }
            return;
        }
        int wait = 0;
        int f = tls_flush_events(d->tls, &wait);
        if (f < 0) { dial_fail(d, (dial_result_t)err_res); return; }
        if (f == 0) {
            int fd = tls_poll_fd(d->tls);
            if (fd < 0 ||
                dial_arm_fd(d, fd, wait ? wait : LOOP_WRITE) != 0) {
                dial_fail(d, (dial_result_t)err_res);
                return;
            }
            return;
        }
        if (d->phase == DPH_HTTPS_SEND) {
            buf_clear_drop(&d->rx);
            d->rx.len = 0;
            d->phase = DPH_HTTPS_RECV;
            dial_https_recv_progress(d);
            return;
        }
        if (d->phase == DPH_WS_SEND) {
            buf_clear_drop(&d->rx);
            d->rx.len = 0;
            d->phase = DPH_WS_RECV;
            dial_dispatch(d);
            return;
        }
        dial_fail(d, DIAL_ERR_WS);
        return;
    }
}

static void dial_start_nested_target_tls(eapp_dial_t *d) {
    if (dial_shutdown_requested(d)) {
        dial_fail(d, DIAL_ERR_SHUTDOWN);
        return;
    }
    dial_unregister_fd(d);
    tls_conn_t *outer = d->tls;
    tls_ctx_t *pctx = d->proxy_tls_ctx;
    d->tls = NULL;
    d->proxy_tls_ctx = NULL;
    tls_conn_t *nested =
        tls_attach_stream_async(d->ctx, outer, pctx, d->host);
    if (!nested) {
        dial_fail(d, DIAL_ERR_TLS);
        return;
    }
    d->tls = nested;
    buf_clear_drop(&d->tx);
    d->tx.len = 0;
    d->tx_off = 0;
    buf_clear_drop(&d->rx);
    d->rx.len = 0;
    d->phase = DPH_TARGET_TLS_HS;
    dial_dispatch(d);
}

static void dial_https_recv_progress(eapp_dial_t *d) {
    for (;;) {
        if (dial_shutdown_requested(d)) {
            dial_fail(d, DIAL_ERR_SHUTDOWN);
            return;
        }
        char tmp[2048];
        int wait = 0;
        int n = tls_read_events(d->tls, tmp, sizeof(tmp), &wait);
        if (n < 0) { dial_fail(d, DIAL_ERR_PROXY); return; }
        if (n == 0) {
            int fd = tls_poll_fd(d->tls);
            if (fd < 0 ||
                dial_arm_fd(d, fd, wait ? wait : LOOP_READ) != 0) {
                dial_fail(d, DIAL_ERR_PROXY);
                return;
            }
            return;
        }
        if (buf_append(&d->rx, tmp, (size_t)n) != 0) {
            dial_fail(d, DIAL_ERR_PROXY);
            return;
        }
        if (d->rx.len >= 4) {
            char *marker = memmem(d->rx.data, d->rx.len, "\r\n\r\n", 4);
            if (marker) {
                size_t hlen = (size_t)(marker - d->rx.data) + 4;
                if (!dial_http_status_is_200(d->rx.data, hlen)) {
                    dial_fail(d, DIAL_ERR_PROXY);
                    return;
                }
                dial_start_nested_target_tls(d);
                return;
            }
        }
        if (d->rx.len >= DIAL_HTTP_CAP) {
            dial_fail(d, DIAL_ERR_PROXY);
            return;
        }
    }
}

static void dial_ws_recv_progress(eapp_dial_t *d) {
    for (;;) {
        if (dial_shutdown_requested(d)) {
            dial_fail(d, DIAL_ERR_SHUTDOWN);
            return;
        }
        char tmp[2048];
        int wait = 0;
        int n = tls_read_events(d->tls, tmp, sizeof(tmp), &wait);
        if (n < 0) { dial_fail(d, DIAL_ERR_WS); return; }
        if (n == 0) {
            int fd = tls_poll_fd(d->tls);
            if (fd < 0 ||
                dial_arm_fd(d, fd, wait ? wait : LOOP_READ) != 0) {
                dial_fail(d, DIAL_ERR_WS);
                return;
            }
            return;
        }
        if (buf_append(&d->rx, tmp, (size_t)n) != 0) {
            dial_fail(d, DIAL_ERR_WS);
            return;
        }
        if (d->rx.len >= 4) {
            char *marker = memmem(d->rx.data, d->rx.len, "\r\n\r\n", 4);
            if (marker) {
                size_t hend = 0;
                if (!ws_validate_upgrade_response(d->rx.data, d->rx.len,
                                                  d->expected_accept, &hend) ||
                    hend > DIAL_WS_HANDSHAKE_CAP) {
                    dial_fail(d, DIAL_ERR_WS);
                    return;
                }
                if (d->rx.len > hend) {
                    if (buf_append(&d->tls->ws_pending, d->rx.data + hend,
                                   d->rx.len - hend) != 0) {
                        dial_fail(d, DIAL_ERR_WS);
                        return;
                    }
                }
                dial_succeed(d);
                return;
            }
        }
        if (d->rx.len >= DIAL_WS_HANDSHAKE_CAP) {
            dial_fail(d, DIAL_ERR_WS);
            return;
        }
    }
}

static void dial_tls_hs_progress(eapp_dial_t *d) {
    if (dial_shutdown_requested(d)) {
        dial_fail(d, DIAL_ERR_SHUTDOWN);
        return;
    }
    int wait = 0;
    int r = tls_handshake_step(d->tls, &wait);
    if (r < 0) { dial_fail(d, DIAL_ERR_TLS); return; }
    if (r == 0) {
        int fd = tls_poll_fd(d->tls);
        if (fd < 0 ||
            dial_arm_fd(d, fd, wait ? wait : LOOP_READ) != 0) {
            dial_fail(d, DIAL_ERR_TLS);
            return;
        }
        return;
    }

    if (d->phase == DPH_PROXY_TLS_HS) {
        if (!tls_conn_verify(d->proxy_tls_ctx, d->tls, d->proxy_host)) {
            dial_fail(d, DIAL_ERR_TLS);
            return;
        }
        if (dial_build_http_connect(d, d->target_literal, d->port) != 0) {
            dial_fail(d, DIAL_ERR_PROXY);
            return;
        }
        d->tx_off = 0;
        buf_clear_drop(&d->rx);
        d->rx.len = 0;
        d->phase = DPH_HTTPS_SEND;
        dial_dispatch(d);
        return;
    }
    if (d->phase == DPH_TARGET_TLS_HS) {
        if (!tls_conn_verify(d->ctx, d->tls, d->host)) {
            dial_fail(d, DIAL_ERR_TLS);
            return;
        }
        dial_start_ws(d);
        return;
    }
    dial_fail(d, DIAL_ERR_TLS);
}

static void dial_on_tcp_connected(eapp_dial_t *d, int fd) {
    if (dial_shutdown_requested(d)) {
        dial_unregister_fd(d);
        d->sock = -1;
        close(fd);
        dial_fail(d, DIAL_ERR_SHUTDOWN);
        return;
    }
    int one = 1;
    setsockopt(fd, IPPROTO_TCP, TCP_NODELAY, &one, sizeof(one));
    if (d->have_proxy) dial_record_connected_proxy_ip(d, fd);

    if (!d->have_proxy) {
        dial_unregister_fd(d);
        d->sock = -1;
        tls_conn_t *t = tls_attach_socket_async(d->ctx, fd, d->host);
        if (!t) { dial_fail(d, DIAL_ERR_TLS); return; }
        d->tls = t;
        d->phase = DPH_TARGET_TLS_HS;
        dial_dispatch(d);
        return;
    }

    if (d->proxy_type == PROXY_HTTPS) {
        dial_unregister_fd(d);
        d->sock = -1;
        tls_ctx_t *pctx = tls_ctx_create(1, 1);
        if (!pctx) { close(fd); dial_fail(d, DIAL_ERR_TLS); return; }
        tls_conn_t *outer =
            tls_attach_socket_async(pctx, fd, d->proxy_host);
        if (!outer) {
            tls_ctx_free(pctx);
            dial_fail(d, DIAL_ERR_TLS);
            return;
        }
        d->tls = outer;
        d->proxy_tls_ctx = pctx;
        d->phase = DPH_PROXY_TLS_HS;
        dial_dispatch(d);
        return;
    }

    dial_start_raw_hs(d);
}

/* ===== fd callback / dispatch ===== */

static void dial_on_fd(int fd, int events, void *arg) {
    (void)fd;
    (void)events;
    eapp_dial_t *d = (eapp_dial_t *)arg;
    if (!d || d->done || d->cancelled) return;
    if (dial_shutdown_requested(d)) {
        dial_fail(d, DIAL_ERR_SHUTDOWN);
        return;
    }
    switch (d->phase) {
    case DPH_CONNECT: dial_connect_event(d); break;
    case DPH_RAW_HS: dial_raw_hs_progress(d); break;
    case DPH_PROXY_TLS_HS:
    case DPH_TARGET_TLS_HS: dial_tls_hs_progress(d); break;
    case DPH_HTTPS_SEND:
    case DPH_WS_SEND: dial_tls_send_progress(d); break;
    case DPH_HTTPS_RECV: dial_https_recv_progress(d); break;
    case DPH_WS_RECV: dial_ws_recv_progress(d); break;
    default: break;
    }
}

static void dial_dispatch(eapp_dial_t *d) {
    switch (d->phase) {
    case DPH_RAW_HS: dial_raw_hs_progress(d); break;
    case DPH_PROXY_TLS_HS:
    case DPH_TARGET_TLS_HS: dial_tls_hs_progress(d); break;
    case DPH_HTTPS_SEND:
    case DPH_WS_SEND: dial_tls_send_progress(d); break;
    case DPH_HTTPS_RECV: dial_https_recv_progress(d); break;
    case DPH_WS_RECV: dial_ws_recv_progress(d); break;
    case DPH_CONNECT: dial_try_next_addr(d); break;
    default: break;
    }
}

static void dial_timeout_cb(void *arg) {
    eapp_dial_t *d = (eapp_dial_t *)arg;
    if (!d) return;
    d->timer_id = 0;
    if (d->done || d->cancelled) return;
    dial_fail(d, DIAL_ERR_TIMEOUT);
}

/* ===== Public API ===== */

eapp_dial_t *dial_control_start(eapp_loop_t *loop, tls_ctx_t *ctx,
                                const proxy_route_t *proxy,
                                const char *host, uint16_t port,
                                const char *origin, const char *subprotocol,
                                int timeout_sec,
                                char *proxy_ip_out, size_t proxy_ip_sz,
                                dial_done_cb cb, void *arg) {
    if (!loop || !ctx || !cb || !host || !host[0] || port == 0) return NULL;
    if (timeout_sec <= 0) timeout_sec = DIAL_DEFAULT_TIMEOUT_S;
    if (timeout_sec > DIAL_MAX_TIMEOUT_S) timeout_sec = DIAL_MAX_TIMEOUT_S;

    eapp_dial_t *d = calloc(1, sizeof(*d));
    if (!d) return NULL;
    d->loop = loop;
    d->ctx = ctx;
    d->cb = cb;
    d->arg = arg;
    d->sock = -1;
    d->reg_fd = -1;
    d->proxy_ip_out = proxy_ip_out;
    d->proxy_ip_sz = proxy_ip_out ? proxy_ip_sz : 0;

    if (dial_copy_str(d->host, sizeof(d->host), host) != 0 ||
        dial_copy_str(d->origin, sizeof(d->origin), origin ? origin : "") != 0 ||
        dial_copy_str(d->subprotocol, sizeof(d->subprotocol),
                      subprotocol ? subprotocol : "") != 0) {
        free(d);
        return NULL;
    }
    d->port = port;

    if (proxy && proxy->host && proxy->host[0]) {
        if ((int)proxy->type < (int)PROXY_HTTP ||
            (int)proxy->type > (int)PROXY_SOCKS5H ||
            proxy->port == 0)
        {
            free(d);
            return NULL;
        }
        d->have_proxy = 1;
        d->proxy_type = proxy->type;
        d->proxy_port = proxy->port;
        if (dial_copy_str(d->proxy_host, sizeof(d->proxy_host),
                          proxy->host) != 0 ||
            dial_copy_str(d->proxy_user, sizeof(d->proxy_user),
                          proxy->user ? proxy->user : "") != 0 ||
            dial_copy_str(d->proxy_pass, sizeof(d->proxy_pass),
                          proxy->pass ? proxy->pass : "") != 0) {
            free(d);
            return NULL;
        }
    }

    if (d->have_proxy) {
        if (proxy_type_needs_local_ip(d->proxy_type)) {
            if (dial_any_literal(d->host))
                snprintf(d->target_literal, sizeof(d->target_literal), "%s",
                         d->host);
            /* otherwise filled by DNS_TARGET_LOCAL after proxy resolution */
        } else {
            snprintf(d->target_literal, sizeof(d->target_literal), "%s",
                     d->host);
        }
    }

    uint64_t now = time_ms();
    d->deadline_ms = now + (uint64_t)timeout_sec * 1000ULL;
    d->timer_id = loop_timer_once(loop, (uint64_t)timeout_sec * 1000ULL,
                                  dial_timeout_cb, d);
    if (!d->timer_id) {
        free(d);
        return NULL;
    }

    const char *resolve_host = d->have_proxy ? d->proxy_host : d->host;
    uint16_t resolve_port = d->have_proxy ? d->proxy_port : d->port;
    if (dial_submit_dns(d, DNS_CONNECT, resolve_host, resolve_port,
                        AF_UNSPEC) != 0) {
        dial_clear_timer(d);
        free(d);
        return NULL;
    }
    return d;
}

void dial_cancel(eapp_dial_t *d) {
    if (!d) return;
    if (d->done || d->cancelled) return;
    d->cancelled = 1;
    d->done = 1;
    d->phase = DPH_DONE;
    dial_clear_timer(d);
    dial_unregister_fd(d);
    if (d->dns_job) {
        d->dns_job->d = NULL;
        d->dns_job = NULL;
    }
    if (d->tls) { tls_close(d->tls); d->tls = NULL; }
    if (d->proxy_tls_ctx) {
        tls_ctx_free(d->proxy_tls_ctx);
        d->proxy_tls_ctx = NULL;
    }
    if (d->sock >= 0) { close(d->sock); d->sock = -1; }
    buf_free(&d->tx);
    buf_free(&d->rx);
    free(d);
}
