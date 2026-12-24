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
#include <poll.h>
#include <sys/socket.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <arpa/inet.h>
#include <openssl/evp.h>

/* ===== Proxy handshakes and transport =====
 *
 * Every dialect the pool can contain is spoken here, and only the dialect the
 * endpoint actually is: HTTP CONNECT, SOCKS4, SOCKS4a, SOCKS5 and SOCKS5h,
 * each with optional credentials (SOCKS5 RFC 1929 user/pass, SOCKS4 userid,
 * HTTP Proxy-Authorization Basic). https:// endpoints are not a raw-socket
 * dialect — they need TLS to the proxy first, so they are handled by
 * proxy_tls_dial()/proxy_stream_dial() below, which nest the target session
 * inside the proxy's TLS session.
 *
 * All handshakes run on a temporarily non-blocking socket with one absolute
 * deadline for the whole exchange and poll in short slices, so a stalled or
 * dribbling proxy cannot wedge a worker and daemon shutdown aborts it. Every
 * read/write is looped until complete (or timeout/EOF) so a proxy that
 * dribbles bytes or returns a truncated reply cannot desynchronise the stream
 * or leave us acting on a partially-read answer. */

#define HANDSHAKE_POLL_SLICE_MS 250
#define HTTP_CONNECT_BUF        2048

const char *proxy_type_name(proxy_type_t type) {
    switch (type) {
    case PROXY_HTTP:    return "http";
    case PROXY_SOCKS5:  return "socks5";
    case PROXY_SOCKS4:  return "socks4";
    case PROXY_HTTPS:   return "https";
    case PROXY_SOCKS4A: return "socks4a";
    case PROXY_SOCKS5H: return "socks5h";
    }
    return "?";
}

int proxy_type_needs_local_ip(proxy_type_t type) {
    /* HTTP/HTTPS carry the name in the CONNECT line; SOCKS4/4 and SOCKS5/5
     * without the a/h suffix need an address the proxy can dial directly. */
    return type == PROXY_HTTP || type == PROXY_HTTPS ||
           type == PROXY_SOCKS4 || type == PROXY_SOCKS5;
}

int proxy_type_is_socks(proxy_type_t type) {
    return type == PROXY_SOCKS4 || type == PROXY_SOCKS4A ||
           type == PROXY_SOCKS5 || type == PROXY_SOCKS5H;
}

static uint64_t handshake_deadline(int timeout_sec) {
    if (timeout_sec <= 0) timeout_sec = 10;
    return time_ms() + (uint64_t)timeout_sec * 1000ULL;
}

/* Wait for events until absolute deadline. Returns 1 ready, 0 timeout,
 * -1 error or shutdown. */
static int handshake_wait(int sock, short events, uint64_t deadline) {
    for (;;) {
        if (daemon_shutting_down()) return -1;
        uint64_t now = time_ms();
        if (now >= deadline) return 0;
        uint64_t remain = deadline - now;
        struct pollfd pfd = { .fd = sock, .events = events };
        int pr = poll(&pfd, 1,
                      remain > HANDSHAKE_POLL_SLICE_MS
                          ? HANDSHAKE_POLL_SLICE_MS : (int)remain);
        if (pr > 0) return (pfd.revents & events) ? 1 : -1;
        if (pr == 0) continue;
        if (errno == EINTR) continue;
        return -1;
    }
}

static int send_all(int sock, const void *buf, size_t len, uint64_t deadline) {
    const unsigned char *p = (const unsigned char *)buf;
    size_t sent = 0;
    while (sent < len) {
        if (daemon_shutting_down()) return -1;
        ssize_t n = send(sock, p + sent, len - sent, MSG_NOSIGNAL);
        if (n > 0) { sent += (size_t)n; continue; }
        if (n < 0 && errno == EINTR) continue;
        if (n < 0 && (errno == EAGAIN || errno == EWOULDBLOCK)) {
            if (handshake_wait(sock, POLLOUT, deadline) != 1) return -1;
            continue;
        }
        return -1;
    }
    return 0;
}

static int recv_exact(int sock, void *buf, size_t len, uint64_t deadline) {
    unsigned char *p = (unsigned char *)buf;
    size_t got = 0;
    while (got < len) {
        if (daemon_shutting_down()) return -1;
        ssize_t n = recv(sock, p + got, len - got, 0);
        if (n > 0) { got += (size_t)n; continue; }
        if (n == 0) return -1;
        if (errno == EINTR) continue;
        if (errno == EAGAIN || errno == EWOULDBLOCK) {
            if (handshake_wait(sock, POLLIN, deadline) != 1) return -1;
            continue;
        }
        return -1;
    }
    return 0;
}

/* Read into buf until `marker` appears (or the buffer/timeout is hit).
 * Returns bytes consumed including the marker, or -1. */
static int recv_until(int sock, char *buf, size_t buflen, const char *marker,
                      uint64_t deadline) {
    size_t mlen = strlen(marker);
    size_t pos = 0;
    if (buflen == 0 || mlen == 0) return -1;
    for (;;) {
        char *hit = pos >= mlen ? memmem(buf, pos, marker, mlen) : NULL;
        if (hit) return (int)((size_t)(hit - buf) + mlen);
        if (pos >= buflen - 1) return -1;
        if (daemon_shutting_down()) return -1;
        ssize_t n = recv(sock, buf + pos, buflen - 1 - pos, 0);
        if (n > 0) { pos += (size_t)n; buf[pos] = '\0'; continue; }
        if (n == 0) return -1;
        if (errno == EINTR) continue;
        if (errno == EAGAIN || errno == EWOULDBLOCK) {
            if (handshake_wait(sock, POLLIN, deadline) != 1) return -1;
            continue;
        }
        return -1;
    }
}

/* Validate a credential fragment: bounded, no control characters, no path or
 * authority separators that could rewrite the request line. */
static int cred_ok(const char *s, size_t maxlen) {
    if (!s) return 1;                       /* absent is fine */
    size_t n = strlen(s);
    if (n == 0) return 1;
    if (n > maxlen) return 0;
    for (size_t i = 0; i < n; i++) {
        unsigned char c = (unsigned char)s[i];
        if (c < 0x20 || c == 0x7f) return 0;
        if (c == '@' || c == '/' || c == '?' || c == '#' ||
            c == '[' || c == ']' || c == ' ') return 0;
    }
    return 1;
}

/* ===== SOCKS5 / SOCKS5h (RFC 1928 + RFC 1929) ===== */

static int socks5_handshake_impl(int sock, const char *target_host,
                                 uint16_t target_port, const char *user,
                                 const char *pass, uint64_t deadline) {
    int have_auth = user && user[0];
    if (!cred_ok(user, 127) || !cred_ok(pass, 127)) return 0;

    /* Method selection: offer user/pass only when credentials exist, so an
     * anonymous proxy is never asked to authenticate us. */
    unsigned char hello[3];
    hello[0] = 0x05;
    hello[1] = 0x01;
    hello[2] = have_auth ? 0x02 : 0x00;
    if (send_all(sock, hello, sizeof(hello), deadline) != 0) return 0;

    unsigned char resp[2];
    if (recv_exact(sock, resp, 2, deadline) != 0) return 0;
    if (resp[0] != 0x05) return 0;
    if (resp[1] == 0xFF) {
        log_debug("socks5: no acceptable authentication methods");
        return 0;
    }
    if (resp[1] == 0x02) {
        if (!have_auth) {
            log_debug("socks5: proxy requires user/pass but none configured");
            return 0;
        }
        /* RFC 1929 subnegotiation: VER(=1) ULEN USER PLEN PASS. */
        unsigned char sub[2 + 255 + 2 + 255];
        size_t ulen = strlen(user);
        size_t plen = pass ? strlen(pass) : 0;
        if (ulen > 255 || plen > 255) {
            log_debug("socks5: credentials too long for RFC 1929");
            return 0;
        }
        size_t p = 0;
        sub[p++] = 0x01;
        sub[p++] = (unsigned char)ulen;
        memcpy(sub + p, user, ulen);
        p += ulen;
        sub[p++] = (unsigned char)plen;
        if (plen) { memcpy(sub + p, pass, plen); p += plen; }
        if (send_all(sock, sub, p, deadline) != 0) return 0;
        if (recv_exact(sock, resp, 2, deadline) != 0) return 0;
        if (resp[0] != 0x01 || resp[1] != 0x00) {
            log_debug("socks5: authentication failed status=0x%02x", resp[1]);
            return 0;
        }
    } else if (resp[1] != 0x00) {
        log_debug("socks5: unsupported auth method 0x%02x", resp[1]);
        return 0;
    }

    /* Build the CONNECT request. IP literals use ATYP 1/4 so servers that
     * reject remote DNS for address strings still work; a domain uses ATYP 3
     * (that is what the 5h/4a dialects ask for). */
    size_t host_len = strlen(target_host);
    unsigned char req[4 + 1 + 255 + 2];
    size_t pos = 0;
    req[pos++] = 0x05; /* VER */
    req[pos++] = 0x01; /* CMD = CONNECT */
    req[pos++] = 0x00; /* RSV */

    unsigned char addr4[4];
    unsigned char addr6[16];
    if (inet_pton(AF_INET, target_host, addr4) == 1) {
        req[pos++] = 0x01;
        memcpy(req + pos, addr4, 4);
        pos += 4;
    } else if (inet_pton(AF_INET6, target_host, addr6) == 1) {
        req[pos++] = 0x04;
        memcpy(req + pos, addr6, 16);
        pos += 16;
    } else {
        if (host_len == 0 || host_len > 255) {
            log_debug("socks5: refusing invalid target host length (%zu)", host_len);
            return 0;
        }
        req[pos++] = 0x03;
        req[pos++] = (unsigned char)host_len;
        memcpy(req + pos, target_host, host_len);
        pos += host_len;
    }
    req[pos++] = (unsigned char)((target_port >> 8) & 0xFF);
    req[pos++] = (unsigned char)(target_port & 0xFF);

    if (send_all(sock, req, pos, deadline) != 0) return 0;

    /* Reply: VER REP RSV ATYP BND.ADDR BND.PORT. Read the full address (even
     * though we discard it) so no bytes are left to desynchronise TLS. */
    unsigned char head[4];
    if (recv_exact(sock, head, sizeof(head), deadline) != 0) return 0;
    if (head[0] != 0x05 || head[1] != 0x00) {
        log_debug("socks5: CONNECT rejected rep=0x%02x", head[1]);
        return 0;
    }
    size_t skip = 0;
    if (head[3] == 0x01) {
        skip = 4;
    } else if (head[3] == 0x04) {
        skip = 16;
    } else if (head[3] == 0x03) {
        unsigned char dlen = 0;
        if (recv_exact(sock, &dlen, 1, deadline) != 0) return 0;
        skip = dlen;
    } else {
        log_debug("socks5: invalid address type 0x%02x", head[3]);
        return 0;
    }
    unsigned char scratch[16 + 2];
    if (skip > sizeof(scratch)) return 0;
    if (recv_exact(sock, scratch, skip + 2, deadline) != 0) return 0;
    return 1;
}

/* ===== SOCKS4 / SOCKS4a =====
 * Request: VN=4 CD=1 DSTPORT(2) DSTIP(4) USERID\0 [DOMAIN\0].
 * SOCKS4a marks remote DNS with DSTIP 0.0.0.x (x != 0) and appends the
 * null-terminated domain after the userid. Reply: VN=0 CD DSTPORT(2) DSTIP(4)
 * with CD 0x5A meaning "request granted". */

static int socks4_handshake_impl(int sock, const char *target_host,
                                 uint16_t target_port, const char *user,
                                 int remote_dns, uint64_t deadline) {
    if (!cred_ok(user, 127)) return 0;
    const char *uid = user ? user : "";
    size_t uid_len = strlen(uid);
    size_t host_len = strlen(target_host);

    unsigned char addr4[4];
    int have_ip = inet_pton(AF_INET, target_host, addr4) == 1;
    if (!have_ip && remote_dns) {
        if (host_len == 0 || host_len > 255) {
            log_debug("socks4a: refusing invalid domain length (%zu)", host_len);
            return 0;
        }
    } else if (!have_ip) {
        /* SOCKS4 has no way to carry a name: the caller must resolve first. */
        log_debug("socks4: target %s is not an IP literal", target_host);
        return 0;
    }

    unsigned char req[8 + 128 + 256 + 2];
    size_t pos = 0;
    req[pos++] = 0x04; /* VN */
    req[pos++] = 0x01; /* CD = CONNECT */
    req[pos++] = (unsigned char)((target_port >> 8) & 0xFF);
    req[pos++] = (unsigned char)(target_port & 0xFF);
    if (have_ip) {
        memcpy(req + pos, addr4, 4);
        pos += 4;
    } else {
        /* 0.0.0.1 is the SOCKS4a signal that a domain follows the userid. */
        req[pos++] = 0x00;
        req[pos++] = 0x00;
        req[pos++] = 0x00;
        req[pos++] = 0x01;
    }
    if (uid_len > 127) uid_len = 127;
    memcpy(req + pos, uid, uid_len);
    pos += uid_len;
    req[pos++] = 0x00;
    if (!have_ip) {
        memcpy(req + pos, target_host, host_len);
        pos += host_len;
        req[pos++] = 0x00;
    }

    if (send_all(sock, req, pos, deadline) != 0) return 0;

    unsigned char rep[8];
    if (recv_exact(sock, rep, sizeof(rep), deadline) != 0) return 0;
    if (rep[0] != 0x00) {
        log_debug("socks4: unexpected reply version 0x%02x", rep[0]);
        return 0;
    }
    if (rep[1] != 0x5A) {
        log_debug("socks4: CONNECT rejected cd=0x%02x", rep[1]);
        return 0;
    }
    return 1;
}

/* ===== HTTP / HTTPS-proxy CONNECT =====
 *
 * The CONNECT request is built once and sent either over a plain socket or
 * over the TLS session established to an https:// proxy; the status line is
 * checked identically in both cases. */

static int http_connect_build(char *req, size_t reqsz, const char *target_host,
                              uint16_t target_port, const char *user,
                              const char *pass) {
    if (!cred_ok(user, 127) || !cred_ok(pass, 127)) return -1;
    char auth[640] = {0};
    int have_auth = 0;
    if (user && user[0]) {
        char up[260];
        size_t ul = strlen(user);
        size_t pl = pass ? strlen(pass) : 0;
        if (ul > 127 || pl > 127) return -1;
        snprintf(up, sizeof(up), "%s%s%s", user, pl ? ":" : "",
                 pl ? pass : "");
        char b64[512];
        int n = EVP_EncodeBlock((unsigned char *)b64, (const unsigned char *)up,
                                (int)strlen(up));
        if (n <= 0 || n >= (int)sizeof(b64)) return -1;
        b64[n] = '\0';
        int an = snprintf(auth, sizeof(auth),
                          "Proxy-Authorization: Basic %s\r\n", b64);
        if (an <= 0 || an >= (int)sizeof(auth)) return -1;
        have_auth = 1;
    }

    /* IPv6 literals must be bracketed in the request-target authority. */
    char authority[EAPP_MAX_HOSTNAME + 16];
    int is_v6 = strchr(target_host, ':') != NULL;
    int al = is_v6
        ? snprintf(authority, sizeof(authority), "[%s]:%u", target_host,
                   (unsigned)target_port)
        : snprintf(authority, sizeof(authority), "%s:%u", target_host,
                   (unsigned)target_port);
    if (al <= 0 || al >= (int)sizeof(authority)) return -1;

    int len;
    if (have_auth) {
        len = snprintf(req, reqsz,
            "CONNECT %s HTTP/1.1\r\n"
            "Host: %s\r\n"
            "%s"
            "Proxy-Connection: keep-alive\r\n"
            "\r\n",
            authority, authority, auth);
    } else {
        len = snprintf(req, reqsz,
            "CONNECT %s HTTP/1.1\r\n"
            "Host: %s\r\n"
            "Proxy-Connection: keep-alive\r\n"
            "\r\n",
            authority, authority);
    }
    if (len <= 0 || len >= (int)reqsz) return -1;
    return len;
}

static int http_status_is_200(const char *buf, size_t got) {
    if (got < 12 || strncmp(buf, "HTTP/", 5) != 0) return 0;
    const char *sp = memchr(buf, ' ', got);
    if (!sp) return 0;
    const char *code = sp + 1;
    if ((size_t)(code - buf) + 3 > got) return 0;
    if (code[0] != '2' || code[1] != '0' || code[2] != '0') return 0;
    return code + 3 < buf + got &&
           (code[3] == ' ' || code[3] == '\r' || code[3] == '\n');
}

static int http_connect_impl(int sock, const char *target_host,
                             uint16_t target_port, const char *user,
                             const char *pass, uint64_t deadline) {
    char req[HTTP_CONNECT_BUF];
    int len = http_connect_build(req, sizeof(req), target_host, target_port,
                                 user, pass);
    if (len <= 0) return 0;
    if (send_all(sock, req, (size_t)len, deadline) != 0) return 0;

    char buf[4096];
    int got = recv_until(sock, buf, sizeof(buf), "\r\n\r\n", deadline);
    if (got <= 0) return 0;
    if (!http_status_is_200(buf, (size_t)got)) {
        log_debug("http_connect: rejected status line");
        return 0;
    }
    return 1;
}

/* ---- CONNECT inside an established TLS session (https:// proxy) ---- */

static int tls_hs_wait(tls_conn_t *conn, short events, uint64_t deadline) {
    for (;;) {
        if (daemon_shutting_down()) return -1;
        uint64_t now = time_ms();
        if (now >= deadline) return 0;
        int slice = (deadline - now > 250) ? 250 : (int)(deadline - now);
        struct pollfd pfd = { .fd = tls_poll_fd(conn), .events = events };
        int pr = poll(&pfd, 1, slice);
        if (pr > 0) return 1;
        if (pr == 0) continue;
        if (errno == EINTR) continue;
        return -1;
    }
}

static int tls_hs_send_all(tls_conn_t *conn, const void *buf, size_t len,
                           uint64_t deadline) {
    const unsigned char *p = (const unsigned char *)buf;
    size_t sent = 0;
    while (sent < len) {
        if (daemon_shutting_down()) return -1;
        ssize_t n = tls_try_write(conn, p + sent, len - sent);
        if (n > 0) { sent += (size_t)n; continue; }
        if (n < 0) return -1;
        uint64_t now = time_ms();
        if (now >= deadline) return -1;
        if (tls_hs_wait(conn, POLLIN | POLLOUT, deadline) > 0) continue;
        return -1;
    }
    return 0;
}

static int tls_hs_recv_until(tls_conn_t *conn, char *buf, size_t buflen,
                             const char *marker, uint64_t deadline) {
    size_t mlen = strlen(marker);
    size_t pos = 0;
    if (buflen == 0 || mlen == 0) return -1;
    for (;;) {
        char *hit = pos >= mlen ? memmem(buf, pos, marker, mlen) : NULL;
        if (hit) return (int)((size_t)(hit - buf) + mlen);
        if (pos >= buflen - 1) return -1;
        if (daemon_shutting_down()) return -1;
        int n = tls_read(conn, buf + pos, buflen - 1 - pos);
        if (n > 0) { pos += (size_t)n; buf[pos] = '\0'; continue; }
        if (n < 0) return -1;
        uint64_t now = time_ms();
        if (now >= deadline) return -1;
        if (tls_hs_wait(conn, POLLIN | POLLOUT, deadline) > 0) continue;
        return -1;
    }
}

static int http_connect_tls_impl(tls_conn_t *conn, const char *target_host,
                                 uint16_t target_port, const char *user,
                                 const char *pass, uint64_t deadline) {
    char req[HTTP_CONNECT_BUF];
    int len = http_connect_build(req, sizeof(req), target_host, target_port,
                                 user, pass);
    if (len <= 0) return 0;
    if (tls_hs_send_all(conn, req, (size_t)len, deadline) != 0) return 0;

    char buf[4096];
    int got = tls_hs_recv_until(conn, buf, sizeof(buf), "\r\n\r\n", deadline);
    if (got <= 0) return 0;
    if (!http_status_is_200(buf, (size_t)got)) {
        log_debug("https_proxy: CONNECT rejected status line");
        return 0;
    }
    return 1;
}

/* Put sock in non-blocking mode for the handshake and restore its original
 * flags afterwards. Callers resume with the socket in the mode they passed. */
static int handshake_begin(int sock, int *orig_flags) {
    if (daemon_shutting_down()) return -1;
    int flags = fcntl(sock, F_GETFL, 0);
    if (flags < 0) return -1;
    if (fcntl(sock, F_SETFL, flags | O_NONBLOCK) < 0) return -1;
    *orig_flags = flags;
    return 0;
}

static int handshake_end(int sock, int orig_flags) {
    return fcntl(sock, F_SETFL, orig_flags);
}

int proxy_handshake(int sock, proxy_type_t type, const char *host,
                    uint16_t port, const char *user, const char *pass,
                    int timeout_sec) {
    if (sock < 0 || !host || !host[0] || port == 0) return 0;
    /* https:// is a TLS-to-proxy dialect, not something a bare socket can be
     * asked to do: those endpoints go through proxy_tls_dial()/
     * proxy_stream_dial(), which establish the proxy TLS first. */
    if (type == PROXY_HTTPS) return 0;

    int orig_flags = 0;
    if (handshake_begin(sock, &orig_flags) != 0) return 0;
    uint64_t deadline = handshake_deadline(timeout_sec);
    int ok = 0;
    switch (type) {
    case PROXY_HTTP:
        ok = http_connect_impl(sock, host, port, user, pass, deadline);
        break;
    case PROXY_SOCKS5:
    case PROXY_SOCKS5H:
        ok = socks5_handshake_impl(sock, host, port, user, pass, deadline);
        break;
    case PROXY_SOCKS4:
        ok = socks4_handshake_impl(sock, host, port, user, 0, deadline);
        break;
    case PROXY_SOCKS4A:
        ok = socks4_handshake_impl(sock, host, port, user, 1, deadline);
        break;
    default:
        break;
    }
    handshake_end(sock, orig_flags);
    return ok;
}

int socks5_handshake(int sock, const char *host, uint16_t port, int timeout_sec) {
    return proxy_handshake(sock, PROXY_SOCKS5, host, port, NULL, NULL,
                           timeout_sec);
}

int http_connect_handshake(int sock, const char *host, uint16_t port, int timeout_sec) {
    return proxy_handshake(sock, PROXY_HTTP, host, port, NULL, NULL,
                           timeout_sec);
}

/* ===== Dial helpers =====
 *
 * Both entry points take the *original* target name and adapt it to the
 * dialect: a domain is resolved locally when the dialect needs an address the
 * proxy can dial (HTTP/HTTPS/SOCKS4/SOCKS5), and handed to the proxy untouched
 * for the remote-DNS dialects (SOCKS4a/SOCKS5h). */

static int dial_target(proxy_type_t type, const char *host, char *out,
                       size_t outsz) {
    if (!host || !host[0] || !out || outsz == 0) return -1;
    struct in_addr a4;
    struct in6_addr a6;
    if (inet_pton(AF_INET, host, &a4) == 1 ||
        inet_pton(AF_INET6, host, &a6) == 1) {
        snprintf(out, outsz, "%s", host);
        return 0;
    }
    if (!proxy_type_needs_local_ip(type)) {
        snprintf(out, outsz, "%s", host);
        return 0;
    }
    if (dns_resolve_a(host, out, outsz) != 0) {
        log_debug("proxy dial: cannot resolve %s for %s dialect", host,
                  proxy_type_name(type));
        return -1;
    }
    return out[0] ? 0 : -1;
}

tls_conn_t *proxy_tls_dial(tls_ctx_t *ctx, const proxy_route_t *route,
                           const char *connect_host, const char *sni_host,
                           uint16_t port, int timeout_sec) {
    if (!ctx || !connect_host || !connect_host[0] || port == 0) return NULL;
    const char *sni = (sni_host && sni_host[0]) ? sni_host : connect_host;

    if (!route || !route->host || !route->host[0] || route->port == 0)
        return tls_connect_sni(ctx, connect_host, sni, port, timeout_sec);

    char tgt[EAPP_MAX_HOSTNAME];
    if (dial_target(route->type, connect_host, tgt, sizeof(tgt)) != 0)
        return NULL;

    if (route->type == PROXY_HTTPS) {
        /* TLS to the proxy, CONNECT through it, then the target TLS nested
         * inside the proxy's TLS records. Verification is unchanged at both
         * layers: the proxy cert is checked against its own hostname and the
         * target cert against the real SNI name. */
        tls_ctx_t *pctx = tls_ctx_create(1, 1);
        if (!pctx) return NULL;
        int sock = tcp_connect_host(route->host, route->port, timeout_sec);
        if (sock < 0) { tls_ctx_free(pctx); return NULL; }
        tls_conn_t *outer = tls_attach_socket(pctx, sock, route->host,
                                              timeout_sec);
        if (!outer) { tls_ctx_free(pctx); return NULL; }
        if (!http_connect_tls_impl(outer, tgt, port, route->user, route->pass,
                                   handshake_deadline(timeout_sec))) {
            tls_close(outer);
            tls_ctx_free(pctx);
            return NULL;
        }
        /* The nested session takes ownership of the proxy leg and its
         * context, so the caller only ever sees one tls_conn_t. */
        return tls_attach_stream(ctx, outer, pctx, sni, timeout_sec);
    }

    int sock = tcp_connect_host(route->host, route->port, timeout_sec);
    if (sock < 0) return NULL;
    if (!proxy_handshake(sock, route->type, tgt, port, route->user,
                         route->pass, timeout_sec)) {
        close(sock);
        return NULL;
    }
    return tls_attach_socket(ctx, sock, sni, timeout_sec);
}

eapp_stream_t *proxy_stream_dial(const proxy_route_t *route, const char *host,
                                 uint16_t port, int timeout_sec,
                                 char *errmsg, size_t errsz) {
    if (errmsg && errsz) errmsg[0] = '\0';
    if (!host || !host[0] || port == 0) {
        if (errmsg && errsz) snprintf(errmsg, errsz, "Connection failed: bad target");
        return NULL;
    }

    if (!route || !route->host || !route->host[0] || route->port == 0) {
        int sock = tcp_connect_host(host, port, timeout_sec);
        if (sock < 0) {
            if (errmsg && errsz) snprintf(errmsg, errsz, "Connection failed: tcp connect");
            return NULL;
        }
        int flags = fcntl(sock, F_GETFL, 0);
        if (flags >= 0) fcntl(sock, F_SETFL, flags | O_NONBLOCK);
        int one = 1;
        setsockopt(sock, IPPROTO_TCP, TCP_NODELAY, &one, sizeof(one));
        return eapp_stream_fd(sock);
    }

    char tgt[EAPP_MAX_HOSTNAME];
    proxy_type_t type = route->type;
    if (dial_target(type, host, tgt, sizeof(tgt)) != 0) {
        if (errmsg && errsz) snprintf(errmsg, errsz, "Connection failed: DNS");
        return NULL;
    }

    if (type == PROXY_HTTPS) {
        tls_ctx_t *pctx = tls_ctx_create(1, 1);
        if (!pctx) {
            if (errmsg && errsz) snprintf(errmsg, errsz, "Connection failed: tls ctx");
            return NULL;
        }
        int sock = tcp_connect_host(route->host, route->port, timeout_sec);
        if (sock < 0) {
            tls_ctx_free(pctx);
            if (errmsg && errsz) snprintf(errmsg, errsz, "Connection failed: proxy connect");
            return NULL;
        }
        tls_conn_t *outer = tls_attach_socket(pctx, sock, route->host,
                                              timeout_sec);
        if (!outer) {
            tls_ctx_free(pctx);
            if (errmsg && errsz) snprintf(errmsg, errsz, "Connection failed: proxy tls");
            return NULL;
        }
        /* The CONNECT tunnel: target bytes ride inside the proxy's TLS. */
        if (!http_connect_tls_impl(outer, tgt, port, route->user, route->pass,
                                   handshake_deadline(timeout_sec))) {
            tls_close(outer);
            tls_ctx_free(pctx);
            if (errmsg && errsz) snprintf(errmsg, errsz, "Connection failed: proxy handshake");
            return NULL;
        }
        return eapp_stream_tls_own(outer, pctx);
    }

    int sock = tcp_connect_host(route->host, route->port, timeout_sec);
    if (sock < 0) {
        if (errmsg && errsz) snprintf(errmsg, errsz, "Connection failed: proxy connect");
        return NULL;
    }
    if (!proxy_handshake(sock, type, tgt, port, route->user, route->pass,
                         timeout_sec)) {
        close(sock);
        if (errmsg && errsz) snprintf(errmsg, errsz, "Connection failed: proxy handshake");
        return NULL;
    }
    int flags = fcntl(sock, F_GETFL, 0);
    if (flags >= 0) fcntl(sock, F_SETFL, flags | O_NONBLOCK);
    int one = 1;
    setsockopt(sock, IPPROTO_TCP, TCP_NODELAY, &one, sizeof(one));
    return eapp_stream_fd(sock);
}

/* ===== Pool-line and credential parsing ===== */

static int hex_val(int c) {
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    return -1;
}

static int credential_ok(const char *s) {
    if (!s) return 1;
    size_t n = strlen(s);
    if (n > 127) return 0;
    for (size_t i = 0; i < n; i++) {
        unsigned char c = (unsigned char)s[i];
        if (c < 0x20 || c == 0x7f) return 0;
        if (c == ' ' || c == '@' || c == '/' || c == '?' || c == '#' ||
            c == '[' || c == ']')
            return 0;
    }
    return 1;
}

static int percent_decode(const char *s, char *out, size_t outsz) {
    if (!out || outsz == 0) return -1;
    size_t o = 0;
    for (size_t i = 0; s[i]; i++) {
        unsigned char c = (unsigned char)s[i];
        if (c == '%') {
            if (!s[i + 1] || !s[i + 2]) return -1;
            int hi = hex_val((unsigned char)s[i + 1]);
            int lo = hex_val((unsigned char)s[i + 2]);
            if (hi < 0 || lo < 0) return -1;
            c = (unsigned char)((hi << 4) | lo);
            i += 2;
        }
        if (o + 1 >= outsz) return -1;
        out[o++] = (char)c;
    }
    out[o] = '\0';
    return 0;
}

static int parse_port_strict_local(const char *s, uint16_t *out) {
    if (!s || !s[0] || !out) return -1;
    unsigned long v = 0;
    for (const char *p = s; *p; p++) {
        if (*p < '0' || *p > '9') return -1;
        v = v * 10 + (unsigned long)(*p - '0');
        if (v > 65535UL) return -1;
    }
    if (v == 0) return -1;
    *out = (uint16_t)v;
    return 0;
}

static int scheme_to_type(const char *scheme, size_t len, proxy_type_t *out) {
    if ((len == 4 && strncasecmp(scheme, "http", 4) == 0))
        *out = PROXY_HTTP;
    else if (len == 5 && strncasecmp(scheme, "https", 5) == 0)
        *out = PROXY_HTTPS;
    else if (len == 6 && strncasecmp(scheme, "socks4", 6) == 0)
        *out = PROXY_SOCKS4;
    else if (len == 7 && strncasecmp(scheme, "socks4a", 7) == 0)
        *out = PROXY_SOCKS4A;
    else if (len == 6 && strncasecmp(scheme, "socks5", 6) == 0)
        *out = PROXY_SOCKS5;
    else if (len == 7 && strncasecmp(scheme, "socks5h", 7) == 0)
        *out = PROXY_SOCKS5H;
    else
        return -1;
    return 0;
}

int proxy_parse_url(const char *line, proxy_type_t *type, char *host,
                    size_t hostsz, uint16_t *port, char *user, size_t usersz,
                    char *pass, size_t passsz) {
    if (!line || !type || !host || hostsz == 0 || !port)
        return -1;
    if (user && usersz) user[0] = '\0';
    if (pass && passsz) pass[0] = '\0';

    /* Trim surrounding whitespace; internal whitespace/control is invalid. */
    const char *b = line;
    while (*b == ' ' || *b == '\t' || *b == '\r' || *b == '\n') b++;
    size_t n = strlen(b);
    while (n > 0 && (b[n - 1] == ' ' || b[n - 1] == '\t' ||
                     b[n - 1] == '\r' || b[n - 1] == '\n'))
        n--;
    if (n == 0 || n >= 1024) return -1;
    for (size_t i = 0; i < n; i++) {
        unsigned char c = (unsigned char)b[i];
        if (c < 0x20 || c == 0x7f) return -1;
    }

    char buf[1024];
    memcpy(buf, b, n);
    buf[n] = '\0';

    proxy_type_t ptype = PROXY_HTTP;
    char *authority = buf;
    char *sep = strstr(buf, "://");
    if (sep) {
        if (scheme_to_type(buf, (size_t)(sep - buf), &ptype) != 0) return -1;
        authority = sep + 3;
    } else if (strchr(buf, '/') || strchr(buf, '?') || strchr(buf, '#')) {
        return -1;
    }
    /* No path/query/fragment allowed anywhere after the scheme. */
    if (strpbrk(authority, "/?#") != NULL) return -1;

    char *at = strrchr(authority, '@');
    if (at) {
        *at = '\0';
        const char *creds = authority;
        const char *colon = strchr(creds, ':');
        char uraw[512], praw[512];
        if (colon) {
            size_t ul = (size_t)(colon - creds);
            if (ul >= sizeof(uraw)) return -1;
            memcpy(uraw, creds, ul);
            uraw[ul] = '\0';
            if (strlen(colon + 1) >= sizeof(praw)) return -1;
            snprintf(praw, sizeof(praw), "%s", colon + 1);
        } else {
            if (strlen(creds) >= sizeof(uraw)) return -1;
            snprintf(uraw, sizeof(uraw), "%s", creds);
            praw[0] = '\0';
        }
        char udec[128], pdec[128];
        if (percent_decode(uraw, udec, sizeof(udec)) != 0 ||
            percent_decode(praw, pdec, sizeof(pdec)) != 0)
            return -1;
        if (!credential_ok(udec) || !credential_ok(pdec)) return -1;
        if (!udec[0] && pdec[0]) return -1;   /* password without a user */
        if (user) {
            if (usersz == 0 || strlen(udec) >= usersz) return -1;
            snprintf(user, usersz, "%s", udec);
        }
        if (pass) {
            if (passsz == 0 || strlen(pdec) >= passsz) return -1;
            snprintf(pass, passsz, "%s", pdec);
        }
        authority = at + 1;
    }

    if (!authority[0] || authority[0] == '[') return -1;
    char *colon = strrchr(authority, ':');
    if (!colon || colon == authority) return -1;
    *colon = '\0';
    uint16_t pnum = 0;
    if (parse_port_strict_local(colon + 1, &pnum) != 0) return -1;
    char hbuf[EAPP_MAX_HOSTNAME];
    if (strlen(authority) >= sizeof(hbuf)) return -1;
    snprintf(hbuf, sizeof(hbuf), "%s", authority);
    if (!proxy_host_valid(hbuf)) return -1;
    if (strlen(hbuf) >= hostsz) return -1;
    snprintf(host, hostsz, "%s", hbuf);
    *port = pnum;
    *type = ptype;
    return 0;
}

char *proxy_urlencode_creds(const char *s, char *out, size_t outsz) {
    if (!out || outsz == 0) return NULL;
    if (!s) { out[0] = '\0'; return out; }
    size_t o = 0;
    static const char hex[] = "0123456789ABCDEF";
    for (const unsigned char *p = (const unsigned char *)s; *p; p++) {
        unsigned char c = *p;
        int unreserved = (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') ||
                         (c >= '0' && c <= '9') || c == '-' || c == '.' ||
                         c == '_' || c == '~';
        if (unreserved) {
            if (o + 1 >= outsz) return NULL;
            out[o++] = (char)c;
        } else {
            if (o + 3 >= outsz) return NULL;
            out[o++] = '%';
            out[o++] = hex[c >> 4];
            out[o++] = hex[c & 0xF];
        }
    }
    out[o] = '\0';
    return out;
}
