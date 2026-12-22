#define _GNU_SOURCE
#include "eapp.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <errno.h>
#include <unistd.h>
#include <fcntl.h>
#include <poll.h>
#include <sys/socket.h>
#include <netinet/in.h>
#include <arpa/inet.h>

/* ===== Proxy handshakes =====
 * Both handshakes run on a temporarily non-blocking socket with one absolute
 * deadline for the whole exchange and poll in short slices so daemon shutdown
 * aborts stalled/dribbling proxies promptly. Every read/write is looped until
 * complete (or timeout/EOF) so a proxy that dribbles bytes or returns a
 * truncated response cannot desynchronise the stream or leave us acting on a
 * partially-read reply. */

#define HANDSHAKE_POLL_SLICE_MS 250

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

static int socks5_handshake_impl(int sock, const char *target_host,
                                 uint16_t target_port, uint64_t deadline) {
    /* Method selection: no authentication. */
    const unsigned char hello[3] = {0x05, 0x01, 0x00};
    if (send_all(sock, hello, sizeof(hello), deadline) != 0) return 0;

    unsigned char resp[4];
    if (recv_exact(sock, resp, 2, deadline) != 0) return 0;
    if (resp[0] != 0x05 || resp[1] != 0x00) return 0;

    /* Build CONNECT request. Use ATYP 1/4 for IP literals so servers that
     * reject remote DNS for IP strings still work, domain otherwise. */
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
            log_warn("socks5: refusing invalid target host length (%zu)", host_len);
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
     * though we discard it) so no bytes are left to desync TLS. */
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

static int http_connect_impl(int sock, const char *target_host,
                             uint16_t target_port, uint64_t deadline) {
    char req[1024];
    int len = snprintf(req, sizeof(req),
        "CONNECT %s:%u HTTP/1.1\r\n"
        "Host: %s:%u\r\n"
        "Proxy-Connection: keep-alive\r\n"
        "\r\n",
        target_host, (unsigned)target_port, target_host, (unsigned)target_port);
    if (len <= 0 || len >= (int)sizeof(req)) return 0;
    if (send_all(sock, req, (size_t)len, deadline) != 0) return 0;

    char buf[4096];
    size_t pos = 0;
    int header_done = 0;
    while (pos < sizeof(buf) - 1) {
        if (daemon_shutting_down()) return 0;
        ssize_t n = recv(sock, buf + pos, sizeof(buf) - 1 - pos, 0);
        if (n > 0) {
            pos += (size_t)n;
            buf[pos] = '\0';
            if (memmem(buf, pos, "\r\n\r\n", 4) != NULL) {
                header_done = 1;
                break;
            }
            continue;
        }
        if (n == 0) return 0;
        if (errno == EINTR) continue;
        if (errno == EAGAIN || errno == EWOULDBLOCK) {
            if (handshake_wait(sock, POLLIN, deadline) != 1) return 0;
            continue;
        }
        return 0;
    }
    if (!header_done) return 0;

    /* Status line: HTTP/1.x SP NNN ... */
    if (pos < 12 || strncmp(buf, "HTTP/", 5) != 0) return 0;
    char *sp = memchr(buf, ' ', pos);
    if (!sp) return 0;
    char *endp = NULL;
    long code = strtol(sp + 1, &endp, 10);
    if (endp == sp + 1 || code != 200) {
        log_debug("http_connect: rejected status=%ld", code);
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

int socks5_handshake(int sock, const char *target_host, uint16_t target_port, int timeout_sec) {
    if (sock < 0 || !target_host || !target_host[0] || target_port == 0) return 0;
    int orig_flags = 0;
    if (handshake_begin(sock, &orig_flags) != 0) return 0;
    int ok = socks5_handshake_impl(sock, target_host, target_port,
                                   handshake_deadline(timeout_sec));
    fcntl(sock, F_SETFL, orig_flags);
    return ok;
}

int http_connect_handshake(int sock, const char *target_host, uint16_t target_port, int timeout_sec) {
    if (sock < 0 || !target_host || !target_host[0] || target_port == 0) return 0;
    int orig_flags = 0;
    if (handshake_begin(sock, &orig_flags) != 0) return 0;
    int ok = http_connect_impl(sock, target_host, target_port,
                               handshake_deadline(timeout_sec));
    fcntl(sock, F_SETFL, orig_flags);
    return ok;
}
