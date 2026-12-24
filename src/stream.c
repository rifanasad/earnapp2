/* stream.c — byte-stream transport abstraction.
 *
 * The data plane relays bytes between the tunnel mux and a target. Usually
 * that target is a plain TCP socket (direct, or after a SOCKS/HTTP CONNECT
 * handshake), but an https:// proxy carries exactly those same bytes inside
 * its TLS record stream, so the relay needs one interface over both.
 *
 * Semantics are deliberately identical for the two backends:
 *   recv: >0 bytes, 0 = nothing available yet (retry), -1 = EOF/fatal
 *   send: >0 bytes, 0 = would block (retry), -1 = fatal
 * so a caller never has to know which transport it is holding. */

#define _GNU_SOURCE
#include "eapp.h"

#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <errno.h>
#include <poll.h>
#include <sys/socket.h>

#define STREAM_POLL_SLICE_MS 250

/* ===== TCP socket backend ===== */

typedef struct { int fd; } sock_impl_t;

static ssize_t sock_recv(eapp_stream_t *s, void *buf, size_t len) {
    sock_impl_t *im = (sock_impl_t *)s->impl;
    if (!im || im->fd < 0 || !buf || len == 0) return -1;
    ssize_t n = recv(im->fd, buf, len, 0);
    if (n > 0) return n;
    if (n == 0) return -1;                        /* peer closed */
    if (errno == EINTR) return 0;                 /* retry */
    if (errno == EAGAIN || errno == EWOULDBLOCK) return 0;
    return -1;
}

static ssize_t sock_send(eapp_stream_t *s, const void *buf, size_t len) {
    sock_impl_t *im = (sock_impl_t *)s->impl;
    if (!im || im->fd < 0 || (!buf && len)) return -1;
    if (len == 0) return 0;
    ssize_t n = send(im->fd, buf, len, MSG_NOSIGNAL);
    if (n >= 0) return n;
    if (errno == EINTR) return 0;
    if (errno == EAGAIN || errno == EWOULDBLOCK) return 0;
    return -1;
}

static void sock_destroy(eapp_stream_t *s) {
    sock_impl_t *im = (sock_impl_t *)s->impl;
    if (im) {
        if (im->fd >= 0) close(im->fd);
        free(im);
    }
    free(s);
}

static const eapp_stream_ops_t sock_ops = {
    sock_recv, sock_send, sock_destroy, NULL
};

eapp_stream_t *eapp_stream_fd(int fd) {
    if (fd < 0) return NULL;
    eapp_stream_t *s = calloc(1, sizeof(*s));
    sock_impl_t *im = calloc(1, sizeof(*im));
    if (!s || !im) {
        free(s);
        free(im);
        close(fd);
        return NULL;
    }
    im->fd = fd;
    s->ops = &sock_ops;
    s->impl = im;
    s->fd = fd;
    return s;
}

/* ===== TLS backend (https:// proxy tunnels) =====
 * Two ownership modes: a borrowed session (the caller keeps owning it and
 * closes it after the stream) and an owned one (destroy() closes the session
 * and frees its context) for the tunnels proxy_stream_dial() builds. */

typedef struct {
    tls_conn_t *conn;
    tls_ctx_t *ctx;      /* NULL when borrowed */
} tls_impl_t;

static ssize_t tls_recv(eapp_stream_t *s, void *buf, size_t len) {
    tls_impl_t *im = (tls_impl_t *)s->impl;
    if (!im || !im->conn) return -1;
    return (ssize_t)tls_read(im->conn, buf, len);
}

static ssize_t tls_send(eapp_stream_t *s, const void *buf, size_t len) {
    tls_impl_t *im = (tls_impl_t *)s->impl;
    if (!im || !im->conn) return -1;
    return (ssize_t)tls_try_write(im->conn, buf, len);
}

static void tls_destroy(eapp_stream_t *s) {
    tls_impl_t *im = (tls_impl_t *)s->impl;
    if (im) {
        if (im->conn) tls_close(im->conn);
        if (im->ctx) tls_ctx_free(im->ctx);
        free(im);
    }
    free(s);
}

static size_t tls_pending(eapp_stream_t *s) {
    tls_impl_t *im = (tls_impl_t *)s->impl;
    if (!im || !im->conn || !im->conn->ssl) return 0;
    int n = SSL_pending(im->conn->ssl);
    return n > 0 ? (size_t)n : 0;
}

static void tls_destroy_borrowed(eapp_stream_t *s) {
    /* The TLS session is owned elsewhere; only the wrapper goes away. */
    tls_impl_t *im = (tls_impl_t *)s->impl;
    free(im);
    free(s);
}

static const eapp_stream_ops_t tls_ops = {
    tls_recv, tls_send, tls_destroy, tls_pending
};

static const eapp_stream_ops_t tls_borrow_ops = {
    tls_recv, tls_send, tls_destroy_borrowed, tls_pending
};

static eapp_stream_t *stream_tls_new(tls_conn_t *conn, tls_ctx_t *ctx,
                                     const eapp_stream_ops_t *ops) {
    if (!conn) return NULL;
    eapp_stream_t *s = calloc(1, sizeof(*s));
    tls_impl_t *im = calloc(1, sizeof(*im));
    if (!s || !im) {
        free(s);
        free(im);
        return NULL;
    }
    im->conn = conn;
    im->ctx = ctx;
    s->ops = ops;
    s->impl = im;
    s->fd = tls_poll_fd(conn);
    return s;
}

eapp_stream_t *eapp_stream_tls(tls_conn_t *conn) {
    return stream_tls_new(conn, NULL, &tls_borrow_ops);
}

eapp_stream_t *eapp_stream_tls_own(tls_conn_t *conn, tls_ctx_t *ctx) {
    return stream_tls_new(conn, ctx, &tls_ops);
}

/* ===== Common surface ===== */

void eapp_stream_destroy(eapp_stream_t *s) {
    if (!s) return;
    if (s->ops && s->ops->destroy) s->ops->destroy(s);
    else free(s);
}

ssize_t eapp_stream_recv(eapp_stream_t *s, void *buf, size_t len) {
    if (!s || !s->ops || !s->ops->recv) return -1;
    return s->ops->recv(s, buf, len);
}

ssize_t eapp_stream_send(eapp_stream_t *s, const void *buf, size_t len) {
    if (!s || !s->ops || !s->ops->send) return -1;
    return s->ops->send(s, buf, len);
}

int eapp_stream_fd_of(const eapp_stream_t *s) {
    return s ? s->fd : -1;
}

int eapp_stream_has_pending(const eapp_stream_t *s) {
    if (!s || !s->ops || !s->ops->pending) return 0;
    return s->ops->pending((eapp_stream_t *)s) > 0;
}

int eapp_stream_wait(eapp_stream_t *s, short events, int timeout_ms) {
    if (!s || s->fd < 0) return 0;
    uint64_t deadline = time_ms() + (timeout_ms > 0 ? (uint64_t)timeout_ms : 0);
    for (;;) {
        if (daemon_shutting_down()) return -1;
        int slice = STREAM_POLL_SLICE_MS;
        if (timeout_ms > 0) {
            uint64_t now = time_ms();
            if (now >= deadline) return 0;
            uint64_t remain = deadline - now;
            if (remain < (uint64_t)slice) slice = (int)remain;
        }
        struct pollfd pfd = { .fd = s->fd, .events = events };
        int pr = poll(&pfd, 1, slice);
        if (pr > 0)
            return (pfd.revents & (events | POLLHUP | POLLERR)) ? 1 : 0;
        if (pr == 0) continue;
        if (errno == EINTR) continue;
        return -1;
    }
}