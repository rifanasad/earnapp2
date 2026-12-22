#define _GNU_SOURCE
#include "eapp.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdarg.h>
#include <unistd.h>
#include <fcntl.h>
#include <errno.h>
#include <time.h>
#include <pthread.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/select.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <arpa/inet.h>
#include <netdb.h>
#include <openssl/ssl.h>
#include <openssl/err.h>
#include <openssl/x509v3.h>
#include <openssl/sha.h>
#include <openssl/evp.h>
#include <openssl/rand.h>

/* ===== TLS/SSL ===== */

tls_ctx_t *tls_ctx_create(int verify_hostname, int pin_certs) {
    tls_ctx_t *tctx = calloc(1, sizeof(tls_ctx_t));
    if (!tctx) return NULL;
    
    tctx->ctx = SSL_CTX_new(TLS_client_method());
    if (!tctx->ctx) {
        free(tctx);
        return NULL;
    }
    
    tctx->verify_hostname = verify_hostname;
    if (!verify_hostname) {
        SSL_CTX_set_verify(tctx->ctx, SSL_VERIFY_NONE, NULL);
    } else {
        SSL_CTX_set_verify(tctx->ctx, SSL_VERIFY_PEER, NULL);
        SSL_CTX_set_default_verify_paths(tctx->ctx);
    }
    
    SSL_CTX_set_options(tctx->ctx, SSL_OP_NO_SSLv2 | SSL_OP_NO_SSLv3 | SSL_OP_NO_TLSv1 | SSL_OP_NO_TLSv1_1);
    return tctx;
}

void tls_ctx_free(tls_ctx_t *ctx) {
    if (ctx) {
        SSL_CTX_free(ctx->ctx);
        free(ctx);
    }
}

static int tcp_connect(const char *host, uint16_t port, int timeout_sec) {
    struct addrinfo hints = {0}, *res = NULL;
    hints.ai_family = AF_INET;
    hints.ai_socktype = SOCK_STREAM;
    
    char port_str[16];
    snprintf(port_str, sizeof(port_str), "%d", port);
    
    if (getaddrinfo(host, port_str, &hints, &res) != 0) return -1;
    
    int sock = socket(res->ai_family, res->ai_socktype, res->ai_protocol);
    if (sock < 0) { freeaddrinfo(res); return -1; }
    
    /* Set non-blocking for timeout */
    int flags = fcntl(sock, F_GETFL, 0);
    fcntl(sock, F_SETFL, flags | O_NONBLOCK);
    
    int ret = connect(sock, res->ai_addr, res->ai_addrlen);
    freeaddrinfo(res);
    
    if (ret < 0 && errno != EINPROGRESS) {
        close(sock);
        return -1;
    }
    
    if (ret == 0) {
        fcntl(sock, F_SETFL, flags);
        return sock;
    }
    
    /* Wait for connection */
    struct timeval tv = {timeout_sec, 0};
    fd_set wfds;
    FD_ZERO(&wfds);
    FD_SET(sock, &wfds);
    
    ret = select(sock + 1, NULL, &wfds, NULL, &tv);
    fcntl(sock, F_SETFL, flags);
    
    if (ret <= 0) {
        close(sock);
        return -1;
    }
    
    int so_error = 0;
    socklen_t len = sizeof(so_error);
    getsockopt(sock, SOL_SOCKET, SO_ERROR, &so_error, &len);
    if (so_error != 0) {
        close(sock);
        return -1;
    }
    
    /* Disable Nagle */
    int one = 1;
    setsockopt(sock, IPPROTO_TCP, TCP_NODELAY, &one, sizeof(one));
    
    return sock;
}

tls_conn_t *tls_connect(tls_ctx_t *ctx, const char *host, uint16_t port, int timeout_sec) {
    return tls_connect_sni(ctx, host, host, port, timeout_sec);
}

tls_conn_t *tls_connect_sni(tls_ctx_t *ctx, const char *connect_host, const char *sni_host,
                            uint16_t port, int timeout_sec) {
    int sock = tcp_connect(connect_host, port, timeout_sec);
    if (sock < 0) return NULL;

    tls_conn_t *conn = calloc(1, sizeof(tls_conn_t));
    if (!conn) { close(sock); return NULL; }

    conn->sock = sock;
    conn->ssl = SSL_new(ctx->ctx);
    if (!conn->ssl) { close(sock); free(conn); return NULL; }

    SSL_set_fd(conn->ssl, sock);
    /* SNI is ALWAYS set: verify_hostname only controls cert validation, never
     * whether the hostname is sent. Skipping SNI breaks handshakes against
     * SNI-routed fronts (Cloudflare, AWS ALB) — every handshake is then
     * rejected before any HTTP request runs. */
    if (sni_host && sni_host[0])
        SSL_set_tlsext_host_name(conn->ssl, sni_host);

    struct timeval tv = {timeout_sec, 0};
    setsockopt(sock, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
    setsockopt(sock, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv));

    int ret = SSL_connect(conn->ssl);
    if (ret != 1) {
        int err = SSL_get_error(conn->ssl, ret);
        log_debug("SSL_connect failed: %d", err);
        tls_close(conn);
        return NULL;
    }

    return conn;
}

int tls_write(tls_conn_t *conn, const void *data, size_t len) {
    int written = 0;
    while (written < (int)len) {
        int ret = SSL_write(conn->ssl, (const char*)data + written, len - written);
        if (ret <= 0) {
            int err = SSL_get_error(conn->ssl, ret);
            if (err == SSL_ERROR_WANT_WRITE || err == SSL_ERROR_WANT_READ) continue;
            return -1;
        }
        written += ret;
    }
    return written;
}

int tls_read(tls_conn_t *conn, void *buf, size_t len) {
    int ret = SSL_read(conn->ssl, buf, len);
    if (ret <= 0) {
        int err = SSL_get_error(conn->ssl, ret);
        if (err == SSL_ERROR_WANT_READ || err == SSL_ERROR_WANT_WRITE) return 0;
        /* SSL_ERROR_ZERO_RETURN = clean close_notify; SSL_ERROR_SYSCALL with
         * ret==0 = peer closed without close_notify (EOF). Both are fatal. */
        return -1;
    }
    return ret;
}

int tls_read_until(tls_conn_t *conn, buf_t *buf, const char *marker, size_t max_len) {
    size_t marker_len = strlen(marker);
    char tmp[1024];
    
    while (buf->len < max_len) {
        int ret = tls_read(conn, tmp, sizeof(tmp));
        if (ret <= 0) {
            if (ret == 0) continue;
            return -1;
        }
        if (buf_append(buf, tmp, ret) != 0) return -1;
        
        if (buf->len >= marker_len) {
            char *found = memmem(buf->data, buf->len, marker, marker_len);
            if (found) return (int)(found - (char*)buf->data + marker_len);
        }
    }
    return -1;
}

void tls_close(tls_conn_t *conn) {
    if (conn) {
        if (conn->ssl) {
            SSL_shutdown(conn->ssl);
            SSL_free(conn->ssl);
        }
        if (conn->sock >= 0) close(conn->sock);
        buf_free(&conn->ws_pending);
        free(conn);
    }
}

/* ===== HTTP Client ===== */
int http_request(tls_conn_t *conn, const char *method, const char *path,
                 const char *host, const char *content_type,
                 const void *body, size_t body_len,
                 const char *user_agent, http_resp_t *resp) {
    /* Zeroing every entry point: the caller may reuse the struct and a stale
     * pointer left behind would be freed twice (or leak). */
    http_resp_free(resp);
    memset(resp, 0, sizeof(*resp));

    /* Initialize response early so http_resp_free() is safe on any error path */
    resp->status_code = 0;
    if (buf_init(&resp->headers, 128) != 0) return -1;
    if (buf_init(&resp->body, 128) != 0) { buf_free(&resp->headers); return -1; }
    
    buf_t req;
    if (buf_init(&req, 1024) != 0) { http_resp_free(resp); return -1; }
    
    buf_append_str(&req, method);
    buf_append_str(&req, " ");
    buf_append_str(&req, path);
    buf_append_str(&req, " HTTP/1.1\r\n");
    buf_append_str(&req, "Host: ");
    buf_append_str(&req, host);
    buf_append_str(&req, "\r\n");
    buf_append_str(&req, "User-Agent: ");
    buf_append_str(&req, user_agent ? user_agent : EAPP_UA);
    buf_append_str(&req, "\r\n");
    buf_append_str(&req, "Connection: close\r\n");
    
    if (content_type && body_len > 0) {
        buf_append_str(&req, "Content-Type: ");
        buf_append_str(&req, content_type);
        buf_append_str(&req, "\r\n");
        char cl[64];
        snprintf(cl, sizeof(cl), "Content-Length: %zu\r\n", body_len);
        buf_append_str(&req, cl);
    }
    
    buf_append_str(&req, "\r\n");
    if (body && body_len > 0) {
        buf_append(&req, body, body_len);
    }
    
    if (tls_write(conn, req.data, req.len) != (int)req.len) {
        buf_free(&req);
        http_resp_free(resp);
        return -1;
    }
    buf_free(&req);
    
    /* Read response */
    buf_t resp_buf;
    buf_init(&resp_buf, 4096);
    
    char buf[4096];
    int ret;
    while ((ret = tls_read(conn, buf, sizeof(buf))) > 0) {
        buf_append(&resp_buf, buf, ret);
    }
    
    if (resp_buf.len == 0) {
        buf_free(&resp_buf);
        http_resp_free(resp);
        return -1;
    }
    
    /* Parse status line */
    char *status_line = resp_buf.data;
    char *header_end = memmem(resp_buf.data, resp_buf.len, "\r\n\r\n", 4);
    if (!header_end) {
        buf_free(&resp_buf);
        http_resp_free(resp);
        return -1;
    }
    
    *header_end = '\0';
    header_end += 4;
    
    resp->status_code = 0;
    sscanf(status_line, "HTTP/1.1 %d", &resp->status_code);
    
    /* Grow in place: buf_init here would leak the buffers allocated above. */
    if (buf_append(&resp->headers, resp_buf.data, header_end - (char*)resp_buf.data) != 0) {
        buf_free(&resp_buf);
        http_resp_free(resp);
        return -1;
    }
    
    if (buf_append(&resp->body, header_end, resp_buf.len - (header_end - (char*)resp_buf.data)) != 0) {
        buf_free(&resp_buf);
        http_resp_free(resp);
        return -1;
    }
    
    /* Ensure null termination for callers that use string functions (strtok, strstr) */
    if (resp->body.len < resp->body.capacity) resp->body.data[resp->body.len] = '\0';
    if (resp->headers.len < resp->headers.capacity) resp->headers.data[resp->headers.len] = '\0';
    
    buf_free(&resp_buf);
    return 0;
}

void http_resp_free(http_resp_t *resp) {
    buf_free(&resp->headers);
    buf_free(&resp->body);
}

