#define _GNU_SOURCE
#include "mock_server.h"
#include "test_cert.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <errno.h>
#include <pthread.h>
#include <stdatomic.h>
#include <poll.h>
#include <sys/socket.h>
#include <netinet/in.h>
#include <arpa/inet.h>
#include <openssl/err.h>
#include <openssl/pem.h>

struct mock_server {
    int listen_fd;
    int use_tls;
    atomic_int stop;
    uint16_t port;
    SSL_CTX *ctx;
    mock_handler_fn fn;
    void *arg;
    pthread_t thread;
};

static SSL_CTX *server_ctx_from_embedded_cert(void) {
    SSL_CTX *ctx = SSL_CTX_new(TLS_server_method());
    if (!ctx) return NULL;

    BIO *cbio = BIO_new_mem_buf(TEST_CERT_PEM, -1);
    X509 *cert = cbio ? PEM_read_bio_X509(cbio, NULL, NULL, NULL) : NULL;
    if (cbio) BIO_free(cbio);

    BIO *kbio = BIO_new_mem_buf(TEST_KEY_PEM, -1);
    EVP_PKEY *key = kbio ? PEM_read_bio_PrivateKey(kbio, NULL, NULL, NULL) : NULL;
    if (kbio) BIO_free(kbio);

    if (!cert || !key || SSL_CTX_use_certificate(ctx, cert) != 1 ||
        SSL_CTX_use_PrivateKey(ctx, key) != 1 || SSL_CTX_check_private_key(ctx) != 1) {
        SSL_CTX_free(ctx);
        ctx = NULL;
    }
    X509_free(cert);
    EVP_PKEY_free(key);
    return ctx;
}

static void *server_thread(void *p) {
    mock_server_t *srv = (mock_server_t *)p;
    while (!atomic_load(&srv->stop)) {
        struct pollfd pfd = { .fd = srv->listen_fd, .events = POLLIN };
        int pr = poll(&pfd, 1, 50);
        if (pr <= 0) continue;
        int cfd = accept(srv->listen_fd, NULL, NULL);
        if (cfd < 0) {
            if (errno == EINTR) continue;
            break;
        }
        struct timeval tv = { 5, 0 };
        setsockopt(cfd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
        setsockopt(cfd, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv));

        SSL *ssl = NULL;
        if (srv->use_tls && srv->ctx) {
            ssl = SSL_new(srv->ctx);
            if (!ssl) { close(cfd); continue; }
            SSL_set_fd(ssl, cfd);
            if (SSL_accept(ssl) != 1) {
                SSL_free(ssl);
                close(cfd);
                continue;
            }
        }
        srv->fn(srv->arg, cfd, ssl);
        if (ssl) {
            SSL_shutdown(ssl);
            SSL_free(ssl);
        }
        close(cfd);
    }
    return NULL;
}

mock_server_t *mock_server_start(int use_tls, mock_handler_fn fn, void *arg,
                                 uint16_t *port_out) {
    if (!fn) return NULL;
    mock_server_t *srv = calloc(1, sizeof(*srv));
    if (!srv) return NULL;
    srv->fn = fn;
    srv->arg = arg;
    srv->use_tls = use_tls;
    srv->listen_fd = -1;
    atomic_init(&srv->stop, 0);

    if (use_tls) {
        srv->ctx = server_ctx_from_embedded_cert();
        if (!srv->ctx) { free(srv); return NULL; }
    }

    int fd = socket(AF_INET, SOCK_STREAM, 0);
    if (fd < 0) {
        SSL_CTX_free(srv->ctx);
        free(srv);
        return NULL;
    }
    int one = 1;
    setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one));

    struct sockaddr_in addr = {0};
    addr.sin_family = AF_INET;
    addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    addr.sin_port = 0;
    socklen_t alen = sizeof(addr);
    if (bind(fd, (struct sockaddr *)&addr, sizeof(addr)) != 0 ||
        listen(fd, 4) != 0 ||
        getsockname(fd, (struct sockaddr *)&addr, &alen) != 0) {
        close(fd);
        SSL_CTX_free(srv->ctx);
        free(srv);
        return NULL;
    }
    srv->listen_fd = fd;
    srv->port = ntohs(addr.sin_port);
    if (pthread_create(&srv->thread, NULL, server_thread, srv) != 0) {
        close(fd);
        SSL_CTX_free(srv->ctx);
        free(srv);
        return NULL;
    }
    if (port_out) *port_out = srv->port;
    return srv;
}

void mock_server_stop(mock_server_t *srv) {
    if (!srv) return;
    atomic_store(&srv->stop, 1);
    pthread_join(srv->thread, NULL);
    close(srv->listen_fd);
    SSL_CTX_free(srv->ctx);
    free(srv);
}

int mock_write_all(int fd, SSL *ssl, const void *data, size_t len) {
    const unsigned char *p = (const unsigned char *)data;
    size_t off = 0;
    while (off < len) {
        int n;
        if (ssl) {
            n = SSL_write(ssl, p + off, (int)(len - off));
        } else {
            n = (int)send(fd, p + off, len - off, MSG_NOSIGNAL);
        }
        if (n <= 0) {
            if (n < 0 && errno == EINTR) continue;
            return -1;
        }
        off += (size_t)n;
    }
    return 0;
}

int mock_read_http_request(int fd, SSL *ssl, char *buf, size_t buflen) {
    if (!buf || buflen < 2) return -1;
    size_t pos = 0;
    buf[0] = '\0';
    while (pos + 1 < buflen) {
        int n;
        if (ssl) {
            n = SSL_read(ssl, buf + pos, (int)(buflen - 1 - pos));
        } else {
            n = (int)recv(fd, buf + pos, buflen - 1 - pos, 0);
        }
        if (n <= 0) {
            if (n < 0 && errno == EINTR) continue;
            return -1;
        }
        pos += (size_t)n;
        buf[pos] = '\0';
        if (memmem(buf, pos, "\r\n\r\n", 4) != NULL) return (int)pos;
    }
    return -1;
}
