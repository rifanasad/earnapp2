#define _GNU_SOURCE
#include "eapp.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdarg.h>
#include <ctype.h>
#include <unistd.h>
#include <fcntl.h>
#include <errno.h>
#include <time.h>
#include <pthread.h>
#include <poll.h>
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
#include <openssl/crypto.h>

/* ===== Low-level socket helpers ===== */

/* Wait for events on fd up to timeout_ms. Returns 1 ready, 0 timeout, -1 error
 * (EINTR is handled internally by recomputing the remaining time). Polls in
 * short slices so a daemon shutdown aborts long network waits promptly. */
static int wait_fd(int fd, short events, int timeout_ms) {
    if (fd < 0) return -1;
    uint64_t deadline = time_ms() + (timeout_ms > 0 ? (uint64_t)timeout_ms : 0);
    for (;;) {
        if (daemon_shutting_down()) { errno = ESHUTDOWN; return -1; }
        int slice = 250;
        if (timeout_ms > 0) {
            uint64_t now = time_ms();
            if (now >= deadline) return 0;
            uint64_t remain = deadline - now;
            if (remain < (uint64_t)slice) slice = (int)remain;
        }
        struct pollfd pfd = { .fd = fd, .events = events };
        int pr = poll(&pfd, 1, slice);
        if (pr > 0) {
            if (pfd.revents & (events | POLLHUP | POLLERR)) return 1;
            return 0;
        }
        if (pr == 0) continue;
        if (errno == EINTR) continue;
        return -1;
    }
}

/* ===== Local SPKI pin rules (EAPP_TLS_SPKI_PINS) =====
 * Format: "host=base64_sha256_spki[,base64_sha256_spki...];..." (newlines also
 * separate rules). Each pin is the padded base64 SHA-256 of the DER
 * SubjectPublicKeyInfo of a certificate in the verified chain:
 *   openssl x509 -pubkey -noout | openssl pkey -pubin -outform DER |
 *   openssl dgst -sha256 -binary | openssl enc -base64
 * Host matching is case-insensitive against the SNI/verified hostname; "*" is
 * the fallback when no exact host rule exists. Any malformed, non-canonical or
 * oversized config rejects the whole pin store so a typo can never silently
 * disable pinning. */

#define TLS_PIN_MAX_RULES 32
#define TLS_PIN_MAX_PINS  8
#define TLS_PIN_B64_LEN   44
#define TLS_PIN_ENV_MAX   8192

typedef struct {
    char host[EAPP_MAX_HOSTNAME];
    unsigned char pins[TLS_PIN_MAX_PINS][32];
    int pin_count;
} tls_pin_rule_t;

struct tls_pin_store {
    tls_pin_rule_t rules[TLS_PIN_MAX_RULES];
    int rule_count;
};

static char *tls_trim(char *s) {
    while (*s && isspace((unsigned char)*s)) s++;
    size_t n = strlen(s);
    while (n > 0 && isspace((unsigned char)s[n - 1])) s[--n] = '\0';
    return s;
}

/* Decode one padded base64 SHA-256 digest (44 chars -> 32 bytes) and reject
 * non-canonical encodings (stray bits in the final quantum). */
static int tls_b64_pin_decode(const char *s, unsigned char out[32]) {
    if (!s || strlen(s) != TLS_PIN_B64_LEN || s[TLS_PIN_B64_LEN - 1] != '=')
        return -1;
    unsigned char tmp[TLS_PIN_B64_LEN];
    int n = EVP_DecodeBlock(tmp, (const unsigned char *)s, TLS_PIN_B64_LEN);
    if (n != 33) return -1;
    unsigned char re[TLS_PIN_B64_LEN + 4];
    int rn = EVP_EncodeBlock(re, tmp, 32);
    if (rn != TLS_PIN_B64_LEN || memcmp(re, s, TLS_PIN_B64_LEN) != 0)
        return -1;
    memcpy(out, tmp, 32);
    return 0;
}

static int tls_pin_host_valid(const char *host) {
    size_t n = strlen(host);
    if (n == 0 || n >= EAPP_MAX_HOSTNAME) return 0;
    if (strcmp(host, "*") == 0) return 1;
    for (size_t i = 0; i < n; i++) {
        unsigned char c = (unsigned char)host[i];
        if (!(isalnum(c) || c == '.' || c == '-' || c == '_')) return 0;
    }
    return 1;
}

/* Returns NULL with *err_reason == NULL when EAPP_TLS_SPKI_PINS is unset or
 * empty (no local rules). Any non-empty value that cannot be parsed cleanly
 * returns NULL with a reason so the caller can fail closed. */
static tls_pin_store_t *tls_pin_store_load(const char **err_reason) {
    *err_reason = NULL;
    const char *env = getenv("EAPP_TLS_SPKI_PINS");
    if (!env || !env[0]) return NULL;
    if (strlen(env) > TLS_PIN_ENV_MAX) {
        *err_reason = "EAPP_TLS_SPKI_PINS too long";
        return NULL;
    }
    tls_pin_store_t *store = calloc(1, sizeof(*store));
    if (!store) { *err_reason = "out of memory"; return NULL; }
    char *copy = strdup(env);
    if (!copy) { free(store); *err_reason = "out of memory"; return NULL; }

    char *save = NULL;
    for (char *rule = strtok_r(copy, ";\n", &save); rule;
         rule = strtok_r(NULL, ";\n", &save)) {
        char *trimmed = tls_trim(rule);
        if (!trimmed[0]) continue;
        char *eq = strchr(trimmed, '=');
        if (!eq) { *err_reason = "rule missing host=pin"; goto fail; }
        *eq = '\0';
        char *host = tls_trim(trimmed);
        char *pinlist = tls_trim(eq + 1);
        if (!tls_pin_host_valid(host)) {
            *err_reason = "invalid host in pin rule";
            goto fail;
        }
        if (!pinlist[0]) { *err_reason = "empty pin list"; goto fail; }

        tls_pin_rule_t *r = NULL;
        for (int i = 0; i < store->rule_count; i++) {
            if (strcasecmp(store->rules[i].host, host) == 0) {
                r = &store->rules[i];
                break;
            }
        }
        if (!r) {
            if (store->rule_count >= TLS_PIN_MAX_RULES) {
                *err_reason = "too many pin rules";
                goto fail;
            }
            r = &store->rules[store->rule_count++];
            memset(r, 0, sizeof(*r));
            for (size_t i = 0; host[i]; i++)
                r->host[i] = (char)tolower((unsigned char)host[i]);
        }

        int pins_in_rule = 0;
        int commas = 0;
        for (const char *q = pinlist; *q; q++) if (*q == ',') commas++;
        char *psave = NULL;
        for (char *tok = strtok_r(pinlist, ",", &psave); tok;
             tok = strtok_r(NULL, ",", &psave)) {
            char *p = tls_trim(tok);
            if (!p[0]) { *err_reason = "empty SPKI pin"; goto fail; }
            pins_in_rule++;
            unsigned char key[32];
            if (tls_b64_pin_decode(p, key) != 0) {
                *err_reason = "invalid SPKI pin (want padded base64 SHA-256)";
                goto fail;
            }
            if (r->pin_count >= TLS_PIN_MAX_PINS) {
                *err_reason = "too many pins for host";
                goto fail;
            }
            memcpy(r->pins[r->pin_count++], key, 32);
        }
        /* Reject empty list entries and trailing commas instead of silently
         * discarding them: a typo must not weaken a pin rule. */
        if (pins_in_rule == 0 || pins_in_rule != commas + 1) {
            *err_reason = "empty SPKI pin";
            goto fail;
        }
    }
    free(copy);
    if (store->rule_count == 0) {
        free(store);
        *err_reason = "no pin rules in EAPP_TLS_SPKI_PINS";
        return NULL;
    }
    return store;

fail:
    free(copy);
    free(store);
    return NULL;
}

/* ===== TLS Context ===== */

tls_ctx_t *tls_ctx_create(int verify_hostname, int pin_certs) {
    if (pin_certs && !verify_hostname) {
        log_warn("TLS: pin_certs requires verify_hostname; refusing insecure pin context");
        return NULL;
    }
    tls_ctx_t *tctx = calloc(1, sizeof(tls_ctx_t));
    if (!tctx) return NULL;

    if (pin_certs) {
        const char *err = NULL;
        tctx->pins = tls_pin_store_load(&err);
        if (!tctx->pins && err) {
            log_warn("TLS: invalid EAPP_TLS_SPKI_PINS: %s", err);
            free(tctx);
            return NULL;
        }
    }

    tctx->ctx = SSL_CTX_new(TLS_client_method());
    if (!tctx->ctx) {
        free(tctx->pins);
        free(tctx);
        return NULL;
    }

    tctx->verify_hostname = verify_hostname;
    tctx->pin_certs = pin_certs;
    if (!verify_hostname) {
        SSL_CTX_set_verify(tctx->ctx, SSL_VERIFY_NONE, NULL);
    } else {
        SSL_CTX_set_verify(tctx->ctx, SSL_VERIFY_PEER, NULL);
        if (SSL_CTX_set_default_verify_paths(tctx->ctx) != 1)
            log_warn("TLS: SSL_CTX_set_default_verify_paths failed");
    }

    /* TLS 1.2+ only; OpenSSL rejects SSLv3/TLS1.0/1.1 handshakes. */
    SSL_CTX_set_min_proto_version(tctx->ctx, TLS1_2_VERSION);
#ifdef SSL_OP_NO_COMPRESSION
    SSL_CTX_set_options(tctx->ctx, SSL_OP_NO_COMPRESSION);
#endif
    return tctx;
}

void tls_ctx_free(tls_ctx_t *ctx) {
    if (ctx) {
        if (ctx->ctx) SSL_CTX_free(ctx->ctx);
        free(ctx->pins);
        free(ctx);
    }
}

/* ===== TCP connect with multi-address fallback ===== */

int tcp_connect_host(const char *host, uint16_t port, int timeout_sec) {
    if (!host || !host[0] || port == 0) return -1;
    if (timeout_sec <= 0) timeout_sec = 8;
    if (timeout_sec > 60) timeout_sec = 60;
    int budget_ms = timeout_sec * 1000;
    uint64_t deadline = time_ms() + (uint64_t)budget_ms;

    char port_str[16];
    snprintf(port_str, sizeof(port_str), "%u", port);

    dns_addr_t addrs[DNS_MAX_ADDRS];
    int naddrs = dns_resolve_addrs(host, port_str, AF_UNSPEC, SOCK_STREAM,
                                   addrs, DNS_MAX_ADDRS, budget_ms, 0);
    if (naddrs <= 0) {
        if (errno == 0) errno = daemon_shutting_down() ? ESHUTDOWN : EHOSTUNREACH;
        return -1;
    }

    int last_errno = 0;
    int sock = -1;

    for (int i = 0; i < naddrs; i++) {
        if (daemon_shutting_down()) break;
        uint64_t t = time_ms();
        if (t >= deadline) break;
        int remain_ms = (int)(deadline - t);

        int fd = socket(addrs[i].family, addrs[i].socktype, addrs[i].protocol);
        if (fd < 0) { last_errno = errno; continue; }

        int flags = fcntl(fd, F_GETFL, 0);
        if (flags < 0 || fcntl(fd, F_SETFL, flags | O_NONBLOCK) < 0) {
            last_errno = errno;
            close(fd);
            continue;
        }

        int ret = connect(fd, (struct sockaddr *)&addrs[i].addr, addrs[i].addrlen);
        if (ret < 0 && errno != EINPROGRESS) {
            last_errno = errno;
            close(fd);
            continue;
        }
        if (ret != 0) {
            int pr = wait_fd(fd, POLLOUT, remain_ms);
            if (pr <= 0) {
                last_errno = pr == 0 ? ETIMEDOUT : errno;
                close(fd);
                continue;
            }
            int so_error = 0;
            socklen_t slen = sizeof(so_error);
            if (getsockopt(fd, SOL_SOCKET, SO_ERROR, &so_error, &slen) != 0 ||
                so_error != 0) {
                last_errno = so_error ? so_error : errno;
                close(fd);
                continue;
            }
        }
        if (fcntl(fd, F_SETFL, flags) < 0) {
            last_errno = errno;
            close(fd);
            continue;
        }
        int one = 1;
        setsockopt(fd, IPPROTO_TCP, TCP_NODELAY, &one, sizeof(one));
        sock = fd;
        break;
    }

    if (sock < 0) {
        if (daemon_shutting_down()) errno = ESHUTDOWN;
        else errno = last_errno ? last_errno : ETIMEDOUT;
    }
    return sock;
}

/* ===== SPKI pin enforcement ===== */

static int tls_spki_sha256(const X509 *cert, unsigned char out[32]) {
    if (!cert) return -1;
    EVP_PKEY *pk = X509_get0_pubkey(cert);
    if (!pk) return -1;
    int len = i2d_PUBKEY(pk, NULL);
    if (len <= 0 || len > 8192) return -1;
    unsigned char *der = malloc((size_t)len);
    if (!der) return -1;
    unsigned char *p = der;
    int written = i2d_PUBKEY(pk, &p);
    int ok = (written == len);
    if (ok) SHA256(der, (size_t)len, out);
    free(der);
    return ok ? 0 : -1;
}

/* Exact host rule wins; "*" applies only when no exact rule matched (and also
 * covers an absent SNI host so a wildcard rule cannot be bypassed). */
static const tls_pin_rule_t *tls_pin_rule_for(const tls_ctx_t *ctx, const char *host) {
    if (!ctx || !ctx->pin_certs || !ctx->pins) return NULL;
    const tls_pin_rule_t *wild = NULL;
    for (int i = 0; i < ctx->pins->rule_count; i++) {
        const tls_pin_rule_t *r = &ctx->pins->rules[i];
        if (strcmp(r->host, "*") == 0) { wild = r; continue; }
        if (host && host[0] && strcasecmp(r->host, host) == 0) return r;
    }
    return wild;
}

static int tls_rule_accepts_cert(const tls_pin_rule_t *rule, const X509 *cert) {
    unsigned char digest[32];
    if (tls_spki_sha256(cert, digest) != 0) return 0;
    int hit = 0;
    for (int i = 0; i < rule->pin_count && i < TLS_PIN_MAX_PINS; i++)
        if (CRYPTO_memcmp(digest, rule->pins[i], 32) == 0) hit = 1;
    return hit;
}

static int tls_spki_pins_check(const tls_ctx_t *ctx, SSL *ssl, const char *host) {
    if (!ctx || !ctx->pin_certs) return 1;
    const tls_pin_rule_t *rule = tls_pin_rule_for(ctx, host);
    if (!rule) return 1; /* host not pinned: CA + hostname verification stands */
    if (ctx->verify_hostname && SSL_get_verify_result(ssl) != X509_V_OK) {
        log_warn("TLS: certificate verification failed before SPKI pin check");
        return 0;
    }
    int matched = 0;
    STACK_OF(X509) *chain = SSL_get0_verified_chain(ssl);
    int n = chain ? sk_X509_num(chain) : 0;
    for (int i = 0; i < n; i++) {
        const X509 *cert = sk_X509_value(chain, i);
        if (tls_rule_accepts_cert(rule, cert)) matched = 1;
    }
    if (n == 0) {
        /* No verified chain object: fall back to the authenticated leaf only.
         * Never scan SSL_get_peer_cert_chain() here: those are the raw
         * peer-supplied certificates and an attacker can append a copy of a
         * pinned certificate without owning its key. */
        X509 *leaf = SSL_get1_peer_certificate(ssl);
        if (leaf) {
            if (tls_rule_accepts_cert(rule, leaf)) matched = 1;
            X509_free(leaf);
        }
    }
    if (!matched) {
        log_warn("TLS: SPKI pin mismatch for %s",
                 host && host[0] ? host : "<no-sni>");
        return 0;
    }
    return 1;
}

/* ===== TLS session on an existing socket ===== */

tls_conn_t *tls_attach_socket(tls_ctx_t *ctx, int sock, const char *sni_host,
                              int timeout_sec) {
    if (!ctx || !ctx->ctx || sock < 0) {
        if (sock >= 0) close(sock);
        return NULL;
    }
    if (timeout_sec <= 0) timeout_sec = 10;

    tls_conn_t *conn = calloc(1, sizeof(tls_conn_t));
    if (!conn) { close(sock); return NULL; }
    conn->sock = sock;
    conn->ssl = SSL_new(ctx->ctx);
    if (!conn->ssl) {
        close(sock);
        free(conn);
        return NULL;
    }

    SSL_set_fd(conn->ssl, sock);
    /* SNI is ALWAYS sent when a hostname exists: verify_hostname only controls
     * validation, never whether the hostname is advertised. Skipping SNI
     * breaks SNI-routed fronts (Cloudflare, AWS ALB). */
    if (sni_host && sni_host[0]) {
        SSL_set_tlsext_host_name(conn->ssl, sni_host);
        if (ctx->verify_hostname) {
            X509_VERIFY_PARAM *param = SSL_get0_param(conn->ssl);
            X509_VERIFY_PARAM_set_hostflags(param, X509_CHECK_FLAG_NO_PARTIAL_WILDCARDS);
            struct in_addr a4;
            struct in6_addr a6;
            int is_ip = (inet_pton(AF_INET, sni_host, &a4) == 1 ||
                         inet_pton(AF_INET6, sni_host, &a6) == 1);
            int vok = is_ip ? X509_VERIFY_PARAM_set1_ip_asc(param, sni_host)
                            : X509_VERIFY_PARAM_set1_host(param, sni_host, 0);
            if (!vok) {
                log_warn("TLS: cannot set expected hostname %s", sni_host);
                SSL_free(conn->ssl);
                close(sock);
                free(conn);
                return NULL;
            }
        }
    }

    int flags = fcntl(sock, F_GETFL, 0);
    if (flags < 0 || fcntl(sock, F_SETFL, flags | O_NONBLOCK) < 0) {
        SSL_free(conn->ssl);
        close(sock);
        free(conn);
        return NULL;
    }

    uint64_t deadline = time_ms() + (uint64_t)timeout_sec * 1000ULL;
    for (;;) {
        int ret = SSL_connect(conn->ssl);
        if (ret == 1) break;
        int err = SSL_get_error(conn->ssl, ret);
        short events = 0;
        if (err == SSL_ERROR_WANT_READ) events = POLLIN;
        else if (err == SSL_ERROR_WANT_WRITE) events = POLLOUT;
        else if (err == SSL_ERROR_SYSCALL && errno == EINTR) continue;
        else {
            unsigned long e = ERR_get_error();
            log_debug("SSL_connect failed: ssl_err=%d errno=%d verify=%ld",
                      err, errno, SSL_get_verify_result(conn->ssl));
            if (e) ERR_clear_error();
            break;
        }
        uint64_t now = time_ms();
        if (now >= deadline) break;
        int pr = wait_fd(sock, events, (int)(deadline - now));
        if (pr > 0) continue;
        if (pr < 0 && errno == EINTR) continue;
        break;
    }

    if (!SSL_is_init_finished(conn->ssl)) {
        SSL_free(conn->ssl);
        close(sock);
        free(conn);
        return NULL;
    }
    if (!tls_spki_pins_check(ctx, conn->ssl, sni_host)) {
        SSL_free(conn->ssl);
        close(sock);
        free(conn);
        return NULL;
    }
    return conn;
}

tls_conn_t *tls_connect_sni(tls_ctx_t *ctx, const char *connect_host, const char *sni_host,
                            uint16_t port, int timeout_sec) {
    int sock = tcp_connect_host(connect_host, port, timeout_sec);
    if (sock < 0) return NULL;
    return tls_attach_socket(ctx, sock, (sni_host && sni_host[0]) ? sni_host : connect_host,
                             timeout_sec);
}

tls_conn_t *tls_connect(tls_ctx_t *ctx, const char *host, uint16_t port, int timeout_sec) {
    return tls_connect_sni(ctx, host, host, port, timeout_sec);
}

int tls_write(tls_conn_t *conn, const void *data, size_t len) {
    if (!conn || !conn->ssl || (!data && len)) return -1;
    size_t written = 0;
    while (written < len) {
        size_t chunk = len - written;
        if (chunk > (size_t)INT32_MAX) chunk = (size_t)INT32_MAX;
        int ret = SSL_write(conn->ssl, (const char *)data + written, (int)chunk);
        if (ret > 0) {
            written += (size_t)ret;
            continue;
        }
        int err = SSL_get_error(conn->ssl, ret);
        if (err == SSL_ERROR_WANT_READ || err == SSL_ERROR_WANT_WRITE) {
            short ev = (err == SSL_ERROR_WANT_READ) ? POLLIN : POLLOUT;
            if (SSL_pending(conn->ssl) > 0 && ev == POLLIN) continue;
            int pr = wait_fd(conn->sock, ev, 5000);
            if (pr > 0) continue;
            if (pr < 0 && errno == EINTR) continue;
            return -1;
        }
        if (err == SSL_ERROR_SYSCALL && errno == EINTR) continue;
        return -1;
    }
    return (int)written;
}

int tls_read(tls_conn_t *conn, void *buf, size_t len) {
    if (!conn || !conn->ssl || !buf || len == 0) return -1;
    if (len > (size_t)INT32_MAX) len = (size_t)INT32_MAX;
    int ret = SSL_read(conn->ssl, buf, (int)len);
    if (ret > 0) return ret;
    int err = SSL_get_error(conn->ssl, ret);
    if (err == SSL_ERROR_WANT_READ || err == SSL_ERROR_WANT_WRITE) return 0;
    if (err == SSL_ERROR_SYSCALL &&
        (errno == EAGAIN || errno == EWOULDBLOCK || errno == EINTR))
        return 0;  /* nonblocking socket: retryable */
    /* SSL_ERROR_ZERO_RETURN = clean close_notify; SSL_ERROR_SYSCALL with
     * ret==0 = peer closed without close_notify (EOF). Both are fatal. */
    return -1;
}

int tls_read_until(tls_conn_t *conn, buf_t *buf, const char *marker, size_t max_len) {
    if (!conn || !buf || !marker || !marker[0] || max_len == 0) return -1;
    size_t marker_len = strlen(marker);
    char tmp[1024];
    uint64_t deadline = time_ms() + 15000ULL;
    int pending_spins = 0;

    for (;;) {
        if (buf->len >= marker_len) {
            char *found = memmem(buf->data, buf->len, marker, marker_len);
            if (found) {
                size_t off = (size_t)(found - buf->data) + marker_len;
                return off <= max_len ? (int)off : -1;
            }
        }
        if (buf->len >= max_len) return -1;

        int ret = tls_read(conn, tmp, sizeof(tmp));
        if (ret > 0) {
            if (buf_append(buf, tmp, (size_t)ret) != 0) return -1;
            pending_spins = 0;
            continue;
        }
        if (ret < 0) return -1;

        /* ret == 0: WANT_READ. OpenSSL may still report buffered plaintext
         * (e.g. WANT_WRITE during a key update), so retry a bounded number of
         * times before sleeping; never spin past the deadline. */
        uint64_t now = time_ms();
        if (SSL_pending(conn->ssl) > 0 && pending_spins < 4) {
            pending_spins++;
            if (now < deadline) continue;
        }
        pending_spins = 0;
        if (now >= deadline) return -1;
        int pr = wait_fd(conn->sock, POLLIN, (int)(deadline - now));
        if (pr == 0) return -1;
        if (pr < 0) {
            if (errno == EINTR) continue;
            return -1;
        }
    }
}

void tls_close(tls_conn_t *conn) {
    if (!conn) return;
    if (conn->ssl) {
        SSL_shutdown(conn->ssl);
        SSL_free(conn->ssl);
    }
    if (conn->sock >= 0) close(conn->sock);
    conn->sock = -1;
    buf_free(&conn->ws_pending);
    free(conn);
}

/* ===== HTTP/1.1 client ===== */

#define HTTP_MAX_RESPONSE   (16u * 1024u * 1024u)
#define HTTP_READ_TIMEOUT_S 30

/* Inspect raw response headers for framing. Sets *chunked and optionally the
 * Content-Length value. */
static void http_headers_framing(const char *headers, size_t len,
                                 int *chunked, int *has_cl, size_t *cl) {
    *chunked = 0;
    *has_cl = 0;
    *cl = 0;
    if (!headers || len == 0) return;
    const char *p = headers;
    const char *end = headers + len;
    const char *nl = memchr(p, '\n', (size_t)(end - p));
    if (!nl) return;
    p = nl + 1;
    while (p < end) {
        nl = memchr(p, '\n', (size_t)(end - p));
        size_t ll = nl ? (size_t)(nl - p) : (size_t)(end - p);
        while (ll > 0 && (p[ll - 1] == '\r' || p[ll - 1] == '\n')) ll--;
        if (ll == 0) break;
        if (ll >= 18 && strncasecmp(p, "Transfer-Encoding:", 18) == 0) {
            const char *v = p + 18;
            const char *ve = p + ll;
            while (v < ve && (*v == ' ' || *v == '\t')) v++;
            for (const char *q = v; q + 7 <= ve; q++) {
                if (strncasecmp(q, "chunked", 7) == 0) { *chunked = 1; break; }
            }
        } else if (ll >= 15 && strncasecmp(p, "Content-Length:", 15) == 0) {
            const char *v = p + 15;
            const char *ve = p + ll;
            while (v < ve && (*v == ' ' || *v == '\t')) v++;
            if (v < ve && *v >= '0' && *v <= '9') {
                size_t val = 0;
                int ok = 1;
                while (v < ve && *v >= '0' && *v <= '9') {
                    if (val > (HTTP_MAX_RESPONSE - (size_t)(*v - '0')) / 10) { ok = 0; break; }
                    val = val * 10 + (size_t)(*v - '0');
                    v++;
                }
                while (v < ve && (*v == ' ' || *v == '\t' || *v == '\r')) v++;
                if (ok && v == ve) { *has_cl = 1; *cl = val; }
            }
        }
        if (!nl) break;
        p = nl + 1;
    }
}

/* True when response headers carry Connection: close (comma-list aware). */
static int http_headers_connection_close(const char *headers, size_t len) {
    if (!headers || len == 0) return 0;
    const char *p = headers;
    const char *end = headers + len;
    const char *nl = memchr(p, '\n', (size_t)(end - p));
    if (!nl) return 0;
    p = nl + 1;
    while (p < end) {
        nl = memchr(p, '\n', (size_t)(end - p));
        size_t ll = nl ? (size_t)(nl - p) : (size_t)(end - p);
        while (ll > 0 && (p[ll - 1] == '\r' || p[ll - 1] == '\n')) ll--;
        if (ll == 0) break;
        if (ll >= 11 && strncasecmp(p, "Connection:", 11) == 0) {
            const char *v = p + 11;
            const char *ve = p + ll;
            while (v < ve) {
                while (v < ve && (*v == ' ' || *v == '\t' || *v == ',')) v++;
                const char *tok = v;
                while (v < ve && *v != ',') v++;
                const char *te = v;
                while (te > tok && (te[-1] == ' ' || te[-1] == '\t')) te--;
                if (te - tok == 5 && strncasecmp(tok, "close", 5) == 0)
                    return 1;
            }
        }
        if (!nl) break;
        p = nl + 1;
    }
    return 0;
}

/* State of a chunked body: 1 complete, 0 incomplete, -1 malformed. */
static int http_chunked_state(const char *src, size_t len) {
    size_t pos = 0;
    for (;;) {
        size_t line_end = pos;
        while (line_end + 1 < len && !(src[line_end] == '\r' && src[line_end + 1] == '\n'))
            line_end++;
        if (line_end + 1 >= len) return 0;
        size_t line_len = line_end - pos;
        size_t n = 0, digits = 0;
        while (digits < line_len) {
            char c = src[pos + digits];
            if (c == ';' || c == ' ' || c == '\t') break;
            int v;
            if (c >= '0' && c <= '9') v = c - '0';
            else if (c >= 'a' && c <= 'f') v = c - 'a' + 10;
            else if (c >= 'A' && c <= 'F') v = c - 'A' + 10;
            else return -1;
            if (n > HTTP_MAX_RESPONSE / 16) return -1;
            n = n * 16 + (size_t)v;
            if (n > HTTP_MAX_RESPONSE) return -1;
            digits++;
        }
        if (!digits) return -1;
        pos = line_end + 2;
        if (n == 0) {
            /* Trailer section ends with an empty CRLF line. */
            for (;;) {
                size_t tl = pos;
                while (tl + 1 < len && !(src[tl] == '\r' && src[tl + 1] == '\n')) tl++;
                if (tl + 1 >= len) return 0;
                size_t tlen = tl - pos;
                pos = tl + 2;
                if (tlen == 0) return 1;
            }
        }
        if (n > len - pos) return 0;
        pos += n;
        if (pos + 1 >= len) return 0;
        if (src[pos] != '\r' || src[pos + 1] != '\n') return -1;
        pos += 2;
    }
}

/* Decode a chunked body into out. Returns 0 on success, -1 on malformed. */
static int http_decode_chunked(const char *src, size_t len, buf_t *out) {
    size_t pos = 0;
    for (;;) {
        size_t line_end = pos;
        while (line_end + 1 < len && !(src[line_end] == '\r' && src[line_end + 1] == '\n'))
            line_end++;
        if (line_end + 1 >= len) return -1;
        size_t line_len = line_end - pos;
        /* Parse hex chunk size, ignore optional ;extensions */
        size_t n = 0;
        size_t i = 0;
        while (i < line_len) {
            char c = src[pos + i];
            if (c == ';' || c == ' ' || c == '\t') break;
            int v;
            if (c >= '0' && c <= '9') v = c - '0';
            else if (c >= 'a' && c <= 'f') v = c - 'a' + 10;
            else if (c >= 'A' && c <= 'F') v = c - 'A' + 10;
            else return -1;
            if (n > HTTP_MAX_RESPONSE / 16) return -1;
            n = n * 16 + (size_t)v;
            if (n > HTTP_MAX_RESPONSE) return -1;
            i++;
        }
        if (i == 0) return -1;
        size_t chunk = n;
        pos = line_end + 2;
        if (chunk == 0) return 0; /* trailers ignored */
        if (chunk > len - pos) return -1;
        if (buf_append(out, src + pos, chunk) != 0) return -1;
        pos += chunk;
        if (pos + 2 > len || src[pos] != '\r' || src[pos + 1] != '\n') return -1;
        pos += 2;
    }
}

static int http_request_impl(tls_conn_t *conn, const char *method, const char *path,
                             const char *host, const char *content_type,
                             const void *body, size_t body_len,
                             const char *user_agent, int keepalive,
                             int *reusable, http_resp_t *resp) {
    if (!conn || !method || !path || !host || !resp) return -1;
    if (reusable) *reusable = 0;
    /* Initialize from scratch. Callers must not pass a live response struct;
     * all call sites pass a fresh stack struct, and this avoids UB when the
     * caller did not zero it. */
    memset(resp, 0, sizeof(*resp));
    if (buf_init(&resp->headers, 128) != 0) return -1;
    if (buf_init(&resp->body, 128) != 0) { buf_free(&resp->headers); return -1; }

    buf_t req;
    if (buf_init(&req, 1024) != 0) { http_resp_free(resp); return -1; }

    int ok = 0;
    char cl[64];
    if (buf_append_str(&req, method) != 0 ||
        buf_append_str(&req, " ") != 0 ||
        buf_append_str(&req, path) != 0 ||
        buf_append_str(&req, " HTTP/1.1\r\nHost: ") != 0 ||
        buf_append_str(&req, host) != 0 ||
        buf_append_str(&req, "\r\nUser-Agent: ") != 0 ||
        buf_append_str(&req, user_agent ? user_agent : EAPP_UA) != 0 ||
        buf_append_str(&req, keepalive ? "\r\nConnection: keep-alive\r\n"
                                       : "\r\nConnection: close\r\n") != 0) {
        ok = -1;
    }
    if (ok == 0 && content_type && body_len > 0) {
        snprintf(cl, sizeof(cl), "Content-Length: %zu\r\n", body_len);
        if (buf_append_str(&req, "Content-Type: ") != 0 ||
            buf_append_str(&req, content_type) != 0 ||
            buf_append_str(&req, "\r\n") != 0 ||
            buf_append_str(&req, cl) != 0)
            ok = -1;
    }
    if (ok == 0 && buf_append_str(&req, "\r\n") != 0) ok = -1;
    if (ok == 0 && body && body_len > 0 && buf_append(&req, body, body_len) != 0) ok = -1;
    if (ok != 0 || tls_write(conn, req.data, req.len) != (int)req.len) {
        buf_free(&req);
        http_resp_free(resp);
        return -1;
    }
    buf_free(&req);

    /* Read the response using its framing (Content-Length, chunked, or
     * connection close). Legacy close-delimited responses still work, while
     * servers that ignore Connection: close no longer stall until timeout. */
    buf_t resp_buf;
    if (buf_init(&resp_buf, 4096) != 0) { http_resp_free(resp); return -1; }

    char buf[4096];
    uint64_t deadline = time_ms() + (uint64_t)HTTP_READ_TIMEOUT_S * 1000ULL;
    int complete = 0, timed_out = 0, read_err = 0;
    int pending_spins = 0;
    for (;;) {
        int ret = tls_read(conn, buf, sizeof(buf));
        if (ret > 0) {
            if (resp_buf.len + (size_t)ret > HTTP_MAX_RESPONSE) {
                read_err = 1;
                break;
            }
            if (buf_append(&resp_buf, buf, (size_t)ret) != 0) {
                read_err = 1;
                break;
            }
            pending_spins = 0;
            char *he = memmem(resp_buf.data, resp_buf.len, "\r\n\r\n", 4);
            if (he) {
                size_t hlen = (size_t)(he - resp_buf.data) + 4;
                int chunked = 0, has_cl = 0;
                size_t cl = 0;
                http_headers_framing(resp_buf.data, hlen, &chunked, &has_cl, &cl);
                size_t blen = resp_buf.len - hlen;
                if (chunked) {
                    int st = http_chunked_state(resp_buf.data + hlen, blen);
                    if (st == 1) { complete = 1; break; }
                    if (st < 0) { read_err = 1; break; }
                } else if (has_cl) {
                    if (blen >= cl) { complete = 1; break; }
                }
            }
            continue;
        }
        if (ret < 0) break; /* EOF or fatal error: validate framing below */
        uint64_t now = time_ms();
        if (SSL_pending(conn->ssl) > 0 && pending_spins < 4) {
            pending_spins++;
            if (now < deadline) continue;
        }
        pending_spins = 0;
        if (now >= deadline) { timed_out = 1; break; }
        int pr = wait_fd(conn->sock, POLLIN, (int)(deadline - now));
        if (pr == 0) { timed_out = 1; break; }
        if (pr < 0) {
            if (errno == EINTR) continue;
            break;
        }
    }

    if (read_err || timed_out || resp_buf.len == 0) {
        buf_free(&resp_buf);
        http_resp_free(resp);
        return -1;
    }

    char *header_end = memmem(resp_buf.data, resp_buf.len, "\r\n\r\n", 4);
    if (!header_end) {
        buf_free(&resp_buf);
        http_resp_free(resp);
        return -1;
    }
    size_t header_len = (size_t)(header_end - resp_buf.data) + 4;
    size_t body_len_resp = resp_buf.len - header_len;

    int resp_chunked = 0, resp_has_cl = 0;
    size_t resp_cl = 0;
    http_headers_framing(resp_buf.data, header_len, &resp_chunked, &resp_has_cl, &resp_cl);
    if (!complete && !resp_chunked && !resp_has_cl && timed_out) {
        buf_free(&resp_buf);
        http_resp_free(resp);
        return -1;
    }
    if (!resp_chunked && resp_has_cl) {
        if (body_len_resp < resp_cl) {
            buf_free(&resp_buf);
            http_resp_free(resp);
            return -1;
        }
        body_len_resp = resp_cl;
    }

    /* Parse status line: HTTP/x.y NNN ... */
    char *line_end = memmem(resp_buf.data, header_len, "\r\n", 2);
    if (!line_end) { buf_free(&resp_buf); http_resp_free(resp); return -1; }
    if (strncmp(resp_buf.data, "HTTP/", 5) != 0) {
        buf_free(&resp_buf);
        http_resp_free(resp);
        return -1;
    }
    char *sp = memchr(resp_buf.data, ' ', (size_t)(line_end - resp_buf.data));
    if (!sp) { buf_free(&resp_buf); http_resp_free(resp); return -1; }
    char *endp = NULL;
    long code = strtol(sp + 1, &endp, 10);
    if (endp == sp + 1 || code < 100 || code > 599) {
        buf_free(&resp_buf);
        http_resp_free(resp);
        return -1;
    }
    resp->status_code = (int)code;

    if (buf_append(&resp->headers, resp_buf.data, header_len) != 0) {
        buf_free(&resp_buf);
        http_resp_free(resp);
        return -1;
    }

    if (resp_chunked) {
        if (http_decode_chunked(resp_buf.data + header_len, body_len_resp, &resp->body) != 0) {
            buf_free(&resp_buf);
            http_resp_free(resp);
            return -1;
        }
    } else {
        if (buf_append(&resp->body, resp_buf.data + header_len, body_len_resp) != 0) {
            buf_free(&resp_buf);
            http_resp_free(resp);
            return -1;
        }
    }

    if (reusable) {
        int framed = resp_chunked || resp_has_cl;
        int http11 = resp_buf.len >= 8 && memcmp(resp_buf.data, "HTTP/1.1", 8) == 0;
        int peer_close = http_headers_connection_close(resp_buf.data, header_len);
        *reusable = (keepalive && complete && framed && http11 && !peer_close) ? 1 : 0;
    }

    buf_free(&resp_buf);
    return 0;
}

int http_request(tls_conn_t *conn, const char *method, const char *path,
                 const char *host, const char *content_type,
                 const void *body, size_t body_len,
                 const char *user_agent, http_resp_t *resp) {
    return http_request_impl(conn, method, path, host, content_type, body, body_len,
                             user_agent, 0, NULL, resp);
}

int http_request_keepalive(tls_conn_t *conn, const char *method, const char *path,
                           const char *host, const char *content_type,
                           const void *body, size_t body_len,
                           const char *user_agent, int *reusable,
                           http_resp_t *resp) {
    return http_request_impl(conn, method, path, host, content_type, body, body_len,
                             user_agent, 1, reusable, resp);
}

void http_resp_free(http_resp_t *resp) {
    if (!resp) return;
    buf_free(&resp->headers);
    buf_free(&resp->body);
}

/* ===== Plain HTTP GET (no TLS, for public lookup APIs like ip-api.com) ===== */

int http_get_plain(const char *host, const char *path, char *out, size_t outsz,
                   int timeout_sec) {
    if (!host || !path || !out || outsz == 0) return -1;
    out[0] = '\0';
    if (timeout_sec <= 0) timeout_sec = 5;

    int sock = tcp_connect_host(host, 80, timeout_sec);
    if (sock < 0) return -1;

    struct timeval tv = {timeout_sec, 0};
    setsockopt(sock, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
    setsockopt(sock, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv));

    buf_t req;
    if (buf_init(&req, 256) != 0) { close(sock); return -1; }
    int built = 0;
    if (buf_append_str(&req, "GET ") == 0 &&
        buf_append_str(&req, path) == 0 &&
        buf_append_str(&req, " HTTP/1.1\r\nHost: ") == 0 &&
        buf_append_str(&req, host) == 0 &&
        buf_append_str(&req, "\r\nUser-Agent: ") == 0 &&
        buf_append_str(&req, EAPP_UA) == 0 &&
        buf_append_str(&req, "\r\nConnection: close\r\n\r\n") == 0)
        built = 1;

    size_t sent = 0;
    int hdr_status = -1;
    buf_t resp;
    memset(&resp, 0, sizeof(resp));
    if (built && buf_init(&resp, 1024) == 0) {
        while (sent < req.len) {
            ssize_t n = send(sock, req.data + sent, req.len - sent, MSG_NOSIGNAL);
            if (n > 0) { sent += (size_t)n; continue; }
            if (n < 0 && errno == EINTR) continue;
            break;
        }
        if (sent == req.len) {
            char tmp[2048];
            uint64_t deadline = time_ms() + (uint64_t)timeout_sec * 1000ULL;
            for (;;) {
                if (resp.len > 256 * 1024) break;
                ssize_t n = recv(sock, tmp, sizeof(tmp), 0);
                if (n > 0) {
                    if (buf_append(&resp, tmp, (size_t)n) != 0) break;
                    continue;
                }
                if (n == 0) break;
                if (errno == EINTR) continue;
                if (errno == EAGAIN || errno == EWOULDBLOCK) {
                    if (time_ms() >= deadline) break;
                    continue;
                }
                break;
            }
        }
    }
    buf_free(&req);
    close(sock);

    if (resp.len > 0) {
        char *hdrend = memmem(resp.data, resp.len, "\r\n\r\n", 4);
        if (hdrend) {
            char *line_end = memmem(resp.data, (size_t)(hdrend - resp.data), "\r\n", 2);
            if (line_end && strncmp(resp.data, "HTTP/", 5) == 0) {
                char *sp = memchr(resp.data, ' ', (size_t)(line_end - resp.data));
                if (sp) hdr_status = (int)strtol(sp + 1, NULL, 10);
            }
            if (hdr_status == 200) {
                size_t blen = resp.len - (size_t)(hdrend - resp.data) - 4;
                const char *body = hdrend + 4;
                if (blen >= outsz) blen = outsz - 1;
                memcpy(out, body, blen);
                out[blen] = '\0';
            }
        }
    }
    buf_free(&resp);
    return hdr_status == 200 ? 0 : -1;
}
