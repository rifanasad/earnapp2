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

/* The TCP fd underlying a session: its own socket, or — for a TLS session
 * nested inside another one (https:// proxy) — the outermost socket of that
 * chain. Pollers wait on this and the stall watchdog shuts it down; nobody
 * here owns or closes it. */
int tls_poll_fd(const tls_conn_t *c) {
    const tls_conn_t *p = c;
    while (p) {
        if (p->sock >= 0) return p->sock;
        p = p->nest ? p->nest->parent : NULL;
    }
    return -1;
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

/* ===== TLS session setup =====
 *
 * SNI and hostname binding are shared by the plain-socket and the nested
 * (https:// proxy) paths so both advertise and verify exactly the same way. */

/* SNI is ALWAYS sent when a hostname exists: verify_hostname only controls
 * validation, never whether the hostname is advertised. Skipping SNI breaks
 * SNI-routed fronts (Cloudflare, AWS ALB). */
static int tls_set_sni_and_verify(SSL *ssl, tls_ctx_t *ctx, const char *sni_host) {
    if (!sni_host || !sni_host[0]) return 0;
    SSL_set_tlsext_host_name(ssl, sni_host);
    if (!ctx->verify_hostname) return 0;
    X509_VERIFY_PARAM *param = SSL_get0_param(ssl);
    X509_VERIFY_PARAM_set_hostflags(param, X509_CHECK_FLAG_NO_PARTIAL_WILDCARDS);
    struct in_addr a4;
    struct in6_addr a6;
    int is_ip = (inet_pton(AF_INET, sni_host, &a4) == 1 ||
                 inet_pton(AF_INET6, sni_host, &a6) == 1);
    int vok = is_ip ? X509_VERIFY_PARAM_set1_ip_asc(param, sni_host)
                    : X509_VERIFY_PARAM_set1_host(param, sni_host, 0);
    if (!vok) {
        log_warn("TLS: cannot set expected hostname %s", sni_host);
        return -1;
    }
    return 0;
}

/* Drive SSL_connect to completion over a nonblocking transport, waiting on
 * `fd` (the socket itself, or the outermost socket for a nested session) in
 * short slices until the deadline. Returns 1 when the handshake finished. */
static int tls_connect_loop(SSL *ssl, int fd, uint64_t deadline) {
    for (;;) {
        int ret = SSL_connect(ssl);
        if (ret == 1) return 1;
        int err = SSL_get_error(ssl, ret);
        short events = 0;
        if (err == SSL_ERROR_WANT_READ) events = POLLIN;
        else if (err == SSL_ERROR_WANT_WRITE) events = POLLOUT;
        else if (err == SSL_ERROR_SYSCALL && errno == EINTR) continue;
        else {
            unsigned long e = ERR_get_error();
            log_debug("SSL_connect failed: ssl_err=%d errno=%d verify=%ld",
                      err, errno, SSL_get_verify_result(ssl));
            if (e) ERR_clear_error();
            return 0;
        }
        uint64_t now = time_ms();
        if (now >= deadline) return 0;
        int pr = wait_fd(fd, events, (int)(deadline - now));
        if (pr > 0) continue;
        if (pr < 0 && errno == EINTR) continue;
        return 0;
    }
}

/* Final checks shared by both attach paths: a finished handshake plus any
 * matching local SPKI pin rule. */
static int tls_attach_finalise(tls_ctx_t *ctx, tls_conn_t *conn,
                               const char *sni_host) {
    if (!SSL_is_init_finished(conn->ssl)) return 0;
    if (!tls_spki_pins_check(ctx, conn->ssl, sni_host)) return 0;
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
    if (tls_set_sni_and_verify(conn->ssl, ctx, sni_host) != 0) {
        SSL_free(conn->ssl);
        close(sock);
        free(conn);
        return NULL;
    }

    int flags = fcntl(sock, F_GETFL, 0);
    if (flags < 0 || fcntl(sock, F_SETFL, flags | O_NONBLOCK) < 0) {
        SSL_free(conn->ssl);
        close(sock);
        free(conn);
        return NULL;
    }

    uint64_t deadline = time_ms() + (uint64_t)timeout_sec * 1000ULL;
    int ok = tls_connect_loop(conn->ssl, sock, deadline);
    if (ok) ok = tls_attach_finalise(ctx, conn, sni_host);
    if (!ok) {
        SSL_free(conn->ssl);
        close(sock);
        free(conn);
        return NULL;
    }
    return conn;
}

/* ===== Nested TLS over an established TLS session (https:// proxies) =====
 *
 * An https:// proxy terminates TLS at the proxy, so the target's own TLS
 * session has to ride inside the proxy's. Instead of inventing a second
 * transport, the inner SSL gets a memory BIO pair whose callbacks feed the
 * parent session: OpenSSL keeps doing the record layer, we only move bytes.
 * Verification, SNI and pin rules are untouched — the inner session is an
 * ordinary verified TLS client that happens to read its plaintext from another
 * TLS connection. The child owns the parent session (and its context) and
 * releases both, so callers only ever handle one tls_conn_t. */

typedef struct {
    tls_conn_t *parent;
} nest_ctx_t;

static int nest_bio_create(BIO *b) {
    nest_ctx_t *nc = calloc(1, sizeof(*nc));
    if (!nc) return 0;
    BIO_set_data(b, nc);
    BIO_set_init(b, 1);
    return 1;
}

static int nest_bio_destroy(BIO *b) {
    free(BIO_get_data(b));
    BIO_set_data(b, NULL);
    return 1;
}

static long nest_bio_ctrl(BIO *b, int cmd, long num, void *ptr) {
    (void)b; (void)num; (void)ptr;
    if (cmd == BIO_CTRL_FLUSH || cmd == BIO_CTRL_RESET) return 1;
    return 0;
}

static int nest_bio_read(BIO *b, char *out, int outl) {
    nest_ctx_t *nc = BIO_get_data(b);
    BIO_clear_retry_flags(b);
    if (!nc || !nc->parent || outl <= 0) return 0;
    int r = tls_read(nc->parent, out, (size_t)outl);
    if (r > 0) return r;
    if (r < 0) return -1;              /* EOF / fatal */
    /* WANT_READ: ask OpenSSL to come back once the parent socket is readable.
     * tls_poll_fd() points the waiter at that same socket. */
    BIO_set_retry_read(b);
    return -1;
}

static int nest_bio_write(BIO *b, const char *in, int inl) {
    nest_ctx_t *nc = BIO_get_data(b);
    BIO_clear_retry_flags(b);
    if (!nc || !nc->parent || inl <= 0) return 0;
    /* tls_write loops until everything is out or the session fails, so a
     * partial write never reaches us. */
    int r = tls_write(nc->parent, in, inl);
    if (r == inl) return r;
    if (r < 0) return -1;
    BIO_set_retry_write(b);
    return -1;
}

static BIO_METHOD *g_nest_method = NULL;

static void nest_bio_method_init(void) {
    BIO_METHOD *m = BIO_meth_new(BIO_TYPE_MEM, "eapp-nested-tls");
    if (!m) return;
    BIO_meth_set_create(m, nest_bio_create);
    BIO_meth_set_destroy(m, nest_bio_destroy);
    BIO_meth_set_ctrl(m, nest_bio_ctrl);
    BIO_meth_set_read(m, nest_bio_read);
    BIO_meth_set_write(m, nest_bio_write);
    g_nest_method = m;
}

static BIO_METHOD *nest_bio_method(void) {
    static pthread_once_t once = PTHREAD_ONCE_INIT;
    pthread_once(&once, nest_bio_method_init);
    return g_nest_method;
}

tls_conn_t *tls_attach_stream(tls_ctx_t *ctx, tls_conn_t *parent,
                              tls_ctx_t *parent_ctx, const char *sni_host,
                              int timeout_sec) {
    /* Whatever happens, the caller handed us the proxy leg: own it. */
#define NEST_FAIL() do { tls_close(parent); \
                         if (parent_ctx) tls_ctx_free(parent_ctx); \
                         return NULL; } while (0)
    if (!ctx || !ctx->ctx || !parent || !parent->ssl) NEST_FAIL();
    if (timeout_sec <= 0) timeout_sec = 10;

    tls_conn_t *conn = calloc(1, sizeof(tls_conn_t));
    if (!conn) NEST_FAIL();
    conn->sock = -1;                     /* bytes come from the parent */
    conn->ssl = SSL_new(ctx->ctx);
    if (!conn->ssl) { free(conn); NEST_FAIL(); }

    if (tls_set_sni_and_verify(conn->ssl, ctx, sni_host) != 0) {
        SSL_free(conn->ssl);
        free(conn);
        NEST_FAIL();
    }

    BIO_METHOD *m = nest_bio_method();
    BIO *rbio = m ? BIO_new(m) : NULL;
    BIO *wbio = rbio ? BIO_new(m) : NULL;
    if (!rbio || !wbio) {
        if (rbio) BIO_free(rbio);
        if (wbio) BIO_free(wbio);
        SSL_free(conn->ssl);
        free(conn);
        NEST_FAIL();
    }
    ((nest_ctx_t *)BIO_get_data(rbio))->parent = parent;
    ((nest_ctx_t *)BIO_get_data(wbio))->parent = parent;

    /* From here SSL owns both BIOs (SSL_free releases them). */
    SSL_set_bio(conn->ssl, rbio, wbio);

    uint64_t deadline = time_ms() + (uint64_t)timeout_sec * 1000ULL;
    int fd = tls_poll_fd(parent);
    int ok = tls_connect_loop(conn->ssl, fd, deadline);
    if (ok) ok = tls_attach_finalise(ctx, conn, sni_host);
    if (!ok) {
        SSL_free(conn->ssl);
        free(conn);
        NEST_FAIL();
    }

    tls_nest_t *nest = calloc(1, sizeof(*nest));
    if (!nest) {
        SSL_free(conn->ssl);
        free(conn);
        NEST_FAIL();
    }
    nest->parent = parent;
    nest->parent_ctx = parent_ctx;
    conn->nest = nest;
#undef NEST_FAIL
    return conn;
}

/* ===== Async TLS attach and nonblocking I/O =====
 * Used by the event-loop control plane. The socket-backed path drives
 * SSL_connect/SSL_read/SSL_write directly on a nonblocking fd. The nested path
 * (target TLS inside an https:// proxy's TLS session) uses buffered async
 * memory BIOs: bytes OpenSSL writes are queued and flushed to the parent TLS
 * session with nonblocking SSL_write steps, so a slow proxy never blocks the
 * loop. Verification/SNI/SPKI checks are identical to the synchronous path. */

struct tls_anest {
    tls_conn_t *parent;
    buf_t pending;
    size_t off;
    int parent_want;      /* LOOP_READ/LOOP_WRITE observed from parent SSL */
};

typedef struct {
    tls_anest_t *anest;
} anest_ctx_t;

static int tls_ssl_read_once(tls_conn_t *c, void *buf, size_t len, int *want) {
    if (len > (size_t)INT32_MAX) len = (size_t)INT32_MAX;
    int ret;
    for (;;) {
        ret = SSL_read(c->ssl, buf, (int)len);
        if (ret > 0) return ret;
        int err = SSL_get_error(c->ssl, ret);
        if (err == SSL_ERROR_SYSCALL && errno == EINTR) continue;
        if (err == SSL_ERROR_WANT_READ) { if (want) *want = LOOP_READ; return 0; }
        if (err == SSL_ERROR_WANT_WRITE) { if (want) *want = LOOP_WRITE; return 0; }
        if (err == SSL_ERROR_SYSCALL &&
            (errno == EAGAIN || errno == EWOULDBLOCK)) {
            if (want) *want = LOOP_READ;
            return 0;
        }
        return -1;
    }
}

static int tls_ssl_write_once(tls_conn_t *c, const void *data, size_t len, int *want) {
    if (len > (size_t)INT32_MAX) len = (size_t)INT32_MAX;
    int ret;
    for (;;) {
        ret = SSL_write(c->ssl, data, (int)len);
        if (ret > 0) return ret;
        int err = SSL_get_error(c->ssl, ret);
        if (err == SSL_ERROR_SYSCALL && errno == EINTR) continue;
        if (err == SSL_ERROR_WANT_READ) { if (want) *want = LOOP_READ; return 0; }
        if (err == SSL_ERROR_WANT_WRITE) { if (want) *want = LOOP_WRITE; return 0; }
        if (err == SSL_ERROR_SYSCALL &&
            (errno == EAGAIN || errno == EWOULDBLOCK)) {
            if (want) *want = LOOP_WRITE;
            return 0;
        }
        return -1;
    }
}

static int anest_bio_create(BIO *b) {
    anest_ctx_t *ac = calloc(1, sizeof(*ac));
    if (!ac) return 0;
    BIO_set_data(b, ac);
    BIO_set_init(b, 1);
    return 1;
}

static int anest_bio_read(BIO *b, char *out, int outl) {
    anest_ctx_t *ac = BIO_get_data(b);
    BIO_clear_retry_flags(b);
    if (!ac || !ac->anest || !ac->anest->parent || outl <= 0) return 0;
    int w = 0;
    int r = tls_ssl_read_once(ac->anest->parent, out, (size_t)outl, &w);
    if (r > 0) return r;
    if (r < 0) return -1;
    ac->anest->parent_want |= w;
    BIO_set_retry_read(b);
    return -1;
}

static int anest_bio_write(BIO *b, const char *in, int inl) {
    anest_ctx_t *ac = BIO_get_data(b);
    BIO_clear_retry_flags(b);
    if (inl == 0) return 0;
    if (!ac || !ac->anest || !in) return -1;
    tls_anest_t *a = ac->anest;
    size_t have = a->pending.len - a->off;
    if (have + (size_t)inl > 256u * 1024u) {
        BIO_set_retry_write(b);
        return -1;
    }
    if (buf_append(&a->pending, in, (size_t)inl) != 0) return -1;
    return inl;
}

static BIO_METHOD *g_anest_method = NULL;

static void anest_bio_method_init(void) {
    BIO_METHOD *m = BIO_meth_new(BIO_TYPE_MEM, "eapp-async-nested-tls");
    if (!m) return;
    BIO_meth_set_create(m, anest_bio_create);
    BIO_meth_set_destroy(m, nest_bio_destroy);
    BIO_meth_set_ctrl(m, nest_bio_ctrl);
    BIO_meth_set_read(m, anest_bio_read);
    BIO_meth_set_write(m, anest_bio_write);
    g_anest_method = m;
}

static BIO_METHOD *anest_bio_method(void) {
    static pthread_once_t once = PTHREAD_ONCE_INIT;
    pthread_once(&once, anest_bio_method_init);
    return g_anest_method;
}

static int tls_anest_flush(tls_conn_t *conn, int *want) {
    if (!conn->anest) return 1;
    tls_anest_t *a = conn->anest;
    while (a->off < a->pending.len) {
        int w = 0;
        int n = tls_ssl_write_once(a->parent, a->pending.data + a->off,
                                   a->pending.len - a->off, &w);
        if (n > 0) { a->off += (size_t)n; continue; }
        if (n < 0) return -1;
        /* Keep any wait direction observed earlier in this same outer SSL
         * operation (e.g. a parent read that needed the socket readable). */
        a->parent_want |= w ? w : LOOP_WRITE;
        if (want) *want |= a->parent_want;
        return 0;
    }
    a->pending.len = 0;
    a->off = 0;
    if (a->pending.data) a->pending.data[0] = '\0';
    return 1;
}

tls_conn_t *tls_attach_socket_async(tls_ctx_t *ctx, int sock, const char *sni_host) {
    if (!ctx || !ctx->ctx || sock < 0) {
        if (sock >= 0) close(sock);
        return NULL;
    }
    tls_conn_t *conn = calloc(1, sizeof(*conn));
    if (!conn) { close(sock); return NULL; }
    conn->sock = sock;
    conn->ssl = SSL_new(ctx->ctx);
    if (!conn->ssl) { close(sock); free(conn); return NULL; }
    SSL_set_fd(conn->ssl, sock);
    if (tls_set_sni_and_verify(conn->ssl, ctx, sni_host) != 0) {
        SSL_free(conn->ssl);
        close(sock);
        free(conn);
        return NULL;
    }
    int flags = fcntl(sock, F_GETFL, 0);
    if (flags < 0 || fcntl(sock, F_SETFL, flags | O_NONBLOCK) < 0) {
        SSL_free(conn->ssl);
        close(sock);
        free(conn);
        return NULL;
    }
    return conn;
}

tls_conn_t *tls_attach_stream_async(tls_ctx_t *ctx, tls_conn_t *parent,
                                    tls_ctx_t *parent_ctx, const char *sni_host) {
    if (!ctx || !ctx->ctx || !parent || !parent->ssl) {
        if (parent) tls_close(parent);
        if (parent_ctx) tls_ctx_free(parent_ctx);
        return NULL;
    }
    tls_conn_t *conn = calloc(1, sizeof(*conn));
    if (!conn) goto fail_parent;
    conn->sock = -1;
    conn->ssl = SSL_new(ctx->ctx);
    if (!conn->ssl) { free(conn); goto fail_parent; }
    if (tls_set_sni_and_verify(conn->ssl, ctx, sni_host) != 0) {
        SSL_free(conn->ssl);
        free(conn);
        goto fail_parent;
    }
    tls_anest_t *anest = calloc(1, sizeof(*anest));
    if (!anest) { SSL_free(conn->ssl); free(conn); goto fail_parent; }
    anest->parent = parent;
    BIO_METHOD *m = anest_bio_method();
    BIO *rbio = m ? BIO_new(m) : NULL;
    BIO *wbio = rbio ? BIO_new(m) : NULL;
    if (!rbio || !wbio) {
        if (rbio) BIO_free(rbio);
        if (wbio) BIO_free(wbio);
        free(anest);
        SSL_free(conn->ssl);
        free(conn);
        goto fail_parent;
    }
    ((anest_ctx_t *)BIO_get_data(rbio))->anest = anest;
    ((anest_ctx_t *)BIO_get_data(wbio))->anest = anest;
    SSL_set_bio(conn->ssl, rbio, wbio);
    tls_nest_t *nest = calloc(1, sizeof(*nest));
    if (!nest) {
        SSL_free(conn->ssl);
        free(anest);
        free(conn);
        goto fail_parent;
    }
    nest->parent = parent;
    nest->parent_ctx = parent_ctx;
    conn->nest = nest;
    conn->anest = anest;
    return conn;

fail_parent:
    tls_close(parent);
    if (parent_ctx) tls_ctx_free(parent_ctx);
    return NULL;
}

static int tls_anest_wait(const tls_conn_t *conn, int fallback) {
    if (conn->anest && conn->anest->parent_want)
        return conn->anest->parent_want;
    return fallback;
}

int tls_handshake_step(tls_conn_t *conn, int *wait_events) {
    if (wait_events) *wait_events = 0;
    if (!conn || !conn->ssl) return -1;
    if (conn->anest) {
        /* Each outer call records fresh transport wait needs. Pending output
         * below re-arms parent_want if the parent socket is still blocked. */
        conn->anest->parent_want = 0;
        int fw = 0;
        int fr = tls_anest_flush(conn, &fw);
        if (fr < 0) return -1;
        if (fr == 0) {
            if (wait_events) *wait_events = tls_anest_wait(conn, LOOP_WRITE);
            return 0;
        }
    }
    int ret;
    for (;;) {
        ret = SSL_connect(conn->ssl);
        if (ret == 1) break;
        int err = SSL_get_error(conn->ssl, ret);
        if (err == SSL_ERROR_SYSCALL && errno == EINTR) continue;
        break;
    }
    if (ret == 1) {
        if (conn->anest) {
            int fw = 0;
            int fr = tls_anest_flush(conn, &fw);
            if (fr < 0) return -1;
            if (fr == 0) {
                if (wait_events) *wait_events = tls_anest_wait(conn, LOOP_WRITE);
                return 0;
            }
        }
        return 1;
    }
    int err = SSL_get_error(conn->ssl, ret);
    int w = 0;
    if (err == SSL_ERROR_WANT_READ) w = LOOP_READ;
    else if (err == SSL_ERROR_WANT_WRITE) w = LOOP_WRITE;
    else {
        log_debug("tls_handshake_step failed: ssl_err=%d errno=%d verify=%ld",
                  err, errno, SSL_get_verify_result(conn->ssl));
        ERR_clear_error();
        return -1;
    }
    if (conn->anest) {
        int fw = 0;
        int fr = tls_anest_flush(conn, &fw);
        if (fr < 0) return -1;
        int ww;
        if (fr == 0)
            ww = tls_anest_wait(conn, LOOP_WRITE);
        else
            ww = tls_anest_wait(conn, w ? w : LOOP_READ);
        if (wait_events) *wait_events = ww;
    } else {
        if (wait_events) *wait_events = w;
    }
    return 0;
}

int tls_conn_verify(tls_ctx_t *ctx, tls_conn_t *conn, const char *sni_host) {
    if (!ctx || !conn || !conn->ssl || !SSL_is_init_finished(conn->ssl))
        return 0;
    return tls_spki_pins_check(ctx, conn->ssl, sni_host) ? 1 : 0;
}

int tls_flush_events(tls_conn_t *conn, int *wait_events) {
    if (wait_events) *wait_events = 0;
    if (!conn || !conn->ssl) return -1;
    if (!conn->anest) return 1;
    conn->anest->parent_want = 0;
    int fw = 0;
    int fr = tls_anest_flush(conn, &fw);
    if (fr < 0) return -1;
    if (fr == 0 && wait_events)
        *wait_events = tls_anest_wait(conn, LOOP_WRITE);
    return fr;
}

int tls_read_events(tls_conn_t *conn, void *buf, size_t len, int *wait_events) {
    if (wait_events) *wait_events = 0;
    if (!conn || !conn->ssl || !buf) return -1;
    if (len == 0) return 0;
    if (len > (size_t)INT32_MAX) len = (size_t)INT32_MAX;
    if (conn->anest) {
        conn->anest->parent_want = 0;
        int fw = 0;
        int fr = tls_anest_flush(conn, &fw);
        if (fr < 0) return -1;
        if (fr == 0) {
            if (wait_events) *wait_events = tls_anest_wait(conn, LOOP_WRITE);
            return 0;
        }
    }
    int want = 0;
    int r = tls_ssl_read_once(conn, buf, len, &want);
    if (r > 0) {
        if (conn->anest) {
            int fw = 0;
            if (tls_anest_flush(conn, &fw) < 0) return -1;
            if (fw && wait_events) *wait_events = fw;
        }
        return r;
    }
    if (r < 0) return -1;
    if (conn->anest) {
        int fw = 0;
        int fr = tls_anest_flush(conn, &fw);
        if (fr < 0) return -1;
        int ww;
        if (fr == 0)
            ww = tls_anest_wait(conn, LOOP_WRITE);
        else
            ww = tls_anest_wait(conn, want ? want : LOOP_READ);
        if (wait_events) *wait_events = ww;
    } else {
        if (wait_events) *wait_events = want ? want : LOOP_READ;
    }
    return 0;
}

int tls_write_events(tls_conn_t *conn, const void *data, size_t len, int *wait_events) {
    if (wait_events) *wait_events = 0;
    if (!conn || !conn->ssl || (!data && len)) return -1;
    if (len == 0) return 0;
    if (conn->anest) {
        conn->anest->parent_want = 0;
        int fw = 0;
        int fr = tls_anest_flush(conn, &fw);
        if (fr < 0) return -1;
        if (fr == 0) {
            if (wait_events) *wait_events = tls_anest_wait(conn, LOOP_WRITE);
            return 0;
        }
    }
    int want = 0;
    int n = tls_ssl_write_once(conn, data, len, &want);
    if (n < 0) return -1;
    if (conn->anest) {
        int fw = 0;
        int fr = tls_anest_flush(conn, &fw);
        if (fr < 0) return -1;
        if (fr == 0) {
            if (wait_events) *wait_events = tls_anest_wait(conn, LOOP_WRITE);
            return n;
        }
    }
    if (n == 0) {
        if (wait_events) {
            if (conn->anest)
                *wait_events = tls_anest_wait(conn, want ? want : LOOP_WRITE);
            else
                *wait_events = want ? want : LOOP_WRITE;
        }
    }
    return n;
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
            int pr = wait_fd(tls_poll_fd(conn), ev, 5000);
            if (pr > 0) continue;
            if (pr < 0 && errno == EINTR) continue;
            return -1;
        }
        if (err == SSL_ERROR_SYSCALL && errno == EINTR) continue;
        return -1;
    }
    return (int)written;
}

/* Non-blocking single pass for multiplexed data planes: never waits on the
 * socket, so a slow peer cannot stall the tunnel loop that shares it. */
int tls_try_write(tls_conn_t *conn, const void *data, size_t len) {
    if (!conn || !conn->ssl || (!data && len)) return -1;
    if (len == 0) return 0;
    if (len > (size_t)INT32_MAX) len = (size_t)INT32_MAX;
    for (int spin = 0; spin < 4; spin++) {
        int ret = SSL_write(conn->ssl, (const char *)data, (int)len);
        if (ret > 0) return ret;
        int err = SSL_get_error(conn->ssl, ret);
        if (err == SSL_ERROR_WANT_READ || err == SSL_ERROR_WANT_WRITE) return 0;
        if (err == SSL_ERROR_SYSCALL && errno == EINTR) continue;
        return -1;
    }
    return 0;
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
        int pr = wait_fd(tls_poll_fd(conn), POLLIN, (int)(deadline - now));
        if (pr == 0) return -1;
        if (pr < 0) {
            if (errno == EINTR) continue;
            return -1;
        }
    }
}

void tls_close(tls_conn_t *conn) {
    if (!conn) return;
    tls_nest_t *nest = conn->nest;
    conn->nest = NULL;
    if (conn->ssl) {
        SSL_shutdown(conn->ssl);
        SSL_free(conn->ssl);
    }
    if (conn->anest) {
        buf_free(&conn->anest->pending);
        free(conn->anest);
        conn->anest = NULL;
    }
    if (conn->sock >= 0) close(conn->sock);
    conn->sock = -1;
    buf_free(&conn->ws_pending);
    free(conn);
    if (nest) {
        tls_close(nest->parent);
        if (nest->parent_ctx) tls_ctx_free(nest->parent_ctx);
        free(nest);
    }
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
        int pr = wait_fd(tls_poll_fd(conn), POLLIN, (int)(deadline - now));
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

/* ===== Deadline-bounded HTTPS GET (small lookup APIs) ===== */

static short tls_wait_events_to_poll(int wait_events) {
    short ev = 0;
    if (wait_events & LOOP_READ) ev |= POLLIN;
    if (wait_events & LOOP_WRITE) ev |= POLLOUT;
    return ev ? ev : POLLIN;
}

int https_get_deadline(const char *host, uint16_t port, const char *path,
                       buf_t *out, uint64_t deadline_ms) {
    if (!host || !host[0] || port == 0 || !path || !path[0] || !out) return -1;
    if (daemon_shutting_down()) return -1;
    uint64_t now = time_ms();
    if (deadline_ms && now >= deadline_ms) return -1;
    if (!deadline_ms) deadline_ms = now + 15000ULL;

    uint64_t remain = deadline_ms - now;
    int conn_sec = (int)((remain + 999ULL) / 1000ULL);
    if (conn_sec > 10) conn_sec = 10;
    if (conn_sec < 1) conn_sec = 1;
    int sock = tcp_connect_host(host, port, conn_sec);
    if (sock < 0) return -1;

    tls_ctx_t *ctx = tls_ctx_create(1, 1);
    if (!ctx) { close(sock); return -1; }
    tls_conn_t *conn = tls_attach_socket_async(ctx, sock, host);
    if (!conn) { tls_ctx_free(ctx); return -1; }

    int rc = -1, hs = 0;
    for (;;) {
        if (daemon_shutting_down() || time_ms() >= deadline_ms) break;
        int wait_events = 0;
        hs = tls_handshake_step(conn, &wait_events);
        if (hs < 0) break;
        if (hs == 1) break;
        now = time_ms();
        if (now >= deadline_ms) break;
        short ev = tls_wait_events_to_poll(wait_events);
        if (wait_fd(tls_poll_fd(conn), ev, (int)(deadline_ms - now)) <= 0) break;
    }
    if (hs != 1 || !tls_conn_verify(ctx, conn, host)) goto done;

    {
        buf_t req;
        if (buf_init(&req, 512) != 0) goto done;
        char host_hdr[300];
        if (port == 443)
            snprintf(host_hdr, sizeof(host_hdr), "%s", host);
        else
            snprintf(host_hdr, sizeof(host_hdr), "%s:%u", host, (unsigned)port);
        int built = 0;
        if (buf_append_str(&req, "GET ") == 0 &&
            buf_append_str(&req, path) == 0 &&
            buf_append_str(&req, " HTTP/1.1\r\nHost: ") == 0 &&
            buf_append_str(&req, host_hdr) == 0 &&
            buf_append_str(&req, "\r\nUser-Agent: earnapp-proxy/1.0"
                                 "\r\nAccept: application/json"
                                 "\r\nConnection: close\r\n\r\n") == 0)
            built = 1;
        size_t req_len = req.len;
        size_t off = 0;
        while (built && off < req_len) {
            if (daemon_shutting_down() || time_ms() >= deadline_ms) break;
            int w = 0;
            int n = tls_write_events(conn, req.data + off, req_len - off, &w);
            if (n < 0) break;
            if (n > 0) { off += (size_t)n; continue; }
            now = time_ms();
            if (now >= deadline_ms) break;
            short ev = tls_wait_events_to_poll(w);
            if (wait_fd(tls_poll_fd(conn), ev, (int)(deadline_ms - now)) <= 0) break;
        }
        buf_free(&req);
        if (!built || off != req_len) goto done;
    }

    {
        buf_t raw;
        if (buf_init(&raw, 1024) != 0) goto done;
        const size_t raw_cap = 256u * 1024u;
        int read_done = 0, err = 0, pending_spins = 0;
        for (;;) {
            if (daemon_shutting_down() || time_ms() >= deadline_ms) break;
            char tmp[4096];
            int w = 0;
            int n = tls_read_events(conn, tmp, sizeof(tmp), &w);
            if (n > 0) {
                if (raw.len + (size_t)n > raw_cap ||
                    buf_append(&raw, tmp, (size_t)n) != 0) {
                    err = 1;
                    break;
                }
                pending_spins = 0;
                char *he = memmem(raw.data, raw.len, "\r\n\r\n", 4);
                if (he) {
                    size_t hlen = (size_t)(he - raw.data) + 4;
                    int chunked = 0, has_cl = 0;
                    size_t cl = 0;
                    http_headers_framing(raw.data, hlen, &chunked, &has_cl, &cl);
                    size_t blen = raw.len - hlen;
                    if (chunked) {
                        int st = http_chunked_state(raw.data + hlen, blen);
                        if (st == 1) break;
                        if (st < 0) { err = 1; break; }
                    } else if (has_cl && blen >= cl) {
                        break;
                    }
                }
                continue;
            }
            if (n < 0) { read_done = 1; break; }
            if (SSL_pending(conn->ssl) > 0 && pending_spins < 4) {
                pending_spins++;
                continue;
            }
            pending_spins = 0;
            now = time_ms();
            if (now >= deadline_ms) break;
            short ev = tls_wait_events_to_poll(w);
            if (wait_fd(tls_poll_fd(conn), ev, (int)(deadline_ms - now)) <= 0) break;
        }
        if (!err && raw.len > 0) {
            char *he = memmem(raw.data, raw.len, "\r\n\r\n", 4);
            if (he) {
                size_t hlen = (size_t)(he - raw.data) + 4;
                char *line_end = memmem(raw.data, hlen, "\r\n", 2);
                long status = -1;
                if (line_end && hlen >= 5 && strncmp(raw.data, "HTTP/", 5) == 0) {
                    char *sp = memchr(raw.data, ' ',
                                      (size_t)(line_end - raw.data));
                    if (sp) {
                        char *endp = NULL;
                        status = strtol(sp + 1, &endp, 10);
                        if (endp == sp + 1) status = -1;
                    }
                }
                if (status == 200) {
                    int chunked = 0, has_cl = 0;
                    size_t cl = 0;
                    http_headers_framing(raw.data, hlen, &chunked, &has_cl, &cl);
                    size_t blen = raw.len - hlen;
                    if (chunked) {
                        if (http_chunked_state(raw.data + hlen, blen) == 1 &&
                            http_decode_chunked(raw.data + hlen, blen, out) == 0)
                            rc = 0;
                    } else if (has_cl) {
                        if (blen >= cl &&
                            buf_append(out, raw.data + hlen, cl) == 0)
                            rc = 0;
                    } else if (read_done) {
                        if (buf_append(out, raw.data + hlen, blen) == 0)
                            rc = 0;
                    }
                } else if (status > 0) {
                    /* A well-formed non-200 status is a definite answer from
                     * the provider (e.g. 404 unknown IP), not a transport
                     * failure; report it distinctly so callers can tell the
                     * two apart without tripping their circuit breaker. */
                    rc = 1;
                }
            }
        }
        buf_free(&raw);
    }

done:
    tls_close(conn);
    tls_ctx_free(ctx);
    return rc;
}
