#ifndef EAPP_H
#define EAPP_H

/* ============================================================================
 * eapp.h — unified header for the EarnApp (Bright Data SDK) peer reimplementation.
 *
 * Ground truth: /root/earnapp/RESEARCH.md (public RE of the official SDK).
 * Pure C11 + OpenSSL + pthreads. No external deps. No Python/Node glue.
 * ==========================================================================*/

#include <stdint.h>
#include <stddef.h>
#include <stdatomic.h>
#include <time.h>
#include <pthread.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <openssl/ssl.h>
#include <openssl/err.h>
#include <openssl/rand.h>
#include <openssl/x509.h>

/* ===== Identity / infra constants (verified from official SDK) ===== */
#define EAPP_VERSION          "1.665.73"
#define EAPP_APPID            "node_earnapp.com"
#define EAPP_APPID_ALIAS      "f5-ecd7-94cb-3556"  /* required for alias_compute */
#define EAPP_UA               "Luminati/1.665.73 (sdk; )"
#define EAPP_OS               "Debian GNU/Linux 12"
#define EAPP_ARCH             "arm64"

/* Control channel (WSS). proxyjs.brdtnet.com resolves to AWS Global Accelerator. */
#define EAPP_TLS_HOST         "proxyjs.brdtnet.com"
#define EAPP_TLS_PORT         443
/* Fallback domain from cloud_config.proxyjs_domains_a1 */
#define EAPP_TLS_HOST_A1      "p.l-conn.net"
/* Agent/echo config host */
#define EAPP_CLIENT_HOST      "client.earnapp.com"
/* Some networks/ISPs block the direct AWS IPs behind client.earnapp.com while
 * earnapp.com fronted by Cloudflare works. Reaching the same endpoints through
 * that front with the original Host header returns identical responses
 * (verified live: {"ip_blocked":false} / {"ok":1}). */
#define EAPP_CLIENT_FRONT     "www.earnapp.com"
/* Telemetry host (cloud_config.perr_domains) */
#define EAPP_PERR_HOST        "perr.bright-sdk.com"
#define EAPP_PERR_HOST_ALT1   "perr.l-agent.me"
#define EAPP_PERR_HOST_ALT2   "perr.l-err.biz"
/* Config endpoints (unauthenticated) */
#define EAPP_SDK_CONFIG_URL   "https://clientsdk.bright-sdk.com/sdk_config.json"
#define EAPP_CLOUD_CONFIG_URL "https://cdn-cloud.b-cdn.net/static/cloud_config.dat"

/* ===== Local state files =====
 * Resolved once at startup by eapp_state_init(): default state dir is
 * ~/.earnapp/ (auto-created), overridable per-file with -nf/--nodes-file and
 * -pf/--proxy-file, or wholesale with the EAPP_STATE_DIR env var. The accessors
 * below return process-lifetime buffers; when eapp_state_init() has not run
 * (unit tests, library callers) they fall back to the legacy CWD-relative names
 * so isolated temp-dir tests keep working untouched. Set before any thread
 * starts; migration of legacy CWD files is explicit (eapp_state_migrate_legacy)
 * and only ever called from main, never from a test or library path. */
const char *eapp_nodes_file(void);
const char *eapp_proxy_file(void);
const char *eapp_banned_file(void);
const char *eapp_proven_file(void);
/* Temporary parking list of registered-but-not-yet-linked claim URLs
 * (wait_for_linked.txt). A uuid moves out of it into nodes.txt only when
 * /is_linked confirms the node is linked. */
const char *eapp_wait_linked_file(void);
/* Nonzero when -pf supplied a user proxy file: never fetch/bootstrap or persist
 * proxies over it. */
int eapp_proxy_user_provided(void);
/* Resolve the four state paths from overrides (NULL = default ~/.earnapp/<name>)
 * or EAPP_STATE_DIR; creates the state dir and any override parent dir. Returns
 * 0 on success, -1 on an over-long path (>399) or mkdir failure. */
int eapp_state_init(const char *nodes_override, const char *proxy_override);
/* Copy legacy CWD-relative state files (./nodes.txt, ./proxies.txt,
 * ./proxies_banned.txt, ./new_node_urls.txt) into the default state dir, but
 * only for non-overridden paths and only when the target is missing. Also moves
 * the old state-dir new_node_urls.txt to wait_for_linked.txt. Call once from
 * main after eapp_state_init; never from tests/library. */
void eapp_state_migrate_legacy(int nodes_overridden, int proxy_overridden);

#define EAPP_REGISTRY_FILE       eapp_nodes_file()
#define EAPP_PROXY_FILE          eapp_proxy_file()
#define EAPP_BANNED_FILE         eapp_banned_file()
#define EAPP_PROVEN_FILE         eapp_proven_file()
#define EAPP_WAIT_LINKED_FILE    eapp_wait_linked_file()

#define EAPP_MAX_HOSTNAME     256
#define EAPP_MAX_UUID         64
#define EAPP_MAX_URL          512
#define EAPP_MAX_PROXY_LINE   128
#define EAPP_MAX_LOG_LINE     512
#define EAPP_MAX_CID          300

/* ===== Types ===== */

/* Proxy transports. The wire dialect is whatever the endpoint actually speaks
 * — never a guess from provider metadata — so every listed scheme has a real
 * implementation here: HTTP CONNECT, TLS-to-proxy (https://), SOCKS4, SOCKS4a,
 * SOCKS5 and SOCKS5h, each with optional credentials.
 *
 * SOCKS4/4A and SOCKS5/5H differ only in where the target name is resolved.
 * The non-`a`/`h` forms must be handed an already-resolved IPv4/IPv6 literal
 * (the proxy never sees a name); the `a`/`h` forms are handed the domain and
 * resolve it themselves (SOCKS4a marks this with DSTIP 0.0.0.x, SOCKS5 with
 * ATYP 0x03). Callers pick the form with proxy_type_needs_local_ip(). */
typedef enum {
    PROXY_HTTP = 0,     /* http://    plaintext HTTP CONNECT              */
    PROXY_SOCKS5 = 1,   /* socks5://   SOCKS5, target passed as IP literal */
    PROXY_SOCKS4 = 2,   /* socks4://   SOCKS4, target passed as IP literal */
    PROXY_HTTPS = 3,    /* https://    TLS to the proxy, then CONNECT      */
    PROXY_SOCKS4A = 4,  /* socks4a://  SOCKS4, proxy resolves the domain   */
    PROXY_SOCKS5H = 5   /* socks5h://  SOCKS5, proxy resolves the domain   */
} proxy_type_t;

/* Dialect name for logs and pool lines ("http", "socks5h", ...). */
const char *proxy_type_name(proxy_type_t type);
/* Nonzero when the dialect requires an already-resolved IP literal rather than
 * a domain name (HTTP/HTTPS/SOCKS4/SOCKS5). */
int proxy_type_needs_local_ip(proxy_type_t type);
/* True for the SOCKS family (4, 4a, 5, 5h). */
int proxy_type_is_socks(proxy_type_t type);

typedef struct {
    proxy_type_t type;
    char host[EAPP_MAX_HOSTNAME];
    uint16_t port;
    /* Optional proxy credentials (empty = anonymous). Bounded and control-char
     * free by construction; never logged. */
    char user[128];
    char pass[128];
    double latency;          /* seconds, from validation */
    time_t last_check;
    int alive;               /* passed control+data-plane probe */
    int banned;              /* EarnApp decline verdict or persistent ban */
    int success;             /* times the server accepted this exit (sent
                              * `connect` after tunnel_init) */
    int dial_fails;          /* consecutive control-dial failures (TLS/timeout) */
    int geo_ok;              /* country verified against allow-list/blocklist */
    int exit_verified;       /* exit IP geo-verified through the proxy itself */
    char exit_ip[46];        /* observed exit IP (empty = never verified) */
} proxy_t;

/* How to reach a target: one proxy endpoint plus optional credentials, or a
 * direct connection when host is NULL/empty. user/pass are borrowed pointers
 * that must stay valid for the duration of the call. */
typedef struct {
    proxy_type_t type;
    const char *host;
    uint16_t port;
    const char *user;
    const char *pass;
} proxy_route_t;

typedef struct {
    proxy_t *proxies;
    size_t count;
    size_t capacity;
} proxy_pool_t;

typedef struct {
    char *data;
    size_t len;
    size_t capacity;
} buf_t;

typedef struct tls_conn tls_conn_t;
typedef struct tls_ctx tls_ctx_t;
typedef struct tls_nest tls_nest_t;
typedef struct tls_anest tls_anest_t;

/* A TLS session riding on another TLS session (the https:// proxy case): the
 * inner SSL uses a memory BIO pair whose read/write callbacks feed the parent
 * connection, so target bytes travel inside the proxy's TLS records. The child
 * owns the parent and closes it. */
struct tls_nest {
    tls_conn_t *parent;     /* owned: closed when this conn closes */
    tls_ctx_t *parent_ctx;  /* owned: freed with the parent (may be NULL) */
};

struct tls_conn {
    SSL *ssl;
    int sock;                /* TCP fd this SSL reads/writes; -1 when nested */
    tls_nest_t *nest;        /* non-NULL when TLS rides on another tls_conn */
    tls_anest_t *anest;      /* non-NULL for async nested TLS (buffered writes) */
    buf_t ws_pending;        /* leftover bytes after WS handshake */
};

/* The TCP fd underlying a connection: its own socket, or the outermost one for
 * a TLS-over-proxy session. Pollers and the stall watchdog use this to wait on
 * / break the connection; it is never owned or closed by the caller. */
int tls_poll_fd(const tls_conn_t *c);

typedef struct tls_pin_store tls_pin_store_t; /* rules parsed from EAPP_TLS_SPKI_PINS */

struct tls_ctx {
    SSL_CTX *ctx;
    int verify_hostname;
    int pin_certs;           /* Nonzero enables local per-host SPKI pin rules
                              * from EAPP_TLS_SPKI_PINS:
                              * "host=pin[,pin...];..." where pin is padded
                              * base64 SHA-256 of a certificate's DER
                              * SubjectPublicKeyInfo (any cert in the verified
                              * chain leaf..root). Host matches the SNI/verify
                              * hostname case-insensitively; "*" is fallback.
                              * Pinning is additive to CA + hostname checks:
                              * tls_ctx_create(0, 1) is rejected. A non-empty env
                              * that is malformed/oversized makes
                              * tls_ctx_create return NULL (fail closed); a
                              * matched host rule must match a chain cert or the
                              * handshake fails. Unset/empty env = no rules.
                              * Cloud-config cert_pin.pins_list is still ignored:
                              * it arrives unsigned over the same CA channel and
                              * its current pins match no live chain. */
    tls_pin_store_t *pins;
};

typedef struct {
    int status_code;
    buf_t headers;
    buf_t body;
} http_resp_t;

/* ===== Logging ===== */
typedef enum { LOG_DEBUG = 0, LOG_INFO = 1, LOG_WARN = 2, LOG_ERROR = 3 } log_level_t;
void log_init(log_level_t level);
void log_msg(log_level_t level, const char *fmt, ...);
#define log_debug(fmt, ...) log_msg(LOG_DEBUG, fmt, ##__VA_ARGS__)
#define log_info(fmt, ...)  log_msg(LOG_INFO,  fmt, ##__VA_ARGS__)
#define log_warn(fmt, ...)  log_msg(LOG_WARN,  fmt, ##__VA_ARGS__)
#define log_error(fmt, ...) log_msg(LOG_ERROR, fmt, ##__VA_ARGS__)

uint64_t time_ms(void);
void sleep_ms(long ms);

/* ===== Event loop (single-threaded epoll) =====
 * One epoll loop multiplexes every control-plane session, stream/data-plane
 * fd, timer and deferred callback. Callbacks run on the loop thread only,
 * except loop_defer()/loop_timer_*()/loop_quit(), which are thread-safe and
 * wake the loop through an internal pipe (loop_quit is async-signal-safe).
 * Level-triggered epoll: a ready fd is reported until the callback drains it
 * or removes/disarms the registration. */
typedef struct eapp_loop eapp_loop_t;
typedef void (*loop_io_cb)(int fd, int events, void *arg);
typedef void (*loop_cb)(void *arg);

#define LOOP_READ  0x1
#define LOOP_WRITE 0x2
#define LOOP_ERR   0x4

eapp_loop_t *loop_create(void);
void loop_destroy(eapp_loop_t *loop);
/* Run until loop_quit() (returns 0) or a fatal epoll failure (returns -1). */
int  loop_run(eapp_loop_t *loop);
void loop_quit(eapp_loop_t *loop);         /* thread-safe, async-signal-safe */
int  loop_quitting(const eapp_loop_t *loop);
uint64_t loop_now_ms(void);

/* fd registration (call on the loop thread) */
int  loop_add_fd(eapp_loop_t *loop, int fd, int events, loop_io_cb cb, void *arg);
int  loop_mod_fd(eapp_loop_t *loop, int fd, int events);
int  loop_del_fd(eapp_loop_t *loop, int fd);

/* Thread-safe deferred callback queue: cb runs FIFO on the loop thread. */
int  loop_defer(eapp_loop_t *loop, loop_cb cb, void *arg);

/* Bounded background work pool (fixed thread count, started lazily): fn runs
 * on a pool thread, then done(arg) is invoked on the loop thread via the
 * deferred queue. Use only for unavoidable blocking work (getaddrinfo,
 * registration HTTP, blocking control-plane fetch) — never for normal session
 * I/O. The caller keeps arg alive until done runs. */
typedef void (*loop_work_fn)(void *arg);
int  loop_submit(eapp_loop_t *loop, loop_work_fn fn, loop_cb done, void *arg);

/* Timers: non-zero id identifies the timer within the loop. One-shot timers
 * release themselves after firing; repeating timers reschedule every period
 * starting after each callback returns. */
uint64_t loop_timer_once(eapp_loop_t *loop, uint64_t delay_ms, loop_cb cb, void *arg);
uint64_t loop_timer_every(eapp_loop_t *loop, uint64_t period_ms, loop_cb cb, void *arg);
void loop_timer_cancel(eapp_loop_t *loop, uint64_t id);

/* ===== Buffer ===== */
int  buf_init(buf_t *b, size_t cap);
void buf_free(buf_t *b);
int  buf_append(buf_t *b, const void *data, size_t len);
int  buf_append_str(buf_t *b, const char *s);
void buf_clear_drop(buf_t *b);
const char *buf_cstr(const buf_t *b);   /* always NUL-terminated, never NULL */

/* ===== DNS ===== */
/* Async system resolution result: copied getaddrinfo entries. getaddrinfo
 * runs on a small worker pool so callers never block libc's resolver and can
 * abandon a lookup at their deadline or on daemon shutdown. */
#define DNS_MAX_ADDRS           64
#define DNS_RESOLVE_LOW_PRIORITY 0x1u

typedef struct {
    struct sockaddr_storage addr;
    socklen_t addrlen;
    int family;
    int socktype;
    int protocol;
} dns_addr_t;

/* Resolve host (+ optional service port; NULL/"" = none) with the given
 * family (AF_UNSPEC/AF_INET/AF_INET6) and socktype. Copies at most max_addrs
 * (capped at DNS_MAX_ADDRS) results in getaddrinfo order and returns the count
 * (>0), or -1 on failure with errno set (EINVAL, ESHUTDOWN, ETIMEDOUT, EAGAIN,
 * ENOMEM, ENOENT, EHOSTUNREACH). The wait is bounded by timeout_ms (<=0 selects 3000,
 * capped at 60000) and checked in 100 ms shutdown-aware slices. Concurrent
 * identical lookups share one in-flight getaddrinfo call; queued jobs whose
 * waiters all abandoned are skipped. DNS_RESOLVE_LOW_PRIORITY (bulk/peer-driven
 * callers) queues behind normal control/connect lookups. */
int dns_resolve_addrs(const char *host, const char *port, int family,
                      int socktype, dns_addr_t *addrs, size_t max_addrs,
                      int timeout_ms, unsigned flags);
/* Resolve to the first A record (IPv4 literal echoed unchanged). Results are
 * cached for their TTL; the system resolver is preferred (bounded 3 s,
 * shutdown-aware), raw UDP DNS is the serialized fallback (up to 3 x 1.5 s). */
int dns_resolve_a(const char *hostname, char *ip_out, size_t len);
/* Caller frees each returned string. */
int dns_resolve_a_multi(const char *hostname, char **ips, size_t max, size_t *count);
/* Wire-format response parser (exposed for tests and reuse): validates TXID,
 * QR/RCODE/TC, bounds and compression pointers; returns A records. */
int dns_parse_response(const unsigned char *pkt, size_t len, uint16_t expect_tid,
                       char ips[][16], size_t max_ips, size_t *count,
                       uint32_t *ttl);
void dns_cache_clear(void);
size_t dns_cache_size(void);

/* ===== TLS / WS ===== */
/* pin_certs != 0 requires verify_hostname != 0 (returns NULL otherwise) and
 * snapshots local SPKI pin rules from EAPP_TLS_SPKI_PINS; unset/empty env
 * means no pin rules (normal CA + hostname verification). Returns NULL when
 * the env is non-empty but malformed/oversized (fail closed). */
tls_ctx_t *tls_ctx_create(int verify_hostname, int pin_certs);
void tls_ctx_free(tls_ctx_t *ctx);
/* Blocking TCP connect to host:port with connect timeout and multi-address
 * fallback. Resolution runs on the shutdown-aware async resolver pool and
 * shares one total deadline with the connect attempts. Returns socket fd or -1. */
int tcp_connect_host(const char *host, uint16_t port, int timeout_sec);
/* Wrap an already-connected socket in TLS. Takes ownership of sock (closes it
 * on failure). Sends SNI and enforces hostname verification when the context
 * was created with verify_hostname=1; enforces matching local SPKI pin rules
 * when the context was created with pin_certs=1. Returns NULL on failure. */
tls_conn_t *tls_attach_socket(tls_ctx_t *ctx, int sock, const char *sni_host,
                              int timeout_sec);
/* Nested TLS: wrap an already-established TLS session (`parent`, e.g. the
 * CONNECT tunnel of an https:// proxy) in a second TLS connection to the real
 * target. SNI, CA verification and local SPKI pin rules behave exactly as in
 * tls_attach_socket — nothing is weakened by the extra hop. The child owns
 * `parent` (and `parent_ctx` when non-NULL) and releases both on success and
 * on failure alike, so a caller never has to track the proxy leg. */
tls_conn_t *tls_attach_stream(tls_ctx_t *ctx, tls_conn_t *parent,
                              tls_ctx_t *parent_ctx, const char *sni_host,
                              int timeout_sec);
tls_conn_t *tls_connect(tls_ctx_t *ctx, const char *host, uint16_t port, int timeout_sec);
tls_conn_t *tls_connect_sni(tls_ctx_t *ctx, const char *connect_host, const char *sni_host,
                            uint16_t port, int timeout_sec);
int tls_write(tls_conn_t *c, const void *data, size_t len);
/* Non-blocking single-pass write for multiplexed data planes: >0 bytes
 * written, 0 when the session cannot accept more right now (retry once the
 * fd is writable/readable), -1 on a fatal error. Never blocks. */
int tls_try_write(tls_conn_t *c, const void *data, size_t len);
int tls_read(tls_conn_t *c, void *buf, size_t len);

/* ---- Asynchronous TLS attach (event-loop driven) ----
 * tls_attach_socket_async/tls_attach_stream_async configure SNI + CA
 * verification and return a connection whose handshake has not run yet.
 * Drive it with tls_handshake_step(); on return 1 call tls_conn_verify() to
 * enforce local SPKI pin rules. Socket-backed connections close the socket on
 * setup failure; nested connections own parent/parent_ctx exactly like
 * tls_attach_stream(). */
tls_conn_t *tls_attach_socket_async(tls_ctx_t *ctx, int sock, const char *sni_host);
tls_conn_t *tls_attach_stream_async(tls_ctx_t *ctx, tls_conn_t *parent,
                                    tls_ctx_t *parent_ctx, const char *sni_host);
/* Returns 1 handshake complete, 0 in progress (*wait_events holds LOOP_READ /
 * LOOP_WRITE for the underlying socket), -1 fatal. */
int tls_handshake_step(tls_conn_t *conn, int *wait_events);
/* 1 when handshake is complete and local SPKI pin rules accept the chain. */
int tls_conn_verify(tls_ctx_t *ctx, tls_conn_t *conn, const char *sni_host);
/* Nonblocking I/O that reports wait direction (LOOP_READ/LOOP_WRITE):
 * tls_read_events: >0 bytes read, 0 blocked (*wait_events), -1 EOF/fatal.
 * tls_write_events: >0 bytes accepted, 0 blocked (*wait_events), -1 fatal.
 * tls_flush_events: 1 all buffered nested output flushed, 0 blocked
 * (*wait_events), -1 fatal. */
int tls_read_events(tls_conn_t *conn, void *buf, size_t len, int *wait_events);
int tls_write_events(tls_conn_t *conn, const void *data, size_t len, int *wait_events);
int tls_flush_events(tls_conn_t *conn, int *wait_events);
/* Read until marker is found; stores raw bytes (including marker) in buf and
 * returns offset just past marker, or -1 on error/timeout/limit. */
int tls_read_until(tls_conn_t *c, buf_t *buf, const char *marker, size_t max_len);
void tls_close(tls_conn_t *c);

/* tls_read semantics (CRITICAL — see RESEARCH.md §3):
 *   >0 : bytes read
 *    0 : SSL_ERROR_WANT_READ / WANT_WRITE
 *   -1 : EOF or fatal SSL error (incl. SSL_ERROR_ZERO_RETURN)
 * A wrong mapping causes a 400% CPU busy loop. */
int tls_read_full(tls_conn_t *c, void *buf, size_t len, int timeout_sec);

/* HTTP/1.1 request over TLS. resp is initialized from scratch (no need to
 * zero/pre-init it); chunked bodies decoded, body capped at 16 MiB. Returns 0
 * when a complete HTTP response was received, -1 on transport/parse error.
 * The default request sends Connection: close. */
int http_request(tls_conn_t *c, const char *method, const char *path, const char *host,
                 const char *content_type, const void *body, size_t body_len,
                 const char *user_agent, http_resp_t *resp);
/* Same as http_request, but asks for Connection: keep-alive and reports via
 * *reusable whether this TLS connection may carry another request (HTTP/1.1,
 * Content-Length/chunked framed, complete response, no Connection: close).
 * Either way the caller still owns and must eventually tls_close(c). */
int http_request_keepalive(tls_conn_t *c, const char *method, const char *path,
                           const char *host, const char *content_type,
                           const void *body, size_t body_len,
                           const char *user_agent, int *reusable,
                           http_resp_t *resp);
void http_resp_free(http_resp_t *resp);
/* Plain HTTP GET (port 80) for public lookup APIs. Copies body into out
 * (NUL-terminated) on HTTP 200. Returns 0 on success. */
int http_get_plain(const char *host, const char *path, char *out, size_t outsz,
                   int timeout_sec);
/* Deadline-bounded HTTPS GET for small lookup responses. Connects to host:port
 * with verified TLS (CA + hostname + local SPKI pins), sends Connection: close
 * and appends the HTTP/1.x 200 body (chunked decoded) to out. Returns 0 on
 * HTTP 200 with a complete body, 1 when the peer answered with another
 * well-formed HTTP status, -1 on timeout, connection/TLS error or malformed
 * response. */
int https_get_deadline(const char *host, uint16_t port, const char *path,
                       buf_t *out, uint64_t deadline_ms);

/* WebSocket framing. Opcodes 0x1 text, 0x2 binary, 0x8 close, 0x9 ping, 0xA pong.
 * Returns: 1 complete message (fragments reassembled; ping/pong handled
 * internally), 0 close frame (opcode 0x8), -2 idle timeout before any byte,
 * -1 desync/fatal. Caller payload must be initialized or zeroed. */
int ws_send_frame(tls_conn_t *c, int opcode, const void *data, size_t len);
int ws_recv_frame(tls_conn_t *c, int *opcode, buf_t *payload, int timeout_sec);
/* Client WebSocket upgrade. NULL/"" origin and subprotocol omit those headers
 * (plain upgrade); non-empty values are sent verbatim. Returns 1 on 101 with
 * a valid Sec-WebSocket-Accept, 0 otherwise. */
int ws_handshake(tls_conn_t *c, const char *host, const char *path,
                 const char *origin, const char *subprotocol);

/* ---- Async WebSocket framing / upgrade helpers ----
 * The incremental parser accepts decrypted bytes in any chunking, validates
 * frame headers exactly like ws_recv_frame, reassembles fragmented messages
 * and surfaces control frames (0x9 ping, 0xA pong, 0x8 close) as frames so the
 * caller can queue a pong or close without blocking. */
typedef struct ws_parser ws_parser_t;
ws_parser_t *ws_parser_new(void);
void ws_parser_free(ws_parser_t *p);
int  ws_parser_feed(ws_parser_t *p, const void *data, size_t len);
/* 1 message ready (ownership of payload moved to *payload), 0 need more,
 * -1 protocol error. */
int  ws_parser_next(ws_parser_t *p, int *opcode, buf_t *payload);
/* Append one masked client frame (header + mask + masked payload). Returns 0
 * on success, -1 invalid arguments / OOM. */
int  ws_encode_frame(int opcode, const void *data, size_t len, buf_t *out);
/* Build a client upgrade request and the base64 accept value the server must
 * return. Returns 0 on success, -1 on failure. */
int  ws_build_upgrade(const char *host, const char *path, const char *origin,
                      const char *subprotocol, buf_t *req,
                      char expected_accept[32]);
/* Validate a complete upgrade response (headers ending CRLFCRLF, or more
 * bytes). Returns 1 on 101 + matching accept and writes the offset just past
 * the header terminator to *header_end; 0 otherwise. */
int  ws_validate_upgrade_response(const char *resp, size_t len,
                                  const char *expected_accept,
                                  size_t *header_end);

/* ===== JSON (manual recursive parser) ===== */
typedef enum { JSON_NULL = 0, JSON_BOOL = 1, JSON_NUM = 2, JSON_STR = 3,
               JSON_ARR = 4, JSON_OBJ = 5 } json_type_t;

/* Aliases kept for the ported parser body (JSON_STRING/JSON_NUMBER/...). */
#define JSON_STRING JSON_STR
#define JSON_NUMBER JSON_NUM
#define JSON_ARRAY  JSON_ARR
#define JSON_OBJECT JSON_OBJ

typedef struct json_value {
    json_type_t type;
    union {
        int bool_val;
        double num_val;
        char *str_val;
        struct {
            struct json_value **items;
            size_t count;
            size_t capacity;
        } array;
        struct {
            char **keys;
            struct json_value **values;
            size_t count;
            size_t capacity;
        } object;
    } u;
} json_value_t;
json_value_t *json_parse(const char *str);
void json_free(json_value_t *v);
const char *json_get_string(json_value_t *obj, const char *key);
int json_get_int(json_value_t *obj, const char *key);
/* Numeric value (native number or numeric string); returns def when missing or
 * not a finite number. */
double json_get_number(json_value_t *obj, const char *key, double def);
/* Must read JSON_BOOL natively — delegating to json_get_string misses true/false. */
int json_get_bool(json_value_t *obj, const char *key);
json_value_t *json_get_object(json_value_t *obj, const char *key);
json_value_t *json_get_array(json_value_t *obj, const char *key);
size_t json_array_size(json_value_t *arr);
json_value_t *json_array_get(json_value_t *arr, size_t idx);
/* Serialize to a newly allocated JSON string (caller frees); NULL on OOM. */
char *json_stringify(json_value_t *v);
/* Append s as a quoted, escaped JSON string to buf. */
int json_append_string(buf_t *buf, const char *s);

/* ===== Byte-stream transport =====
 * One uniform read/write surface over the two things the data plane has to
 * relay: a plain TCP socket (direct, or after a SOCKS/HTTP CONNECT handshake)
 * and a TLS session (the CONNECT tunnel of an https:// proxy, where target
 * bytes ride inside the proxy's TLS records). A stream is single-threaded and
 * owned by whoever created it. */
typedef struct eapp_stream eapp_stream_t;

typedef struct {
    /* >0 bytes read, 0 when nothing is available yet (caller retries),
     * -1 on EOF/fatal error. */
    ssize_t (*recv)(eapp_stream_t *s, void *buf, size_t len);
    /* >0 bytes written, -1 on error. */
    ssize_t (*send)(eapp_stream_t *s, const void *buf, size_t len);
    void (*destroy)(eapp_stream_t *s);
    /* Optional: buffered decrypted bytes already available without reading
     * the underlying fd (TLS sessions). NULL when not applicable. */
    size_t (*pending)(eapp_stream_t *s);
} eapp_stream_ops_t;

struct eapp_stream {
    const eapp_stream_ops_t *ops;
    void *impl;               /* int* fd holder, or tls_conn_t* */
    int fd;                   /* fd to poll for readiness, or -1 */
};

/* Wrap a TCP socket; takes ownership of fd (closes it in destroy). */
eapp_stream_t *eapp_stream_fd(int fd);
/* Wrap an established TLS session as a raw byte stream; borrows `conn` (the
 * caller keeps owning it) and reports its outermost fd for polling. */
eapp_stream_t *eapp_stream_tls(tls_conn_t *conn);
/* Same, but the stream owns the session: destroy() closes `conn` and frees
 * `ctx` (NULL ctx is allowed). Used for the https:// proxy tunnels that
 * proxy_stream_dial() builds. */
eapp_stream_t *eapp_stream_tls_own(tls_conn_t *conn, tls_ctx_t *ctx);
void eapp_stream_destroy(eapp_stream_t *s);
ssize_t eapp_stream_recv(eapp_stream_t *s, void *buf, size_t len);
ssize_t eapp_stream_send(eapp_stream_t *s, const void *buf, size_t len);
int eapp_stream_fd_of(const eapp_stream_t *s);
/* Nonzero when the stream already holds buffered decoded bytes (a TLS record
 * read ahead) so a poller should drain it even without a new fd event. */
int eapp_stream_has_pending(const eapp_stream_t *s);
/* Shutdown-aware readiness wait on the stream's fd (250 ms poll slices).
 * 1 ready, 0 timeout, -1 error/shutdown; streams without a pollable fd always
 * report 0. */
int eapp_stream_wait(eapp_stream_t *s, short events, int timeout_ms);

/* ===== Proxy transport =====
 * Every handshake runs on a temporarily non-blocking socket with one absolute
 * deadline for the whole exchange, polling in short slices so a stalled or
 * dribbling proxy cannot wedge a worker and daemon shutdown aborts it. */

/* One handshake over an already-connected proxy socket. `host` must already be
 * in the form the dialect expects: an IP literal for HTTP/HTTPS/SOCKS4/SOCKS5
 * (local resolution) or a domain for SOCKS4A/SOCKS5H (remote resolution) — see
 * proxy_type_needs_local_ip(). user/pass may be NULL/empty (anonymous).
 * Returns 1 when the proxy accepted the CONNECT, 0 otherwise. */
int proxy_handshake(int sock, proxy_type_t type, const char *host,
                    uint16_t port, const char *user, const char *pass,
                    int timeout_sec);
/* Single-dialect entry points (tests and embedded callers). */
int socks5_handshake(int sock, const char *host, uint16_t port, int timeout_sec);
int http_connect_handshake(int sock, const char *host, uint16_t port, int timeout_sec);

/* Parse "scheme://[user:pass@]host:port" into its parts; credentials are
 * percent-decoded and validated (no control characters, no path separators).
 * Schemes: http, https, socks4, socks4a, socks5, socks5h — plus a bare
 * "host:port" (defaults to HTTP). Returns 0 on success, -1 when the line is
 * malformed, uses an unsupported scheme, or carries unusable credentials. */
int proxy_parse_url(const char *line, proxy_type_t *type, char *host,
                    size_t hostsz, uint16_t *port, char *user, size_t usersz,
                    char *pass, size_t passsz);
/* Percent-encode credentials for a pool line (unreserved A-Za-z0-9-._~ stay
 * raw). Returns out, or NULL when outsz is too small. */
char *proxy_urlencode_creds(const char *s, char *out, size_t outsz);

/* Connect (direct, or through `route`) and return a verified TLS connection to
 * connect_host:sni_host:port. https:// routes nest the target TLS inside the
 * proxy's TLS session; every other route handshakes on the plain socket first.
 * Returns NULL on failure. */
tls_conn_t *proxy_tls_dial(tls_ctx_t *ctx, const proxy_route_t *route,
                           const char *connect_host, const char *sni_host,
                           uint16_t port, int timeout_sec);
/* Same destination, but returns the raw byte stream for the data plane: an
 * fd-backed stream for direct/SOCKS/HTTP routes, a TLS-backed stream for
 * https:// routes. NULL on failure, with errmsg (when given) filled. */
eapp_stream_t *proxy_stream_dial(const proxy_route_t *route, const char *host,
                                 uint16_t port, int timeout_sec,
                                 char *errmsg, size_t errsz);

/* ===== Async control-plane dialer (event-loop driven) =====
 * Performs the whole connect sequence without blocking the loop:
 *   DNS (bounded work pool) -> nonblocking TCP connect -> proxy handshake
 *   (http/https/socks4/4a/5/5h) -> TLS handshake (CA + SNI, nested for
 *   https:// proxies) -> WebSocket upgrade.
 * Every verification check of the synchronous path (CA/hostname/SPKI pins,
 * proxy auth, WS accept) runs identically. The completion callback runs on
 * the loop thread. */
typedef enum {
    DIAL_OK = 0,
    DIAL_ERR_DNS,
    DIAL_ERR_CONNECT,
    DIAL_ERR_PROXY,
    DIAL_ERR_TLS,
    DIAL_ERR_WS,
    DIAL_ERR_TIMEOUT,
    DIAL_ERR_SHUTDOWN,
    DIAL_ERR_CANCELLED
} dial_result_t;

typedef void (*dial_done_cb)(void *arg, tls_conn_t *conn, dial_result_t result);
typedef struct eapp_dial eapp_dial_t;

/* `proxy` NULL/route->host empty => direct connection. `host` is both the
 * connect target and the TLS SNI/verify hostname; port is the target port.
 * `ctx` is used during the dial and must stay alive until the callback runs
 * or dial_cancel() returns; on success the callback owns `conn` (its
 * ws_pending holds bytes received after the upgrade headers) and the caller
 * keeps `ctx` for the live session. `proxy_ip_out` receives the resolved proxy
 * address when a proxy was used and resolution succeeded. */
eapp_dial_t *dial_control_start(eapp_loop_t *loop, tls_ctx_t *ctx,
                                const proxy_route_t *proxy,
                                const char *host, uint16_t port,
                                const char *origin, const char *subprotocol,
                                int timeout_sec,
                                char *proxy_ip_out, size_t proxy_ip_sz,
                                dial_done_cb cb, void *arg);
/* Abort an in-flight dial. After this returns the callback will not run and
 * no loop registration remains; the dial cleans itself up (possibly after an
 * in-flight DNS lookup finishes on a work-pool thread). */
void dial_cancel(eapp_dial_t *d);

/* ===== Country policy ===== */
/* Normalise/validate ISO 3166-1 alpha-2 code into out[3]; 0 ok, -1 invalid. */
int  proxy_validate_country(const char *cc, char out[3]);
/* Allow-list a single country. Returns 0 on success (NULL/"" clears), -1 invalid. */
int  proxy_set_only_country(const char *cc);
int  proxy_only_country_active(void);
/* Exit geo verification: learn the real EXIT IP + country by querying an
 * IP-echo service through the proxy (the proxy host IP can differ from the
 * exit IP on gateways/chains). Returns 0 on a successful lookup, -1 otherwise. */
int  proxy_exit_geo_check(proxy_t *p, char cc_out[3], char ip_out[46], int timeout_sec);
/* Parses an ip-api.com/json/ body (caller-IP echo). Returns 0 on success.
 * Exposed for offline unit tests. */
int  proxy_exit_geo_parse_body(const char *body, char cc_out[3], char ip_out[46]);
/* Test hook: replaces the real exit-geo lookup (offline tests). */
typedef int (*proxy_exit_geo_fn)(proxy_t *p, char cc_out[3], char ip_out[46]);
void proxy_set_exit_geo_test_hook(proxy_exit_geo_fn fn);
/* Verifies exits of alive, non-banned proxies against the allow-list.
 * Allow-list mode is fail-closed: exit-country mismatch or unverifiable lookup
 * drops the proxy (alive=0). Blocked-country exits are always dropped.
 * Otherwise best-effort: records exit_ip, drops positively-known blocked exits,
 * keeps unverifiable ones. Returns the number dropped. */
int  proxy_pool_verify_exit_geo(proxy_pool_t *pool, uint64_t deadline_ms);
/* EarnApp IP quality gate: drop proxies whose exit IP EarnApp's public
 * check_ip API flags (vpn/dch/cdn/blacklist). Fail-open on API error. Call
 * after the geo filter. Returns the number dropped. */
int  proxy_pool_filter_earnapp_quality(proxy_pool_t *pool, uint64_t deadline_ms);
int  proxy_country_blocked(const char *cc);    /* EarnApp suspended/restricted regions */

/* ===== Proxy pool ===== */
/* Plain hostname or IPv4 literal with no scheme/credentials/control chars. */
int  proxy_host_valid(const char *host);
/* Add one endpoint. user/pass may be NULL/empty (anonymous); over-long values
 * are truncated to the field size and control characters are rejected. The
 * dialect is stored verbatim (no coercion): a SOCKS4 entry stays SOCKS4. */
int  proxy_pool_add(proxy_pool_t *pool, proxy_type_t type, const char *host, uint16_t port);
int  proxy_pool_add_ex(proxy_pool_t *pool, proxy_type_t type, const char *host,
                       uint16_t port, const char *user, const char *pass);
/* Parse a provider JSON array (items with ip/port or proxy URL, dialect
 * labels, credentials and location fields) into the pool. Provider metadata
 * (is_datacenter, tls_intercepted, hosting, transparency, status, ...) never
 * rejects a candidate; only malformed endpoints and country-blocked exits are
 * skipped. Returns the number of candidates added. */
int  proxy_pool_add_api_items(proxy_pool_t *pool, json_value_t *arr);
int  proxy_pool_load(const char *path, proxy_pool_t *pool);
int  proxy_pool_save(const char *path, const proxy_pool_t *pool);
/* Gate-proven scores ("host port score" lines): save writes exits with
 * success>0, load attaches the saved score to matching pool entries (max
 * wins) and returns how many matched. Lets a fresh bootstrap pool start with
 * the previous run's gate-passing exits preferred from minute one. */
int  proxy_proven_save(const char *path, const proxy_pool_t *pool);
int  proxy_proven_load(const char *path, proxy_pool_t *pool);
/* Merge alive entries from `cand` into `dest`: duplicates that are dead and
 * not banned are revived with the candidate's dialect/credentials, new
 * endpoints are appended. `max_merge` caps additions/revivals (0 = unlimited).
 * When `save_path` is non-NULL and at least one entry merged, persist the
 * resulting alive non-banned pool there. Returns the number merged. Caller
 * must synchronize concurrent pool access. */
int  proxy_pool_merge_alive(proxy_pool_t *dest, const proxy_pool_t *cand,
                            size_t max_merge, const char *save_path);
void proxy_pool_free(proxy_pool_t *pool);
void proxy_pool_ban(proxy_pool_t *pool, const char *host, uint16_t port);
int  proxy_pool_is_banned(const char *host, uint16_t port);
int  proxy_pool_fetch_sources(proxy_pool_t *pool);
/* Deadline-bounded raw/API source fetches (absolute CLOCK_MONOTONIC ms;
 * 0 = no deadline). Workers stop starting new source URLs at the deadline;
 * an in-flight HTTP request still finishes within its own socket timeout. */
int  proxy_pool_fetch_sources_deadline(proxy_pool_t *pool, uint64_t deadline_ms);
int  proxy_pool_fetch_api_sources(proxy_pool_t *pool);
int  proxy_pool_fetch_api_sources_deadline(proxy_pool_t *pool, uint64_t deadline_ms);
/* Liveness-probe every (or the first `sample`) proxy. deadline_ms is an
 * absolute CLOCK_MONOTONIC ms mark after which probing stops (0 = none); any
 * proxy never actually probed (deadline, shutdown, or beyond sample) is marked
 * dead so rank_and_save cannot persist it as validated. Returns alive count. */
int  proxy_pool_test_all(proxy_pool_t *pool, int workers, int timeout_sec,
                         int sample, uint64_t deadline_ms);
int  proxy_pool_filter_countries(proxy_pool_t *pool);
/* Same geo filter with an absolute CLOCK_MONOTONIC deadline (0 = none). When a
 * bounded pass times out, any alive proxy not positively verified is marked
 * dead so unverified exits are never returned as usable. In allow-list mode an
 * exit whose provider metadata already matched the allow-list (geo_ok) is
 * retained when the geo lookup itself is unavailable; if the lookup yields no
 * verdict at all the alive pool is kept as a last resort rather than emptied. */
int  proxy_pool_filter_countries_deadline(proxy_pool_t *pool, uint64_t deadline_ms);
/* Test seam: replaces the geo country resolver (ip-api batch + HTTPS provider
 * fallback) so tests exercise filtering decisions without network access.
 * Passing NULL restores the real resolver. */
typedef int (*proxy_geo_resolver_fn)(const char *const *ips, size_t count,
                                     char (*cc_out)[3], uint64_t deadline_ms);
void proxy_set_geo_resolver_test_hook(proxy_geo_resolver_fn fn);
int  proxy_pool_rank_and_save(proxy_pool_t *pool, int keep_max);
/* Bootstrap the pool from providers when proxies.txt is empty/missing: fetch
 * API sources (including country-scoped JSON lists when an allow-list is set)
 * plus raw sources, cap candidates, liveness-test bounded by a budget_sec
 * wall-clock deadline, geo-filter, and persist survivors to EAPP_PROXY_FILE.
 * Returns the usable (alive) count, or 0 on shutdown/offline/empty.
 * Shutdown-aware; does not exit (the caller may keep the daemon idle while the
 * maintainer retries). */
int  proxy_pool_bootstrap(proxy_pool_t *pool, int budget_sec);
/* Best-effort: rewrite a proxy-source URL to request the active allow-list
 * country (proxyscrape country=all, geonode/proxy-list.download/hproxy
 * country=); preserves the socks5/http substring fetch_worker uses for type
 * inference. Pure and reentrant: writes into out and returns it (unchanged when
 * no allow-list or the source has no country parameter). */
const char *proxy_source_url_for_country(const char *url, char *out, size_t outsz);

/* ===== Device status (NEW — the earning gate) =====
 * idle_metrics from sdk_config decide whether the server dispatches jobs.
 * status_get must answer with a *favourable* report; status_send is the
 * periodic heartbeat the job-matching layer listens for. */
typedef struct {
    int idle;                /* 1 = eligible to relay */
    int screen_on;
    int on_call;
    int wifi_connected;
    int mobile_connected;
    int roaming;
    double battery_level;    /* 0..1 */
    int using_battery;
    double cpu_usage;        /* percent */
    double mem_usage;        /* percent */
    double raw_bw;           /* measured bytes/sec */
    double bw;               /* reported bandwidth */
    int ipv6_supported;
    int vpn_profile_enabled; /* always 0 */
    long num_streams;
} device_status_t;

/* Fill from live system state (cpu/mem/bw) or from idle_metrics-safe defaults.
 * Thread-safe and non-blocking: samples are cached and refreshed at most every
 * 500 ms, so dozens of worker threads can call this without stalling. */
void status_sample(device_status_t *st);
/* Apply idle_metrics thresholds from sdk_config (cpu/mem percent, battery
 * fraction). Safe to call before or after workers start. */
void status_configure(int max_cpu_usage, int max_mem_usage, double min_battery);
/* JSON body for status_get reply (ipc_result). Caller frees. */
int status_build_get_reply(const device_status_t *st, char *out, size_t outlen);
/* JSON body for status_send heartbeat (ipc_post). Caller frees. */
int status_build_send_body(const device_status_t *st, const char *cid,
                           char *out, size_t outlen);

/* ===== Config (unauthenticated SDK endpoints) ===== */
typedef struct {
    long monitor_heartbeat_interval;  /* ms */
    long activity_interval_ms;
    int slaves_limit;
    int active_limit;
    int max_cpu_usage;
    int max_mem_usage;
    double min_battery;
    int idle_timeout;
    int not_idle_timeout;
    int loaded;
} sdk_config_t;

int config_fetch(sdk_config_t *cfg, const char *appid, const char *ver);
/* util.decode_base64_shift + base64 → plaintext. Returns malloc'd string or NULL. */
char *config_decode_cloud(const char *b64);
int config_fetch_cloud(char **json_out, size_t *len_out);

/* ===== Registration / control plane ===== */
int register_node_attempts(const char *uuid, const proxy_route_t *route,
                           char *url_out, size_t url_len, int max_attempts);
int registration_daemon(int count, int max_workers);
/* nodes.txt is the linked-node registry: only nodes confirmed linked via
 * /is_linked may live there. Promote one confirmed-linked uuid (add to the
 * registry if missing, drop its pending claim URL from wait_for_linked.txt).
 * Returns 0 if the registry was saved, -1 on error. */
int registration_promote_linked(const char *uuid);
/* Poll `n` caller-owned uuids (pending + newly registered) until `goal` of
 * them are linked (goal <= n; usually min(requested, n)). A small worker pool
 * keeps keep-alive /is_linked queries in flight while a shared adaptive gate
 * paces starts (250ms..8s, widening on 429/Retry-After and pausing behind the
 * registration cooldown); already-linked uuids are skipped on later passes.
 * Each node is promoted into nodes.txt ONLY when /is_linked confirms it (1);
 * a check error (-1) is treated as unknown and retried next pass. Reports
 * "Node linked (linked/goal): uuid". Returns 0 when goal reached, -1 on
 * shutdown (Ctrl-C). Used by the -n flow. */
int registration_wait_linked(char **uuids, int n, int goal);
/* Test seam for registration_wait_linked(): when non-NULL, each link query is
 * answered by fn(uuid) (1 linked, 0 not linked, -1 error) instead of network;
 * NULL restores the real /is_linked client. Pacing, retries, promotion and
 * file updates all stay real. */
void registration_set_link_test_hook(int (*fn)(const char *uuid));
int register_node(const char *uuid, const proxy_route_t *route,
                  char *url_out, size_t url_len);
char *generate_uuid(void);
int file_read_all(const char *path, char **out, size_t *len);
int file_write_all(const char *path, const char *data, size_t len);
int file_append_line(const char *path, const char *line);
int mkdir_p(const char *path, mode_t mode);
int is_ip_blocked(const char *uuid, const char *ver, const char *arch,
                  const proxy_route_t *route);
int get_bw_stats(const char *uuid, const proxy_route_t *route,
                 char *out, size_t outlen);
/* /is_linked: 1 = node attached to an EarnApp account, 0 = not linked yet,
 * -1 = check failed. user_out (optional) receives the linked account email. */
int node_is_linked(const char *uuid, char *user_out, size_t user_len);

/* ===== Node registry ===== */
typedef struct {
    char uuid[EAPP_MAX_UUID];
    time_t registered;
    int active;
    char proxy_line[EAPP_MAX_PROXY_LINE];
} node_t;
typedef struct {
    node_t *nodes;
    size_t count;
    size_t capacity;
} node_registry_t;
int  registry_load(const char *path, node_registry_t *reg);
int  registry_save(const char *path, const node_registry_t *reg);
void registry_free(node_registry_t *reg);
int  registry_add(node_registry_t *reg, const char *uuid);

/* ===== Worker: one EarnApp peer node ===== */
typedef struct worker {
    char uuid[EAPP_MAX_UUID];
    pthread_t thread;        /* unused by event-loop sessions (legacy field) */
    int thread_started;      /* real daemon worker (0 for a test-hook record) */

    /* route (proxy or direct) */
    int direct;
    proxy_type_t proxy_type;
    char proxy_host[EAPP_MAX_HOSTNAME];
    char proxy_ip[64];        /* resolved proxy IP, for exit-IP verification */
    uint16_t proxy_port;
    char proxy_user[128];     /* proxy credentials (empty = anonymous) */
    char proxy_pass[128];
    size_t proxy_idx;         /* position in the alive list */
    size_t proxy_pool_idx;    /* index into the pool */

    volatile int live_workers;

    volatile int connecting;
    volatile int running;
    volatile int conn_fd;
    uint64_t last_activity_ms;   /* accessed with __atomic builtins */
    pthread_mutex_t conn_lock;

    int connect_fails;
    atomic_int tunnel_fails;   /* consecutive agent-tunnel connect failures */
    size_t last_fail_idx;      /* exit of the last logged dial failure */
    int last_fail_result;      /* result class of that failure (dedup log) */
    int registered;            /* control-plane registration succeeded for this worker */

    char cid[EAPP_MAX_CID];
    atomic_int tunnels;        /* active agent-tunnel sessions */
    atomic_int active_streams; /* live data-plane streams for status reports */

    /* Control-plane redirect target (empty = default EAPP_TLS_HOST). */
    char control_host[EAPP_MAX_HOSTNAME];
    uint16_t control_port;
    uint64_t cooldown_until_ms; /* tunnel_init_decline cooldown deadline */
    int worker_id;              /* index for startup stagger */

    tls_ctx_t *tls_ctx;
    tls_conn_t *ws_conn;

    /* Event-loop control session state (worker.c private; NULL in sync
     * worker_session_* test use). */
    void *loop_session;

    /* Async session send queue (used only when ws_async is set on the loop
     * thread; sync callers keep writing frames directly). */
    int ws_async;
    buf_t ws_tx;
    size_t ws_tx_off;
} worker_t;

/* ===== Control-plane session (one worker) =====
 * Exported so the session state machine can be driven without the full daemon
 * (worker_main uses the same entry points). Action codes:
 *   CONTINUE keep session open, CLOSE reconnect with backoff, REDIRECT
 *   control target changed (reconnect now), DECLINE rotate + cooldown. */
typedef enum {
    WORKER_SESSION_CONTINUE = 0,
    WORKER_SESSION_CLOSE,
    WORKER_SESSION_REDIRECT,
    WORKER_SESSION_DECLINE
} worker_session_action_t;

/* Connect TLS + WebSocket to the worker's control target (direct or via the
 * snapshotted proxy route). Returns 0 on success, -1 on failure. Caller must
 * have initialized conn_lock, set direct/uuid/control_host/control_port, and
 * must have no live session (ws_conn/tls_ctx NULL; disconnect first). */
int  worker_session_connect(worker_t *w);
void worker_session_disconnect(worker_t *w);
/* Send one status_send heartbeat on the live session. 0 ok, -1 failure. */
int  worker_session_send_heartbeat(worker_t *w);
/* Dispatch one received frame. Returns worker_session_action_t as int.
 * Requires a live ws_conn; not safe to call concurrently on one worker. */
int  worker_session_handle_message(worker_t *w, int opcode, buf_t *payload);

/* Event-loop control session: arm one worker on `loop` (async dial, WS parser
 * and sender, heartbeat and reconnect timers; no per-node thread). Requires
 * conn_lock initialized and no live session. Returns 0 on success. */
int  worker_loop_start(worker_t *w, eapp_loop_t *loop);
/* Tear down the worker's event-loop session, cancelling any in-flight dial and
 * timers. Safe to call when the worker never started. */
void worker_loop_stop(worker_t *w);

/* Give this worker its own alive exit from the pool. Returns 0 on success,
 * -1 when no usable exit is left. Implemented in worker.c. */
int proxy_assign_worker(worker_t *w);
void tunnel_start(worker_t *w, const char *host, int port, const char *sni);
/* Test hook: allow loopback relay targets (production blocks them). */
void tunnel_set_allow_loopback(int allow);

/* Tunnel failover policy, owned entirely by worker.c:
 * called by tunnel.c after repeated agent-tunnel failures. Returns 1 when the
 * worker's exit was rotated, 0 when it was kept (no alternative candidate). */
int proxy_rotate_for_tunnel(worker_t *w);
/* Fleet telemetry counters fed by the data plane (tunnel.c). */
void worker_stat_tunnel_up(void);
void worker_stat_tunnel_down(void);

/* Set when the daemon should stop (signal or service stop). */
int daemon_shutting_down(void);
void workers_request_shutdown(void);

/* Daemon entry point: runs one event loop for every active node plus the
 * registry watcher, supervisor and proxy maintainer, then blocks until
 * shutdown. startup_filled tells the maintainer that main() already ran a
 * synchronous startup proxy fill, so the next refill waits for the normal
 * cadence instead of immediately repeating it. */
int workers_run(node_registry_t *reg, proxy_pool_t *pool, int direct,
                int startup_filled);
/* Load `path` (normally EAPP_REGISTRY_FILE) and start a worker for every
 * active uuid not already in the running fleet, so nodes registered via a
 * separate `-n` process while this daemon runs join without a restart.
 * Returns the number of new workers started, or -1 if the file cannot be
 * loaded. Requires g_workers state initialised by workers_run in production;
 * tests use the spawn hook below. */
int workers_reconcile_registry_path(const char *path);
/* Test seam: when set, reconcile reports each new uuid to the hook instead of
 * creating a worker thread (the uuid is still recorded as known). Passing NULL
 * clears the hook and releases hook-only records from the fleet. */
void workers_set_spawn_test_hook(void (*hook)(const char *uuid));
/* Test seam: replaces the real /install_device HTTP call on work-pool threads.
 * Passing NULL restores real registration. */
void workers_set_registration_test_hook(int (*hook)(const char *uuid));

#endif /* EAPP_H */