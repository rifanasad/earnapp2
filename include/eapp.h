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
#define EAPP_WAIT_LINKED_FILE    eapp_wait_linked_file()

#define EAPP_MAX_HOSTNAME     256
#define EAPP_MAX_UUID         64
#define EAPP_MAX_URL          512
#define EAPP_MAX_PROXY_LINE   128
#define EAPP_MAX_LOG_LINE     512
#define EAPP_MAX_CID          300

/* ===== Types ===== */

typedef enum { PROXY_HTTP = 0, PROXY_SOCKS5 = 1 } proxy_type_t;

typedef struct {
    proxy_type_t type;
    char host[EAPP_MAX_HOSTNAME];
    uint16_t port;
    double latency;          /* seconds, from validation */
    time_t last_check;
    int alive;               /* passed control+data-plane probe */
    int banned;              /* EarnApp decline verdict or persistent ban */
    int success;             /* times EarnApp's gate accepted this exit */
    int geo_ok;              /* country verified against allow-list/blocklist */
} proxy_t;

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

typedef struct {
    SSL *ssl;
    int sock;
    buf_t ws_pending;        /* leftover bytes after WS handshake */
} tls_conn_t;

typedef struct tls_pin_store tls_pin_store_t; /* rules parsed from EAPP_TLS_SPKI_PINS */

typedef struct {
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
} tls_ctx_t;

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
tls_conn_t *tls_connect(tls_ctx_t *ctx, const char *host, uint16_t port, int timeout_sec);
tls_conn_t *tls_connect_sni(tls_ctx_t *ctx, const char *connect_host, const char *sni_host,
                            uint16_t port, int timeout_sec);
int tls_write(tls_conn_t *c, const void *data, size_t len);
int tls_read(tls_conn_t *c, void *buf, size_t len);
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

/* ===== Proxy transport ===== */
int socks5_handshake(int sock, const char *host, uint16_t port, int timeout_sec);
int http_connect_handshake(int sock, const char *host, uint16_t port, int timeout_sec);

/* ===== Country policy ===== */
/* Normalise/validate ISO 3166-1 alpha-2 code into out[3]; 0 ok, -1 invalid. */
int  proxy_validate_country(const char *cc, char out[3]);
/* Allow-list a single country. Returns 0 on success (NULL/"" clears), -1 invalid. */
int  proxy_set_only_country(const char *cc);
int  proxy_only_country_active(void);
int  proxy_country_blocked(const char *cc);    /* EarnApp suspended/restricted regions */

/* ===== Proxy pool ===== */
/* Plain hostname or IPv4 literal with no scheme/credentials/control chars. */
int  proxy_host_valid(const char *host);
int  proxy_pool_add(proxy_pool_t *pool, proxy_type_t type, const char *host, uint16_t port);
int  proxy_pool_load(const char *path, proxy_pool_t *pool);
int  proxy_pool_save(const char *path, const proxy_pool_t *pool);
void proxy_pool_free(proxy_pool_t *pool);
void proxy_pool_ban(proxy_pool_t *pool, const char *host, uint16_t port);
int  proxy_pool_is_banned(const char *host, uint16_t port);
int  proxy_pool_fetch_sources(proxy_pool_t *pool);
int  proxy_pool_fetch_api_sources(proxy_pool_t *pool);
/* Liveness-probe every (or the first `sample`) proxy. deadline_ms is an
 * absolute CLOCK_MONOTONIC ms mark after which probing stops (0 = none); any
 * proxy never actually probed (deadline, shutdown, or beyond sample) is marked
 * dead so rank_and_save cannot persist it as validated. Returns alive count. */
int  proxy_pool_test_all(proxy_pool_t *pool, int workers, int timeout_sec,
                         int sample, uint64_t deadline_ms);
int  proxy_pool_filter_countries(proxy_pool_t *pool);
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
int register_node_attempts(const char *uuid, proxy_type_t ptype, const char *phost,
                           uint16_t pport, char *url_out, size_t url_len,
                           int max_attempts);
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
int register_node(const char *uuid, proxy_type_t ptype, const char *phost, uint16_t pport,
                  char *url_out, size_t url_len);
char *generate_uuid(void);
int file_read_all(const char *path, char **out, size_t *len);
int file_write_all(const char *path, const char *data, size_t len);
int file_append_line(const char *path, const char *line);
int mkdir_p(const char *path, mode_t mode);
int is_ip_blocked(const char *uuid, const char *ver, const char *arch,
                  proxy_type_t ptype, const char *phost, uint16_t pport);
int get_bw_stats(const char *uuid, proxy_type_t ptype, const char *phost, uint16_t pport,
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
    pthread_t thread;

    /* route (proxy or direct) */
    int direct;
    proxy_type_t proxy_type;
    char proxy_host[EAPP_MAX_HOSTNAME];
    char proxy_ip[64];        /* resolved proxy IP, for exit-IP verification */
    uint16_t proxy_port;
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

/* Set when the daemon should stop (signal or service stop). */
int daemon_shutting_down(void);
void workers_request_shutdown(void);

/* Daemon entry point: spawns one worker per active node plus supervisor and
 * maintainer threads, then blocks until shutdown. */
int workers_run(node_registry_t *reg, proxy_pool_t *pool, int direct);

#endif /* EAPP_H */