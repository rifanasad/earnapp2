#define _GNU_SOURCE
#include "eapp.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <unistd.h>
#include <time.h>
#include <pthread.h>
#include <stdatomic.h>
#include <sys/stat.h>
#include <sys/socket.h>
#include <netinet/in.h>
#include <arpa/inet.h>

/* ===== Client-plane HTTP with automatic host fallback (see bottom) ===== */
typedef struct {
    proxy_type_t type;
    const char *host;   /* NULL/empty = direct */
    uint16_t port;
} reg_route_t;

static int client_request(const char *method, const char *path,
                          const char *body, size_t body_len,
                          const char *content_type, const reg_route_t *route,
                          http_resp_t *resp);
/* Last successful control host: 0 = client.earnapp.com, 1 = www front. */
static atomic_int g_client_prefer_front = 0;

/* ===== Registration rate gate (429-patient) =====
 * The server limits /install_device per source IP: a concurrent burst produced
 * heavy HTTP 429s. Two layers keep registration a good citizen instead of a
 * stampede: (1) a global spaced-slot gate so requests leave one at a time, and
 * (2) a GLOBAL cooldown deadline every worker pauses behind on a 429, pushed
 * forward with exponential backoff (and any Retry-After hint) so the whole pool
 * backs off together rather than a few workers hammering through. A 200 resets
 * the consecutive-429 escalation. This is deliberately "respect the rate limit
 * and be patient so the run completes", NOT rate-limit evasion. */
#define REG_MIN_INTERVAL_MS    2000     /* baseline spacing between requests    */
#define REG_CONTROL_TIMEOUT_S  10       /* normal control-plane connect/TLS wait */
#define REG_CANONICAL_PROBE_TIMEOUT_S 3 /* fail fast to front when AWS IP blocked */
#define REG_RETRY_AFTER_CAP_MS 600000   /* honour Retry-After up to 10 minutes  */
#define REG_COOLDOWN_CEILING_MS 1800000 /* never pause > 30 min in one window   */
#define REG_CONSEC_429_CEILING 60       /* give up after 60 straight 429 rounds */

static pthread_mutex_t g_reg_gate_mu = PTHREAD_MUTEX_INITIALIZER;
static uint64_t g_reg_next_slot_ms = 0;
static atomic_uint_least64_t g_reg_cooldown_until_ms = 0; /* global 429 pause  */
static atomic_uint g_reg_consec_429 = 0;                  /* escalation count   */
static atomic_int g_reg_giveup = 0;                       /* ceiling tripped    */

static int reg_sleep_ms(long ms) {
    long left = ms > 0 ? ms : 0;
    while (left > 0) {
        if (daemon_shutting_down()) return 1;
        long step = left > 100 ? 100 : left;
        sleep_ms(step);
        left -= step;
    }
    return daemon_shutting_down() ? 1 : 0;
}

/* A 200 means the limit eased: stop escalating. The cooldown deadline is left
 * to expire on its own (other workers may still be mid-pause). */
static void reg_note_success(void) {
    atomic_store_explicit(&g_reg_consec_429, 0, memory_order_relaxed);
}

/* Record a 429: push the global cooldown forward by an exponential backoff
 * (floored by Retry-After), and trip the give-up ceiling if it never eases.
 * CAS so concurrent 429s only ever move the deadline forward, never back. */
static void reg_note_429(long retry_after_ms) {
    unsigned n = atomic_fetch_add_explicit(&g_reg_consec_429, 1, memory_order_relaxed) + 1;
    if (n > REG_CONSEC_429_CEILING) {
        atomic_store_explicit(&g_reg_giveup, 1, memory_order_relaxed);
        if (n == REG_CONSEC_429_CEILING + 1)
            log_warn("Registration throttled: %u consecutive 429s; giving up on this "
                     "round (nodes registered so far are saved).", n);
    }
    long backoff = (long)REG_MIN_INTERVAL_MS * 2;
    for (unsigned i = 1; i < n && backoff < REG_COOLDOWN_CEILING_MS; i++) backoff *= 2;
    if (retry_after_ms > backoff) backoff = retry_after_ms;
    if (backoff > REG_COOLDOWN_CEILING_MS) backoff = REG_COOLDOWN_CEILING_MS;
    for (;;) {
        uint64_t cur = atomic_load_explicit(&g_reg_cooldown_until_ms, memory_order_relaxed);
        uint64_t now = time_ms();
        uint64_t want = (now > cur ? now : cur) + (uint64_t)backoff;
        if (atomic_compare_exchange_weak_explicit(&g_reg_cooldown_until_ms, &cur, want,
                memory_order_relaxed, memory_order_relaxed))
            break;
    }
}

static int reg_giveup(void) {
    return atomic_load_explicit(&g_reg_giveup, memory_order_relaxed);
}

/* Pause behind any active global 429 cooldown (shutdown-aware slices). */
static void reg_wait_cooldown(void) {
    for (;;) {
        uint64_t now = time_ms();
        uint64_t cd = atomic_load_explicit(&g_reg_cooldown_until_ms, memory_order_relaxed);
        if (now >= cd) break;
        uint64_t wait = cd - now;
        if (wait > 500) wait = 500;
        if (reg_sleep_ms((long)wait)) return;
    }
}

static void reg_rate_wait(void) {
    /* Pause behind any global 429 cooldown first (shutdown-aware slices) before
     * reserving an individual slot — otherwise workers reserve slots during the
     * cooldown and stampede the instant it lifts. */
    reg_wait_cooldown();
    pthread_mutex_lock(&g_reg_gate_mu);
    uint64_t now = time_ms();
    uint64_t slot = (now > g_reg_next_slot_ms) ? now : g_reg_next_slot_ms;
    g_reg_next_slot_ms = slot + REG_MIN_INTERVAL_MS;
    pthread_mutex_unlock(&g_reg_gate_mu);
    if (slot > now) reg_sleep_ms((long)(slot - now));
}

static long parse_retry_after_ms(const http_resp_t *resp) {
    if (!resp || !resp->headers.data) return -1;
    const char *p = resp->headers.data;
    while ((p = strcasestr(p, "Retry-After:")) != NULL) {
        p += strlen("Retry-After:");
        while (*p == ' ' || *p == '\t') p++;
        char *end = NULL;
        long secs = strtol(p, &end, 10);
        if (end != p && secs >= 0) {
            long ms = secs * 1000;
            if (ms < 500) ms = 500;
            if (ms > REG_RETRY_AFTER_CAP_MS) ms = REG_RETRY_AFTER_CAP_MS;
            return ms;
        }
    }
    return -1;
}

static int response_has_ok(const http_resp_t *resp) {
    if (!resp || resp->body.len == 0 || !resp->body.data) return 0;
    json_value_t *root = json_parse(resp->body.data);
    if (!root) return 0;
    int ok = (json_get_int(root, "ok") == 1) || json_get_bool(root, "ok");
    json_free(root);
    return ok;
}

static int do_register(const char *uuid, proxy_type_t ptype, const char *phost, uint16_t pport, char *url_out, size_t url_len, int max_attempts) {
    if (!uuid || !uuid[0]) return -1;
    reg_route_t route = { ptype, (phost && phost[0] && pport) ? phost : NULL, pport };
    if (max_attempts < 1) max_attempts = 1;
    /* The link the user must open while signed in to attach this node to the
     * account. EarnApp only turns a device green after it is linked. */
    if (url_out && url_len) {
        snprintf(url_out, url_len, "https://earnapp.com/r/%s", uuid);
    }

    /* Build register payload. The install_device endpoint validates appid
     * server-side: the derived alias is REJECTED with
     * "invalidate req: invalid appid", while the plain appid
     * EAPP_APPID ("node_earnapp.com") returns {"ok":1}. Verified live. */
    char body[512];
    int blen = snprintf(body, sizeof body,
        "{\"uuid\":\"%s\",\"version\":\"%s\",\"arch\":\"%s\","
        "\"appid\":\"%s\",\"os\":\"%s\"}", uuid,
        EAPP_VERSION, EAPP_ARCH, EAPP_APPID, EAPP_OS);
    if (blen <= 0 || blen >= (int)sizeof(body)) return -1;

    int saw_429 = 0;
    for (int attempt = 0; attempt < max_attempts; attempt++) {
        if (daemon_shutting_down()) return -1;
        /* Permanently throttled (consecutive-429 ceiling): stop and let the
         * caller report the partial result instead of looping forever. */
        if (reg_giveup()) return -2;
        reg_rate_wait();
        http_resp_t resp = {0};
        int rc = client_request("POST", "/install_device", body, (size_t)blen,
                                "application/json", &route, &resp);
        int status = resp.status_code;
        long retry_after = (status == 429) ? parse_retry_after_ms(&resp) : -1;

        if (rc == 0 && status == 200 && response_has_ok(&resp)) {
            reg_note_success();
            /* Per-node registration detail; debug-only so the run output is
             * not flooded with install_device confirmations for linked nodes. */
            log_debug("Registered: %s -> install_device (resp=%.200s)", uuid,
                      resp.body.data ? resp.body.data : "");
            http_resp_free(&resp);
            return 0;
        }
        if (status == 429) {
            /* Expected pacing, not a defect: debug-only, and the global cooldown
             * (set here) paces every worker rather than spamming per-attempt. */
            saw_429 = 1;
            reg_note_429(retry_after);
            log_debug("register throttled (429), global backoff (attempt %d/%d)",
                      attempt + 1, max_attempts);
        } else {
            /* Transient per-attempt failure (network/TLS rc=-1, 5xx, bad body):
             * debug-only, because the worker retries and a uuid that exhausts
             * every attempt is still reported once at warn level by reg_worker.
             * Warning on every retry just floods the -n output. */
            log_debug("register %s gagal (percobaan %d/%d) rc=%d status=%d%s, retry...",
                      uuid + (strncmp(uuid, "sdk-node-", 9) == 0 ? 9 : 0),
                      attempt + 1, max_attempts, rc, status,
                      (status == 200 && rc == 0) ? " (bad body)" : "");
        }
        http_resp_free(&resp);

        if (attempt + 1 < max_attempts) {
            if (daemon_shutting_down()) return -1;
            long delay_ms = (long)(1500 + attempt * 3000) + (rand() % 800);
            if (retry_after > delay_ms) delay_ms = retry_after;
            if (reg_sleep_ms(delay_ms)) return -1;
        }
    }
    /* -2 = rate-limited (do not count as a genuine failure); -1 = real failure. */
    return saw_429 ? -2 : -1;
}

/* ---- is_ip_blocked: gate check the SDK makes before relaying ---- */
int is_ip_blocked(const char *uuid, const char *ver, const char *arch,
                  proxy_type_t ptype, const char *phost, uint16_t pport) {
    reg_route_t route = { ptype, (phost && phost[0] && pport) ? phost : NULL, pport };
    char path[EAPP_MAX_URL];
    int pl = snprintf(path, sizeof(path),
                      "/is_ip_blocked?uuid=%s&version=%s&arch=%s&appid=%s",
                      uuid ? uuid : "", ver ? ver : EAPP_VERSION,
                      arch ? arch : EAPP_ARCH, EAPP_APPID);
    if (pl <= 0 || pl >= (int)sizeof(path)) return -1;

    http_resp_t resp = {0};
    int rc = client_request("GET", path, NULL, 0, "application/json", &route, &resp);
    if (rc != 0) { http_resp_free(&resp); return -1; }

    int blocked = -1;
    if (resp.status_code == 200 && resp.body.len > 0 && resp.body.data) {
        json_value_t *root = json_parse(resp.body.data);
        if (root) {
            blocked = json_get_bool(root, "ip_blocked") ? 1 : 0;
            json_free(root);
        }
    }
    http_resp_free(&resp);
    return blocked;
}

/* ---- get_bw_stats: reported bandwidth + lifetime earnings ---- */
int get_bw_stats(const char *uuid, proxy_type_t ptype, const char *phost, uint16_t pport,
                 char *out, size_t outlen) {
    if (!out || outlen == 0) return -1;
    out[0] = '\0';
    reg_route_t route = { ptype, (phost && phost[0] && pport) ? phost : NULL, pport };
    char path[EAPP_MAX_URL];
    int pl = snprintf(path, sizeof(path), "/get_bw_stats?uuid=%s", uuid ? uuid : "");
    if (pl <= 0 || pl >= (int)sizeof(path)) return -1;

    http_resp_t resp = {0};
    int rc = client_request("GET", path, NULL, 0, "application/json", &route, &resp);
    if (rc != 0) { http_resp_free(&resp); return -1; }
    if (resp.status_code == 200 && resp.body.len > 0 && resp.body.data) {
        size_t n = resp.body.len < outlen - 1 ? resp.body.len : outlen - 1;
        memcpy(out, resp.body.data, n);
        out[n] = '\0';
    }
    http_resp_free(&resp);
    return out[0] ? 0 : -1;
}

static int json_has_key(json_value_t *obj, const char *key) {
    if (!obj || obj->type != JSON_OBJECT) return 0;
    for (size_t i = 0; i < obj->u.object.count; i++)
        if (strcmp(obj->u.object.keys[i], key) == 0) return 1;
    return 0;
}

/* ---- is_linked: whether the user has linked this node to their account ---- */

/* /is_linked looks up one uuid per request, so a large -n run needs many
 * queries. Each caller keeps a verified keep-alive TLS connection (avoiding a
 * fresh handshake per check), while registration_wait_linked fans queries out
 * over a small worker pool. The global start interval is adaptive: it begins
 * at 2 queries/s and ramps down to 250ms spacing while 200s keep flowing, but
 * any 429 doubles the interval and pauses everyone (with Retry-After/exponential
 * cooldown) so we stay within the server's limit instead of hammering through
 * it. A 4-worker pool hides response latency; it never exceeds the gate rate. */
#define LINK_MIN_INTERVAL_MS     250
#define LINK_START_INTERVAL_MS   500
#define LINK_MAX_INTERVAL_MS     8000
#define LINK_RETRY_PAUSE_MS      1000
#define LINK_429_BASE_MS         2000
#define LINK_COOLDOWN_CEILING_MS 600000
#define LINK_WORKERS             4

static atomic_uint_least64_t g_link_cooldown_until_ms = 0;
static atomic_uint g_link_consec_429 = 0;
static atomic_int g_link_interval_ms = LINK_START_INTERVAL_MS;
static pthread_mutex_t g_link_gate_mu = PTHREAD_MUTEX_INITIALIZER;
static uint64_t g_link_last_start_ms = 0;
static pthread_mutex_t g_link_429_mu = PTHREAD_MUTEX_INITIALIZER;

typedef struct {
    tls_ctx_t *ctx;
    tls_conn_t *conn;
} link_client_t;

static void link_client_close(link_client_t *c) {
    if (c->conn) {
        tls_close(c->conn);
        c->conn = NULL;
    }
    if (c->ctx) {
        tls_ctx_free(c->ctx);
        c->ctx = NULL;
    }
}

static int link_client_open(link_client_t *c) {
    if (c->conn) return 0;
    if (!c->ctx) {
        c->ctx = tls_ctx_create(1, 1);
        if (!c->ctx) return -1;
    }
    int first_front = atomic_load(&g_client_prefer_front) ? 1 : 0;
    const char *host1 = first_front ? EAPP_CLIENT_FRONT : EAPP_CLIENT_HOST;
    int timeout1 = first_front ? REG_CONTROL_TIMEOUT_S : REG_CANONICAL_PROBE_TIMEOUT_S;
    c->conn = tls_connect_sni(c->ctx, host1, host1, 443, timeout1);
    if (c->conn) return 0;
    if (daemon_shutting_down()) return -1;

    int second_front = !first_front;
    const char *host2 = second_front ? EAPP_CLIENT_FRONT : EAPP_CLIENT_HOST;
    c->conn = tls_connect_sni(c->ctx, host2, host2, 443, REG_CONTROL_TIMEOUT_S);
    if (!c->conn) return -1;
    atomic_store(&g_client_prefer_front, second_front);
    return 0;
}

/* One HTTP request on the caller's kept-alive connection. A stale peer-closed
 * socket is dropped and the request retried once on a fresh connection. */
static int link_client_get(link_client_t *c, const char *path, http_resp_t *resp) {
    for (int attempt = 0; attempt < 2; attempt++) {
        int had_conn = (c->conn != NULL);
        if (link_client_open(c) != 0) return -1;
        int reusable = 0;
        int rc = http_request_keepalive(c->conn, "GET", path, EAPP_CLIENT_HOST,
                                        NULL, NULL, 0, EAPP_UA,
                                        &reusable, resp);
        if (rc == 0) {
            if (!reusable) {
                tls_close(c->conn);
                c->conn = NULL;
            }
            return 0;
        }
        http_resp_free(resp);
        if (c->conn) {
            tls_close(c->conn);
            c->conn = NULL;
        }
        /* A kept-alive peer may have closed the idle socket: reconnect once.
         * A fresh connect/request failure is returned for caller backoff. */
        if (!had_conn || daemon_shutting_down()) return -1;
    }
    return -1;
}

/* In-flight siblings can all come back 429 from the same throttle burst; only
 * the first one of a wave extends the cooldown and backs off the interval. */
static void link_note_429(const http_resp_t *resp) {
    pthread_mutex_lock(&g_link_429_mu);
    uint64_t now = time_ms();
    uint64_t cd = atomic_load_explicit(&g_link_cooldown_until_ms,
                                       memory_order_relaxed);
    if (now < cd) {
        pthread_mutex_unlock(&g_link_429_mu);
        return;
    }
    unsigned n = atomic_fetch_add_explicit(&g_link_consec_429, 1,
                                           memory_order_relaxed) + 1;
    long backoff = LINK_429_BASE_MS;
    for (unsigned i = 1; i < n && backoff < LINK_COOLDOWN_CEILING_MS; i++) {
        backoff *= 2;
        if (backoff > LINK_COOLDOWN_CEILING_MS) backoff = LINK_COOLDOWN_CEILING_MS;
    }
    long retry_after = parse_retry_after_ms(resp);
    if (retry_after > backoff) backoff = retry_after;
    if (backoff > LINK_COOLDOWN_CEILING_MS) backoff = LINK_COOLDOWN_CEILING_MS;
    uint64_t want = now + (uint64_t)backoff;
    atomic_store_explicit(&g_link_cooldown_until_ms, want, memory_order_relaxed);
    int interval = atomic_load_explicit(&g_link_interval_ms, memory_order_relaxed);
    interval *= 2;
    if (interval > LINK_MAX_INTERVAL_MS) interval = LINK_MAX_INTERVAL_MS;
    atomic_store_explicit(&g_link_interval_ms, interval, memory_order_relaxed);
    pthread_mutex_unlock(&g_link_429_mu);
    log_debug("is_linked throttled (429), link polling paused %ld ms (spacing %d ms)",
              backoff, interval);
}

/* Successful queries gently tighten the spacing back toward LINK_MIN_INTERVAL_MS. */
static void link_note_success(void) {
    pthread_mutex_lock(&g_link_429_mu);
    if (time_ms() < atomic_load_explicit(&g_link_cooldown_until_ms,
                                         memory_order_relaxed)) {
        pthread_mutex_unlock(&g_link_429_mu);
        return;
    }
    atomic_store_explicit(&g_link_consec_429, 0, memory_order_relaxed);
    int cur = atomic_load_explicit(&g_link_interval_ms, memory_order_relaxed);
    if (cur > LINK_MIN_INTERVAL_MS) {
        int step = cur / 16;
        if (step < 10) step = 10;
        int next = cur - step;
        if (next < LINK_MIN_INTERVAL_MS) next = LINK_MIN_INTERVAL_MS;
        atomic_store_explicit(&g_link_interval_ms, next, memory_order_relaxed);
    }
    pthread_mutex_unlock(&g_link_429_mu);
}

static void link_wait_cooldown(void) {
    for (;;) {
        if (daemon_shutting_down()) return;
        uint64_t now = time_ms();
        uint64_t cd = atomic_load_explicit(&g_link_cooldown_until_ms,
                                           memory_order_relaxed);
        if (now >= cd) break;
        uint64_t wait = cd - now;
        if (wait > 500) wait = 500;
        if (reg_sleep_ms((long)wait)) return;
    }
}

/* Global start pacing for link queries plus both the registration and link
 * 429 cooldowns. The last actual start (not a pre-reserved future slot) is
 * tracked, so workers waiting out a cooldown cannot all fire at once when it
 * lifts; after the first they re-space by the current adaptive interval.
 * Returns -1 on shutdown. */
static int link_gate_slot(void) {
    for (;;) {
        if (daemon_shutting_down()) return -1;
        reg_wait_cooldown();
        if (daemon_shutting_down()) return -1;
        link_wait_cooldown();
        if (daemon_shutting_down()) return -1;

        uint64_t now = time_ms();
        uint64_t cd = atomic_load_explicit(&g_link_cooldown_until_ms,
                                           memory_order_relaxed);
        if (now < cd) continue;
        pthread_mutex_lock(&g_link_gate_mu);
        now = time_ms();
        cd = atomic_load_explicit(&g_link_cooldown_until_ms,
                                  memory_order_relaxed);
        int interval = atomic_load_explicit(&g_link_interval_ms, memory_order_relaxed);
        if (interval < LINK_MIN_INTERVAL_MS) interval = LINK_MIN_INTERVAL_MS;
        if (interval > LINK_MAX_INTERVAL_MS) interval = LINK_MAX_INTERVAL_MS;
        uint64_t earliest = g_link_last_start_ms + (uint64_t)interval;
        if (now < cd) {
            pthread_mutex_unlock(&g_link_gate_mu);
            continue;
        }
        if (g_link_last_start_ms && now < earliest) {
            uint64_t wait = earliest - now;
            pthread_mutex_unlock(&g_link_gate_mu);
            if (reg_sleep_ms((long)wait)) return -1;
            continue;
        }
        g_link_last_start_ms = now;
        pthread_mutex_unlock(&g_link_gate_mu);
        return daemon_shutting_down() ? -1 : 0;
    }
}

static int link_client_lookup(link_client_t *c, const char *uuid,
                              char *user_out, size_t user_len) {
    if (user_out && user_len) user_out[0] = '\0';
    if (!uuid || !uuid[0]) return -1;

    char path[EAPP_MAX_URL];
    int pl = snprintf(path, sizeof(path),
                      "/is_linked?uuid=%s&version=%s&arch=%s&appid=%s",
                      uuid, EAPP_VERSION, EAPP_ARCH, EAPP_APPID);
    if (pl <= 0 || pl >= (int)sizeof(path)) return -1;

    http_resp_t resp = {0};
    int rc = link_client_get(c, path, &resp);
    if (rc != 0) {
        http_resp_free(&resp);
        return -1;
    }
    if (resp.status_code == 429) {
        link_note_429(&resp);
        http_resp_free(&resp);
        return -1;
    }
    if (resp.status_code != 200 || resp.body.len == 0 || !resp.body.data) {
        http_resp_free(&resp);
        return -1;
    }
    link_note_success();

    int linked = -1;
    json_value_t *root = json_parse(resp.body.data);
    if (root && json_has_key(root, "linked")) {
        linked = json_get_bool(root, "linked") ? 1 : 0;
        if (linked) {
            const char *user = json_get_string(root, "user");
            if (user && user_out && user_len) snprintf(user_out, user_len, "%s", user);
        }
    }
    json_free(root);
    http_resp_free(&resp);
    return linked;
}

/* Default single connection used by node_is_linked() callers outside the -n
 * wait pool (e.g. the startup link gate). Serialized so it is safe if called
 * from multiple threads; registration_wait_linked gives each worker its own
 * link_client_t instead of contending on this lock. */
static pthread_mutex_t g_link_conn_mu = PTHREAD_MUTEX_INITIALIZER;
static link_client_t g_link_default;

int node_is_linked(const char *uuid, char *user_out, size_t user_len) {
    if (user_out && user_len) user_out[0] = '\0';
    if (!uuid || !uuid[0]) return -1;
    pthread_mutex_lock(&g_link_conn_mu);
    int rc = link_client_lookup(&g_link_default, uuid, user_out, user_len);
    pthread_mutex_unlock(&g_link_conn_mu);
    return rc;
}

/* ---- Linked-node registry invariant ----
 * nodes.txt must contain ONLY nodes confirmed linked to an EarnApp account.
 * Registration only appends claim URLs to wait_for_linked.txt; a uuid is moved
 * into the registry the moment /is_linked reports it linked. */
static int claim_url_uuid(const char *line, size_t len, char *out, size_t out_sz) {
    static const char PREFIX[] = "https://earnapp.com/r/";
    const size_t plen = sizeof(PREFIX) - 1;
    while (len > 0 && (line[len - 1] == '\n' || line[len - 1] == '\r')) len--;
    if (len <= plen || memcmp(line, PREFIX, plen) != 0) return 0;
    size_t ulen = len - plen;
    if (ulen == 0 || ulen >= out_sz) return 0;
    memcpy(out, line + plen, ulen);
    out[ulen] = '\0';
    return 1;
}

/* Drop the pending claim URL for `uuid` from wait_for_linked.txt (no-op when the
 * file or line is absent). Called only after the uuid was persisted in the
 * linked-node registry. */
static int pending_urls_remove_uuid(const char *uuid) {
    char *data = NULL;
    size_t len = 0;
    if (file_read_all(EAPP_WAIT_LINKED_FILE, &data, &len) != 0) return 0;
    if (!data) return 0;
    buf_t out;
    if (buf_init(&out, len + 1) != 0) { free(data); return -1; }
    int removed = 0;
    size_t off = 0;
    while (off < len) {
        const char *line = data + off;
        const char *nl = memchr(line, '\n', len - off);
        size_t llen = nl ? (size_t)(nl - line) : (len - off);
        char u[EAPP_MAX_UUID];
        if (claim_url_uuid(line, llen, u, sizeof u) && strcmp(u, uuid) == 0) {
            removed = 1;
        } else if (llen > 0) {
            if (buf_append(&out, line, llen) != 0 ||
                buf_append(&out, "\n", 1) != 0) {
                buf_free(&out);
                free(data);
                return -1;
            }
        }
        if (!nl) break;
        off += llen + 1;
    }
    free(data);
    int rc = 0;
    if (removed && file_write_all(EAPP_WAIT_LINKED_FILE,
                                  out.data ? out.data : "", out.len) != 0)
        rc = -1;
    buf_free(&out);
    return rc;
}

int registration_promote_linked(const char *uuid) {
    if (!uuid || !uuid[0] || strlen(uuid) >= EAPP_MAX_UUID) return -1;
    node_registry_t reg = {0};
    if (registry_load(EAPP_REGISTRY_FILE, &reg) != 0) {
        log_warn("Cannot load %s while promoting linked node %s",
                 EAPP_REGISTRY_FILE, uuid);
        registry_free(&reg);
        return -1;
    }
    int rc = registry_add(&reg, uuid);
    if (rc == 0) rc = registry_save(EAPP_REGISTRY_FILE, &reg);
    registry_free(&reg);
    if (rc != 0) return -1;
    if (pending_urls_remove_uuid(uuid) != 0)
        log_warn("Linked node %s saved to %s, but removing its pending URL from %s failed",
                 uuid, EAPP_REGISTRY_FILE, EAPP_WAIT_LINKED_FILE);
    return 0;
}

/* Test seam: lets unit tests drive registration_wait_linked()'s worker pool
 * and promotion path without live network calls. NULL restores real checks. */
static int (*g_link_test_hook)(const char *uuid) = NULL;

void registration_set_link_test_hook(int (*fn)(const char *uuid)) {
    g_link_test_hook = fn;
}

/* One link query, with the adaptive start pacing and one retry after a short
 * pause when the API errors. Both attempts go through link_gate_slot() so
 * concurrent workers never bunch requests together. */
static int link_query_once(link_client_t *client, const char *uuid) {
    for (int attempt = 0; attempt < 2; attempt++) {
        if (link_gate_slot() != 0 || daemon_shutting_down()) return -1;
        int st = g_link_test_hook ? g_link_test_hook(uuid)
                                  : link_client_lookup(client, uuid, NULL, 0);
        if (st >= 0) return st;
        if (attempt == 0 && reg_sleep_ms(LINK_RETRY_PAUSE_MS)) return -1;
    }
    return -1;
}

typedef struct {
    char **uuids;
    int n;
    int goal;
    unsigned char *linked;
    atomic_int done;
    atomic_int stop;
    pthread_mutex_t promote_mu;
} link_wait_ctx_t;

typedef struct {
    link_wait_ctx_t *ctx;
    int wid;
    int nworkers;
} link_wait_arg_t;

/* Each worker owns one fixed stripe of indices for the whole run, so linked[]
 * entries are only mutated by their owner. Promotions and logs are serialized
 * by promote_mu because registry_save / wait_for_linked rewrites must not race. */
static void link_wait_run(link_wait_ctx_t *ctx, int wid, int nworkers) {
    link_client_t client = {0};
    while (!daemon_shutting_down() && !atomic_load(&ctx->stop) &&
           atomic_load(&ctx->done) < ctx->goal) {
        for (int i = wid; i < ctx->n && atomic_load(&ctx->done) < ctx->goal; i += nworkers) {
            if (ctx->linked[i]) continue;
            int st = link_query_once(&client, ctx->uuids[i]);
            if (atomic_load(&ctx->stop) || daemon_shutting_down()) break;
            /* Another in-flight worker may have just reached goal: do not
             * promote extra uuids beyond the requested count. */
            if (atomic_load(&ctx->done) >= ctx->goal) break;
            if (st == 1) {
                pthread_mutex_lock(&ctx->promote_mu);
                /* Re-check under the lock: siblings that finished at the same
                 * time may have already reached goal while we waited. */
                if (atomic_load(&ctx->done) >= ctx->goal) {
                    pthread_mutex_unlock(&ctx->promote_mu);
                    break;
                }
                if (!ctx->linked[i]) {
                    if (registration_promote_linked(ctx->uuids[i]) == 0) {
                        ctx->linked[i] = 1;
                        int d = atomic_fetch_add(&ctx->done, 1) + 1;
                        log_info("Node linked (%d/%d): %s", d, ctx->goal, ctx->uuids[i]);
                    } else {
                        log_warn("Node %s is linked but could not be saved to %s; retrying",
                                 ctx->uuids[i], EAPP_REGISTRY_FILE);
                    }
                }
                pthread_mutex_unlock(&ctx->promote_mu);
            }
            /* st == 0 (not yet linked) or -1 (unknown): re-check next pass. */
        }
        if (atomic_load(&ctx->done) >= ctx->goal) break;
        if (reg_sleep_ms(2000)) break;       /* inter-pass pause, Ctrl-C aware */
    }
    link_client_close(&client);
}

static void *link_wait_thread(void *arg) {
    link_wait_arg_t *a = (link_wait_arg_t *)arg;
    link_wait_run(a->ctx, a->wid, a->nworkers);
    return NULL;
}

/* Poll the -n run's uuids (pending + new) until `goal` of them are linked.
 * A small worker pool keeps up to LINK_WORKERS keep-alive TLS connections in
 * flight while a shared gate paces query starts (adaptive spacing between
 * 250ms and 8s, widening on 429/Retry-After and tightening after success).
 * Already-linked uuids are skipped on later passes. A node is promoted into
 * nodes.txt ONLY when /is_linked confirms it (1); a check that errors (-1) is
 * treated as unknown and retried. Returns 0 when goal is reached, -1 on
 * shutdown (Ctrl-C). */
int registration_wait_linked(char **uuids, int n, int goal) {
    if (!uuids || n <= 0) return 0;
    if (goal <= 0 || goal > n) goal = n;
    link_wait_ctx_t ctx;
    memset(&ctx, 0, sizeof(ctx));
    ctx.uuids = uuids;
    ctx.n = n;
    ctx.goal = goal;
    ctx.linked = calloc((size_t)n, 1);
    if (!ctx.linked) return -1;
    atomic_init(&ctx.done, 0);
    atomic_init(&ctx.stop, 0);
    pthread_mutex_init(&ctx.promote_mu, NULL);

    int workers = n < LINK_WORKERS ? n : LINK_WORKERS;
    if (workers < 1) workers = 1;
    pthread_t tids[LINK_WORKERS];
    link_wait_arg_t args[LINK_WORKERS];
    int started = 0;
    for (int i = 0; i < workers; i++) {
        args[i].ctx = &ctx;
        args[i].wid = i;
        args[i].nworkers = workers;
        if (pthread_create(&tids[i], NULL, link_wait_thread, &args[i]) == 0)
            started++;
        else
            break;
    }
    if (started == workers) {
        for (int i = 0; i < started; i++) pthread_join(tids[i], NULL);
    } else {
        /* Rare resource failure: stop partial threads and run every stripe in
         * this thread, skipping whatever already got promoted. */
        atomic_store(&ctx.stop, 1);
        for (int i = 0; i < started; i++) pthread_join(tids[i], NULL);
        if (!daemon_shutting_down() && atomic_load(&ctx.done) < ctx.goal) {
            atomic_store(&ctx.stop, 0);
            link_wait_run(&ctx, 0, 1);
        }
    }

    int done = atomic_load(&ctx.done);
    free(ctx.linked);
    pthread_mutex_destroy(&ctx.promote_mu);
    if (done >= goal && !daemon_shutting_down()) {
        if (goal == n) log_info("All %d nodes are linked.", n);
        else log_info("%d requested node(s) are linked.", goal);
        return 0;
    }
    return -1;
}

int register_node_attempts(const char *uuid, proxy_type_t ptype, const char *phost,
                           uint16_t pport, char *url_out, size_t url_len,
                           int max_attempts) {
    if (max_attempts < 1) max_attempts = 1;
    return do_register(uuid, ptype, phost, pport, url_out, url_len, max_attempts);
}

int register_node(const char *uuid, proxy_type_t ptype, const char *phost, uint16_t pport, char *url_out, size_t url_len) {
    return do_register(uuid, ptype, phost, pport, url_out, url_len, 3);
}

/* ===== Client-plane HTTP with automatic host fallback =====
 * client.earnapp.com can be unreachable from some networks (AWS IPs blocked)
 * while www.earnapp.com (Cloudflare) serves the same endpoints. Try the
 * canonical host first, then fall back to the front, sending the original
 * Host header so the API behaves identically. */

static int client_attempt(const reg_route_t *route,
                          const char *connect_host, const char *sni_host,
                          const char *method, const char *path,
                          const char *body, size_t body_len,
                          const char *content_type, const char *host_header,
                          int timeout_sec, http_resp_t *resp) {
    tls_ctx_t *ctx = tls_ctx_create(1, 1);
    if (!ctx) return -1;
    tls_conn_t *conn = NULL;
    if (route && route->host && route->host[0] && route->port) {
        int sock = tcp_connect_host(route->host, route->port, timeout_sec);
        if (sock >= 0) {
            int ok = (route->type == PROXY_SOCKS5)
                ? socks5_handshake(sock, connect_host, 443, timeout_sec)
                : http_connect_handshake(sock, connect_host, 443, timeout_sec);
            if (!ok) {
                close(sock);
            } else {
                conn = tls_attach_socket(ctx, sock, sni_host, timeout_sec);
            }
        }
    } else {
        conn = tls_connect_sni(ctx, connect_host, sni_host, 443, timeout_sec);
    }
    if (!conn) { tls_ctx_free(ctx); return -1; }
    int rc = http_request(conn, method, path, host_header, content_type,
                          body, body_len, EAPP_UA, resp);
    tls_close(conn);
    tls_ctx_free(ctx);
    return rc;
}

/* One pass over the two control hosts (canonical + Cloudflare front). */
static int client_attempt_hosts(const reg_route_t *route,
                                const char *method, const char *path,
                                const char *body, size_t body_len,
                                const char *content_type, http_resp_t *resp) {
    int direct = !route || !route->host || !route->host[0];
    int canonical_timeout = direct ? REG_CANONICAL_PROBE_TIMEOUT_S : REG_CONTROL_TIMEOUT_S;
    if (!atomic_load(&g_client_prefer_front)) {
        int rc = client_attempt(route, EAPP_CLIENT_HOST, EAPP_CLIENT_HOST, method,
                                path, body, body_len, content_type,
                                EAPP_CLIENT_HOST, canonical_timeout, resp);
        if (rc == 0) return 0;
        http_resp_free(resp);

        rc = client_attempt(route, EAPP_CLIENT_FRONT, EAPP_CLIENT_FRONT, method,
                            path, body, body_len, content_type,
                            EAPP_CLIENT_HOST, REG_CONTROL_TIMEOUT_S, resp);
        if (rc == 0) atomic_store(&g_client_prefer_front, 1);
        return rc;
    }

    int rc = client_attempt(route, EAPP_CLIENT_FRONT, EAPP_CLIENT_FRONT, method,
                            path, body, body_len, content_type,
                            EAPP_CLIENT_HOST, REG_CONTROL_TIMEOUT_S, resp);
    if (rc == 0) return 0;
    http_resp_free(resp);

    rc = client_attempt(route, EAPP_CLIENT_HOST, EAPP_CLIENT_HOST, method, path,
                        body, body_len, content_type, EAPP_CLIENT_HOST,
                        REG_CONTROL_TIMEOUT_S, resp);
    if (rc == 0) atomic_store(&g_client_prefer_front, 0);
    return rc;
}

/* Stick to whichever control-plane host last answered: on networks where
 * client.earnapp.com is unreachable, retrying it first costs a timeout on
 * every single request. */
static int client_request(const char *method, const char *path,
                          const char *body, size_t body_len,
                          const char *content_type, const reg_route_t *route,
                          http_resp_t *resp) {
    memset(resp, 0, sizeof(*resp));
    if (body && body_len == 0) body_len = strlen(body);

    int rc = client_attempt_hosts(route, method, path, body, body_len,
                                  content_type, resp);
    if (rc == 0 || !route || !route->host || !route->host[0]) return rc;

    /* Proxy route failed on both hosts: fall back to direct so registration
     * and link checks are never hostage to a single dead exit. */
    http_resp_free(resp);
    return client_attempt_hosts(NULL, method, path, body, body_len,
                                content_type, resp);
}

/* ===== Registration Daemon ===== */

typedef struct {
    int target_nodes;
    int max_failures;
    int *failures;
    int *successes;
    atomic_int *claimed;      /* reserved registration slots (anti-overshoot) */
    pthread_mutex_t *mutex;
} reg_daemon_args_t;

static void *reg_worker(void *arg) {
    reg_daemon_args_t *args = (reg_daemon_args_t*)arg;

    while (!daemon_shutting_down()) {
        pthread_mutex_lock(args->mutex);
        if (*args->successes >= args->target_nodes ||
            *args->failures >= args->max_failures || reg_giveup()) {
            pthread_mutex_unlock(args->mutex);
            break;
        }
        pthread_mutex_unlock(args->mutex);

        /* Reserve a registration slot atomically BEFORE registering. Without
         * this the check-then-register raced: up to `workers` threads could all
         * pass the successes>=target check and over-register (e.g. -n 4 -> 6).
         * The claim is released on any non-success, so failed/throttled attempts
         * do not consume the target. */
        if (atomic_fetch_add_explicit(args->claimed, 1, memory_order_relaxed)
                >= args->target_nodes) {
            atomic_fetch_sub_explicit(args->claimed, 1, memory_order_relaxed);
            break;
        }

        /* A fresh uuid is generated per attempt, so a uuid that failed a
         * transient check is abandoned and re-registered as new; server-side
         * duplicates can accumulate. Pre-existing behaviour, unchanged here. */
        char *uuid = generate_uuid();
        if (!uuid) {
            atomic_fetch_sub_explicit(args->claimed, 1, memory_order_relaxed);
            reg_sleep_ms(500);
            continue;
        }
        char url[512];

        int ret = register_node(uuid, PROXY_HTTP, NULL, 0, url, sizeof(url));

        pthread_mutex_lock(args->mutex);
        if (ret == 0) {
            (*args->successes)++;
            /* Registration only appends the pending claim URL; the uuid is
             * promoted to nodes.txt later, ONLY once /is_linked confirms it. */
            file_append_line(EAPP_WAIT_LINKED_FILE, url);
            log_debug("Daemon: registered %s (%d/%d)", uuid,
                      *args->successes, args->target_nodes);
        } else {
            /* Release the reserved slot. -2 (throttled / give-up) is not a
             * genuine failure and does not consume the failure budget; the
             * global cooldown paces the next attempt. */
            atomic_fetch_sub_explicit(args->claimed, 1, memory_order_relaxed);
            if (ret == -2) {
                log_debug("Daemon: throttled (rate-limited), will retry");
            } else {
                (*args->failures)++;
                log_warn("Daemon: registration failed (%d/%d failures)",
                         *args->failures, args->max_failures);
            }
        }
        pthread_mutex_unlock(args->mutex);

        free(uuid);

        if (reg_giveup()) break;
        if (reg_sleep_ms(500 + (rand() % 1000))) break;
    }

    return NULL;
}

/* Register exactly `count` fresh nodes and append each claim URL to
 * wait_for_linked.txt. nodes.txt is never touched here: a uuid enters the
 * linked registry only after /is_linked confirms it in registration_wait_linked
 * (or the startup link gate prunes confirmed-unlinked entries). */
int registration_daemon(int count, int max_workers) {
    if (count <= 0) return 0;
    log_debug("Starting registration daemon: count=%d, workers=%d", count, max_workers);

    int failures = 0;
    int successes = 0;
    atomic_int claimed = 0;   /* reserved slots; caps total registrations at count */
    pthread_mutex_t mutex = PTHREAD_MUTEX_INITIALIZER;

    int workers = max_workers;
    if (workers > count) workers = count;
    if (workers <= 0) workers = 1;
    if (workers > 8) workers = 8;  /* spacing is enforced by the global gate */
    if (count > 3 && workers > count / 2 + 1)
        workers = count / 2 + 1;

    pthread_t *threads = calloc((size_t)workers, sizeof(pthread_t));
    reg_daemon_args_t *args = calloc((size_t)workers, sizeof(reg_daemon_args_t));
    if (!threads || !args) {
        free(threads); free(args);
        return -1;
    }

    int started = 0;
    for (int i = 0; i < workers; i++) {
        args[i].target_nodes = count;
        args[i].max_failures = (count >= 10) ? count * 2 : 10;
        args[i].failures = &failures;
        args[i].successes = &successes;
        args[i].claimed = &claimed;
        args[i].mutex = &mutex;
        if (pthread_create(&threads[i], NULL, reg_worker, &args[i]) == 0)
            started++;
        else
            break;
    }

    for (int i = 0; i < started; i++) {
        pthread_join(threads[i], NULL);
    }

    log_debug("Registration daemon done: %d new nodes, %d failures", successes, failures);

    free(threads);
    free(args);
    pthread_mutex_destroy(&mutex);

    return (successes > 0) ? 0 : -1;
}
