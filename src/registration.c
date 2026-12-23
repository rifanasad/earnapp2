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

static void reg_rate_wait(void) {
    /* Pause behind any global 429 cooldown first (shutdown-aware slices) before
     * reserving an individual slot — otherwise workers reserve slots during the
     * cooldown and stampede the instant it lifts. */
    for (;;) {
        uint64_t now = time_ms();
        uint64_t cd = atomic_load_explicit(&g_reg_cooldown_until_ms, memory_order_relaxed);
        if (now >= cd) break;
        uint64_t wait = cd - now;
        if (wait > 500) wait = 500;
        if (reg_sleep_ms((long)wait)) return;
    }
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
int node_is_linked(const char *uuid, char *user_out, size_t user_len) {
    if (user_out && user_len) user_out[0] = '\0';
    if (!uuid || !uuid[0]) return -1;

    char path[EAPP_MAX_URL];
    int pl = snprintf(path, sizeof(path),
                      "/is_linked?uuid=%s&version=%s&arch=%s&appid=%s",
                      uuid, EAPP_VERSION, EAPP_ARCH, EAPP_APPID);
    if (pl <= 0 || pl >= (int)sizeof(path)) return -1;

    http_resp_t resp = {0};
    int rc = client_request("GET", path, NULL, 0, "application/json", NULL, &resp);
    if (rc != 0 || resp.status_code != 200 || resp.body.len == 0 || !resp.body.data) {
        http_resp_free(&resp);
        return -1;
    }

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

/* Poll the -n run's new uuids until they are all linked to the account. Every
 * check goes through the registration rate gate (serial, paced, and behind any
 * active 429 cooldown) so we never stampede the control plane; already-linked
 * uuids are skipped on later passes, so the cost drops as the user links them.
 * A check that errors (-1) is treated as "unknown" and simply retried on the
 * next pass — never assumed unlinked. Returns 0 when all are linked, -1 on
 * shutdown (Ctrl-C). */
int registration_wait_linked(char **uuids, int n) {
    if (!uuids || n <= 0) return 0;
    char *linked = calloc((size_t)n, 1);
    if (!linked) return -1;
    int all_linked = 0;
    while (!daemon_shutting_down()) {
        all_linked = 1;
        int linked_count = 0;
        for (int i = 0; i < n; i++) {
            if (linked[i]) { linked_count++; continue; }
            all_linked = 0;
            reg_rate_wait();                 /* serial pacing + 429 cooldown */
            if (daemon_shutting_down()) break;
            int st = node_is_linked(uuids[i], NULL, 0);
            if (st == 1) {
                linked[i] = 1;
                linked_count++;
                log_info("Node linked (%d/%d): %s", linked_count, n, uuids[i]);
            }
            /* st == 0 (not yet linked) or -1 (unknown): re-check next pass. */
        }
        if (all_linked || daemon_shutting_down()) break;
        if (reg_sleep_ms(5000)) break;       /* inter-pass pause, Ctrl-C aware */
    }
    free(linked);
    if (all_linked && !daemon_shutting_down()) {
        log_info("All %d nodes are linked.", n);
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
                          http_resp_t *resp) {
    tls_ctx_t *ctx = tls_ctx_create(1, 1);
    if (!ctx) return -1;
    tls_conn_t *conn = NULL;
    if (route && route->host && route->host[0] && route->port) {
        int sock = tcp_connect_host(route->host, route->port, 10);
        if (sock >= 0) {
            int ok = (route->type == PROXY_SOCKS5)
                ? socks5_handshake(sock, connect_host, 443, 10)
                : http_connect_handshake(sock, connect_host, 443, 10);
            if (!ok) {
                close(sock);
            } else {
                conn = tls_attach_socket(ctx, sock, sni_host, 10);
            }
        }
    } else {
        conn = tls_connect_sni(ctx, connect_host, sni_host, 443, 10);
    }
    if (!conn) { tls_ctx_free(ctx); return -1; }
    int rc = http_request(conn, method, path, host_header, content_type,
                          body, body_len, EAPP_UA, resp);
    tls_close(conn);
    tls_ctx_free(ctx);
    return rc;
}

static atomic_int g_client_prefer_front = 0;

/* One pass over the two control hosts (canonical + Cloudflare front). */
static int client_attempt_hosts(const reg_route_t *route,
                                const char *method, const char *path,
                                const char *body, size_t body_len,
                                const char *content_type, http_resp_t *resp) {
    if (!atomic_load(&g_client_prefer_front)) {
        int rc = client_attempt(route, EAPP_CLIENT_HOST, EAPP_CLIENT_HOST, method,
                                path, body, body_len, content_type,
                                EAPP_CLIENT_HOST, resp);
        if (rc == 0) return 0;
        http_resp_free(resp);

        rc = client_attempt(route, EAPP_CLIENT_FRONT, EAPP_CLIENT_FRONT, method,
                            path, body, body_len, content_type,
                            EAPP_CLIENT_HOST, resp);
        if (rc == 0) atomic_store(&g_client_prefer_front, 1);
        return rc;
    }

    int rc = client_attempt(route, EAPP_CLIENT_FRONT, EAPP_CLIENT_FRONT, method,
                            path, body, body_len, content_type,
                            EAPP_CLIENT_HOST, resp);
    if (rc == 0) return 0;
    http_resp_free(resp);

    rc = client_attempt(route, EAPP_CLIENT_HOST, EAPP_CLIENT_HOST, method, path,
                        body, body_len, content_type, EAPP_CLIENT_HOST, resp);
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
    node_registry_t *registry;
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
            registry_add(args->registry, uuid);
            file_append_line(EAPP_NEW_NODE_URLS_FILE, url);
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

int registration_daemon(int target_nodes, int max_workers) {
    log_debug("Starting registration daemon: target=%d, workers=%d", target_nodes, max_workers);

    node_registry_t registry = {0};
    if (registry_load(EAPP_REGISTRY_FILE, &registry) != 0) {
        log_error("registration_daemon: cannot load registry");
        return -1;
    }

    int existing = 0;
    for (size_t i = 0; i < registry.count; i++) {
        if (registry.nodes[i].active) existing++;
    }
    log_debug("Existing active nodes: %d", existing);

    if (existing >= target_nodes) {
        log_info("Already have enough nodes (%d >= %d)", existing, target_nodes);
        registry_free(&registry);
        return 0;
    }

    int remaining = target_nodes - existing;
    int failures = 0;
    int successes = 0;
    atomic_int claimed = 0;   /* reserved slots; caps total registrations at remaining */
    pthread_mutex_t mutex = PTHREAD_MUTEX_INITIALIZER;

    int workers = max_workers;
    if (workers > remaining) workers = remaining;
    if (workers <= 0) workers = 1;
    if (workers > 8) workers = 8;  /* spacing is enforced by the global gate */
    if (remaining > 3 && workers > remaining / 2 + 1)
        workers = remaining / 2 + 1;

    pthread_t *threads = calloc((size_t)workers, sizeof(pthread_t));
    reg_daemon_args_t *args = calloc((size_t)workers, sizeof(reg_daemon_args_t));
    if (!threads || !args) {
        free(threads); free(args);
        registry_free(&registry);
        return -1;
    }

    int started = 0;
    for (int i = 0; i < workers; i++) {
        args[i].target_nodes = remaining;
        args[i].max_failures = (remaining >= 10) ? remaining * 2 : 10;
        args[i].failures = &failures;
        args[i].successes = &successes;
        args[i].claimed = &claimed;
        args[i].mutex = &mutex;
        args[i].registry = &registry;
        if (pthread_create(&threads[i], NULL, reg_worker, &args[i]) == 0)
            started++;
        else
            break;
    }

    for (int i = 0; i < started; i++) {
        pthread_join(threads[i], NULL);
    }

    if (registry_save(EAPP_REGISTRY_FILE, &registry) != 0)
        log_error("registration_daemon: failed to save registry");

    log_debug("Registration daemon done: %d new nodes, %d failures", successes, failures);

    free(threads);
    free(args);
    pthread_mutex_destroy(&mutex);
    registry_free(&registry);

    return (successes > 0) ? 0 : -1;
}

/* ===== Parallel Registration ===== */

typedef struct {
    int target;
    int max_attempts;
    int *attempts;
    int *successes;
    int *failed;
    pthread_mutex_t *mutex;
    node_registry_t *registry;
} reg_parallel_args_t;

static void *reg_parallel_worker(void *arg) {
    reg_parallel_args_t *args = (reg_parallel_args_t*)arg;

    while (!daemon_shutting_down()) {
        pthread_mutex_lock(args->mutex);
        if (*args->successes >= args->target || *args->attempts >= args->max_attempts) {
            pthread_mutex_unlock(args->mutex);
            break;
        }
        (*args->attempts)++;
        int my_num = *args->attempts;
        pthread_mutex_unlock(args->mutex);

        char *uuid = generate_uuid();
        if (!uuid) { reg_sleep_ms(500); continue; }
        char url[512];

        int ret = register_node(uuid, PROXY_HTTP, NULL, 0, url, sizeof(url));

        pthread_mutex_lock(args->mutex);
        if (ret == 0) {
            (*args->successes)++;
            registry_add(args->registry, uuid);
            file_append_line(EAPP_NEW_NODE_URLS_FILE, url);
            log_info("Parallel[%d]: registered %s (%d/%d)", my_num, uuid,
                     *args->successes, args->target);
        } else {
            (*args->failed)++;
            log_warn("Parallel[%d]: registration failed", my_num);
        }
        pthread_mutex_unlock(args->mutex);

        free(uuid);
    }

    return NULL;
}

int registration_parallel(int target_nodes, int workers) {
    if (target_nodes <= 0) return -1;
    log_info("Starting parallel registration: target=%d, workers=%d", target_nodes, workers);

    node_registry_t registry = {0};
    if (registry_load(EAPP_REGISTRY_FILE, &registry) != 0) return -1;

    int attempts = 0, successes = 0, failed = 0;
    int max_attempts = target_nodes * 3 + 10;
    pthread_mutex_t mutex = PTHREAD_MUTEX_INITIALIZER;

    if (workers > target_nodes) workers = target_nodes;
    if (workers <= 0) workers = 1;
    if (workers > 8) workers = 8;

    pthread_t *threads = calloc((size_t)workers, sizeof(pthread_t));
    reg_parallel_args_t *args = calloc((size_t)workers, sizeof(reg_parallel_args_t));
    if (!threads || !args) {
        free(threads); free(args);
        registry_free(&registry);
        return -1;
    }
    int started = 0;
    for (int i = 0; i < workers; i++) {
        args[i].target = target_nodes;
        args[i].max_attempts = max_attempts;
        args[i].attempts = &attempts;
        args[i].successes = &successes;
        args[i].failed = &failed;
        args[i].mutex = &mutex;
        args[i].registry = &registry;
        if (pthread_create(&threads[i], NULL, reg_parallel_worker, &args[i]) == 0)
            started++;
        else
            break;
    }

    for (int i = 0; i < started; i++) pthread_join(threads[i], NULL);

    if (registry_save(EAPP_REGISTRY_FILE, &registry) != 0)
        log_error("registration_parallel: failed to save registry");

    free(threads);
    free(args);
    pthread_mutex_destroy(&mutex);
    registry_free(&registry);

    return (successes > 0) ? 0 : -1;
}
