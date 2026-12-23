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

/* ===== Registration rate gate =====
 * The server limits /install_device per source IP: a concurrent burst of 30
 * workers produced 10 successes and 20 HTTP 429s. Serialise requests into
 * spaced slots so workers queue instead of stampeding, and honour any
 * Retry-After hint on 429. */
#define REG_MIN_INTERVAL_MS 900
static pthread_mutex_t g_reg_gate_mu = PTHREAD_MUTEX_INITIALIZER;
static uint64_t g_reg_next_slot_ms = 0;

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

static void reg_rate_wait(void) {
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
            if (ms > 60000) ms = 60000;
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

    for (int attempt = 0; attempt < max_attempts; attempt++) {
        if (daemon_shutting_down()) return -1;
        reg_rate_wait();
        http_resp_t resp = {0};
        int rc = client_request("POST", "/install_device", body, (size_t)blen,
                                "application/json", &route, &resp);
        int status = resp.status_code;
        long retry_after = (status == 429) ? parse_retry_after_ms(&resp) : -1;

        if (rc == 0 && status == 200 && response_has_ok(&resp)) {
            /* Per-node registration detail; debug-only so the run output is
             * not flooded with install_device confirmations for linked nodes. */
            log_debug("Registered: %s -> install_device (resp=%.200s)", uuid,
                      resp.body.data ? resp.body.data : "");
            http_resp_free(&resp);
            return 0;
        }
        log_warn("register %s gagal (percobaan %d/%d) rc=%d status=%d%s, retry...",
                 uuid + (strncmp(uuid, "sdk-node-", 9) == 0 ? 9 : 0),
                 attempt + 1, max_attempts, rc, status,
                 (status == 200 && rc == 0) ? " (bad body)" : "");
        http_resp_free(&resp);

        if (attempt + 1 < max_attempts) {
            if (daemon_shutting_down()) return -1;
            long delay_ms = (long)(1500 + attempt * 3000) + (rand() % 800);
            if (retry_after > delay_ms) delay_ms = retry_after;
            if (reg_sleep_ms(delay_ms)) return -1;
        }
    }
    return -1;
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
    pthread_mutex_t *mutex;
    node_registry_t *registry;
} reg_daemon_args_t;

static void *reg_worker(void *arg) {
    reg_daemon_args_t *args = (reg_daemon_args_t*)arg;

    while (!daemon_shutting_down()) {
        pthread_mutex_lock(args->mutex);
        if (*args->successes >= args->target_nodes || *args->failures >= args->max_failures) {
            pthread_mutex_unlock(args->mutex);
            break;
        }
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
            log_info("Daemon: registered %s (%d/%d)", uuid, *args->successes, args->target_nodes);
        } else {
            (*args->failures)++;
            log_warn("Daemon: registration failed (%d/%d failures)", *args->failures, args->max_failures);
        }
        pthread_mutex_unlock(args->mutex);

        free(uuid);

        if (reg_sleep_ms(500 + (rand() % 1000))) break;
    }

    return NULL;
}

int registration_daemon(int target_nodes, int max_workers) {
    log_info("Starting registration daemon: target=%d, workers=%d", target_nodes, max_workers);

    node_registry_t registry = {0};
    if (registry_load(EAPP_REGISTRY_FILE, &registry) != 0) {
        log_error("registration_daemon: cannot load registry");
        return -1;
    }

    int existing = 0;
    for (size_t i = 0; i < registry.count; i++) {
        if (registry.nodes[i].active) existing++;
    }
    log_info("Existing active nodes: %d", existing);

    if (existing >= target_nodes) {
        log_info("Already have enough nodes (%d >= %d)", existing, target_nodes);
        registry_free(&registry);
        return 0;
    }

    int remaining = target_nodes - existing;
    int failures = 0;
    int successes = 0;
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

    log_info("Registration daemon done: %d new nodes, %d failures", successes, failures);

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
