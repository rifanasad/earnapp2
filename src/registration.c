#define _GNU_SOURCE
#include "eapp.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <time.h>
#include <pthread.h>
#include <sys/stat.h>
#include <sys/socket.h>
#include <netinet/in.h>
#include <arpa/inet.h>

/* ===== Client-plane HTTP with automatic host fallback (see bottom) ===== */
static int client_request(const char *method, const char *path,
                          const char *body, size_t body_len,
                          const char *content_type, http_resp_t *resp);

static int do_register(const char *uuid, proxy_type_t ptype, const char *phost, uint16_t pport, char *url_out, size_t url_len, int max_attempts) {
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
    snprintf(body, sizeof body,
        "{\"uuid\":\"%s\",\"version\":\"%s\",\"arch\":\"%s\","
        "\"appid\":\"%s\",\"os\":\"%s\"}", uuid,
        EAPP_VERSION, EAPP_ARCH, EAPP_APPID, EAPP_OS);

    http_resp_t resp;
    for (int attempt = 0; attempt < max_attempts; attempt++) {
        int rc = client_request("POST", "/install_device", body, strlen(body),
                                "application/json", &resp);
        if (rc == 0 && resp.status_code == 200) {
            char body_log[1024];
            size_t blen = resp.body.len > sizeof(body_log)-1 ? sizeof(body_log)-1 : resp.body.len;
            memcpy(body_log, resp.body.data, blen);
            body_log[blen] = '\0';
            log_info("Registered: %s -> install_device (resp=%s)", uuid, body_log);
            http_resp_free(&resp);
            return 0;
        }
        log_warn("register %s gagal (percobaan %d/%d) rc=%d status=%d, retry...",
                 uuid + 9, attempt + 1, max_attempts, rc, resp.status_code);
        http_resp_free(&resp);
        sleep(3 + attempt * 4);
    }
    return -1;
}

/* ---- is_ip_blocked: gate check the SDK makes before relaying ---- */
int is_ip_blocked(const char *uuid, const char *ver, const char *arch,
                  proxy_type_t ptype, const char *phost, uint16_t pport) {
    char path[EAPP_MAX_URL];
    int pl = snprintf(path, sizeof(path),
                      "/is_ip_blocked?uuid=%s&version=%s&arch=%s&appid=%s",
                      uuid ? uuid : "", ver ? ver : EAPP_VERSION,
                      arch ? arch : EAPP_ARCH, EAPP_APPID);
    if (pl <= 0 || pl >= (int)sizeof(path)) return -1;

    http_resp_t resp;
    int rc = client_request("GET", path, NULL, 0, "application/json", &resp);
    if (rc != 0) { http_resp_free(&resp); return -1; }

    int blocked = -1;
    if (resp.status_code == 200 && resp.body.len > 0) {
        resp.body.data[resp.body.len] = '\0';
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
    char path[EAPP_MAX_URL];
    int pl = snprintf(path, sizeof(path), "/get_bw_stats?uuid=%s", uuid ? uuid : "");
    if (pl <= 0 || pl >= (int)sizeof(path)) return -1;

    http_resp_t resp;
    int rc = client_request("GET", path, NULL, 0, "application/json", &resp);
    if (rc != 0) { http_resp_free(&resp); return -1; }
    if (resp.status_code == 200 && resp.body.len > 0) {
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

    http_resp_t resp;
    int rc = client_request("GET", path, NULL, 0, "application/json", &resp);
    if (rc != 0 || resp.status_code != 200 || resp.body.len == 0) {
        http_resp_free(&resp);
        return -1;
    }
    resp.body.data[resp.body.len] = '\0';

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

/* ===== Registration Daemon: create NEW node UUIDs for the account ===== */




int register_node(const char *uuid, proxy_type_t ptype, const char *phost, uint16_t pport, char *url_out, size_t url_len) {
    return do_register(uuid, ptype, phost, pport, url_out, url_len, 3);
}

/* ===== Client-plane HTTP with automatic host fallback =====
 * client.earnapp.com can be unreachable from some networks (AWS IPs blocked)
 * while www.earnapp.com (Cloudflare) serves the same endpoints. Try the
 * canonical host first, then fall back to the front, sending the original
 * Host header so the API behaves identically. */

static int client_attempt(const char *connect_host, const char *sni_host,
                              const char *method, const char *path,
                              const char *body, size_t body_len,
                              const char *content_type, const char *host_header,
                              http_resp_t *resp) {
    tls_ctx_t *ctx = tls_ctx_create(0, 0);
    if (!ctx) return -1;
    tls_conn_t *conn = tls_connect_sni(ctx, connect_host, sni_host, 443, 10);
    if (!conn) { tls_ctx_free(ctx); return -1; }
    int rc = http_request(conn, method, path, host_header, content_type,
                          body, body_len, EAPP_UA, resp);
    tls_close(conn);
    tls_ctx_free(ctx);
    return rc;
}

/* Stick to whichever control-plane host last answered: on networks where
 * client.earnapp.com is unreachable, retrying it first costs a timeout on
 * every single request. */
static volatile int g_client_prefer_front = 0;

static int client_request(const char *method, const char *path,
                          const char *body, size_t body_len,
                          const char *content_type, http_resp_t *resp) {
    memset(resp, 0, sizeof(*resp));
    if (body && body_len == 0) body_len = strlen(body);

    if (!g_client_prefer_front) {
        /* Attempt 1: canonical host. */
        int rc = client_attempt(EAPP_CLIENT_HOST, EAPP_CLIENT_HOST, method, path,
                                body, body_len, content_type, EAPP_CLIENT_HOST, resp);
        if (rc == 0) return 0;
        http_resp_free(resp);

        /* Attempt 2: Cloudflare front with the original Host header. */
        rc = client_attempt(EAPP_CLIENT_FRONT, EAPP_CLIENT_FRONT, method, path,
                            body, body_len, content_type, EAPP_CLIENT_HOST, resp);
        if (rc == 0) g_client_prefer_front = 1;
        return rc;
    }

    /* Front already known to work: try it first, canonical as fallback. */
    int rc = client_attempt(EAPP_CLIENT_FRONT, EAPP_CLIENT_FRONT, method, path,
                            body, body_len, content_type, EAPP_CLIENT_HOST, resp);
    if (rc == 0) return 0;
    http_resp_free(resp);

    rc = client_attempt(EAPP_CLIENT_HOST, EAPP_CLIENT_HOST, method, path,
                        body, body_len, content_type, EAPP_CLIENT_HOST, resp);
    if (rc == 0) g_client_prefer_front = 0;
    return rc;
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

    while (1) {
        pthread_mutex_lock(args->mutex);
        if (*args->successes >= args->target_nodes || *args->failures >= args->max_failures) {
            pthread_mutex_unlock(args->mutex);
            break;
        }
        pthread_mutex_unlock(args->mutex);

        char *uuid = generate_uuid();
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

        sleep_ms(500 + (rand() % 1000));  /* Small delay between attempts */
    }

    return NULL;
}

int registration_daemon(int target_nodes, int max_workers) {
    log_info("Starting registration daemon: target=%d, workers=%d", target_nodes, max_workers);

    node_registry_t registry;
    registry_load(EAPP_REGISTRY_FILE, &registry);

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

    pthread_t *threads = calloc(workers, sizeof(pthread_t));
    reg_daemon_args_t *args = calloc(workers, sizeof(reg_daemon_args_t));

    for (int i = 0; i < workers; i++) {
        args[i].target_nodes = remaining;
        args[i].max_failures = 10;  // default max failures per worker
        args[i].failures = &failures;
        args[i].successes = &successes;
        args[i].mutex = &mutex;
        args[i].registry = &registry;
        pthread_create(&threads[i], NULL, reg_worker, &args[i]);
    }

    for (int i = 0; i < workers; i++) {
        pthread_join(threads[i], NULL);
    }

    registry_save(EAPP_REGISTRY_FILE, &registry);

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
    int *completed;
    int *failed;
    pthread_mutex_t *mutex;
    node_registry_t *registry;
} reg_parallel_args_t;

static void *reg_parallel_worker(void *arg) {
    reg_parallel_args_t *args = (reg_parallel_args_t*)arg;

    while (1) {
        pthread_mutex_lock(args->mutex);
        if (*args->completed >= args->target) {
            pthread_mutex_unlock(args->mutex);
            break;
        }
        (*args->completed)++;
        int my_num = *args->completed;
        pthread_mutex_unlock(args->mutex);

        char *uuid = generate_uuid();
        char url[512];

        int ret = register_node(uuid, PROXY_HTTP, NULL, 0, url, sizeof(url));

        pthread_mutex_lock(args->mutex);
        if (ret == 0) {
            registry_add(args->registry, uuid);
            file_append_line(EAPP_NEW_NODE_URLS_FILE, url);
            log_info("Parallel[%d]: registered %s", my_num, uuid);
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
    log_info("Starting parallel registration: target=%d, workers=%d", target_nodes, workers);

    node_registry_t registry;
    registry_load(EAPP_REGISTRY_FILE, &registry);

    int completed = 0;
    int failed = 0;
    pthread_mutex_t mutex = PTHREAD_MUTEX_INITIALIZER;

    if (workers > target_nodes) workers = target_nodes;

    pthread_t *threads = calloc(workers, sizeof(pthread_t));
    reg_parallel_args_t *args = calloc(workers, sizeof(reg_parallel_args_t));

    for (int i = 0; i < workers; i++) {
        args[i].target = target_nodes;
        args[i].completed = &completed;
        args[i].failed = &failed;
        args[i].mutex = &mutex;
        args[i].registry = &registry;
        pthread_create(&threads[i], NULL, reg_parallel_worker, &args[i]);
    }

    for (int i = 0; i < workers; i++) {
        pthread_join(threads[i], NULL);
    }

    free(threads);
    free(args);
    pthread_mutex_destroy(&mutex);
    registry_free(&registry);

    return (completed > 0) ? 0 : -1;
}
