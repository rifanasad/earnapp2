/* worker.c — orchestration of EarnApp peers.
 *
 * All daemon policy lives here: per-worker exit assignment, proxy rotation and
 * failover, sticky data-plane exit, proxy pool refill/probe, supervisor
 * watchdog, and the control-plane command loop. tunnel.c only calls the small
 * APIs exported by this module.
 *
 * NEW vs the old daemon: the control loop emits the periodic status_send
 * heartbeat (the job-matching gate) using sdk_config activity_intervals. */

#define _GNU_SOURCE
#include "eapp.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <unistd.h>
#include <signal.h>
#include <time.h>
#include <fcntl.h>
#include <errno.h>
#include <math.h>
#include <stdatomic.h>
#include <sys/socket.h>
#include <sys/un.h>
#include <netinet/in.h>
#include <arpa/inet.h>

/* ===== Daemon state (owned here, not in tunnel.c) ===== */
static worker_t **g_workers = NULL;
static int g_worker_count = 0;
static int g_worker_cap = 0;
static int g_next_worker_id = 0;
static int g_direct_mode = 0;
static int g_dry_pool_warned = 0;
static pthread_mutex_t g_workers_mutex = PTHREAD_MUTEX_INITIALIZER;
static void (*g_spawn_test_hook)(const char *uuid) = NULL;
static int (*g_reg_test_hook)(const char *uuid) = NULL;
static volatile sig_atomic_t g_shutdown = 0;

static proxy_pool_t *g_proxy_pool = NULL;
static size_t g_alive_count = 0;   /* stored atomically, computed under lock */

/* Fleet telemetry window counters (exchanged to zero by the 60s summary). */
static atomic_long g_st_connects, g_st_dialfails, g_st_df_tls, g_st_df_timeout;
static atomic_long g_st_declines, g_st_cidset, g_st_heartbeats, g_st_rotations;
static atomic_long g_st_tunnels_up;
static atomic_int g_st_connected, g_st_tunnels;

void worker_stat_tunnel_up(void) {
    atomic_fetch_add(&g_st_tunnels_up, 1);
    atomic_fetch_add(&g_st_tunnels, 1);
}
void worker_stat_tunnel_down(void) {
    atomic_fetch_sub(&g_st_tunnels, 1);
}
/* Per-exit live worker count (guarded by g_proxy_list_mutex). Proven exits
 * (server accepted a tunnel_init on them) may share up to PROVEN_SHARE_CAP
 * workers: free pools rarely yield many gate-passing exits, and giving each
 * proven exit only one worker capped the fleet's active count at the number
 * of proven exits. */
#define PROVEN_SHARE_CAP 3
static int *g_proxy_use_count = NULL;
static size_t g_proxy_slots_cap = 0;
static pthread_mutex_t g_proxy_list_mutex = PTHREAD_MUTEX_INITIALIZER;
/* Active event loop for async-signal-safe shutdown wakeup (main sets it around
 * loop_run; workers_request_shutdown only stores the flag and wakes epoll). */
static eapp_loop_t *volatile g_active_loop = NULL;

#define WORKER_STALL_TIMEOUT_MS 600000ULL
#define SUPERVISOR_TICK_S 10
#define WORKER_MAX_TUNNELS 8
#define WORKER_CONNECT_TIMEOUT_S 8
#define WORKER_TLS_TIMEOUT_S 8
#define WORKER_RECV_POLL_S 1
#define WORKER_CONNECT_FAIL_THRESHOLD 3

/* sdk_config's activity interval is the only field workers consume. Fetching
 * the config must not block startup: workers begin with the documented default
 * (10 minutes) and pick up the server value as soon as the fetch completes. */
static atomic_long g_activity_interval_ms;

typedef struct {
    long activity_interval_ms;
} config_job_t;

static void config_fetch_work(void *arg) {
    config_job_t *job = (config_job_t *)arg;
    sdk_config_t cfg;
    memset(&cfg, 0, sizeof(cfg));
    config_fetch(&cfg, EAPP_APPID, EAPP_VERSION);
    if (cfg.activity_interval_ms > 0)
        job->activity_interval_ms = cfg.activity_interval_ms;
}

static void config_fetch_done(void *arg) {
    config_job_t *job = (config_job_t *)arg;
    if (job->activity_interval_ms > 0)
        atomic_store_explicit(&g_activity_interval_ms,
                              job->activity_interval_ms,
                              memory_order_release);
    free(job);
}

/* Event-loop control session state (private, pointer kept in worker_t). */
typedef struct loop_session loop_session_t;
static int session_async_send(worker_t *w, int opcode, const void *data,
                              size_t len);

int daemon_shutting_down(void) { return g_shutdown != 0; }
/* Async-signal-safe: a signal handler may call this. */
void workers_request_shutdown(void) {
    g_shutdown = 1;
    eapp_loop_t *loop = g_active_loop;
    if (loop) loop_quit(loop);
}

/* ===== Small helpers ===== */

static uint64_t rng_next(uint64_t *state) {
    uint64_t x = *state;
    if (!x) x = 0x9e3779b97f4a7c15ULL;
    x ^= x << 13;
    x ^= x >> 7;
    x ^= x << 17;
    *state = x;
    return x;
}

static size_t alive_count(void) {
    return __atomic_load_n(&g_alive_count, __ATOMIC_ACQUIRE);
}

/* Caller must hold g_proxy_list_mutex. */
static void rebuild_alive_locked(void) {
    size_t n = 0;
    if (g_proxy_pool) {
        for (size_t i = 0; i < g_proxy_pool->count; i++) {
            const proxy_t *p = &g_proxy_pool->proxies[i];
            if (p->alive && !p->banned) n++;
        }
    }
    __atomic_store_n(&g_alive_count, n, __ATOMIC_RELEASE);
}

/* Caller must hold g_proxy_list_mutex. Grow the use-count array to match the
 * pool's current count (zero-initialising the new tail). */
static void ensure_proxy_slots_locked(void) {
    if (!g_proxy_pool || g_proxy_pool->count <= g_proxy_slots_cap) return;
    int *ni = realloc(g_proxy_use_count, g_proxy_pool->count * sizeof(int));
    if (!ni) return;
    memset(ni + g_proxy_slots_cap, 0,
           (g_proxy_pool->count - g_proxy_slots_cap) * sizeof(int));
    g_proxy_use_count = ni;
    g_proxy_slots_cap = g_proxy_pool->count;
}

/* Caller must hold g_proxy_list_mutex. */
static void proxy_use_acquire(size_t i) {
    if (g_proxy_use_count && i < g_proxy_slots_cap) g_proxy_use_count[i]++;
}
static void proxy_use_release(size_t i) {
    if (g_proxy_use_count && i < g_proxy_slots_cap && g_proxy_use_count[i] > 0)
        g_proxy_use_count[i]--;
}

/* Clear the global pool pointer under lock once workers have stopped, so a
 * detached tunnel thread finishing a failure rotation cannot touch the pool
 * after main frees it. */
static void detach_proxy_pool(void) {
    pthread_mutex_lock(&g_proxy_list_mutex);
    g_proxy_pool = NULL;
    pthread_mutex_unlock(&g_proxy_list_mutex);
}

static void sd_notify(const char *text) {
    const char *sock_path = getenv("NOTIFY_SOCKET");
    if (!sock_path || !sock_path[0]) return;
    int fd = socket(AF_UNIX, SOCK_DGRAM, 0);
    if (fd < 0) return;
    struct sockaddr_un un = {0};
    un.sun_family = AF_UNIX;
    strncpy(un.sun_path, sock_path, sizeof(un.sun_path) - 1);
    if (sock_path[0] == '@') un.sun_path[0] = '\0';
    sendto(fd, text, strlen(text), MSG_NOSIGNAL, (struct sockaddr *)&un, sizeof(un));
    close(fd);
}

/* ===== Per-worker exit assignment ===== */

static size_t g_assign_cursor = 0;

/* Pick an alive, non-banned exit for this worker. Prefers an exit no other
 * worker holds; falls back to sharing when the pool is smaller than the fleet.
 * With rotate=1 the current exit is skipped unless it is the only one alive.
 * Route fields on worker_t are guarded by w->conn_lock (also read by tunnel.c);
 * lock order is g_proxy_list_mutex -> w->conn_lock. */
static int assign_worker(worker_t *w, int rotate) {
    if (!w) return -1;

    pthread_mutex_lock(&g_proxy_list_mutex);
    if (!g_proxy_pool) {
        pthread_mutex_unlock(&g_proxy_list_mutex);
        return -1;
    }
    pthread_mutex_lock(&w->conn_lock);
    size_t old_pi = w->proxy_pool_idx;
    size_t count = g_proxy_pool->count;
    const proxy_t *old_p = (old_pi < count) ? &g_proxy_pool->proxies[old_pi] : NULL;

    size_t chosen = (size_t)-1;
    if (count > 0) {
        /* Quality-ordered passes: exits the server already accepted a
         * tunnel_init on (success>0) first, then exits with a clean dial
         * record, then any idle exit, then shared. Free-proxy pools are
         * mostly gate-flagged (ip_quality.vpn / ip_type.*), so converging
         * the fleet on proven exits cuts decline churn and keeps sessions
         * alive long enough to register as active. */
        for (int pass = 0; pass < 4 && chosen == (size_t)-1; pass++) {
            for (size_t k = 0; k < count; k++) {
                size_t i = (g_assign_cursor + k) % count;
                const proxy_t *p = &g_proxy_pool->proxies[i];
                if (!p->alive || p->banned) continue;
                if (rotate && i == old_pi) continue;
                int used = (g_proxy_use_count && i < g_proxy_slots_cap)
                               ? g_proxy_use_count[i] : 0;
                if (pass == 0) {
                    if (p->success <= 0 || used >= PROVEN_SHARE_CAP) continue;
                    /* proven-US: under an allow-list only exit-verified exits
                     * count as proven (success may predate verification). */
                    if (proxy_only_country_active() && !p->exit_verified) continue;
                } else if (pass < 3 && used > 0) {
                    continue;
                }
                if (pass == 1 && p->dial_fails > 0) continue;
                chosen = i;
                g_assign_cursor = (i + 1) % count;
                break;
            }
        }
    }

    if (chosen == (size_t)-1) {
        /* Keep the current exit while it is still usable; only go dark when
         * nothing in the pool is alive. */
        if (old_p && old_p->alive && !old_p->banned) {
            pthread_mutex_unlock(&w->conn_lock);
            pthread_mutex_unlock(&g_proxy_list_mutex);
            return 0;
        }
        proxy_use_release(old_pi);
        w->proxy_pool_idx = (size_t)-1;
        w->proxy_host[0] = '\0';
        w->proxy_port = 0;
        w->proxy_user[0] = '\0';
        w->proxy_pass[0] = '\0';
        pthread_mutex_unlock(&w->conn_lock);
        pthread_mutex_unlock(&g_proxy_list_mutex);
        return -1;
    }

    proxy_use_release(old_pi);
    const proxy_t *p = &g_proxy_pool->proxies[chosen];
    w->proxy_pool_idx = chosen;
    w->proxy_type = p->type;
    snprintf(w->proxy_host, EAPP_MAX_HOSTNAME, "%s", p->host);
    w->proxy_port = p->port;
    snprintf(w->proxy_user, sizeof(w->proxy_user), "%s", p->user);
    snprintf(w->proxy_pass, sizeof(w->proxy_pass), "%s", p->pass);
    proxy_use_acquire(chosen);
    pthread_mutex_unlock(&w->conn_lock);
    pthread_mutex_unlock(&g_proxy_list_mutex);
    return 0;
}

int proxy_assign_worker(worker_t *w) { return assign_worker(w, 0); }

/* Called by tunnel.c after repeated agent-tunnel failures. All policy here. */
int proxy_rotate_for_tunnel(worker_t *w) {
    if (!w || w->direct || daemon_shutting_down()) return 0;
    pthread_mutex_lock(&w->conn_lock);
    size_t before = w->proxy_pool_idx;
    pthread_mutex_unlock(&w->conn_lock);
    if (assign_worker(w, 1) != 0) return 0;
    pthread_mutex_lock(&w->conn_lock);
    size_t after = w->proxy_pool_idx;
    pthread_mutex_unlock(&w->conn_lock);
    if (after != before) atomic_fetch_add(&g_st_rotations, 1);
    return after != before;
}

static int worker_has_proxy(worker_t *w) {
    int has;
    pthread_mutex_lock(&w->conn_lock);
    has = w->proxy_host[0] != '\0' && w->proxy_port != 0;
    pthread_mutex_unlock(&w->conn_lock);
    return has;
}

/* ===== Control connection ===== */

static void target_authority(const char *host, uint16_t port, char *out, size_t outsz) {
    int is_v6 = strchr(host, ':') != NULL;
    if (is_v6) {
        if (port != 443) snprintf(out, outsz, "[%s]:%u", host, (unsigned)port);
        else snprintf(out, outsz, "[%s]", host);
    } else {
        if (port != 443) snprintf(out, outsz, "%s:%u", host, (unsigned)port);
        else snprintf(out, outsz, "%s", host);
    }
}

int worker_session_connect(worker_t *w) {
    /* Stable route snapshot: rotation/tunnel failover may happen concurrently.
     * Credentials are copied too (never logged) so a rotation cannot rewrite
     * them while this handshake is in flight. */
    int direct;
    proxy_type_t route_type;
    char route_host[EAPP_MAX_HOSTNAME];
    uint16_t route_port;
    char route_user[128], route_pass[128];
    char tgt_host[EAPP_MAX_HOSTNAME];
    uint16_t tgt_port;

    pthread_mutex_lock(&w->conn_lock);
    direct = w->direct;
    route_type = w->proxy_type;
    snprintf(route_host, sizeof(route_host), "%s", w->proxy_host);
    route_port = w->proxy_port;
    snprintf(route_user, sizeof(route_user), "%s", w->proxy_user);
    snprintf(route_pass, sizeof(route_pass), "%s", w->proxy_pass);
    if (w->control_host[0]) {
        snprintf(tgt_host, sizeof(tgt_host), "%s", w->control_host);
        tgt_port = w->control_port ? w->control_port : 443;
    } else {
        snprintf(tgt_host, sizeof(tgt_host), "%s", EAPP_TLS_HOST);
        tgt_port = EAPP_TLS_PORT;
    }
    pthread_mutex_unlock(&w->conn_lock);

    if (daemon_shutting_down()) return -1;
    if (!direct && (route_host[0] == '\0' || route_port == 0)) {
        log_warn("Worker %s: no clean proxy available; staying offline", w->uuid);
        return -1;
    }

    proxy_route_t route = {
        .type = route_type,
        .host = route_host,
        .port = route_port,
        .user = route_user,
        .pass = route_pass,
    };
    if (!direct) {
        char proxy_ip[64] = {0};
        if (dns_resolve_a(route_host, proxy_ip, sizeof(proxy_ip)) == 0) {
            pthread_mutex_lock(&w->conn_lock);
            snprintf(w->proxy_ip, sizeof(w->proxy_ip), "%s", proxy_ip);
            pthread_mutex_unlock(&w->conn_lock);
        }
    }

    tls_ctx_t *ctx = tls_ctx_create(1, 1);
    if (!ctx) return -1;
    tls_conn_t *conn = proxy_tls_dial(ctx, direct ? NULL : &route, tgt_host,
                                      tgt_host, tgt_port,
                                      WORKER_TLS_TIMEOUT_S);
    if (!conn) { tls_ctx_free(ctx); return -1; }
    if (daemon_shutting_down()) {
        tls_close(conn);
        tls_ctx_free(ctx);
        return -1;
    }

    char authority[EAPP_MAX_HOSTNAME + 16];
    target_authority(tgt_host, tgt_port, authority, sizeof(authority));
    if (!ws_handshake(conn, authority, "/", "https://client.earnapp.com", "x-token")) {
        tls_close(conn);
        tls_ctx_free(ctx);
        return -1;
    }

    w->tls_ctx = ctx;
    w->ws_conn = conn;
    pthread_mutex_lock(&w->conn_lock);
    w->conn_fd = tls_poll_fd(conn);
    pthread_mutex_unlock(&w->conn_lock);
    __atomic_store_n(&w->last_activity_ms, time_ms(), __ATOMIC_RELAXED);

    if (direct) {
        log_info("Worker %s: connected direct", w->uuid);
    } else {
        log_info("Worker %s: connected via %s://%s:%u", w->uuid,
                 proxy_type_name(route_type), route_host,
                 (unsigned)route_port);
    }
    return 0;
}

void worker_session_disconnect(worker_t *w) {
    pthread_mutex_lock(&w->conn_lock);
    w->conn_fd = -1;
    pthread_mutex_unlock(&w->conn_lock);
    if (w->ws_conn) { tls_close(w->ws_conn); w->ws_conn = NULL; }
    if (w->tls_ctx) { tls_ctx_free(w->tls_ctx); w->tls_ctx = NULL; }
}

/* ===== Control-plane command handling ===== */

static json_value_t *wc_json_get(json_value_t *obj, const char *key) {
    if (!obj || obj->type != JSON_OBJ || !key) return NULL;
    for (size_t i = 0; i < obj->u.object.count; i++) {
        if (strcmp(obj->u.object.keys[i], key) == 0)
            return obj->u.object.values[i];
    }
    return NULL;
}

static int worker_send_text(worker_t *w, const char *text, size_t len) {
    if (!w || !w->ws_conn) return -1;
    if (w->ws_async) return session_async_send(w, 0x1, text, len);
    if (!ws_send_frame(w->ws_conn, 0x1, text, len)) return -1;
    return 0;
}

/* Bounded by buf memory; caller owns returned buffer via buf_free. */
static int send_ipc_result(worker_t *w, const char *cmd, long cookie,
                           const char *msg_json) {
    buf_t b;
    if (buf_init(&b, 256) != 0) return -1;
    char tail[96];
    int ok = 0;
    if (buf_append_str(&b, "{\"type\":\"ipc_result\",\"cmd\":") == 0 &&
        json_append_string(&b, cmd ? cmd : "") == 0) {
        int n = snprintf(tail, sizeof(tail), ",\"cookie\":%ld,\"msg\":", cookie);
        if (n > 0 && (size_t)n < sizeof(tail) &&
            buf_append(&b, tail, (size_t)n) == 0 &&
            buf_append_str(&b, msg_json ? msg_json : "null") == 0 &&
            buf_append_str(&b, "}") == 0)
            ok = 1;
    }
    int rc = ok ? worker_send_text(w, b.data, b.len) : -1;
    buf_free(&b);
    return rc;
}

/* Mirrors Rust parse_redirect_target(). Returns 1 and fills host/port. */
static int parse_redirect_target(const char *input, char *out_host, size_t out_host_sz,
                                 uint16_t *out_port) {
    if (!input) return 0;
    char host[320];
    size_t start = 0, end = strlen(input);
    while (start < end && (input[start] == ' ' || input[start] == '\t' ||
                           input[start] == '\r' || input[start] == '\n'))
        start++;
    while (end > start && (input[end - 1] == ' ' || input[end - 1] == '\t' ||
                           input[end - 1] == '\r' || input[end - 1] == '\n'))
        end--;
    size_t hlen = end - start;
    if (hlen == 0 || hlen > 255 || hlen >= sizeof(host)) return 0;
    memcpy(host, input + start, hlen);
    host[hlen] = '\0';
    for (size_t i = 0; i < hlen; i++) {
        unsigned char c = (unsigned char)host[i];
        if (c <= 0x20 || c == 0x7f || c == '/' || c == '@') return 0;
    }

    const char *name = host;
    uint16_t port = 443;
    if (host[0] == '[') {
        char *rb = strchr(host, ']');
        if (!rb) return 0;
        *rb = '\0';
        const char *inside = host + 1;
        struct in6_addr a6;
        if (!inside[0] || inet_pton(AF_INET6, inside, &a6) != 1) return 0;
        const char *tail = rb + 1;
        if (*tail) {
            if (*tail != ':') return 0;
            char *ep = NULL;
            long pv = strtol(tail + 1, &ep, 10);
            if (ep == tail + 1 || *ep != '\0' || pv <= 0 || pv > 65535) return 0;
            port = (uint16_t)pv;
        }
        name = inside;
    } else {
        char *colon = strrchr(host, ':');
        if (colon) {
            if (strchr(host, ':') != colon) {
                /* Bare IPv6 literal without port. */
                struct in6_addr a6;
                if (inet_pton(AF_INET6, host, &a6) != 1) return 0;
                name = host;
                port = 443;
            } else {
                *colon = '\0';
                char *ep = NULL;
                long pv = strtol(colon + 1, &ep, 10);
                if (ep == colon + 1 || *ep != '\0' || pv <= 0 || pv > 65535) return 0;
                port = (uint16_t)pv;
                name = host;
            }
        }
    }
    if (!name[0] || strlen(name) >= out_host_sz) return 0;
    if (port == 0) return 0;
    snprintf(out_host, out_host_sz, "%s", name);
    *out_port = port;
    return 1;
}

static int parse_connect_request(json_value_t *m, char *host, size_t host_sz,
                                 uint16_t *port_out, char *sni, size_t sni_sz) {
    if (!m || m->type != JSON_OBJ) return -1;
    json_value_t *hv = wc_json_get(m, "host");
    if (!hv || hv->type != JSON_STR || !hv->u.str_val) return -1;
    const char *h = hv->u.str_val;
    if (!h[0]) return -1;
    json_value_t *pv = wc_json_get(m, "port");
    if (!pv || pv->type != JSON_NUM) return -1;
    double pd = pv->u.num_val;
    if (!(pd >= 1.0 && pd <= 65535.0) || pd != floor(pd)) return -1;
    const char *sn = NULL;
    json_value_t *sv = wc_json_get(m, "servername");
    if (sv) {
        if (sv->type != JSON_STR || !sv->u.str_val) return -1;
        sn = sv->u.str_val;
    }
    if (strlen(h) >= host_sz) return -1;
    if (sn && strlen(sn) >= sni_sz) return -1;
    snprintf(host, host_sz, "%s", h);
    snprintf(sni, sni_sz, "%s", (sn && sn[0]) ? sn : h);
    *port_out = (uint16_t)pd;
    return 0;
}

static int handle_connect_cmd(worker_t *w, int is_call, long cookie, json_value_t *m) {
    char host[EAPP_MAX_HOSTNAME];
    char sni[EAPP_MAX_HOSTNAME];
    uint16_t port = 0;
    if (parse_connect_request(m, host, sizeof(host), &port, sni, sizeof(sni)) != 0) {
        if (is_call) {
            if (send_ipc_result(w, "connect", cookie,
                                "{\"err\":\"bad connect request\"}") != 0)
                return WORKER_SESSION_CLOSE;
        } else {
            log_debug("Worker %s: connect post rejected: bad connect request", w->uuid);
        }
        return WORKER_SESSION_CONTINUE;
    }
    if (atomic_load(&w->tunnels) >= WORKER_MAX_TUNNELS) {
        if (is_call) {
            if (send_ipc_result(w, "connect", cookie,
                                "{\"err\":\"too many tunnels\"}") != 0)
                return WORKER_SESSION_CLOSE;
        } else {
            log_debug("Worker %s: connect post rejected: too many tunnels", w->uuid);
        }
        return WORKER_SESSION_CONTINUE;
    }
    if (is_call) {
        if (send_ipc_result(w, "connect", cookie, "null") != 0)
            return WORKER_SESSION_CLOSE;
    }
    /* The server sending `connect` means our tunnel_init passed its IP
     * quality gate: mark the exit as proven so assignment prefers it. */
    if (!w->direct) {
        pthread_mutex_lock(&w->conn_lock);
        size_t pi = w->proxy_pool_idx;
        pthread_mutex_unlock(&w->conn_lock);
        pthread_mutex_lock(&g_proxy_list_mutex);
        if (g_proxy_pool && pi < g_proxy_pool->count) {
            g_proxy_pool->proxies[pi].success++;
            g_proxy_pool->proxies[pi].dial_fails = 0;
        }
        pthread_mutex_unlock(&g_proxy_list_mutex);
    }
    tunnel_start(w, host, (int)port, sni);
    return WORKER_SESSION_CONTINUE;
}

static void handle_cid_set(worker_t *w, json_value_t *m) {
    const char *new_cid = json_get_string(m, "cid");
    atomic_fetch_add(&g_st_cidset, 1);
    pthread_mutex_lock(&w->conn_lock);
    if (new_cid) snprintf(w->cid, sizeof(w->cid), "%s", new_cid);
    else w->cid[0] = '\0';
    pthread_mutex_unlock(&w->conn_lock);
}

static int handle_decline(worker_t *w, const char *dec_ip, const char *reason,
                          uint64_t cooldown_ms) {
    atomic_fetch_add(&g_st_declines, 1);
    char banned_host[EAPP_MAX_HOSTNAME] = {0};
    size_t old_idx = (size_t)-1;
    pthread_mutex_lock(&w->conn_lock);
    snprintf(banned_host, sizeof(banned_host), "%s", w->proxy_host);
    old_idx = w->proxy_pool_idx;
    pthread_mutex_unlock(&w->conn_lock);

    if (!w->direct && g_proxy_pool) {
        pthread_mutex_lock(&g_proxy_list_mutex);
        proxy_use_release(old_idx);
        for (size_t i = 0; i < g_proxy_pool->count; i++) {
            proxy_t *bp = &g_proxy_pool->proxies[i];
            int same = (banned_host[0] && strcmp(bp->host, banned_host) == 0) ||
                       (dec_ip && dec_ip[0] && strcmp(bp->host, dec_ip) == 0);
            if (!same || bp->banned) continue;
            proxy_pool_ban(g_proxy_pool, bp->host, bp->port);
        }
        rebuild_alive_locked();
        pthread_mutex_unlock(&g_proxy_list_mutex);
    }

    /* Rotate to a different exit immediately. When the pool is dry this
     * clears proxy_host; the session waits for the maintainer to refill. */
    int rotated = 1;
    if (!w->direct) rotated = (assign_worker(w, 1) == 0) ? 1 : 0;

    uint64_t now = time_ms();
    if (cooldown_ms > 0) {
        w->cooldown_until_ms = (cooldown_ms > UINT64_MAX - now)
                                   ? UINT64_MAX : now + cooldown_ms;
    } else {
        w->cooldown_until_ms = 0;
    }

    char next_host[EAPP_MAX_HOSTNAME] = "DIRECT";
    uint16_t next_port = 0;
    if (!w->direct) {
        pthread_mutex_lock(&w->conn_lock);
        snprintf(next_host, sizeof(next_host), "%s",
                 w->proxy_host[0] ? w->proxy_host : "NONE");
        next_port = w->proxy_port;
        pthread_mutex_unlock(&w->conn_lock);
    }

    log_warn("Worker %s (w%d): tunnel_init_decline reason=%s exit_ip=%s banned=%s "
             "alive=%zu cooldown_ms=%llu next=%s:%u",
             w->uuid, w->worker_id, reason && reason[0] ? reason : "?",
             dec_ip ? dec_ip : "?", banned_host[0] ? banned_host : "-",
             alive_count(), (unsigned long long)cooldown_ms,
             next_host, (unsigned)next_port);
    (void)rotated;
    return rotated;
}

int worker_session_handle_message(worker_t *w, int opcode, buf_t *payload) {
    if (opcode == 0x8) {
        log_info("Worker %s: received close frame", w->uuid);
        return WORKER_SESSION_CLOSE;
    }
    if (opcode != 0x1) return WORKER_SESSION_CONTINUE;
    if (!payload || !payload->data) return WORKER_SESSION_CONTINUE;

    json_value_t *msg = json_parse(buf_cstr(payload));
    if (!msg) return WORKER_SESSION_CONTINUE;
    int action = WORKER_SESSION_CONTINUE;

    const char *type = json_get_string(msg, "type");
    const char *cmd  = json_get_string(msg, "cmd");
    long cookie      = json_get_int(msg, "cookie");
    json_value_t *m  = json_get_object(msg, "msg");
    int is_call = type && strcmp(type, "ipc_call") == 0;
    int is_post = type && strcmp(type, "ipc_post") == 0;

    if (!cmd) { json_free(msg); return WORKER_SESSION_CONTINUE; }

    if (is_call) {
        if (strcmp(cmd, "tunnel_init") == 0) {
            /* ext_ip is intentionally not verified via an external geo lookup
             * (reference ADR-0046): the server's gate owns IP quality.
             * Field set mirrors the official SDK tunnel_init reply (2025
             * reference): sdk_version, idle, confdir, dca, ifs, old_cid:null. */
            char initmsg[4096];
            const char *old_cid_json = "null";
            char old_cid_buf[EAPP_MAX_CID + 8]; /* cid + quotes + margin */
            pthread_mutex_lock(&w->conn_lock);
            if (w->cid[0]) {
                snprintf(old_cid_buf, sizeof(old_cid_buf), "\"%s\"", w->cid);
                old_cid_json = old_cid_buf;
            }
            pthread_mutex_unlock(&w->conn_lock);
            int ilen = snprintf(initmsg, sizeof(initmsg),
                "{\"arch\":\"%s\",\"release\":\"debian_12_%s\",\"platform\":\"node\","
                "\"sdk_version\":\"%s\",\"version\":\"%s\",\"idle\":true,"
                "\"confdir\":\"/etc/earnapp\",\"old_cid\":%s,\"dca\":false,\"is_tv\":false,"
                "\"appid\":\"%s\",\"partnerid\":\"luminati\",\"uuid\":\"%s\","
                "\"ifname\":\"eth0\",\"usage\":{},"
                "\"ifs\":[{\"name\":\"eth0\",\"addr\":\"0.0.0.0\"}]}",
                EAPP_ARCH, EAPP_ARCH, EAPP_VERSION, EAPP_VERSION,
                old_cid_json, EAPP_APPID, w->uuid);
            if (ilen > 0 && ilen < (int)sizeof(initmsg) &&
                send_ipc_result(w, "tunnel_init", cookie, initmsg) != 0)
                action = WORKER_SESSION_CLOSE;
            log_info("Worker %s (w%d): tunnel_init reply sent (old_cid=%s)",
                     w->uuid, w->worker_id, old_cid_json);
            /* Acceptance is recorded in handle_connect_cmd when the server
             * actually sends `connect` — a tunnel_init reply alone proves
             * nothing (declines follow the reply). */
        } else if (strcmp(cmd, "cid_set") == 0) {
            handle_cid_set(w, m);
            log_info("Worker %s (w%d): cid_set received", w->uuid, w->worker_id);
            if (send_ipc_result(w, "cid_set", cookie, "null") != 0)
                action = WORKER_SESSION_CLOSE;
        } else if (strcmp(cmd, "status_get") == 0) {
            device_status_t st;
            status_sample(&st);
            st.num_streams = (long)atomic_load(&w->active_streams);
            char body[2048];
            if (status_build_get_reply(&st, body, sizeof body) == 0) {
                if (send_ipc_result(w, "status_get", cookie, body) != 0)
                    action = WORKER_SESSION_CLOSE;
            }
        } else if (strcmp(cmd, "connect") == 0) {
            action = handle_connect_cmd(w, 1, cookie, m);
        } else if (strcmp(cmd, "consent") == 0) {
            if (send_ipc_result(w, "consent", cookie, "{\"consent\":true}") != 0)
                action = WORKER_SESSION_CLOSE;
        } else if (strcmp(cmd, "tunnel_redirect") == 0) {
            if (send_ipc_result(w, "tunnel_redirect", cookie, "null") != 0) {
                action = WORKER_SESSION_CLOSE;
            } else {
                const char *nh = json_get_string(m, "host");
                if (nh && nh[0]) {
                    char rhost[EAPP_MAX_HOSTNAME];
                    uint16_t rport = 0;
                    if (parse_redirect_target(nh, rhost, sizeof(rhost), &rport)) {
                        pthread_mutex_lock(&w->conn_lock);
                        snprintf(w->control_host, sizeof(w->control_host), "%s", rhost);
                        w->control_port = rport;
                        pthread_mutex_unlock(&w->conn_lock);
                        log_info("Worker %s: redirect control channel to %s:%u",
                                 w->uuid, rhost, (unsigned)rport);
                        action = WORKER_SESSION_REDIRECT;
                    } else {
                        log_warn("Worker %s: invalid tunnel_redirect target", w->uuid);
                    }
                }
            }
        } else {
            /* Unknown ipc_call: the reference enumerates an explicit set and
             * replies null to callers for commands outside it. */
            if (send_ipc_result(w, cmd, cookie, "null") != 0)
                action = WORKER_SESSION_CLOSE;
        }
    } else if (is_post) {
        if (strcmp(cmd, "connect") == 0) {
            action = handle_connect_cmd(w, 0, cookie, m);
        } else if (strcmp(cmd, "cid_set") == 0) {
            handle_cid_set(w, m);
        } else if (strcmp(cmd, "tunnel_init_decline") == 0) {
            const char *dec_ip = json_get_string(m, "ip");
            const char *reason = json_get_string(m, "reason");
            uint64_t cooldown_ms = 0;
            json_value_t *cv = wc_json_get(m, "cooldown_ms");
            if (cv && cv->type == JSON_NUM) {
                double v = cv->u.num_val;
                if (isfinite(v) && v > 0.0) {
                    if (v >= 18446744073709551615.0)
                        cooldown_ms = UINT64_MAX;
                    else
                        cooldown_ms = (uint64_t)v;
                }
            }
            (void)handle_decline(w, dec_ip, reason, cooldown_ms);
            action = WORKER_SESSION_DECLINE;
        }
    }

    json_free(msg);
    return action;
}

/* ===== status_send heartbeat (the earning path the old client lacked) ===== */

int worker_session_send_heartbeat(worker_t *w) {
    device_status_t st;
    status_sample(&st);
    st.num_streams = (long)atomic_load(&w->active_streams);
    char body[2304];
    if (status_build_send_body(&st, w->cid, body, sizeof body) != 0) return -1;
    char frame[2600];
    int len = snprintf(frame, sizeof(frame),
        "{\"type\":\"ipc_post\",\"cmd\":\"status_send\",\"cookie\":0,\"msg\":%s}", body);
    if (len <= 0 || len >= (int)sizeof(frame)) return -1;
    if (worker_send_text(w, frame, (size_t)len) != 0) return -1;
    atomic_fetch_add(&g_st_heartbeats, 1);
    /* INFO, not DEBUG: this heartbeat is the gate that gets us jobs, so its
     * liveness must be observable in normal logs. */
    log_info("Worker %s (w%d): status_send heartbeat (idle=%d cpu=%.1f mem=%.1f bw=%.1f)",
             w->uuid, w->worker_id, st.idle, st.cpu_usage, st.mem_usage, st.bw);
    return 0;
}

/* ===== Event-loop control session =====
 *
 * One loop_session_t per worker, multiplexed on the daemon's single epoll
 * loop: async dial (DNS/TCP/proxy/TLS/WS), incremental WS parsing, queued
 * async writes, and heartbeat/reconnect timers. There is no per-node thread.
 * The synchronous worker_session_* primitives above are reused for frame
 * handling and heartbeats, so the mock-edge session tests and the live loop
 * exercise identical command logic.
 *
 * Lifetime: the fleet holds one reference (released by worker_loop_stop);
 * an in-flight registration work job holds an extra reference so its done
 * callback can never observe a freed session. */

#define SESSION_READ_CHUNK    16384
#define SESSION_TX_CAP_BYTES  (4u * 1024u * 1024u)
#define SESSION_WAIT_PROXY_MS 5000

typedef struct loop_session {
    worker_t *w;
    eapp_loop_t *loop;
    int refs;            /* owner (fleet) + in-flight work jobs */
    int stopped;

    tls_ctx_t *ctx;      /* owned target TLS context, reused across attempts */
    tls_conn_t *conn;    /* owned live control connection */
    ws_parser_t *parser; /* owned incremental WS parser */
    eapp_dial_t *dial;   /* in-flight async dial (NULL when idle) */
    char proxy_ip[64];   /* resolved proxy IP for the current attempt */
    size_t dial_proxy_idx; /* pool exit this attempt dials through */

    int fd;              /* underlying socket fd (tls_poll_fd); -1 when none */
    int fd_reg;          /* fd currently registered with the loop */
    int fd_events;       /* events the fd is registered with */
    int want_write;      /* pending output: keep LOOP_WRITE armed */

    uint64_t stagger_timer;
    uint64_t reg_timer;
    uint64_t beat_timer;
    uint64_t retry_timer;
    uint64_t rng;

    int connected;
    int got_frame;
    uint64_t session_start;
    uint64_t next_beat;
    uint64_t beat_phase;
    uint64_t beat_index;
    uint64_t backoff_s;
    int registered;      /* control-plane registration succeeded */
    int reg_inflight;    /* registration work job in flight */
    int reg_pending;     /* registration slot timer armed */
} loop_session_t;

/* Forward declarations (the state machine is mutually recursive). */
static void session_on_fd(int fd, int events, void *arg);
static void session_attempt(loop_session_t *s);
static void session_finish(loop_session_t *s, int action);
static void session_break(loop_session_t *s);
static int  session_flush_tx(loop_session_t *s);
static void session_read(loop_session_t *s);
static void session_dispatch_frames(loop_session_t *s);
static void session_teardown_conn(loop_session_t *s);
static void session_start_dial(loop_session_t *s);
static void session_submit_registration(loop_session_t *s);
static void session_queue_registration(loop_session_t *s);
static void session_arm_heartbeat(loop_session_t *s);
static void session_beat_cb(void *arg);
static void session_attempt_cb(void *arg);
static void session_dial_done(void *arg, tls_conn_t *conn, dial_result_t result);
static void session_schedule_attempt(loop_session_t *s, uint64_t delay_ms);

static void session_retain(loop_session_t *s) { if (s) s->refs++; }

static void session_release(loop_session_t *s) {
    if (!s) return;
    if (--s->refs <= 0) free(s);
}

/* ---- timer / fd bookkeeping ---- */

static void session_clear_timers(loop_session_t *s) {
    if (s->stagger_timer) {
        loop_timer_cancel(s->loop, s->stagger_timer);
        s->stagger_timer = 0;
    }
    if (s->reg_timer) {
        loop_timer_cancel(s->loop, s->reg_timer);
        s->reg_timer = 0;
        s->reg_pending = 0;
    }
    if (s->beat_timer) {
        loop_timer_cancel(s->loop, s->beat_timer);
        s->beat_timer = 0;
    }
    if (s->retry_timer) {
        loop_timer_cancel(s->loop, s->retry_timer);
        s->retry_timer = 0;
    }
}

static void session_unreg_fd(loop_session_t *s) {
    if (s->fd_reg && s->fd >= 0) loop_del_fd(s->loop, s->fd);
    s->fd_reg = 0;
    s->fd_events = 0;
}

/* (Re)arm the live connection's socket on the loop. READ stays on; WRITE is
 * added only while output is pending so a writable socket cannot busy-loop. */
static int session_arm_fd(loop_session_t *s) {
    if (!s->conn) return -1;
    int fd = tls_poll_fd(s->conn);
    if (fd < 0) return -1;
    int events = LOOP_READ | (s->want_write ? LOOP_WRITE : 0);
    if (s->fd_reg && s->fd == fd) {
        if (s->fd_events != events && loop_mod_fd(s->loop, fd, events) != 0)
            return -1;
        s->fd_events = events;
        return 0;
    }
    if (s->fd_reg) session_unreg_fd(s);
    if (loop_add_fd(s->loop, fd, events, session_on_fd, s) != 0) return -1;
    s->fd = fd;
    s->fd_reg = 1;
    s->fd_events = events;
    return 0;
}

/* ---- output path ----
 * Frames are encoded into w->ws_tx (at ws_tx_off..len) and flushed through the
 * async TLS writer. A blocked write is not an error: the bytes stay queued and
 * flush when the socket becomes writable (want_write keeps LOOP_WRITE armed). */

static int session_flush_tx(loop_session_t *s) {
    worker_t *w = s->w;
    if (!s->conn) return -1;
    int rc = 0;
    int wait = 0;
    for (;;) {
        if (w->ws_tx_off >= w->ws_tx.len) break;
        int n = tls_write_events(s->conn, w->ws_tx.data + w->ws_tx_off,
                                 w->ws_tx.len - w->ws_tx_off, &wait);
        if (n < 0) { rc = -1; break; }
        if (n > 0) {
            w->ws_tx_off += (size_t)n;
            if (wait & LOOP_WRITE) s->want_write = 1;
            continue;
        }
        if (wait & LOOP_WRITE) s->want_write = 1;
        break;
    }
    if (w->ws_tx_off >= w->ws_tx.len) {
        buf_clear_drop(&w->ws_tx);
        w->ws_tx_off = 0;
        /* Nested (https:// proxy) sessions buffer parent output; make sure it
         * is pushed before declaring the queue drained. */
        int fw = 0;
        int f = tls_flush_events(s->conn, &fw);
        if (f < 0) {
            rc = -1;
        } else if (f == 0) {
            if (fw & LOOP_WRITE) s->want_write = 1;
        } else {
            s->want_write = 0;
        }
    }
    if (s->conn && !s->stopped) session_arm_fd(s);
    return rc;
}

static int session_async_send(worker_t *w, int opcode, const void *data,
                              size_t len) {
    loop_session_t *s = (loop_session_t *)w->loop_session;
    if (!s || s->stopped || !s->conn) return -1;
    if (w->ws_tx.len - w->ws_tx_off > SESSION_TX_CAP_BYTES) return -1;
    if (ws_encode_frame(opcode, data, len, &w->ws_tx) != 0) return -1;
    return session_flush_tx(s);
}

/* ---- input path ---- */

static void session_read(loop_session_t *s) {
    for (;;) {
        if (s->stopped || !s->conn) return;
        unsigned char buf[SESSION_READ_CHUNK];
        int wait = 0;
        int n = tls_read_events(s->conn, buf, sizeof(buf), &wait);
        if (n > 0) {
            if (ws_parser_feed(s->parser, buf, (size_t)n) != 0) {
                session_break(s);
                return;
            }
            session_dispatch_frames(s);
            continue; /* dispatch may have torn the session down */
        }
        if (n == 0) {
            if (wait & LOOP_WRITE) s->want_write = 1;
            session_arm_fd(s);
            return;
        }
        session_break(s); /* EOF / fatal TLS error */
        return;
    }
}

static void session_dispatch_frames(loop_session_t *s) {
    for (;;) {
        if (s->stopped) return;
        int op = 0;
        buf_t payload;
        memset(&payload, 0, sizeof(payload));
        int r = ws_parser_next(s->parser, &op, &payload);
        if (r < 0) { session_break(s); return; }
        if (r == 0) return;
        s->got_frame = 1;
        if (op == 0x9) {
            /* ping: answer with a pong carrying the same payload */
            session_async_send(s->w, 0xA, payload.data, payload.len);
            buf_free(&payload);
            continue;
        }
        if (op == 0xA) { buf_free(&payload); continue; }
        int action = worker_session_handle_message(s->w, op, &payload);
        buf_free(&payload);
        __atomic_store_n(&s->w->last_activity_ms, time_ms(), __ATOMIC_RELAXED);
        if (action != WORKER_SESSION_CONTINUE) {
            session_finish(s, action);
            return;
        }
    }
}

static void session_on_fd(int fd, int events, void *arg) {
    (void)fd;
    loop_session_t *s = (loop_session_t *)arg;
    if (!s || s->stopped) return;
    if (events & LOOP_WRITE) {
        if (session_flush_tx(s) == -1) { session_break(s); return; }
        if (s->stopped || !s->conn) return;
    }
    if ((events & (LOOP_READ | LOOP_ERR)) && s->conn) session_read(s);
}

static void session_break(loop_session_t *s) {
    if (s->stopped) return;
    log_warn("Worker %s (w%d): connection lost", s->w->uuid, s->w->worker_id);
    session_finish(s, WORKER_SESSION_CLOSE);
}

/* ---- teardown / reconnect policy ---- */

static void session_teardown_conn(loop_session_t *s) {
    if (s->connected) atomic_fetch_sub(&g_st_connected, 1);
    session_unreg_fd(s);
    s->want_write = 0;
    if (s->dial) { dial_cancel(s->dial); s->dial = NULL; }
    if (s->conn) { tls_close(s->conn); s->conn = NULL; }
    if (s->parser) { ws_parser_free(s->parser); s->parser = NULL; }
    worker_t *w = s->w;
    pthread_mutex_lock(&w->conn_lock);
    w->ws_conn = NULL;
    w->tls_ctx = NULL;
    w->conn_fd = -1;
    pthread_mutex_unlock(&w->conn_lock);
    w->ws_async = 0;
    buf_clear_drop(&w->ws_tx);
    w->ws_tx_off = 0;
    s->fd = -1;
    s->connected = 0;
    s->got_frame = 0;
    s->session_start = 0;
    s->next_beat = 0;
    s->beat_index = 0;
}

static void session_schedule_attempt(loop_session_t *s, uint64_t delay_ms) {
    if (s->stopped || daemon_shutting_down()) return;
    if (s->retry_timer) {
        loop_timer_cancel(s->loop, s->retry_timer);
        s->retry_timer = 0;
    }
    s->retry_timer = loop_timer_once(s->loop, delay_ms, session_attempt_cb, s);
}

/* Post-session policy: healthy sessions reset the
 * failure counter, repeated failures rotate the exit, and the reconnect delay
 * backs off (1s..60s) with jitter. */
static void session_finish(loop_session_t *s, int action) {
    session_teardown_conn(s);
    if (s->stopped || daemon_shutting_down()) return;
    worker_t *w = s->w;

    if (action == WORKER_SESSION_REDIRECT) {
        s->backoff_s = 1;
        session_schedule_attempt(s, 0);
        return;
    }
    if (action == WORKER_SESSION_DECLINE) {
        uint64_t until = w->cooldown_until_ms;
        w->cooldown_until_ms = 0;
        uint64_t now = time_ms();
        if (until > now) {
            /* Server-mandated cooldown: wait it out, then reconnect fresh. */
            s->backoff_s = 1;
            session_schedule_attempt(s, until - now);
            return;
        }
        /* cooldown_ms=0/elapsed: pace the reconnect with the session backoff
         * (1..60s, doubling) instead of retrying instantly — the live server
         * answers ip_quality declines with cooldown_ms=0, and an immediate
         * retry storm hammers the control plane while the exit stays
         * declined. The exit rotation itself already happened in
         * handle_decline (proxy bans + reassign). */
        uint64_t delay_s = s->backoff_s +
                           (rng_next(&s->rng) % (s->backoff_s + 1));
        if (delay_s > 60) delay_s = 60;
        s->backoff_s = s->backoff_s >= 60 ? 60 : s->backoff_s * 2;
        if (s->backoff_s > 60) s->backoff_s = 60;
        session_schedule_attempt(s, delay_s * 1000ULL);
        return;
    }

    /* CLOSE */
    uint64_t now = time_ms();
    int healthy = s->connected && s->got_frame && s->session_start &&
                  now - s->session_start >= 5000ULL;
    if (healthy) {
        w->connect_fails = 0;
        s->backoff_s = 1;
    } else if (!w->direct) {
        /* A gate-proven exit that flaps is still better than a random one:
         * allow twice the failure streak before abandoning it. */
        int threshold = WORKER_CONNECT_FAIL_THRESHOLD;
        pthread_mutex_lock(&g_proxy_list_mutex);
        pthread_mutex_lock(&w->conn_lock);
        size_t pi = w->proxy_pool_idx;
        pthread_mutex_unlock(&w->conn_lock);
        if (g_proxy_pool && pi < g_proxy_pool->count &&
            g_proxy_pool->proxies[pi].success > 0)
            threshold *= 2;
        pthread_mutex_unlock(&g_proxy_list_mutex);
        if (++w->connect_fails >= threshold) {
            if (proxy_rotate_for_tunnel(w)) {
                log_warn("Worker %s (w%d): repeated session failures, "
                         "rotated exit — resetting backoff",
                         w->uuid, w->worker_id);
                /* Fresh exit: reset backoff so the worker reconnects promptly
                 * instead of sitting in a 30-60s wait on a dead exit. */
                s->backoff_s = 1;
                w->connect_fails = 0;
            }
        }
    }
    uint64_t delay_s = s->backoff_s + (rng_next(&s->rng) % (s->backoff_s + 1));
    if (delay_s > 60) delay_s = 60;
    s->backoff_s = s->backoff_s >= 60 ? 60 : s->backoff_s * 2;
    if (s->backoff_s > 60) s->backoff_s = 60;
    session_schedule_attempt(s, delay_s * 1000ULL);
}

/* ---- attempt: ensure exit, register once, then dial ---- */

static void session_attempt_cb(void *arg) {
    loop_session_t *s = (loop_session_t *)arg;
    s->retry_timer = 0;
    if (s->stopped || daemon_shutting_down()) return;
    session_attempt(s);
}

static void session_stagger_cb(void *arg) {
    loop_session_t *s = (loop_session_t *)arg;
    s->stagger_timer = 0;
    if (s->stopped || daemon_shutting_down()) return;
    session_attempt(s);
}

static void session_attempt(loop_session_t *s) {
    worker_t *w = s->w;
    if (s->stopped || daemon_shutting_down()) return;
    /* The pool may still be refilling (or the last exit was banned): wait for
     * an exit instead of giving up on this worker permanently. */
    if (!w->direct && !worker_has_proxy(w)) {
        if (proxy_assign_worker(w) != 0) {
            session_schedule_attempt(s, SESSION_WAIT_PROXY_MS);
            return;
        }
    }
    /* Dial immediately; /install_device is queued on a paced loop timer so
     * the whole fleet comes online together instead of one node every 2s. */
    if (!s->registered && !s->reg_inflight && !s->reg_pending)
        session_queue_registration(s);
    session_start_dial(s);
}

/* ---- registration (blocking HTTP on the work pool) ---- */

typedef struct {
    loop_session_t *s;
    int result;
} reg_job_t;

static void session_reg_work(void *arg) {
    reg_job_t *job = (reg_job_t *)arg;
    loop_session_t *s = job->s;
    worker_t *w = s->w;
    int direct;
    proxy_type_t ptype = PROXY_HTTP;
    char phost[EAPP_MAX_HOSTNAME] = {0};
    char puser[128] = {0}, ppass[128] = {0};
    uint16_t pport = 0;
    pthread_mutex_lock(&w->conn_lock);
    direct = w->direct;
    ptype = w->proxy_type;
    if (!direct) {
        snprintf(phost, sizeof(phost), "%s", w->proxy_host);
        snprintf(puser, sizeof(puser), "%s", w->proxy_user);
        snprintf(ppass, sizeof(ppass), "%s", w->proxy_pass);
    }
    pport = w->proxy_port;
    pthread_mutex_unlock(&w->conn_lock);

    proxy_route_t route = {
        .type = ptype,
        .host = phost[0] ? phost : NULL,
        .port = pport,
        .user = puser,
        .pass = ppass,
    };
    const proxy_route_t *rp = (!direct && phost[0] && pport) ? &route : NULL;

    char install_url[1024] = {0};
    if (g_reg_test_hook)
        job->result = g_reg_test_hook(w->uuid);
    else
        job->result = register_node_attempts(w->uuid, rp, install_url,
                                             sizeof(install_url), 3);
    if (job->result == 0) {
        /* install_device is re-run per worker on every start; the claim URL is
         * debug-only here so earnapp.com/r/ links surface only for genuinely
         * new nodes during -n registration (wait_for_linked.txt). */
        log_debug("Worker %s: registered OK -> %s", w->uuid, install_url);
    } else {
        log_warn("Worker %s: registration failed; will retry on reconnect",
                 w->uuid);
    }
}

static void session_reg_done(void *arg) {
    reg_job_t *job = (reg_job_t *)arg;
    loop_session_t *s = job->s;
    int ok = (job->result == 0);
    free(job);
    if (!s->stopped) {
        s->reg_inflight = 0;
        if (ok) {
            s->registered = 1;
            s->w->registered = 1;
        }
    }
    session_release(s);
}

/* Registration (/install_device) is best-effort bookkeeping for already
 * linked nodes; the control tunnel dials without waiting for it. The shared
 * registration gate spaces requests 2s apart, so schedule each session's
 * submission on the loop instead of parking work-pool threads in sleep. That
 * keeps the pool free for dial DNS and background proxy refills. */
#define SESSION_REG_SLOT_MS 2000ULL
static uint64_t g_reg_next_slot_ms = 0;

static void session_reg_slot_cb(void *arg) {
    loop_session_t *s = (loop_session_t *)arg;
    s->reg_timer = 0;
    s->reg_pending = 0;
    if (s->stopped || daemon_shutting_down()) return;
    if (s->registered || s->reg_inflight) return;
    session_submit_registration(s);
}

static void session_queue_registration(loop_session_t *s) {
    if (!s || s->stopped || daemon_shutting_down()) return;
    if (s->registered || s->reg_inflight || s->reg_pending) return;
    uint64_t now = time_ms();
    uint64_t slot = g_reg_next_slot_ms > now ? g_reg_next_slot_ms : now;
    g_reg_next_slot_ms = slot + SESSION_REG_SLOT_MS;
    s->reg_pending = 1;
    s->reg_timer = loop_timer_once(s->loop, slot - now,
                                   session_reg_slot_cb, s);
    if (!s->reg_timer) s->reg_pending = 0;
}

static void session_submit_registration(loop_session_t *s) {
    reg_job_t *job = calloc(1, sizeof(*job));
    if (!job) return; /* keep the session connected; retry next reconnect */
    job->s = s;
    s->reg_inflight = 1;
    session_retain(s);
    if (loop_submit(s->loop, session_reg_work, session_reg_done, job) != 0) {
        s->reg_inflight = 0;
        free(job);
        session_release(s);
    }
}

/* ---- dial ---- */

static void session_start_dial(loop_session_t *s) {
    if (s->stopped || daemon_shutting_down()) return;
    worker_t *w = s->w;

    /* Stable route snapshot: rotation/tunnel failover may happen concurrently. */
    int direct;
    proxy_type_t route_type;
    char route_host[EAPP_MAX_HOSTNAME];
    uint16_t route_port;
    char route_user[128], route_pass[128];
    char tgt_host[EAPP_MAX_HOSTNAME];
    uint16_t tgt_port;
    pthread_mutex_lock(&w->conn_lock);
    direct = w->direct;
    route_type = w->proxy_type;
    s->dial_proxy_idx = w->proxy_pool_idx;
    snprintf(route_host, sizeof(route_host), "%s", w->proxy_host);
    route_port = w->proxy_port;
    snprintf(route_user, sizeof(route_user), "%s", w->proxy_user);
    snprintf(route_pass, sizeof(route_pass), "%s", w->proxy_pass);
    if (w->control_host[0]) {
        snprintf(tgt_host, sizeof(tgt_host), "%s", w->control_host);
        tgt_port = w->control_port ? w->control_port : 443;
    } else {
        snprintf(tgt_host, sizeof(tgt_host), "%s", EAPP_TLS_HOST);
        tgt_port = EAPP_TLS_PORT;
    }
    pthread_mutex_unlock(&w->conn_lock);

    if (!direct && (route_host[0] == '\0' || route_port == 0)) {
        log_warn("Worker %s: no clean proxy available; staying offline", w->uuid);
        session_schedule_attempt(s, SESSION_WAIT_PROXY_MS);
        return;
    }
    if (!s->ctx) {
        s->ctx = tls_ctx_create(1, 1);
        if (!s->ctx) {
            session_schedule_attempt(s, SESSION_WAIT_PROXY_MS);
            return;
        }
    }

    proxy_route_t route = {
        .type = route_type,
        .host = direct ? NULL : route_host,
        .port = route_port,
        .user = route_user,
        .pass = route_pass,
    };
    s->proxy_ip[0] = '\0';
    s->dial = dial_control_start(s->loop, s->ctx,
                                 direct ? NULL : &route,
                                 tgt_host, tgt_port,
                                 "https://client.earnapp.com", "x-token",
                                 WORKER_CONNECT_TIMEOUT_S,
                                 s->proxy_ip, sizeof(s->proxy_ip),
                                 session_dial_done, s);
    if (!s->dial) {
        log_warn("Worker %s: control dial start failed", w->uuid);
        session_schedule_attempt(s, SESSION_WAIT_PROXY_MS);
    }
}

/* ---- heartbeat ---- */

static void session_beat_cb(void *arg) {
    loop_session_t *s = (loop_session_t *)arg;
    s->beat_timer = 0;
    if (s->stopped || !s->conn || daemon_shutting_down()) return;
    uint64_t now = time_ms();
    if (now < s->next_beat) {
        s->beat_timer = loop_timer_once(s->loop, s->next_beat - now,
                                        session_beat_cb, s);
        return;
    }
    if (worker_session_send_heartbeat(s->w) != 0) {
        log_warn("Worker %s: status_send failed", s->w->uuid);
        session_finish(s, WORKER_SESSION_CLOSE);
        return;
    }
    __atomic_store_n(&s->w->last_activity_ms, time_ms(), __ATOMIC_RELAXED);
    s->beat_index++;
    now = time_ms();
    long interval = atomic_load_explicit(&g_activity_interval_ms,
                                         memory_order_acquire);
    uint64_t period = (interval >= 1000) ? (uint64_t)interval : 1000ULL;
    if (s->beat_index == 1) {
        s->next_beat = now + period + s->beat_phase;
    } else {
        uint64_t candidate = s->next_beat + period;
        s->next_beat = candidate > now + period ? candidate : now + period;
    }
    uint64_t delay = s->next_beat > now ? s->next_beat - now : 0;
    s->beat_timer = loop_timer_once(s->loop, delay, session_beat_cb, s);
}

static void session_arm_heartbeat(loop_session_t *s) {
    long interval = atomic_load_explicit(&g_activity_interval_ms,
                                         memory_order_acquire);
    uint64_t period = (interval >= 1000) ? (uint64_t)interval : 1000ULL;
    uint64_t quarter_ms = period / 4;
    if (quarter_ms > 30000ULL) quarter_ms = 30000ULL;
    s->beat_phase = quarter_ms ? (rng_next(&s->rng) % (quarter_ms + 1)) : 0;
    s->next_beat = time_ms();
    s->beat_index = 0;
    if (s->beat_timer) {
        loop_timer_cancel(s->loop, s->beat_timer);
        s->beat_timer = 0;
    }
    /* First beat is immediate, then period + phase. */
    s->beat_timer = loop_timer_once(s->loop, 0, session_beat_cb, s);
}

/* ---- dial completion ---- */

static void session_dial_done(void *arg, tls_conn_t *conn, dial_result_t result) {
    loop_session_t *s = (loop_session_t *)arg;
    s->dial = NULL;
    if (s->stopped) {
        if (conn) tls_close(conn);
        return;
    }
    if (result != DIAL_OK || !conn) {
        if (result != DIAL_ERR_CANCELLED && result != DIAL_ERR_SHUTDOWN) {
            /* Accumulate per-exit dial failure so assignment deprioritizes
             * exits that keep failing TLS/timeout for this worker. */
            pthread_mutex_lock(&g_proxy_list_mutex);
            if (g_proxy_pool && s->dial_proxy_idx < g_proxy_pool->count)
                g_proxy_pool->proxies[s->dial_proxy_idx].dial_fails++;
            pthread_mutex_unlock(&g_proxy_list_mutex);
            atomic_fetch_add(&g_st_dialfails, 1);
            if (result == 4) atomic_fetch_add(&g_st_df_tls, 1);
            else if (result == 6) atomic_fetch_add(&g_st_df_timeout, 1);
            /* Repeat of the same exit+result class logs at DEBUG only: the
             * 60s fleet summary carries the counts, the live log keeps the
             * first occurrence per exit/result for diagnosis. */
            int repeat;
            pthread_mutex_lock(&s->w->conn_lock);
            repeat = (s->w->last_fail_idx == s->dial_proxy_idx &&
                      s->w->last_fail_result == (int)result);
            if (!repeat) {
                s->w->last_fail_idx = s->dial_proxy_idx;
                s->w->last_fail_result = (int)result;
            }
            pthread_mutex_unlock(&s->w->conn_lock);
            if (repeat)
                log_debug("Worker %s (w%d): control connect failed (result=%d)",
                          s->w->uuid, s->w->worker_id, (int)result);
            else
                log_warn("Worker %s (w%d): control connect failed (result=%d)",
                         s->w->uuid, s->w->worker_id, (int)result);
        }
        session_finish(s, WORKER_SESSION_CLOSE);
        return;
    }
    /* Reachable exit: clear its dial-failure streak and the log dedup state. */
    pthread_mutex_lock(&g_proxy_list_mutex);
    if (g_proxy_pool && s->dial_proxy_idx < g_proxy_pool->count)
        g_proxy_pool->proxies[s->dial_proxy_idx].dial_fails = 0;
    pthread_mutex_unlock(&g_proxy_list_mutex);
    pthread_mutex_lock(&s->w->conn_lock);
    s->w->last_fail_idx = (size_t)-1;
    pthread_mutex_unlock(&s->w->conn_lock);
    atomic_fetch_add(&g_st_connects, 1);
    atomic_fetch_add(&g_st_connected, 1);

    worker_t *w = s->w;
    s->conn = conn;
    s->parser = ws_parser_new();
    if (!s->parser) {
        tls_close(conn);
        s->conn = NULL;
        log_warn("Worker %s: WS parser allocation failed", w->uuid);
        session_finish(s, WORKER_SESSION_CLOSE);
        return;
    }
    s->fd = tls_poll_fd(conn);
    s->connected = 1;
    s->got_frame = 0;
    s->session_start = time_ms();
    __atomic_store_n(&w->last_activity_ms, time_ms(), __ATOMIC_RELAXED);

    int log_direct, log_ptype;
    char log_phost[EAPP_MAX_HOSTNAME] = {0};
    unsigned log_pport = 0;
    pthread_mutex_lock(&w->conn_lock);
    w->ws_conn = conn;
    w->tls_ctx = s->ctx;
    w->conn_fd = s->fd;
    if (!w->direct && s->proxy_ip[0])
        snprintf(w->proxy_ip, sizeof(w->proxy_ip), "%s", s->proxy_ip);
    log_direct = w->direct;
    log_ptype = (int)w->proxy_type;
    snprintf(log_phost, sizeof(log_phost), "%s", w->proxy_host);
    log_pport = w->proxy_port;
    pthread_mutex_unlock(&w->conn_lock);

    if (log_direct) {
        log_info("Worker %s (w%d): connected direct", w->uuid, w->worker_id);
    } else {
        log_info("Worker %s (w%d): connected via %s://%s:%u", w->uuid,
                 w->worker_id, proxy_type_name((proxy_type_t)log_ptype),
                 log_phost, log_pport);
    }

    /* Feed any post-upgrade bytes the dialer buffered into the parser. */
    if (conn->ws_pending.len > 0) {
        int fr = ws_parser_feed(s->parser, conn->ws_pending.data,
                                conn->ws_pending.len);
        buf_clear_drop(&conn->ws_pending);
        if (fr != 0) { session_break(s); return; }
    }
    if (session_arm_fd(s) != 0) { session_break(s); return; }
    session_dispatch_frames(s);
    if (s->stopped || !s->conn) return;
    session_arm_heartbeat(s);
}

/* ---- public session lifecycle ---- */

int worker_loop_start(worker_t *w, eapp_loop_t *loop) {
    if (!w || !loop || w->loop_session) return -1;
    loop_session_t *s = calloc(1, sizeof(*s));
    if (!s) return -1;
    s->w = w;
    s->loop = loop;
    s->refs = 1;
    s->fd = -1;
    s->backoff_s = 1;
    s->registered = w->registered;
    s->rng = ((uint64_t)time_ms() * 0x9e3779b97f4a7c15ULL) ^
             ((uint64_t)getpid() << 32) ^ (uint64_t)(w->worker_id + 1);
    w->loop_session = s;
    w->ws_async = 1;
    if (buf_init(&w->ws_tx, 256) != 0) {
        w->ws_async = 0;
        w->loop_session = NULL;
        free(s);
        return -1;
    }
    w->ws_tx_off = 0;

    /* Start every session on the first loop turn (no per-worker stagger):
     * the fleet should come online together like one flow. */
    s->stagger_timer = loop_timer_once(loop, 0, session_stagger_cb, s);
    if (!s->stagger_timer) {
        w->ws_async = 0;
        w->loop_session = NULL;
        buf_free(&w->ws_tx);
        free(s);
        return -1;
    }
    return 0;
}

void worker_loop_stop(worker_t *w) {
    if (!w || !w->loop_session) return;
    loop_session_t *s = (loop_session_t *)w->loop_session;
    s->stopped = 1;
    w->loop_session = NULL;
    w->ws_async = 0;

    session_clear_timers(s);
    session_teardown_conn(s);

    buf_free(&w->ws_tx);
    w->ws_tx_off = 0;
    if (s->ctx) { tls_ctx_free(s->ctx); s->ctx = NULL; }

    /* Release the owner reference; an in-flight registration job keeps the
     * session alive until its done callback runs (and frees it). */
    session_release(s);
}
/* ===== Dynamic worker fleet (startup + live node registration) ===== */

static int worker_uuid_known_locked(const char *uuid) {
    for (int i = 0; i < g_worker_count; i++)
        if (strcmp(g_workers[i]->uuid, uuid) == 0) return 1;
    return 0;
}

static int spawn_worker_for_uuid(const char *uuid) {
    if (!uuid || !uuid[0] || strlen(uuid) >= EAPP_MAX_UUID) return -1;
    if (daemon_shutting_down()) return -1;
    worker_t *w = calloc(1, sizeof(*w));
    if (!w) {
        log_error("Out of memory allocating worker %s", uuid);
        return -1;
    }
    snprintf(w->uuid, sizeof(w->uuid), "%s", uuid);
    w->direct = g_direct_mode;
    w->live_workers = 1;
    w->conn_fd = -1;
    w->worker_id = 0;
    w->proxy_pool_idx = (size_t)-1;
    w->cooldown_until_ms = 0;
    pthread_mutex_init(&w->conn_lock, NULL);
    atomic_init(&w->tunnels, 0);
    atomic_init(&w->active_streams, 0);
    atomic_init(&w->tunnel_fails, 0);

    pthread_mutex_lock(&g_workers_mutex);
    if (worker_uuid_known_locked(uuid)) {
        pthread_mutex_unlock(&g_workers_mutex);
        pthread_mutex_destroy(&w->conn_lock);
        free(w);
        return 0;
    }
    if (g_worker_count >= g_worker_cap) {
        int ncap = g_worker_cap ? g_worker_cap * 2 : 16;
        worker_t **grown = realloc(g_workers, (size_t)ncap * sizeof(*grown));
        if (!grown) {
            pthread_mutex_unlock(&g_workers_mutex);
            pthread_mutex_destroy(&w->conn_lock);
            free(w);
            log_error("Out of memory growing worker list for %s", uuid);
            return -1;
        }
        g_workers = grown;
        g_worker_cap = ncap;
    }
    w->worker_id = g_next_worker_id++;
    g_workers[g_worker_count++] = w;
    pthread_mutex_unlock(&g_workers_mutex);

    if (g_spawn_test_hook) {
        g_spawn_test_hook(uuid);
        return 1;
    }
    if (!w->direct && proxy_assign_worker(w) != 0 && !g_dry_pool_warned) {
        /* One notice for the fleet. A user-provided file is never refilled
         * from providers, so do not promise a background fill there. */
        if (eapp_proxy_user_provided())
            log_warn("No usable proxy in the user-provided file; workers will "
                     "retry and use any exit that becomes available");
        else
            log_warn("No clean proxy available yet; workers will attach when the "
                     "background proxy fill produces exits");
        g_dry_pool_warned = 1;
    }
    /* Arm the worker on the daemon's single event loop (no per-node thread). */
    if (worker_loop_start(w, g_active_loop) != 0) {
        log_error("Worker %s: failed to start event-loop session", w->uuid);
        pthread_mutex_lock(&g_workers_mutex);
        for (int i = 0; i < g_worker_count; i++) {
            if (g_workers[i] == w) {
                memmove(&g_workers[i], &g_workers[i + 1],
                        (size_t)(g_worker_count - i - 1) * sizeof(*g_workers));
                g_worker_count--;
                break;
            }
        }
        pthread_mutex_unlock(&g_workers_mutex);
        pthread_mutex_destroy(&w->conn_lock);
        free(w);
        return -1;
    }
    w->thread_started = 1;
    return 1;
}

void workers_set_registration_test_hook(int (*hook)(const char *uuid)) {
    g_reg_test_hook = hook;
}

void workers_set_spawn_test_hook(void (*hook)(const char *uuid)) {
    pthread_mutex_lock(&g_workers_mutex);
    if (!hook) {
        /* Release hook-only records so tests can leave the fleet empty. */
        int out = 0;
        for (int i = 0; i < g_worker_count; i++) {
            worker_t *w = g_workers[i];
            if (!w->thread_started) {
                pthread_mutex_destroy(&w->conn_lock);
                free(w);
            } else {
                g_workers[out++] = w;
            }
        }
        g_worker_count = out;
        if (out == 0) {
            free(g_workers);
            g_workers = NULL;
            g_worker_cap = 0;
            g_next_worker_id = 0;
        }
    }
    g_spawn_test_hook = hook;
    pthread_mutex_unlock(&g_workers_mutex);
}

int workers_reconcile_registry_path(const char *path) {
    if (!path || !path[0] || daemon_shutting_down()) return 0;
    node_registry_t reg;
    if (registry_load(path, &reg) != 0) {
        log_warn("Registry watcher: failed to load %s", path);
        return -1;
    }
    int added = 0;
    for (size_t i = 0; i < reg.count; i++) {
        if (!reg.nodes[i].active) continue;
        if (daemon_shutting_down()) break;
        pthread_mutex_lock(&g_workers_mutex);
        int known = worker_uuid_known_locked(reg.nodes[i].uuid);
        pthread_mutex_unlock(&g_workers_mutex);
        if (known) continue;
        if (spawn_worker_for_uuid(reg.nodes[i].uuid) == 1) {
            added++;
            log_info("Worker %s: new node in %s, starting worker",
                     reg.nodes[i].uuid, path);
        }
    }
    registry_free(&reg);
    if (added > 0)
        log_info("Registry watcher: started %d new worker(s)", added);
    return added;
}

/* New nodes are promoted into nodes.txt by a separate `-n` process (atomic
 * rename). Poll the registry on the loop and bring their workers up without a
 * restart. */
static void registry_watcher_cb(void *arg) {
    (void)arg;
    if (daemon_shutting_down()) return;
    workers_reconcile_registry_path(EAPP_REGISTRY_FILE);
}

/* ===== Supervisor ===== */

/* Watchdog + stall breaker on the loop. A session whose control socket has
 * been idle past the stall timeout is force-closed (shutdown(2)); the next
 * read error makes the session reconnect with backoff. */
static void worker_supervisor_cb(void *arg) {
    (void)arg;
    if (daemon_shutting_down()) return;
    sd_notify("WATCHDOG=1");
    uint64_t now = time_ms();
    pthread_mutex_lock(&g_workers_mutex);
    for (int i = 0; i < g_worker_count; i++) {
        worker_t *w = g_workers[i];
        pthread_mutex_lock(&w->conn_lock);
        int fd = w->conn_fd;
        if (fd >= 0) {
            uint64_t last = __atomic_load_n(&w->last_activity_ms, __ATOMIC_RELAXED);
            if (last != 0 && now - last > WORKER_STALL_TIMEOUT_MS) {
                log_warn("SUPERVISOR: worker %s idle, forcing reconnect", w->uuid);
                shutdown(fd, SHUT_RDWR);
                __atomic_store_n(&w->last_activity_ms, now, __ATOMIC_RELAXED);
            }
        }
        pthread_mutex_unlock(&w->conn_lock);
    }
    pthread_mutex_unlock(&g_workers_mutex);
}

/* ===== Fleet summary (60s telemetry line) =====
 * One INFO line per minute: live gauges plus per-window counters. Keeps the
 * live log readable (dial-failure repeats log at DEBUG) and makes the
 * success/failure ratio observable without downloading artifacts. */
static void fleet_summary_cb(void *arg) {
    (void)arg;
    long connects = atomic_exchange(&g_st_connects, 0);
    long dfails  = atomic_exchange(&g_st_dialfails, 0);
    long tls     = atomic_exchange(&g_st_df_tls, 0);
    long tmo     = atomic_exchange(&g_st_df_timeout, 0);
    long dec     = atomic_exchange(&g_st_declines, 0);
    long cid     = atomic_exchange(&g_st_cidset, 0);
    long beats   = atomic_exchange(&g_st_heartbeats, 0);
    long tup     = atomic_exchange(&g_st_tunnels_up, 0);
    long rot     = atomic_exchange(&g_st_rotations, 0);
    int conn = atomic_load(&g_st_connected);
    int tun  = atomic_load(&g_st_tunnels);
    size_t proven = 0;
    pthread_mutex_lock(&g_proxy_list_mutex);
    if (g_proxy_pool) {
        for (size_t i = 0; i < g_proxy_pool->count; i++) {
            const proxy_t *p = &g_proxy_pool->proxies[i];
            if (p->alive && !p->banned && p->success > 0) proven++;
        }
        /* Persist gate knowledge so the next run starts converged instead
         * of re-learning the IP gate from zero. */
        if (proven > 0)
            proxy_proven_save(EAPP_PROVEN_FILE, g_proxy_pool);
    }
    pthread_mutex_unlock(&g_proxy_list_mutex);
    log_info("fleet: online=%d tunnels=%d alive=%zu proven=%zu | last 60s: "
             "connects=%ld dial_fails=%ld (tls=%ld timeout=%ld) declines=%ld "
             "cid_set=%ld heartbeats=%ld tunnels_up=%ld rotations=%ld",
             conn, tun, alive_count(), proven, connects, dfails, tls, tmo,
             dec, cid, beats, tup, rot);
}

/* ===== Pool maintainer =====
 *
 * Loop-driven: a 1s tick decides when the next pass is due and submits the
 * blocking fetch/probe/geo/merge + housekeeping work to the loop's bounded
 * work pool. Only one pass runs at a time (busy guard). Cadence and policy
 * match the original maintainer thread exactly:
 *   - dry pool: first fill immediately, then 10s -> 20s -> 40s -> 60s retries
 *   - normal: refill when alive < 80 or > 600s since the last refill (gated by
 *     last_refill == 0 or > 120s), housekeeping every 60s, reval every 2nd
 *     housekeeping tick
 *   - -pf user file: never refetch from providers; housekeeping/reval still run
 *   - every successful fill/top-up persists via proxy_pool_merge_alive
 *
 * Threading: busy/next_run_ms/timer_id live on the loop thread (tick writes,
 * done writes, tick reads); last_refill/last_housekeeping/empty_retry_ms/
 * reval_tick/seq are touched only by the serialized work job. */

typedef struct maintainer {
    eapp_loop_t *loop;
    uint64_t timer_id;
    int busy;              /* loop thread only */
    uint64_t busy_since_ms;/* loop thread only; stuck-job watchdog anchor */
    uint64_t gen;          /* loop thread only; job generation guard */
    uint64_t next_run_ms;  /* loop thread only */
    /* work-job private (serialized by busy) */
    uint64_t last_refill;
    uint64_t last_housekeeping;
    uint64_t empty_retry_ms;  /* 10s -> 20s -> 40s -> 60s when pool dry */
    int reval_tick;
    int seq;
} maintainer_t;

static maintainer_t *g_maint = NULL;

typedef struct {
    maintainer_t *m;
    uint64_t next_run_ms;
    uint64_t gen;          /* stamped at submit; done only clears busy if current */
} maint_job_t;

/* A legitimate refill cycle is bounded (fetch 60s + test 90s + geo 120s +
 * exit-geo 60s ~= 330s worst case). A job still busy past this means its
 * completion path was lost (e.g. a blocking call hung without a deadline);
 * re-arm instead of letting the fleet go silent forever. */
#define MAINT_STUCK_MS 420000ULL

static void maintainer_work(void *arg) {
    maint_job_t *job = (maint_job_t *)arg;
    maintainer_t *m = job->m;
    uint64_t now = time_ms();

    if (daemon_shutting_down() || !g_proxy_pool) {
        job->next_run_ms = now + 60000ULL;
        return;
    }

    size_t alive = alive_count();
    /* -pf: the user supplied the proxy file; never auto-fetch from providers
     * (the reval/probe and file-merge passes below still run). */
    if (!eapp_proxy_user_provided() &&
        (alive < 80 || now - m->last_refill > 600000ULL)) {
        int due;
        if (alive == 0)
            due = (m->last_refill == 0 ||
                   now - m->last_refill >= m->empty_retry_ms);
        else
            due = (m->last_refill == 0 || now - m->last_refill > 120000ULL);
        if (due) {
            int initial = (m->last_refill == 0);
            m->last_refill = now;
            proxy_pool_t cand;
            memset(&cand, 0, sizeof(cand));
            /* Bound the whole refill walk: at most 60s for provider fetch,
             * 90s for liveness probes, 120s for the geo pass. */
            uint64_t fetch_deadline = now + 60000ULL;
            int got = proxy_pool_fetch_api_sources_deadline(&cand,
                                                            fetch_deadline);
            if (alive == 0 || ++m->seq % 5 == 0)
                got += proxy_pool_fetch_sources_deadline(&cand,
                                                         fetch_deadline);
            if (got > 0) {
                /* The first dry-pool fill gets the full bootstrap candidate
                 * budget; later top-ups stay cheaper. */
                size_t cap = (initial || proxy_only_country_active())
                                 ? 12000 : 4500;
                if (cand.count > cap) cand.count = cap;
                uint64_t probe_start = time_ms();
                proxy_pool_test_all(&cand, 128, 8, 0,
                                    probe_start + 90000ULL);
                proxy_pool_filter_countries_deadline(&cand,
                                                     probe_start + 120000ULL);
                /* Allow-list mode: verify the real exit IPs before merging
                 * (fail-closed; exit IP can differ from the proxy host IP). */
                if (proxy_only_country_active())
                    proxy_pool_verify_exit_geo(&cand, time_ms() + 60000ULL);
                /* EarnApp quality gate: drop exits EarnApp would flag
                 * (vpn/dch/cdn/blacklist) regardless of country. */
                proxy_pool_filter_earnapp_quality(&cand, time_ms() + 60000ULL);
                if (!daemon_shutting_down()) {
                    pthread_mutex_lock(&g_proxy_list_mutex);
                    /* Persist every successful background fill (first fill or
                     * a later top-up) so the next start loads proxies.txt
                     * instead of fetching everything again. Appending keeps
                     * existing pool indices stable and save only reads them. */
                    int merged = proxy_pool_merge_alive(g_proxy_pool, &cand,
                                                        600, EAPP_PROXY_FILE);
                    ensure_proxy_slots_locked();
                    rebuild_alive_locked();
                    pthread_mutex_unlock(&g_proxy_list_mutex);
                    if (merged)
                        log_info("Proxy self-refill: +%d validated", merged);
                }
            }
            proxy_pool_free(&cand);
            /* The first fill may have just written proxies.txt; keep the
             * file-reimport/revalidation pass on its normal 60s cadence so
             * it does not immediately geo-filter the same survivors twice. */
            if (initial) m->last_housekeeping = time_ms();
            if (!daemon_shutting_down() && alive_count() == 0) {
                if (m->empty_retry_ms < 60000) {
                    m->empty_retry_ms *= 2;
                    if (m->empty_retry_ms > 60000) m->empty_retry_ms = 60000;
                }
            } else if (alive_count() > 0) {
                m->empty_retry_ms = 10000;
            }
        }
    }

    /* File re-import and periodic revalidation stay on the original 60s
     * cadence even while a dry pool is being retried sooner. */
    now = time_ms();
    if (m->last_housekeeping && now - m->last_housekeeping >= 60000ULL &&
        !daemon_shutting_down()) {
        m->last_housekeeping = now;

        proxy_pool_t fresh;
        memset(&fresh, 0, sizeof(fresh));
        if (proxy_pool_load(EAPP_PROXY_FILE, &fresh) > 0) {
            proxy_pool_filter_countries(&fresh);
            if (proxy_only_country_active())
                proxy_pool_verify_exit_geo(&fresh, time_ms() + 45000ULL);
            proxy_pool_filter_earnapp_quality(&fresh, time_ms() + 45000ULL);
            if (!daemon_shutting_down()) {
                pthread_mutex_lock(&g_proxy_list_mutex);
                for (size_t i = 0; i < fresh.count; i++) {
                    proxy_t *fp = &fresh.proxies[i];
                    int found = 0;
                    for (size_t j = 0; j < g_proxy_pool->count; j++) {
                        proxy_t *p = &g_proxy_pool->proxies[j];
                        if (p->port == fp->port &&
                            strcmp(p->host, fp->host) == 0) {
                            if (fp->banned) { p->banned = 1; p->alive = 0; }
                            found = 1;
                            break;
                        }
                    }
                    if (!found) {
                        if (proxy_pool_add_ex(g_proxy_pool, fp->type,
                                              fp->host, fp->port,
                                              fp->user, fp->pass) == 0) {
                            proxy_t *np =
                                &g_proxy_pool->proxies[g_proxy_pool->count - 1];
                            np->banned = fp->banned;
                            np->alive = fp->banned ? 0 : 1;
                        }
                    }
                }
                ensure_proxy_slots_locked();
                rebuild_alive_locked();
                pthread_mutex_unlock(&g_proxy_list_mutex);
            }
        }
        proxy_pool_free(&fresh);

        if (++m->reval_tick >= 2) {
            m->reval_tick = 0;
            proxy_pool_t probe;
            memset(&probe, 0, sizeof(probe));
            pthread_mutex_lock(&g_proxy_list_mutex);
            size_t cap = 80, picked = 0, total = g_proxy_pool->count;
            for (size_t n = 0; n < total && picked < cap; n++) {
                size_t i = n % total;
                proxy_t *p = &g_proxy_pool->proxies[i];
                if (!p->alive || p->banned) continue;
                /* Skip exits currently carrying traffic: a busy proxy looks
                 * slow and would be falsely dropped from the pool. */
                if (g_proxy_use_count && i < g_proxy_slots_cap &&
                    g_proxy_use_count[i])
                    continue;
                if (proxy_pool_add_ex(&probe, p->type, p->host, p->port,
                                      p->user, p->pass) == 0) picked++;
            }
            pthread_mutex_unlock(&g_proxy_list_mutex);
            if (probe.count > 0) {
                proxy_pool_test_all(&probe, 48, 8, 0, 0);
                if (!daemon_shutting_down()) {
                    pthread_mutex_lock(&g_proxy_list_mutex);
                    for (size_t i = 0; i < probe.count; i++) {
                        if (probe.proxies[i].alive) continue;
                        for (size_t j = 0; j < g_proxy_pool->count; j++) {
                            proxy_t *p = &g_proxy_pool->proxies[j];
                            if (p->port == probe.proxies[i].port &&
                                strcmp(p->host, probe.proxies[i].host) == 0) {
                                p->alive = 0;
                                break;
                            }
                        }
                    }
                    rebuild_alive_locked();
                    pthread_mutex_unlock(&g_proxy_list_mutex);
                    log_info("Proxy probe done, pool now %zu alive",
                             alive_count());
                }
            }
            proxy_pool_free(&probe);
        }
    }

    /* Next-pass pacing: the original top-of-loop sleep computation. A dry
     * pool retries on the capped exponential backoff; otherwise 60s. */
    uint64_t sleep_s = 60;
    if (!eapp_proxy_user_provided() && g_proxy_pool && alive_count() == 0) {
        if (m->last_refill == 0) {
            sleep_s = 0;
        } else {
            uint64_t ms = m->empty_retry_ms < 1000 ? 1000 : m->empty_retry_ms;
            sleep_s = (ms + 999) / 1000;
            if (sleep_s < 1) sleep_s = 1;
            if (sleep_s > 60) sleep_s = 60;
        }
    }
    job->next_run_ms = time_ms() + sleep_s * 1000ULL;
}

static void maintainer_done(void *arg) {
    maint_job_t *job = (maint_job_t *)arg;
    maintainer_t *m = job->m;
    if (job->gen == m->gen) {
        /* only the current generation may clear the busy flag */
        m->next_run_ms = job->next_run_ms;
        m->busy = 0;
        m->busy_since_ms = 0;
    }
    /* stale completion (watchdog already re-armed): drop, touch no state */
    free(job);
}

static void maintainer_tick_cb(void *arg) {
    maintainer_t *m = (maintainer_t *)arg;
    uint64_t now = time_ms();
    if (m->busy && m->busy_since_ms && now - m->busy_since_ms > MAINT_STUCK_MS) {
        log_warn("maintainer: job stuck %llus (lost completion?) - re-arming",
                 (unsigned long long)((now - m->busy_since_ms) / 1000));
        m->gen++;          /* invalidate any late completion of the stuck job */
        m->busy = 0;
        m->busy_since_ms = 0;
        m->next_run_ms = now;
    }
    if (daemon_shutting_down() || m->busy) return;
    if (now < m->next_run_ms) return;
    m->busy = 1;
    m->busy_since_ms = now;
    maint_job_t *job = calloc(1, sizeof(*job));
    if (!job) {
        m->busy = 0;
        m->busy_since_ms = 0;
        m->next_run_ms = now + 60000ULL;
        return;
    }
    job->m = m;
    job->gen = ++m->gen;
    if (loop_submit(m->loop, maintainer_work, maintainer_done, job) != 0) {
        free(job);
        m->busy = 0;
        m->busy_since_ms = 0;
        m->next_run_ms = now + 60000ULL;
    }
}

/* ===== Public entry point ===== */

int workers_run(node_registry_t *reg, proxy_pool_t *pool, int direct,
                int startup_filled) {
    if (!reg || reg->count == 0) {
        log_error("No nodes to run");
        return 1;
    }
    g_direct_mode = direct;
    g_dry_pool_warned = 0;
    g_reg_next_slot_ms = 0;
    g_proxy_pool = pool;
    g_proxy_slots_cap = pool->count ? pool->count : 1;
    g_proxy_use_count = calloc(g_proxy_slots_cap, sizeof(int));
    if (!g_proxy_use_count) {
        log_error("Out of memory allocating proxy busy bitmap");
        detach_proxy_pool();
        return 1;
    }
    rebuild_alive_locked();

    /* Attach gate-proven scores from previous runs so a fresh bootstrap pool
     * starts with the exits EarnApp already accepted preferred from minute
     * one instead of re-learning the gate from zero. */
    int proven_attached = proxy_proven_load(EAPP_PROVEN_FILE, pool);
    if (proven_attached > 0)
        log_info("Attached gate-proven scores to %d proxy exit(s) from %s",
                 proven_attached, EAPP_PROVEN_FILE);

    /* One event loop multiplexes every control session, the registry watcher,
     * the supervisor and the proxy maintainer. No per-node threads. */
    eapp_loop_t *loop = loop_create();
    if (!loop) {
        log_error("Failed to create event loop");
        detach_proxy_pool();
        return 1;
    }
    g_active_loop = loop;

    /* Fetch sdk_config off the startup path. The default heartbeat interval is
     * already the documented master value, so workers can start immediately;
     * the fetched value is picked up atomically by the next session. */
    atomic_store_explicit(&g_activity_interval_ms, 600000,
                          memory_order_relaxed);
    config_job_t *cfg_job = calloc(1, sizeof(*cfg_job));
    if (cfg_job &&
        loop_submit(loop, config_fetch_work, config_fetch_done, cfg_job) == 0) {
        /* completion stores the interval atomically */
    } else {
        free(cfg_job);
        log_warn("Failed to submit config fetch; using defaults");
    }

    /* Normal runs trust nodes.txt and do not call /is_linked: link checks and
     * promotion belong to the -n wait flow (registration_wait_linked). */
    int wi = 0;
    for (size_t i = 0; i < reg->count; i++) {
        if (daemon_shutting_down()) break;
        if (!reg->nodes[i].active) continue;
        if (spawn_worker_for_uuid(reg->nodes[i].uuid) == 1) wi++;
    }
    if (wi == 0) {
        g_active_loop = NULL;
        loop_destroy(loop);
        detach_proxy_pool();
        if (daemon_shutting_down()) return 0;
        log_error("No active nodes to run");
        return 1;
    }

    /* Pool maintainer (non-direct): loop timer + bounded work pool. */
    if (!direct) {
        g_maint = calloc(1, sizeof(*g_maint));
        if (g_maint) {
            g_maint->loop = loop;
            g_maint->last_refill = startup_filled ? time_ms() : 0;
            g_maint->last_housekeeping = time_ms();
            g_maint->empty_retry_ms = 10000;
            g_maint->next_run_ms = time_ms(); /* first fill runs immediately */
            g_maint->timer_id =
                loop_timer_every(loop, 1000, maintainer_tick_cb, g_maint);
            if (!g_maint->timer_id) {
                free(g_maint);
                g_maint = NULL;
                log_warn("Failed to arm proxy maintainer timer");
            }
        } else {
            log_warn("Out of memory allocating proxy maintainer");
        }
    }

    /* Pick up nodes linked by a separate -n process while this daemon runs. */
    uint64_t watcher_timer =
        loop_timer_every(loop, 1000, registry_watcher_cb, NULL);
    if (!watcher_timer)
        log_warn("Failed to arm registry watcher timer");

    uint64_t supervisor_timer =
        loop_timer_every(loop, (uint64_t)SUPERVISOR_TICK_S * 1000ULL,
                         worker_supervisor_cb, NULL);
    if (!supervisor_timer)
        log_warn("Failed to arm supervisor timer");

    loop_timer_every(loop, 60000, fleet_summary_cb, NULL);

    sd_notify("READY=1\nSTATUS=workers running");
    log_info("Starting %d workers%s on one event loop", wi,
             direct ? " (direct)" : "");

    /* Run until shutdown (signal -> workers_request_shutdown -> loop_quit).
     * A signal that landed before g_active_loop was published only set the
     * flag; convert it into a quit before entering the loop. */
    if (daemon_shutting_down()) loop_quit(loop);
    loop_run(loop);

    /* Final gate-knowledge persist (the 60s timer covers the last minute). */
    pthread_mutex_lock(&g_proxy_list_mutex);
    proxy_proven_save(EAPP_PROVEN_FILE, g_proxy_pool);
    pthread_mutex_unlock(&g_proxy_list_mutex);

    /* Stop every control session on the (now idle) loop, then tear the loop
     * down; loop_destroy drains completions posted by in-flight work jobs. */
    pthread_mutex_lock(&g_workers_mutex);
    for (int i = 0; i < g_worker_count; i++)
        worker_loop_stop(g_workers[i]);
    pthread_mutex_unlock(&g_workers_mutex);

    if (g_maint && g_maint->timer_id)
        loop_timer_cancel(loop, g_maint->timer_id);
    if (watcher_timer) loop_timer_cancel(loop, watcher_timer);
    if (supervisor_timer) loop_timer_cancel(loop, supervisor_timer);

    loop_destroy(loop);
    if (g_maint) {
        free(g_maint);
        g_maint = NULL;
    }
    g_active_loop = NULL;

    /* Detached tunnel threads may still be winding down; clear the global
     * pointer under the lock before main frees the pool. */
    detach_proxy_pool();
    log_info("Daemon stopped");
    return 0;
}