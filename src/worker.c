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
static worker_t *g_workers = NULL;
static int g_worker_count = 0;
static volatile sig_atomic_t g_shutdown = 0;

static proxy_pool_t *g_proxy_pool = NULL;
static size_t g_alive_count = 0;   /* stored atomically, computed under lock */
static unsigned char *g_proxy_in_use = NULL;
static size_t g_proxy_slots_cap = 0;
static pthread_mutex_t g_proxy_list_mutex = PTHREAD_MUTEX_INITIALIZER;

#define WORKER_STALL_TIMEOUT_MS 600000ULL
#define SUPERVISOR_TICK_S 10
#define WORKER_MAX_TUNNELS 8
#define WORKER_CONNECT_TIMEOUT_S 8
#define WORKER_TLS_TIMEOUT_S 8
#define WORKER_RECV_POLL_S 1
#define WORKER_CONNECT_FAIL_THRESHOLD 3

static sdk_config_t g_cfg;

int daemon_shutting_down(void) { return g_shutdown != 0; }
/* Async-signal-safe: a signal handler may call this. */
void workers_request_shutdown(void) { g_shutdown = 1; }

/* ===== Small helpers ===== */

/* Sleep in short slices so shutdown/signals are observed promptly. Returns 1
 * when interrupted by shutdown, 0 when the full duration elapsed. */
static int interruptible_sleep_ms(uint64_t ms) {
    uint64_t deadline = time_ms() + ms;
    for (;;) {
        if (daemon_shutting_down()) return 1;
        uint64_t now = time_ms();
        if (now >= deadline) return 0;
        uint64_t left = deadline - now;
        sleep_ms((long)(left > 100 ? 100 : left));
    }
}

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

/* Caller must hold g_proxy_list_mutex. Grow the in-use bitmap to match the
 * pool's current count (zero-initialising the new tail). */
static void ensure_proxy_slots_locked(void) {
    if (!g_proxy_pool || g_proxy_pool->count <= g_proxy_slots_cap) return;
    unsigned char *ni = realloc(g_proxy_in_use, g_proxy_pool->count);
    if (!ni) return;
    memset(ni + g_proxy_slots_cap, 0, g_proxy_pool->count - g_proxy_slots_cap);
    g_proxy_in_use = ni;
    g_proxy_slots_cap = g_proxy_pool->count;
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
        for (int pass = 0; pass < 2 && chosen == (size_t)-1; pass++) {
            for (size_t k = 0; k < count; k++) {
                size_t i = (g_assign_cursor + k) % count;
                const proxy_t *p = &g_proxy_pool->proxies[i];
                if (!p->alive || p->banned) continue;
                if (rotate && i == old_pi) continue;
                if (pass == 0 && g_proxy_in_use && i < g_proxy_slots_cap &&
                    g_proxy_in_use[i])
                    continue;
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
        if (g_proxy_in_use && old_pi < g_proxy_slots_cap) g_proxy_in_use[old_pi] = 0;
        w->proxy_pool_idx = (size_t)-1;
        w->proxy_host[0] = '\0';
        w->proxy_port = 0;
        pthread_mutex_unlock(&w->conn_lock);
        pthread_mutex_unlock(&g_proxy_list_mutex);
        return -1;
    }

    if (g_proxy_in_use && old_pi < g_proxy_slots_cap) g_proxy_in_use[old_pi] = 0;
    const proxy_t *p = &g_proxy_pool->proxies[chosen];
    w->proxy_pool_idx = chosen;
    w->proxy_type = p->type;
    snprintf(w->proxy_host, EAPP_MAX_HOSTNAME, "%s", p->host);
    w->proxy_port = p->port;
    if (g_proxy_in_use && chosen < g_proxy_slots_cap) g_proxy_in_use[chosen] = 1;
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
    /* Stable route snapshot: rotation/tunnel failover may happen concurrently. */
    proxy_type_t route_type;
    char route_host[EAPP_MAX_HOSTNAME];
    uint16_t route_port;
    char tgt_host[EAPP_MAX_HOSTNAME];
    uint16_t tgt_port;

    pthread_mutex_lock(&w->conn_lock);
    route_type = w->proxy_type;
    snprintf(route_host, sizeof(route_host), "%s", w->proxy_host);
    route_port = w->proxy_port;
    if (w->control_host[0]) {
        snprintf(tgt_host, sizeof(tgt_host), "%s", w->control_host);
        tgt_port = w->control_port ? w->control_port : 443;
    } else {
        snprintf(tgt_host, sizeof(tgt_host), "%s", EAPP_TLS_HOST);
        tgt_port = EAPP_TLS_PORT;
    }
    pthread_mutex_unlock(&w->conn_lock);

    if (daemon_shutting_down()) return -1;
    if (!w->direct && (route_host[0] == '\0' || route_port == 0)) {
        log_warn("Worker %s: no clean proxy available; staying offline", w->uuid);
        return -1;
    }

    int sock = -1;
    if (w->direct) {
        sock = tcp_connect_host(tgt_host, tgt_port, WORKER_CONNECT_TIMEOUT_S);
        if (sock < 0) return -1;
    } else {
        char proxy_ip[64] = {0};
        if (dns_resolve_a(route_host, proxy_ip, sizeof(proxy_ip)) == 0) {
            pthread_mutex_lock(&w->conn_lock);
            snprintf(w->proxy_ip, sizeof(w->proxy_ip), "%s", proxy_ip);
            pthread_mutex_unlock(&w->conn_lock);
        }
        sock = tcp_connect_host(route_host, route_port, WORKER_CONNECT_TIMEOUT_S);
        if (sock < 0) return -1;
        int ok = (route_type == PROXY_SOCKS5)
            ? socks5_handshake(sock, tgt_host, tgt_port, WORKER_CONNECT_TIMEOUT_S)
            : http_connect_handshake(sock, tgt_host, tgt_port, WORKER_CONNECT_TIMEOUT_S);
        if (!ok) { close(sock); return -1; }
    }
    if (daemon_shutting_down()) { close(sock); return -1; }

    tls_ctx_t *ctx = tls_ctx_create(1, 1);
    if (!ctx) { close(sock); return -1; }
    tls_conn_t *conn = tls_attach_socket(ctx, sock, tgt_host, WORKER_TLS_TIMEOUT_S);
    if (!conn) { tls_ctx_free(ctx); return -1; }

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
    w->conn_fd = conn->sock;
    pthread_mutex_unlock(&w->conn_lock);
    __atomic_store_n(&w->last_activity_ms, time_ms(), __ATOMIC_RELAXED);

    if (w->direct) {
        log_info("Worker %s: connected direct", w->uuid);
    } else {
        log_info("Worker %s: connected via %s://%s:%u", w->uuid,
                 route_type == PROXY_SOCKS5 ? "socks5" : "http", route_host,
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
    if (!w->ws_conn) return -1;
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
    tunnel_start(w, host, (int)port, sni);
    return WORKER_SESSION_CONTINUE;
}

static void handle_cid_set(worker_t *w, json_value_t *m) {
    const char *new_cid = json_get_string(m, "cid");
    pthread_mutex_lock(&w->conn_lock);
    if (new_cid) snprintf(w->cid, sizeof(w->cid), "%s", new_cid);
    else w->cid[0] = '\0';
    pthread_mutex_unlock(&w->conn_lock);
}

static int handle_decline(worker_t *w, const char *dec_ip, const char *reason,
                          uint64_t cooldown_ms) {
    char banned_host[EAPP_MAX_HOSTNAME] = {0};
    size_t old_idx = (size_t)-1;
    pthread_mutex_lock(&w->conn_lock);
    snprintf(banned_host, sizeof(banned_host), "%s", w->proxy_host);
    old_idx = w->proxy_pool_idx;
    pthread_mutex_unlock(&w->conn_lock);

    if (!w->direct && g_proxy_pool) {
        pthread_mutex_lock(&g_proxy_list_mutex);
        if (g_proxy_in_use && old_idx < g_proxy_slots_cap)
            g_proxy_in_use[old_idx] = 0;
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
     * clears proxy_host; worker_main waits for the maintainer to refill. */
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

    log_warn("Worker %s: tunnel_init_decline reason=%s exit_ip=%s banned=%s "
             "alive=%zu cooldown_ms=%llu next=%s:%u",
             w->uuid, reason && reason[0] ? reason : "?", dec_ip ? dec_ip : "?",
             banned_host[0] ? banned_host : "-", alive_count(),
             (unsigned long long)cooldown_ms, next_host, (unsigned)next_port);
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
             * (reference ADR-0046): the server's gate owns IP quality. */
            char initmsg[2048];
            int ilen = snprintf(initmsg, sizeof(initmsg),
                "{\"arch\":\"%s\",\"release\":\"debian_12_%s\",\"platform\":\"node\","
                "\"version\":\"%s\",\"old_cid\":\"\",\"is_tv\":false,"
                "\"appid\":\"%s\",\"partnerid\":\"luminati\",\"uuid\":\"%s\","
                "\"ifname\":\"eth0\",\"usage\":{},\"consent_ts\":0,"
                "\"last_rmt_upd_success\":null,\"vpn_profile_enabled\":false}",
                EAPP_ARCH, EAPP_ARCH, EAPP_VERSION, EAPP_APPID, w->uuid);
            if (ilen > 0 && ilen < (int)sizeof(initmsg) &&
                send_ipc_result(w, "tunnel_init", cookie, initmsg) != 0)
                action = WORKER_SESSION_CLOSE;
            if (!w->direct) {
                pthread_mutex_lock(&w->conn_lock);
                size_t pi = w->proxy_pool_idx;
                pthread_mutex_unlock(&w->conn_lock);
                pthread_mutex_lock(&g_proxy_list_mutex);
                if (g_proxy_pool && pi < g_proxy_pool->count)
                    g_proxy_pool->proxies[pi].success++;
                pthread_mutex_unlock(&g_proxy_list_mutex);
            }
        } else if (strcmp(cmd, "cid_set") == 0) {
            handle_cid_set(w, m);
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
    /* INFO, not DEBUG: this heartbeat is the gate that gets us jobs, so its
     * liveness must be observable in normal logs. */
    log_info("Worker %s: status_send heartbeat (idle=%d cpu=%.1f mem=%.1f bw=%.1f)",
             w->uuid, st.idle, st.cpu_usage, st.mem_usage, st.bw);
    return 0;
}

/* ===== Worker thread ===== */

/* One registration attempt round (3 internal tries). The route snapshot is
 * forwarded so registration can share the worker's exit when supported. */
static int worker_try_register(worker_t *w) {
    if (daemon_shutting_down()) return -1;
    proxy_type_t ptype = PROXY_HTTP;
    char phost[EAPP_MAX_HOSTNAME] = {0};
    uint16_t pport = 0;
    pthread_mutex_lock(&w->conn_lock);
    ptype = w->proxy_type;
    if (!w->direct) snprintf(phost, sizeof(phost), "%s", w->proxy_host);
    pport = w->proxy_port;
    pthread_mutex_unlock(&w->conn_lock);

    char install_url[1024] = {0};
    int reg = register_node_attempts(w->uuid, ptype, phost[0] ? phost : NULL, pport,
                                     install_url, sizeof(install_url), 3);
    if (reg == 0) {
        /* install_device is re-run per worker on every start; the claim URL is
         * debug-only here so earnapp.com/r/ links surface only for unlinked
         * nodes (link gate) and genuinely new nodes (wait_for_linked.txt). */
        log_debug("Worker %s: registered OK -> %s", w->uuid, install_url);
        return 0;
    }
    log_warn("Worker %s: registration failed; will retry on reconnect", w->uuid);
    return -1;
}

static void *worker_main(void *arg) {
    worker_t *w = (worker_t *)arg;
    uint64_t rng = ((uint64_t)time_ms() * 0x9e3779b97f4a7c15ULL) ^
                   ((uint64_t)getpid() << 32) ^ (uint64_t)(w->worker_id + 1);

    /* Startup stagger: avoid N workers handshaking simultaneously. */
    uint64_t stagger_ms = (uint64_t)w->worker_id * 100 + (rng_next(&rng) % 100);
    if (interruptible_sleep_ms(stagger_ms)) {
        log_info("Worker %s: stopped", w->uuid);
        return NULL;
    }

    int registered = 0;
    uint64_t backoff_s = 1;
    w->running = 1;

    while (!daemon_shutting_down()) {
        /* Pool may still be refilling (or the last exit was banned): wait for
         * an exit instead of giving up on this worker permanently. */
        if (!w->direct && !worker_has_proxy(w)) {
            if (proxy_assign_worker(w) != 0) {
                if (interruptible_sleep_ms(5000)) break;
                continue;
            }
        }
        if (!registered) {
            if (worker_try_register(w) == 0) registered = 1;
        }
        if (daemon_shutting_down()) break;

        int action = WORKER_SESSION_CLOSE;
        int connected = 0;
        int got_frame = 0;
        uint64_t session_start = 0;
        w->running = 1;

        if (worker_session_connect(w) == 0) {
            connected = 1;
            session_start = time_ms();

            uint64_t period = (g_cfg.activity_interval_ms >= 1000)
                                  ? (uint64_t)g_cfg.activity_interval_ms : 1000ULL;
            uint64_t quarter_ms = period / 4;
            if (quarter_ms > 30000ULL) quarter_ms = 30000ULL;
            uint64_t phase = quarter_ms ? (rng_next(&rng) % (quarter_ms + 1)) : 0;
            uint64_t next_beat = time_ms();
            uint64_t beat_index = 0;

            while (w->running && !daemon_shutting_down()) {
                uint64_t now = time_ms();
                if (now >= next_beat) {
                    if (worker_session_send_heartbeat(w) != 0) {
                        log_warn("Worker %s: status_send failed", w->uuid);
                        action = WORKER_SESSION_CLOSE;
                        w->running = 0;
                        break;
                    }
                    __atomic_store_n(&w->last_activity_ms, time_ms(), __ATOMIC_RELAXED);
                    beat_index++;
                    now = time_ms();
                    if (beat_index == 1) {
                        next_beat = now + period + phase;
                    } else {
                        uint64_t candidate = next_beat + period;
                        next_beat = candidate > now + period ? candidate : now + period;
                    }
                }

                int opcode = 0;
                buf_t payload;
                if (buf_init(&payload, 1024) != 0) { action = WORKER_SESSION_CLOSE; break; }
                int rr = ws_recv_frame(w->ws_conn, &opcode, &payload,
                                       WORKER_RECV_POLL_S);
                if (rr == -2) { buf_free(&payload); continue; }
                if (rr <= 0) {
                    if (opcode == 0x8)
                        log_info("Worker %s: received close frame", w->uuid);
                    else
                        log_warn("Worker %s: connection lost", w->uuid);
                    buf_free(&payload);
                    action = WORKER_SESSION_CLOSE;
                    break;
                }
                got_frame = 1;
                action = worker_session_handle_message(w, opcode, &payload);
                __atomic_store_n(&w->last_activity_ms, time_ms(), __ATOMIC_RELAXED);
                buf_free(&payload);
                if (action != WORKER_SESSION_CONTINUE) {
                    w->running = 0;
                    break;
                }
            }
            if (daemon_shutting_down()) break;
        } else {
            action = WORKER_SESSION_CLOSE;
        }

        worker_session_disconnect(w);
        w->running = 0;
        if (daemon_shutting_down()) break;

        if (action == WORKER_SESSION_REDIRECT) {
            backoff_s = 1;
            continue;
        }

        if (action == WORKER_SESSION_DECLINE) {
            backoff_s = 1;
            uint64_t until = w->cooldown_until_ms;
            w->cooldown_until_ms = 0;
            while (!daemon_shutting_down()) {
                uint64_t now = time_ms();
                if (now >= until) break;
                __atomic_store_n(&w->last_activity_ms, now, __ATOMIC_RELAXED);
                uint64_t rem = until - now;
                if (interruptible_sleep_ms(rem > 1000 ? 1000 : rem)) break;
            }
            continue;
        }

        uint64_t now = time_ms();
        int healthy = connected && got_frame && session_start &&
                      now - session_start >= 5000ULL;
        if (healthy) {
            w->connect_fails = 0;
            backoff_s = 1;
        } else if (!w->direct) {
            if (++w->connect_fails >= WORKER_CONNECT_FAIL_THRESHOLD) {
                if (proxy_rotate_for_tunnel(w))
                    log_warn("Worker %s: repeated session failures, rotated exit",
                             w->uuid);
                w->connect_fails = 0;
            }
        }

        uint64_t delay_s = backoff_s + (rng_next(&rng) % (backoff_s + 1));
        if (delay_s > 60) delay_s = 60;
        backoff_s = backoff_s >= 60 ? 60 : backoff_s * 2;
        if (backoff_s > 60) backoff_s = 60;
        if (interruptible_sleep_ms(delay_s * 1000ULL)) break;
    }

    w->running = 0;
    log_info("Worker %s: stopped", w->uuid);
    return NULL;
}

/* ===== Supervisor ===== */

static void *worker_supervisor(void *arg) {
    (void)arg;
    while (!daemon_shutting_down()) {
        for (int s = 0; s < SUPERVISOR_TICK_S && !daemon_shutting_down(); s++) {
            if (interruptible_sleep_ms(1000)) break;
        }
        if (daemon_shutting_down()) break;
        sd_notify("WATCHDOG=1");
        uint64_t now = time_ms();
        for (int i = 0; i < g_worker_count; i++) {
            worker_t *w = &g_workers[i];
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
    }
    return NULL;
}

/* ===== Pool maintainer ===== */

static void *proxy_maintainer(void *arg) {
    (void)arg;
    uint64_t last_refill = 0;
    int reval_tick = 0;
    while (!daemon_shutting_down()) {
        for (int s = 0; s < 60 && !daemon_shutting_down(); s++) {
            if (interruptible_sleep_ms(1000)) break;
        }
        if (daemon_shutting_down()) break;
        if (!g_proxy_pool) continue;

        uint64_t now = time_ms();
        size_t alive = alive_count();
        /* -pf: the user supplied the proxy file; never auto-fetch from providers
         * (the reval/probe and file-merge passes below still run). */
        if (!eapp_proxy_user_provided() &&
            (alive < 80 || now - last_refill > 600000ULL)) {
            if (last_refill == 0 || now - last_refill > 120000ULL) {
                last_refill = now;
                proxy_pool_t cand;
                memset(&cand, 0, sizeof(cand));
                int got = proxy_pool_fetch_api_sources(&cand);
                static int seq = 0;
                if (alive == 0 || ++seq % 5 == 0)
                    got += proxy_pool_fetch_sources(&cand);
                if (got > 0) {
                    size_t cap = proxy_only_country_active() ? 12000 : 4500;
                    if (cand.count > cap) cand.count = cap;
                    proxy_pool_test_all(&cand, 128, 8, 0, 0);
                    proxy_pool_filter_countries(&cand);
                    if (daemon_shutting_down()) {
                        proxy_pool_free(&cand);
                        break;
                    }
                    pthread_mutex_lock(&g_proxy_list_mutex);
                    int merged = 0;
                    for (size_t i = 0; i < cand.count && merged < 600; i++) {
                        proxy_t *cp = &cand.proxies[i];
                        if (!cp->alive) continue;
                        int dup = 0;
                        for (size_t j = 0; j < g_proxy_pool->count; j++) {
                            proxy_t *p = &g_proxy_pool->proxies[j];
                            if (p->port == cp->port &&
                                strcmp(p->host, cp->host) == 0) {
                                dup = 1;
                                if (!p->alive && !p->banned) {
                                    p->alive = 1;
                                    p->last_check = time(NULL);
                                    merged++;
                                }
                                break;
                            }
                        }
                        if (dup) continue;
                        if (proxy_pool_add(g_proxy_pool, cp->type, cp->host, cp->port) == 0)
                            merged++;
                    }
                    ensure_proxy_slots_locked();
                    rebuild_alive_locked();
                    pthread_mutex_unlock(&g_proxy_list_mutex);
                    if (merged) log_info("Proxy self-refill: +%d validated", merged);
                }
                proxy_pool_free(&cand);
            }
        }

        proxy_pool_t fresh;
        memset(&fresh, 0, sizeof(fresh));
        if (proxy_pool_load(EAPP_PROXY_FILE, &fresh) > 0) {
            proxy_pool_filter_countries(&fresh);
            if (daemon_shutting_down()) {
                proxy_pool_free(&fresh);
                break;
            }
            pthread_mutex_lock(&g_proxy_list_mutex);
            for (size_t i = 0; i < fresh.count; i++) {
                proxy_t *fp = &fresh.proxies[i];
                int found = 0;
                for (size_t j = 0; j < g_proxy_pool->count; j++) {
                    proxy_t *p = &g_proxy_pool->proxies[j];
                    if (p->port == fp->port && strcmp(p->host, fp->host) == 0) {
                        if (fp->banned) { p->banned = 1; p->alive = 0; }
                        found = 1;
                        break;
                    }
                }
                if (!found) {
                    if (proxy_pool_add(g_proxy_pool, fp->type, fp->host, fp->port) == 0) {
                        proxy_t *np = &g_proxy_pool->proxies[g_proxy_pool->count - 1];
                        np->banned = fp->banned;
                        np->alive = fp->banned ? 0 : 1;
                    }
                }
            }
            ensure_proxy_slots_locked();
            rebuild_alive_locked();
            pthread_mutex_unlock(&g_proxy_list_mutex);
        }
        proxy_pool_free(&fresh);

        if (++reval_tick >= 2) {
            reval_tick = 0;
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
                if (g_proxy_in_use && i < g_proxy_slots_cap && g_proxy_in_use[i])
                    continue;
                if (proxy_pool_add(&probe, p->type, p->host, p->port) == 0) picked++;
            }
            pthread_mutex_unlock(&g_proxy_list_mutex);
            if (probe.count > 0) {
                proxy_pool_test_all(&probe, 48, 8, 0, 0);
                if (daemon_shutting_down()) {
                    proxy_pool_free(&probe);
                    break;
                }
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
                log_info("Proxy probe done, pool now %zu alive", alive_count());
            }
            proxy_pool_free(&probe);
        }
    }
    return NULL;
}

/* ===== Public entry point ===== */

/* Startup gate: EarnApp only assigns work to nodes the user has linked to
 * their account (https://earnapp.com/r/<uuid>). Retries once on API failure. */
static int node_linked_check(const char *uuid, char *user, size_t user_len) {
    for (int attempt = 0; attempt < 2; attempt++) {
        int r = node_is_linked(uuid, user, user_len);
        if (r >= 0) return r;
        if (attempt == 0) {
            if (interruptible_sleep_ms(2000)) return -1;
        }
    }
    return -1;
}

int workers_run(node_registry_t *reg, proxy_pool_t *pool, int direct) {
    if (!reg || reg->count == 0) {
        log_error("No nodes to run");
        return 1;
    }
    g_proxy_pool = pool;
    g_proxy_slots_cap = pool->count ? pool->count : 1;
    g_proxy_in_use = calloc(g_proxy_slots_cap, sizeof(unsigned char));
    rebuild_alive_locked();

    g_workers = calloc(reg->count, sizeof(worker_t));
    if (!g_workers) {
        log_error("Out of memory allocating %zu workers", reg->count);
        detach_proxy_pool();
        return 1;
    }

    config_fetch(&g_cfg, EAPP_APPID, EAPP_VERSION);
    /* Heartbeats must start immediately even if the config fetch failed. */
    if (g_cfg.activity_interval_ms <= 0) g_cfg.activity_interval_ms = 600000;

    int wi = 0, n_linked = 0, n_unlinked = 0, n_unknown = 0, pruned = 0;
    for (size_t i = 0; i < reg->count; i++) {
        if (daemon_shutting_down()) break;
        if (!reg->nodes[i].active) continue;
        const char *uuid = reg->nodes[i].uuid;
        char link_user[128] = {0};
        int link_state = node_linked_check(uuid, link_user, sizeof(link_user));
        if (link_state == 0) {
            n_unlinked++;
            /* Invariant: nodes.txt only holds linked nodes. Drop confirmed
             * unlinked entries (reconcile usually already removed them). */
            reg->nodes[i].active = 0;
            pruned++;
            log_warn("Node %s is not linked to an EarnApp account; skipping "
                     "(link it at https://earnapp.com/r/%s)", uuid, uuid);
            interruptible_sleep_ms(250);   /* space out API calls */
            continue;
        }
        if (link_state == 1) {
            n_linked++;
            /* Linked nodes are the normal case; keep them out of the default
             * output so only unlinked nodes (with their claim URL) stand out. */
            log_debug("Node %s linked%s%s", uuid,
                      link_user[0] ? " to " : "", link_user);
        } else {
            n_unknown++;
            log_warn("Node %s: link check failed; running anyway", uuid);
        }
        interruptible_sleep_ms(250);       /* space out API calls */

        worker_t *w = &g_workers[wi];
        snprintf(w->uuid, EAPP_MAX_UUID, "%s", uuid);
        w->direct = direct;   /* --direct uses the home IP, no proxy */
        w->live_workers = 1;
        w->conn_fd = -1;
        w->worker_id = wi;
        w->cooldown_until_ms = 0;
        pthread_mutex_init(&w->conn_lock, NULL);
        w->proxy_pool_idx = (size_t)-1;
        if (!direct && proxy_assign_worker(w) != 0)
            log_warn("Worker %s: no clean proxy available; will retry", w->uuid);
        if (pthread_create(&w->thread, NULL, worker_main, w) != 0) {
            log_error("Worker %s: failed to start thread", w->uuid);
            pthread_mutex_destroy(&w->conn_lock);
            continue;
        }
        wi++;
    }
    g_worker_count = wi;
    if (pruned) {
        if (registry_save(EAPP_REGISTRY_FILE, reg) != 0)
            log_warn("Failed to save pruned registry to %s", EAPP_REGISTRY_FILE);
        else
            log_debug("Removed %d unlinked node(s) from %s (only linked nodes kept)",
                      pruned, EAPP_REGISTRY_FILE);
    }
    log_info("Node link check: %d linked, %d unlinked (skipped), %d unknown",
             n_linked, n_unlinked, n_unknown);
    if (wi == 0) {
        detach_proxy_pool();
        if (daemon_shutting_down()) return 0;
        log_error("No linked active nodes to run");
        return 1;
    }

    pthread_t maintainer_thread;
    int maintainer_started = 0;
    if (!direct) {
        if (pthread_create(&maintainer_thread, NULL, proxy_maintainer, NULL) == 0)
            maintainer_started = 1;
        else
            log_warn("Failed to start proxy maintainer thread");
    }

    log_info("Starting %d workers%s", wi, direct ? " (direct)" : "");

    pthread_t supervisor_thread;
    int supervisor_started = 0;
    if (pthread_create(&supervisor_thread, NULL, worker_supervisor, NULL) == 0)
        supervisor_started = 1;
    else
        log_warn("Failed to start supervisor thread");
    sd_notify("READY=1\nSTATUS=workers running");

    for (int i = 0; i < g_worker_count; i++)
        pthread_join(g_workers[i].thread, NULL);
    if (supervisor_started) pthread_join(supervisor_thread, NULL);
    if (maintainer_started) pthread_join(maintainer_thread, NULL);
    /* Detached tunnel threads may still be winding down; clear the global
     * pointer under the lock before main frees the pool. */
    detach_proxy_pool();
    return 0;
}
