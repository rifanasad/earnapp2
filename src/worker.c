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
#include <unistd.h>
#include <signal.h>
#include <time.h>
#include <fcntl.h>
#include <errno.h>
#include <sys/socket.h>
#include <sys/un.h>
#include <netinet/in.h>
#include <arpa/inet.h>

/* ===== Daemon state (owned here, not in tunnel.c) ===== */
static worker_t *g_workers = NULL;
static int g_worker_count = 0;
static int g_shutdown = 0;

static proxy_pool_t *g_proxy_pool = NULL;
static size_t *g_alive_proxies = NULL;
static size_t g_alive_count = 0;
static unsigned char *g_proxy_in_use = NULL;
static size_t g_proxy_slots_cap = 0;
static size_t g_alive_slots_cap = 0;
static pthread_mutex_t g_proxy_list_mutex = PTHREAD_MUTEX_INITIALIZER;

static volatile int g_live_workers = 0;
static volatile uint64_t g_last_any_connect_ms = 0;

#define WORKER_STALL_TIMEOUT_MS 600000ULL
#define SUPERVISOR_TICK_S 10

static sdk_config_t g_cfg;

int daemon_shutting_down(void) { return g_shutdown; }
void workers_request_shutdown(void) { g_shutdown = 1; }

/* ===== Small helpers ===== */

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

static void rebuild_alive(void) {
    size_t n = 0;
    if (!g_proxy_pool) return;
    for (size_t i = 0; i < g_proxy_pool->count && n < g_alive_slots_cap; i++) {
        const proxy_t *p = &g_proxy_pool->proxies[i];
        if (p->alive && !p->banned) g_alive_proxies[n++] = i;
    }
    g_alive_count = n;
}

static int is_ip_indonesia(const char *ip) {
    /* Return 1 only on a confirmed countryCode==ID; 0 otherwise, -1 on failure. */
    char path[128];
    snprintf(path, sizeof(path), "/json/%s?fields=countryCode", ip);
    tls_ctx_t *ctx = tls_ctx_create(0, 0);
    if (!ctx) return -1;
    tls_conn_t *conn = tls_connect_sni(ctx, "ip-api.com", "ip-api.com", 80, 5);
    if (!conn) { tls_ctx_free(ctx); return -1; }
    http_resp_t resp;
    buf_init(&resp.headers, 1024);
    buf_init(&resp.body, 2048);
    int rc = http_request(conn, "GET", path, "ip-api.com", NULL, NULL, 0,
                          "earnapp-proxy/1.0", &resp);
    tls_close(conn);
    tls_ctx_free(ctx);
    if (rc != 0) { http_resp_free(&resp); return -1; }
    int result = (resp.body.data && strstr(resp.body.data, "\"countryCode\":\"ID\"")) ? 1 : 0;
    http_resp_free(&resp);
    return result;
}

/* ===== Per-worker exit assignment ===== */

static size_t g_assign_cursor = 0;

/* Pick an alive, non-banned exit for this worker. Prefers an exit no other
 * worker holds; falls back to sharing when the pool is smaller than the fleet.
 * With rotate=1 the current exit is skipped unless it is the only one alive. */
static int assign_worker(worker_t *w, int rotate) {
    if (!g_proxy_pool || !w) return -1;

    pthread_mutex_lock(&g_proxy_list_mutex);
    size_t old_pi = w->proxy_pool_idx;
    const proxy_t *old_p = (old_pi < g_proxy_pool->count)
                           ? &g_proxy_pool->proxies[old_pi] : NULL;

    size_t chosen = (size_t)-1;
    for (int pass = 0; pass < 2 && chosen == (size_t)-1; pass++) {
        for (size_t k = 0; k < g_proxy_pool->count; k++) {
            size_t i = (g_assign_cursor + k) % g_proxy_pool->count;
            const proxy_t *p = &g_proxy_pool->proxies[i];
            if (!p->alive || p->banned) continue;
            if (rotate && i == old_pi) continue;
            if (pass == 0 && g_proxy_in_use && g_proxy_in_use[i]) continue;
            chosen = i;
            g_assign_cursor = (i + 1) % g_proxy_pool->count;
            break;
        }
    }

    if (chosen == (size_t)-1) {
        /* Keep the current exit while it is still usable; only go dark when
         * nothing in the pool is alive. */
        if (old_p && old_p->alive && !old_p->banned) {
            pthread_mutex_unlock(&g_proxy_list_mutex);
            return 0;
        }
        if (g_proxy_in_use && old_pi < g_proxy_pool->count)
            g_proxy_in_use[old_pi] = 0;
        w->proxy_pool_idx = (size_t)-1;
        w->proxy_host[0] = '\0';
        pthread_mutex_unlock(&g_proxy_list_mutex);
        return -1;
    }

    if (g_proxy_in_use && old_pi < g_proxy_pool->count)
        g_proxy_in_use[old_pi] = 0;
    const proxy_t *p = &g_proxy_pool->proxies[chosen];
    w->proxy_pool_idx = chosen;
    w->proxy_type = p->type;
    snprintf(w->proxy_host, EAPP_MAX_HOSTNAME, "%s", p->host);
    w->proxy_port = p->port;
    if (g_proxy_in_use) g_proxy_in_use[chosen] = 1;
    pthread_mutex_unlock(&g_proxy_list_mutex);
    return 0;
}

int proxy_assign_worker(worker_t *w) { return assign_worker(w, 0); }

/* Called by tunnel.c after repeated agent-tunnel failures. All policy here. */
int proxy_rotate_for_tunnel(worker_t *w) {
    if (!w || w->direct) return 0;
    size_t before = w->proxy_pool_idx;
    if (assign_worker(w, 1) != 0) return 0;
    return w->proxy_pool_idx != before;
}

/* ===== Control connection ===== */

static int worker_connect(worker_t *w) {
    /* Stable route snapshot: rotation may happen while DNS/TLS runs. */
    proxy_type_t route_type = w->proxy_type;
    char route_host[EAPP_MAX_HOSTNAME];
    uint16_t route_port;
    snprintf(route_host, sizeof(route_host), "%s", w->proxy_host);
    route_port = w->proxy_port;

    if (!w->direct && route_host[0] == '\0') {
        log_warn("Worker %s: no clean proxy available; staying offline", w->uuid);
        return -1;
    }

    char ip[64];
    if (dns_resolve_a(EAPP_TLS_HOST, ip, sizeof(ip)) != 0) return -1;

    if (w->direct) {
        int sock = socket(AF_INET, SOCK_STREAM, 0);
        if (sock < 0) return -1;
        struct timeval tv = {8, 0};
        setsockopt(sock, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
        setsockopt(sock, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv));
        struct sockaddr_in addr = {0};
        addr.sin_family = AF_INET;
        addr.sin_port = htons(EAPP_TLS_PORT);
        inet_pton(AF_INET, ip, &addr.sin_addr);
        int flags = fcntl(sock, F_GETFL, 0);
        fcntl(sock, F_SETFL, flags | O_NONBLOCK);
        int ret = connect(sock, (struct sockaddr *)&addr, sizeof(addr));
        if (ret < 0 && errno != EINPROGRESS) { close(sock); return -1; }
        if (ret != 0) {
            fd_set wfds; FD_ZERO(&wfds); FD_SET(sock, &wfds);
            ret = select(sock + 1, NULL, &wfds, NULL, &tv);
            if (ret <= 0) { close(sock); return -1; }
            int soe = 0; socklen_t sl = sizeof(soe);
            getsockopt(sock, SOL_SOCKET, SO_ERROR, &soe, &sl);
            if (soe != 0) { close(sock); return -1; }
        }
        fcntl(sock, F_SETFL, flags);

        w->tls_ctx = tls_ctx_create(0, 0);
        if (!w->tls_ctx) { close(sock); return -1; }
        w->ws_conn = calloc(1, sizeof(tls_conn_t));
        w->ws_conn->sock = sock;
        w->ws_conn->ssl = SSL_new(w->tls_ctx->ctx);
        SSL_set_fd(w->ws_conn->ssl, sock);
        SSL_set_tlsext_host_name(w->ws_conn->ssl, EAPP_TLS_HOST);
        buf_init(&w->ws_conn->ws_pending, 4096);
        if (SSL_connect(w->ws_conn->ssl) != 1) {
            tls_close(w->ws_conn); w->ws_conn = NULL;
            tls_ctx_free(w->tls_ctx); w->tls_ctx = NULL;
            return -1;
        }
        if (!ws_handshake(w->ws_conn, EAPP_TLS_HOST, "/", "", "")) {
            tls_close(w->ws_conn); w->ws_conn = NULL;
            tls_ctx_free(w->tls_ctx); w->tls_ctx = NULL;
            return -1;
        }
        log_info("Worker %s: connected direct", w->uuid);
        pthread_mutex_lock(&w->conn_lock);
        w->conn_fd = sock;
        pthread_mutex_unlock(&w->conn_lock);
        w->last_activity_ms = time_ms();
        g_last_any_connect_ms = time_ms();
        return 0;
    }

    char proxy_ip[64];
    if (dns_resolve_a(route_host, proxy_ip, sizeof(proxy_ip)) != 0) return -1;
    snprintf(w->proxy_ip, sizeof(w->proxy_ip), "%s", proxy_ip);

    int sock = socket(AF_INET, SOCK_STREAM, 0);
    if (sock < 0) return -1;
    struct timeval tv = {8, 0};
    setsockopt(sock, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
    setsockopt(sock, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv));
    struct sockaddr_in addr = {0};
    addr.sin_family = AF_INET;
    addr.sin_port = htons(route_port);
    inet_pton(AF_INET, proxy_ip, &addr.sin_addr);

    int flags = fcntl(sock, F_GETFL, 0);
    fcntl(sock, F_SETFL, flags | O_NONBLOCK);
    int ret = connect(sock, (struct sockaddr *)&addr, sizeof(addr));
    if (ret < 0 && errno != EINPROGRESS) { close(sock); return -1; }
    if (ret != 0) {
        fd_set wfds; FD_ZERO(&wfds); FD_SET(sock, &wfds);
        ret = select(sock + 1, NULL, &wfds, NULL, &tv);
        if (ret <= 0) { close(sock); return -1; }
        int soe = 0; socklen_t sl = sizeof(soe);
        getsockopt(sock, SOL_SOCKET, SO_ERROR, &soe, &sl);
        if (soe != 0) { close(sock); return -1; }
    }
    fcntl(sock, F_SETFL, flags);

    int ok = (route_type == PROXY_SOCKS5)
        ? socks5_handshake(sock, EAPP_TLS_HOST, EAPP_TLS_PORT, 8)
        : http_connect_handshake(sock, EAPP_TLS_HOST, EAPP_TLS_PORT, 8);
    if (!ok) { close(sock); return -1; }

    w->tls_ctx = tls_ctx_create(0, 0);
    if (!w->tls_ctx) { close(sock); return -1; }
    w->ws_conn = calloc(1, sizeof(tls_conn_t));
    w->ws_conn->sock = sock;
    w->ws_conn->ssl = SSL_new(w->tls_ctx->ctx);
    SSL_set_fd(w->ws_conn->ssl, sock);
    SSL_set_tlsext_host_name(w->ws_conn->ssl, EAPP_TLS_HOST);
    buf_init(&w->ws_conn->ws_pending, 4096);
    ret = SSL_connect(w->ws_conn->ssl);
    if (ret != 1) {
        tls_close(w->ws_conn); w->ws_conn = NULL;
        tls_ctx_free(w->tls_ctx); w->tls_ctx = NULL;
        return -1;
    }
    if (!ws_handshake(w->ws_conn, EAPP_TLS_HOST, "/", "", "")) {
        tls_close(w->ws_conn); w->ws_conn = NULL;
        tls_ctx_free(w->tls_ctx); w->tls_ctx = NULL;
        return -1;
    }

    log_info("Worker %s: connected via %s://%s:%d", w->uuid,
             route_type == PROXY_SOCKS5 ? "socks5" : "http", route_host, route_port);
    pthread_mutex_lock(&w->conn_lock);
    w->conn_fd = sock;
    pthread_mutex_unlock(&w->conn_lock);
    w->last_activity_ms = time_ms();
    g_last_any_connect_ms = time_ms();
    return 0;
}

static void worker_disconnect(worker_t *w) {
    pthread_mutex_lock(&w->conn_lock);
    w->conn_fd = -1;
    pthread_mutex_unlock(&w->conn_lock);
    if (w->ws_conn) { tls_close(w->ws_conn); w->ws_conn = NULL; }
    if (w->tls_ctx) { tls_ctx_free(w->tls_ctx); w->tls_ctx = NULL; }
}

/* ===== Control-plane command handling ===== */

static void handle_decline(worker_t *w, const char *dec_ip, const char *reason) {
    char banned_host[EAPP_MAX_HOSTNAME];
    size_t old_idx = w->proxy_pool_idx;
    snprintf(banned_host, sizeof(banned_host), "%s", w->proxy_host);

    pthread_mutex_lock(&g_proxy_list_mutex);
    if (g_proxy_in_use && old_idx < g_proxy_pool->count)
        g_proxy_in_use[old_idx] = 0;
    if (!w->direct) {
        for (size_t i = 0; i < g_proxy_pool->count; i++) {
            proxy_t *bp = &g_proxy_pool->proxies[i];
            int same = strcmp(bp->host, banned_host) == 0 ||
                       (dec_ip && strcmp(bp->host, dec_ip) == 0);
            if (!same || bp->banned) continue;
            bp->banned = 1;
            bp->alive = 0;
            proxy_pool_ban(g_proxy_pool, bp->host, bp->port);
        }
    }
    rebuild_alive();
    pthread_mutex_unlock(&g_proxy_list_mutex);

    if (!w->direct) {
        if (g_alive_count > 0) {
            proxy_assign_worker(w);
        } else {
            w->proxy_host[0] = '\0';
            w->proxy_pool_idx = (size_t)-1;
        }
    }

    log_warn("Worker %s: banned proxy host %s (reason=%s exit_ip=%s), %zu alive, next %s:%u",
             w->uuid, banned_host, reason ? reason : "?",
             dec_ip ? dec_ip : "?", g_alive_count,
             w->proxy_host[0] ? w->proxy_host : "NONE", w->proxy_port);
    w->running = 0;
}

static void worker_handle_message(worker_t *w, int opcode, buf_t *payload) {
    if (opcode != 0x1) {
        if (opcode == 0x8) { log_info("Worker %s: received close frame", w->uuid); w->running = 0; }
        return;
    }
    if (payload->len > 0) payload->data[payload->len] = '\0';
    log_debug("Worker %s: received: %s", w->uuid, (char *)payload->data);

    json_value_t *msg = json_parse(payload->data);
    if (!msg) return;
    const char *type = json_get_string(msg, "type");
    const char *cmd  = json_get_string(msg, "cmd");
    long cookie      = json_get_int(msg, "cookie");
    json_value_t *m  = json_get_object(msg, "msg");

    if (type && strcmp(type, "ipc_call") == 0 && cmd) {
        if (strcmp(cmd, "tunnel_init") == 0) {
            const char *ext_ip = m ? json_get_string(m, "ext_ip") : NULL;
            int id_verdict = ext_ip ? is_ip_indonesia(ext_ip) : 0;
            if (id_verdict < 0)
                log_warn("Worker %s: country lookup for exit %s failed; keeping proxy",
                         w->uuid, ext_ip);
            if (id_verdict == 1) {
                handle_decline(w, ext_ip, "country_id");
                json_free(msg);
                return;
            }
            char response[2048];
            int len = snprintf(response, sizeof(response),
                "{\"type\":\"ipc_result\",\"cmd\":\"tunnel_init\",\"cookie\":%ld,\"msg\":{"
                "\"arch\":\"%s\",\"release\":\"debian_12_%s\",\"platform\":\"node\","
                "\"version\":\"%s\",\"old_cid\":\"\",\"is_tv\":false,"
                "\"appid\":\"%s\",\"partnerid\":\"luminati\",\"uuid\":\"%s\","
                "\"ifname\":\"eth0\",\"usage\":{},\"consent_ts\":0,"
                "\"last_rmt_upd_success\":null,\"vpn_profile_enabled\":false}}",
                cookie, EAPP_ARCH, EAPP_ARCH, EAPP_VERSION, EAPP_APPID, w->uuid);
            if (len > 0 && len < (int)sizeof(response))
                ws_send_frame(w->ws_conn, 0x1, response, (size_t)len);
            if (!w->direct && w->proxy_pool_idx < g_proxy_pool->count)
                g_proxy_pool->proxies[w->proxy_pool_idx].success++;
        } else if (strcmp(cmd, "cid_set") == 0) {
            const char *new_cid = m ? json_get_string(m, "cid") : NULL;
            if (new_cid) snprintf(w->cid, sizeof(w->cid), "%s", new_cid);
            char resp[512];
            int len = snprintf(resp, sizeof(resp),
                "{\"type\":\"ipc_result\",\"cmd\":\"cid_set\",\"cookie\":%ld,\"msg\":null}", cookie);
            if (len > 0 && len < (int)sizeof(resp))
                ws_send_frame(w->ws_conn, 0x1, resp, (size_t)len);
        } else if (strcmp(cmd, "status_get") == 0) {
            device_status_t st;
            status_sample(&st);
            st.num_streams = w->tunnels;
            char body[2048];
            char response[2304];
            if (status_build_get_reply(&st, body, sizeof body) == 0) {
                int len = snprintf(response, sizeof(response),
                    "{\"type\":\"ipc_result\",\"cmd\":\"status_get\",\"cookie\":%ld,\"msg\":%s}",
                    cookie, body);
                if (len > 0 && len < (int)sizeof(response))
                    ws_send_frame(w->ws_conn, 0x1, response, (size_t)len);
            }
        } else if (strcmp(cmd, "connect") == 0) {
            const char *ch = m ? json_get_string(m, "host") : NULL;
            int cp = m ? json_get_int(m, "port") : 0;
            const char *csni = m ? json_get_string(m, "servername") : NULL;
            char resp[512];
            int len = snprintf(resp, sizeof(resp),
                "{\"type\":\"ipc_result\",\"cmd\":\"connect\",\"cookie\":%ld,\"msg\":null}", cookie);
            if (len > 0 && len < (int)sizeof(resp)) ws_send_frame(w->ws_conn, 0x1, resp, (size_t)len);
            if (ch && cp > 0) tunnel_start(w, ch, cp, csni);
        } else if (strcmp(cmd, "consent") == 0) {
            char resp[512];
            int len = snprintf(resp, sizeof(resp),
                "{\"type\":\"ipc_result\",\"cmd\":\"consent\",\"cookie\":%ld,"
                "\"msg\":{\"consent\":true}}", cookie);
            if (len > 0 && len < (int)sizeof(resp)) ws_send_frame(w->ws_conn, 0x1, resp, (size_t)len);
        } else if (strcmp(cmd, "tunnel_redirect") == 0) {
            /* Server tells us to move the control channel elsewhere. */
            const char *nh = m ? json_get_string(m, "host") : NULL;
            if (nh) {
                log_info("Worker %s: tunnel_redirect to %s", w->uuid, nh);
                snprintf(w->proxy_ip, sizeof(w->proxy_ip), "%s", nh);
            }
            char resp[512];
            int len = snprintf(resp, sizeof(resp),
                "{\"type\":\"ipc_result\",\"cmd\":\"tunnel_redirect\",\"cookie\":%ld,\"msg\":null}", cookie);
            if (len > 0 && len < (int)sizeof(resp)) ws_send_frame(w->ws_conn, 0x1, resp, (size_t)len);
        }
    } else if (type && strcmp(type, "ipc_post") == 0 && cmd) {
        if (strcmp(cmd, "connect") == 0) {
            const char *ch = m ? json_get_string(m, "host") : NULL;
            int cp = m ? json_get_int(m, "port") : 0;
            const char *csni = m ? json_get_string(m, "servername") : NULL;
            if (ch && cp > 0) tunnel_start(w, ch, cp, csni);
        } else if (strcmp(cmd, "cid_set") == 0) {
            const char *new_cid = m ? json_get_string(m, "cid") : NULL;
            if (new_cid) snprintf(w->cid, sizeof(w->cid), "%s", new_cid);
        } else if (strcmp(cmd, "tunnel_init_decline") == 0) {
            const char *dec_ip = m ? json_get_string(m, "ip") : NULL;
            const char *reason = m ? json_get_string(m, "reason") : NULL;
            handle_decline(w, dec_ip, reason);
        }
    }
    json_free(msg);
}

/* ===== status_send heartbeat (the earning path the old client lacked) ===== */

static void send_status_heartbeat(worker_t *w) {
    device_status_t st;
    status_sample(&st);
    st.num_streams = w->tunnels;
    char body[2304];
    if (status_build_send_body(&st, w->cid, body, sizeof body) != 0) return;
    char frame[2600];
    int len = snprintf(frame, sizeof(frame),
        "{\"type\":\"ipc_post\",\"cmd\":\"status_send\",\"cookie\":0,\"msg\":%s}", body);
    if (len > 0 && len < (int)sizeof(frame)) ws_send_frame(w->ws_conn, 0x1, frame, (size_t)len);
    /* INFO, not DEBUG: this heartbeat is the gate that gets us jobs, so its
     * liveness must be observable in normal logs. */
    log_info("Worker %s: status_send heartbeat (idle=%d cpu=%.1f mem=%.1f bw=%.1f)",
             w->uuid, st.idle, st.cpu_usage, st.mem_usage, st.bw);
}

/* ===== Worker thread ===== */

/* Register the node; returns 0 on success. Retried on every reconnect until it
 * succeeds — a failed registration means the server never sends tunnel_init,
 * so the node would stay idle forever. */
static int ensure_registered(worker_t *w) {
    char install_url[1024] = {0};
    int reg = register_node_attempts(w->uuid, w->proxy_type, w->proxy_host,
                                     w->proxy_port, install_url, sizeof(install_url), 3);
    if (reg == 0) {
        log_info("Worker %s: registered OK -> %s", w->uuid, install_url);
        return 0;
    }
    /* Back off before retrying: without this, 25 workers spin at 100% CPU
     * hammering a dead exit. 15s gives the maintainer time to refill. */
    sleep(15);
    /* Registration failed — the assigned exit is probably dead. Rotate to a
     * different exit so the next retry has a chance, instead of hammering the
     * same dead proxy forever. */
    if (!w->direct) {
        char old_host[EAPP_MAX_HOSTNAME];
        snprintf(old_host, sizeof(old_host), "%s", w->proxy_host);
        if (proxy_assign_worker(w) == 0 && strcmp(old_host, w->proxy_host) != 0)
            log_warn("Worker %s: registration failed on %s, rotated to %s:%u",
                     w->uuid, old_host, w->proxy_host, w->proxy_port);
    }
    return -1;
}

static void *worker_main(void *arg) {
    worker_t *w = (worker_t *)arg;
    w->running = 1;

    int registered = ensure_registered(w);
    if (registered != 0)
        log_warn("Worker %s: registration FAILED, will retry on reconnect", w->uuid);

    uint64_t last_hb = 0;
    while (!g_shutdown) {
        w->running = 1;
        if (worker_connect(w) == 0) {
            /* Registration is a precondition for tunnel_init; retry it once the
             * connection is up (the exit may have rotated since the first try). */
            if (registered != 0) {
                if (ensure_registered(w) == 0) registered = 0;
            }
            w->connect_fails = 0;
            last_hb = 0;
            while (w->running && !g_shutdown) {
                uint64_t now = time_ms();
                if (now - last_hb >= (uint64_t)g_cfg.activity_interval_ms) {
                    send_status_heartbeat(w);
                    last_hb = now;
                }

                int opcode;
                buf_t payload;
                buf_init(&payload, 1024);
                int ret = ws_recv_frame(w->ws_conn, &opcode, &payload, 30);
                if (ret == -2) { buf_free(&payload); continue; }
                if (ret <= 0) {
                    log_warn("Worker %s: connection lost", w->uuid);
                    buf_free(&payload);
                    break;
                }
                worker_handle_message(w, opcode, &payload);
                w->last_activity_ms = time_ms();
                buf_free(&payload);
            }
        } else {
            if (!w->direct) {
                if (g_live_workers > 0) {
                    w->connect_fails++;
                    if (w->connect_fails >= 7) {
                        char old_host[EAPP_MAX_HOSTNAME];
                        snprintf(old_host, sizeof(old_host), "%s", w->proxy_host);
                        if (proxy_assign_worker(w) == 0 &&
                            strcmp(old_host, w->proxy_host) != 0)
                            log_warn("Worker %s: connect failed on %s, rotated to %s:%u",
                                     w->uuid, old_host, w->proxy_host, w->proxy_port);
                        w->connect_fails = 0;
                    }
                }
            }
            sleep(2);
        }
        worker_disconnect(w);
        if (!g_shutdown) sleep(1);
    }
    w->running = 0;
    log_info("Worker %s: stopped", w->uuid);
    return NULL;
}

/* ===== Supervisor ===== */

static void *worker_supervisor(void *arg) {
    (void)arg;
    while (!g_shutdown) {
        for (int s = 0; s < SUPERVISOR_TICK_S && !g_shutdown; s++) sleep(1);
        if (g_shutdown) break;
        sd_notify("WATCHDOG=1");
        uint64_t now = time_ms();
        int live = 0;
        for (int i = 0; i < g_worker_count; i++) {
            worker_t *w = &g_workers[i];
            pthread_mutex_lock(&w->conn_lock);
            int fd = w->conn_fd;
            pthread_mutex_unlock(&w->conn_lock);
            if (fd < 0) continue;
            live++;
            if (w->last_activity_ms == 0) continue;
            if (now - w->last_activity_ms > WORKER_STALL_TIMEOUT_MS) {
                log_warn("SUPERVISOR: worker %s idle, forcing reconnect", w->uuid);
                shutdown(fd, SHUT_RDWR);
                w->last_activity_ms = now;
            }
        }
        g_live_workers = live;
    }
    return NULL;
}

/* ===== Pool maintainer ===== */

static void *proxy_maintainer(void *arg) {
    (void)arg;
    uint64_t last_refill = 0;
    int reval_tick = 0;
    while (!g_shutdown) {
        for (int s = 0; s < 60 && !g_shutdown; s++) sleep(1);
        if (g_shutdown) break;

        uint64_t now = time_ms();
        if (g_alive_count < 80 || now - last_refill > 600000ULL) {
            if (now - last_refill > 120000ULL) {
                last_refill = now;
                proxy_pool_t cand;
                memset(&cand, 0, sizeof(cand));
                int got = proxy_pool_fetch_api_sources(&cand);
                static int seq = 0;
                if (++seq % 5 == 0)
                    got += proxy_pool_fetch_sources(&cand);
                if (got > 0) {
                    size_t cap = proxy_only_country_active() ? 3000 : 4500;
                    if (cand.count > cap) cand.count = cap;
                    proxy_pool_test_all(&cand, 160, 8, 0);
                    proxy_pool_filter_countries(&cand);
                    pthread_mutex_lock(&g_proxy_list_mutex);
                    int merged = 0;
                    for (size_t i = 0; i < cand.count && merged < 600; i++) {
                        proxy_t *cp = &cand.proxies[i];
                        if (!cp->alive) continue;
                        int dup = 0;
                        for (size_t j = 0; j < g_proxy_pool->count; j++) {
                            proxy_t *p = &g_proxy_pool->proxies[j];
                            if (strcmp(p->host, cp->host) == 0) {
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
            if (g_proxy_pool->count > g_proxy_slots_cap) {
                unsigned char *ni = realloc(g_proxy_in_use, g_proxy_pool->count);
                if (ni) {
                    memset(ni + g_proxy_slots_cap, 0, g_proxy_pool->count - g_proxy_slots_cap);
                    g_proxy_in_use = ni;
                    g_proxy_slots_cap = g_proxy_pool->count;
                }
            }
            if (g_proxy_pool->count > g_alive_slots_cap) {
                size_t *na = realloc(g_alive_proxies, g_proxy_pool->count * sizeof(size_t));
                if (na) { g_alive_proxies = na; g_alive_slots_cap = g_proxy_pool->count; }
            }
            rebuild_alive();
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
                if (g_proxy_in_use && g_proxy_in_use[i]) continue;
                if (proxy_pool_add(&probe, p->type, p->host, p->port) == 0) picked++;
            }
            pthread_mutex_unlock(&g_proxy_list_mutex);
            if (probe.count > 0) {
                proxy_pool_test_all(&probe, 48, 8, 0);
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
                rebuild_alive();
                pthread_mutex_unlock(&g_proxy_list_mutex);
                log_info("Proxy probe done, pool now %zu alive", g_alive_count);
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
        if (attempt == 0) sleep(2);
    }
    return -1;
}

int workers_run(node_registry_t *reg, proxy_pool_t *pool, int direct) {
    if (!reg || reg->count == 0) {
        log_error("No nodes to run");
        return 1;
    }
    g_proxy_pool = pool;
    g_alive_slots_cap = pool->count ? pool->count : 1;
    g_alive_proxies = calloc(g_alive_slots_cap, sizeof(size_t));
    g_proxy_slots_cap = pool->count ? pool->count : 1;
    g_proxy_in_use = calloc(g_proxy_slots_cap, sizeof(unsigned char));
    rebuild_alive();

    g_workers = calloc(reg->count, sizeof(worker_t));
    if (!g_workers) {
        log_error("Out of memory allocating %zu workers", reg->count);
        return 1;
    }

    config_fetch(&g_cfg, EAPP_APPID, EAPP_VERSION);

    int wi = 0, n_linked = 0, n_unlinked = 0, n_unknown = 0;
    for (size_t i = 0; i < reg->count; i++) {
        if (!reg->nodes[i].active) continue;
        const char *uuid = reg->nodes[i].uuid;
        char link_user[128] = {0};
        int link_state = node_linked_check(uuid, link_user, sizeof(link_user));
        if (link_state == 0) {
            n_unlinked++;
            log_warn("Node %s is not linked to an EarnApp account; skipping "
                     "(link it at https://earnapp.com/r/%s)", uuid, uuid);
            usleep(250000);   /* space out API calls to avoid rate limiting */
            continue;
        }
        if (link_state == 1) {
            n_linked++;
            log_info("Node %s linked%s%s", uuid,
                     link_user[0] ? " to " : "", link_user);
        } else {
            n_unknown++;
            log_warn("Node %s: link check failed; running anyway", uuid);
        }
        usleep(250000);       /* space out API calls to avoid rate limiting */

        worker_t *w = &g_workers[wi];
        snprintf(w->uuid, EAPP_MAX_UUID, "%s", uuid);
        w->direct = direct;   /* --direct uses the home IP, no proxy */
        w->live_workers = 1;
        w->conn_fd = -1;
        pthread_mutex_init(&w->conn_lock, NULL);
        w->proxy_pool_idx = (size_t)-1;
        if (!direct && proxy_assign_worker(w) != 0)
            log_warn("Worker %s: no clean proxy available; will retry", w->uuid);
        pthread_create(&w->thread, NULL, worker_main, w);
        wi++;
    }
    g_worker_count = wi;
    log_info("Node link check: %d linked, %d unlinked (skipped), %d unknown",
             n_linked, n_unlinked, n_unknown);
    if (wi == 0) {
        log_error("No linked active nodes to run");
        return 1;
    }

    pthread_t maintainer_thread;
    int maintainer_started = 0;
    if (!direct) {
        pthread_create(&maintainer_thread, NULL, proxy_maintainer, NULL);
        maintainer_started = 1;
    }

    log_info("Starting %d workers%s", wi, direct ? " (direct)" : "");

    pthread_t supervisor_thread;
    pthread_create(&supervisor_thread, NULL, worker_supervisor, NULL);
    sd_notify("READY=1\nSTATUS=workers running");

    for (int i = 0; i < g_worker_count; i++)
        pthread_join(g_workers[i].thread, NULL);
    pthread_join(supervisor_thread, NULL);
    if (maintainer_started)
        pthread_join(maintainer_thread, NULL);
    return 0;
}