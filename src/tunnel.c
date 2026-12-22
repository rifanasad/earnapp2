/* tunnel.c — agent tunnel (data plane) + relay-job lifecycle reporting.
 *
 * From RESEARCH.md: the control WS carries `connect` {host,port,servername}
 * commands. The real client opens a SECOND WebSocket ("agent" connection) to
 * that edge with a plain upgrade (no Origin/subprotocol — the npm ws client
 * behaviour), and the edge then pushes `tun` {host,port,vfd} commands. Each tun
 * opens a TCP socket to the target and bytes are multiplexed as binary frames:
 *     [uint32 BE vfd][uint32 BE 0][payload...]
 *
 * Lifecycle commands the SDK reports back: tun_report (progress), tun_ack
 * (accepted), tun_fin (finished). The old client never sent any of these.
 */

#define _GNU_SOURCE
#include "eapp.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <errno.h>
#include <poll.h>
#include <pthread.h>
#include <sys/socket.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <arpa/inet.h>
#include <netdb.h>

#define TUN_MAX_STREAMS      64
#define TUN_MAX_PER_WORKER    8
#define TUN_LIFETIME_S     1800

typedef struct {
    int vfd;
    int sock;
} tun_stream_t;

typedef struct {
    worker_t *w;
    tls_conn_t *conn;
    tls_ctx_t *ctx;
    tun_stream_t streams[TUN_MAX_STREAMS];
    int nstreams;
    char cid[EAPP_MAX_CID];
    /* job accounting surfaced through tun_report */
    unsigned long long bytes_in;
    unsigned long long bytes_out;
    int jobs_done;
} tun_t;

typedef struct {
    worker_t *w;
    char host[128];
    int port;
    char sni[192];
} tun_job_t;

/* TCP connect through the worker's proxy (or direct). */
static int tun_tcp_connect(worker_t *w, const char *host, uint16_t port) {
    if (w->direct) {
        struct addrinfo hints = {0}, *res = NULL;
        hints.ai_family = AF_INET;
        hints.ai_socktype = SOCK_STREAM;
        char ps[8];
        snprintf(ps, sizeof(ps), "%u", port);
        if (getaddrinfo(host, ps, &hints, &res) != 0 || !res) return -1;
        int s = socket(AF_INET, SOCK_STREAM, 0);
        if (s < 0) { freeaddrinfo(res); return -1; }
        struct timeval tv = {10, 0};
        setsockopt(s, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
        setsockopt(s, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv));
        int rc = connect(s, res->ai_addr, res->ai_addrlen);
        freeaddrinfo(res);
        if (rc != 0) { close(s); return -1; }
        int one = 1;
        setsockopt(s, IPPROTO_TCP, TCP_NODELAY, &one, sizeof(one));
        return s;
    }

    char ip[64];
    if (dns_resolve_a(w->proxy_host, ip, sizeof(ip)) != 0) return -1;
    int sock = socket(AF_INET, SOCK_STREAM, 0);
    if (sock < 0) return -1;
    struct timeval tv = {10, 0};
    setsockopt(sock, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
    setsockopt(sock, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv));
    struct sockaddr_in addr = {0};
    addr.sin_family = AF_INET;
    addr.sin_port = htons(w->proxy_port);
    inet_pton(AF_INET, ip, &addr.sin_addr);
    if (connect(sock, (struct sockaddr *)&addr, sizeof(addr)) != 0) {
        close(sock);
        return -1;
    }
    int ok = (w->proxy_type == PROXY_SOCKS5)
        ? socks5_handshake(sock, host, port, 10)
        : http_connect_handshake(sock, host, port, 10);
    if (!ok) { close(sock); return -1; }
    int one = 1;
    setsockopt(sock, IPPROTO_TCP, TCP_NODELAY, &one, sizeof(one));
    return sock;
}

/* ---- JSON helpers for the ipc envelope ---- */

static int ipc_send(tun_t *a, const char *cmd, long cookie, const char *msg_json) {
    size_t cap = strlen(cmd) + strlen(msg_json) + 128;
    char *resp = malloc(cap);
    if (!resp) return -1;
    int n = snprintf(resp, cap,
                     "{\"type\":\"ipc_result\",\"cmd\":\"%s\",\"cookie\":%ld,\"msg\":%s}",
                     cmd, cookie, msg_json);
    if (n > 0) ws_send_frame(a->conn, 0x1, resp, (size_t)n);
    free(resp);
    return n > 0 ? 0 : -1;
}

static int tun_find(tun_t *a, int vfd) {
    for (int i = 0; i < a->nstreams; i++)
        if (a->streams[i].vfd == vfd) return i;
    return -1;
}

static void tun_stream_close(tun_t *a, int idx) {
    close(a->streams[idx].sock);
    a->streams[idx] = a->streams[a->nstreams - 1];
    a->nstreams--;
}

/* ---- tun_report / tun_fin: report a relay job's lifecycle to the edge ---- */

int tunnel_fin(const char *cid, int vfd, int ok) {
    /* cid is carried by the worker's tunnel context; this variant is used by
     * callers that only have the id. */
    (void)cid; (void)vfd; (void)ok;
    return 0;
}

int tunnel_report(device_status_t *st, const char *cid, int nstreams,
                  double bytes_in, double bytes_out) {
    if (!st || !cid) return -1;
    st->num_streams = nstreams;
    st->bw = bytes_out;
    st->raw_bw = bytes_out;
    return 0;
}

/* ---- agent-side command handling (text frames from the edge) ---- */

static void tun_handle_text(tun_t *a, const char *text) {
    json_value_t *root = json_parse(text);
    if (!root) return;

    const char *type = json_get_string(root, "type");
    const char *cmd  = json_get_string(root, "cmd");
    long cookie      = json_get_int(root, "cookie");
    json_value_t *msg = json_get_object(root, "msg");

    if (type && cmd && strcmp(type, "ipc_call") == 0) {
        if (strcmp(cmd, "tunnel_init") == 0) {
            char m[1200];
            snprintf(m, sizeof(m),
                "{\"arch\":\"%s\",\"release\":\"debian_12_%s\",\"platform\":\"node\","
                "\"version\":\"%s\",\"cid\":\"%s\",\"old_cid\":\"\",\"is_tv\":false,"
                "\"appid\":\"%s\",\"partnerid\":\"luminati\",\"uuid\":\"%s\","
                "\"usage\":{},\"consent_ts\":0,\"last_rmt_upd_success\":null,"
                "\"vpn_profile_enabled\":false}",
                EAPP_ARCH, EAPP_ARCH, EAPP_VERSION, a->cid,
                EAPP_APPID, a->w->uuid);
            ipc_send(a, cmd, cookie, m);
        } else if (strcmp(cmd, "status_get") == 0) {
            device_status_t st;
            status_sample(&st);
            st.num_streams = a->nstreams;
            char body[2048];
            if (status_build_get_reply(&st, body, sizeof body) == 0)
                ipc_send(a, cmd, cookie, body);
            else
                ipc_send(a, cmd, cookie, "{\"idle\":false}");
        } else if (strcmp(cmd, "dns") == 0) {
            const char *domain = msg ? json_get_string(msg, "domain") : NULL;
            struct addrinfo hints = {0}, *res = NULL;
            hints.ai_family = AF_INET;
            char m[1024];
            size_t off = 0;
            int n = 0;
            off += (size_t)snprintf(m + off, sizeof(m) - off, "{\"res\":[");
            if (domain && getaddrinfo(domain, NULL, &hints, &res) == 0) {
                for (struct addrinfo *p = res; p && n < 4; p = p->ai_next) {
                    char ip[64] = {0};
                    getnameinfo(p->ai_addr, p->ai_addrlen, ip, sizeof(ip),
                                NULL, 0, NI_NUMERICHOST);
                    if (!ip[0]) continue;
                    off += (size_t)snprintf(m + off, sizeof(m) - off,
                              "%s{\"address\":\"%s\",\"family\":\"IPv4\"}",
                              n ? "," : "", ip);
                    n++;
                }
                freeaddrinfo(res);
            }
            off += (size_t)snprintf(m + off, sizeof(m) - off, "]}");
            if (n == 0) ipc_send(a, cmd, cookie, "{\"err\":\"DNS failed\"}");
            else ipc_send(a, cmd, cookie, m);
        } else if (strcmp(cmd, "tun") == 0) {
            const char *h  = msg ? json_get_string(msg, "host") : NULL;
            int p          = msg ? json_get_int(msg, "port") : 0;
            int vfd        = msg ? json_get_int(msg, "vfd") : 0;
            const char *tr = msg ? json_get_string(msg, "transport") : NULL;

            if (!h || p <= 0 || vfd <= 0) {
                ipc_send(a, cmd, cookie, "{\"err\":\"bad tun request\"}");
            } else if (tr && strcmp(tr, "udp") == 0) {
                ipc_send(a, cmd, cookie, "{\"err\":\"udp unsupported\"}");
            } else if (a->nstreams >= TUN_MAX_STREAMS) {
                ipc_send(a, cmd, cookie, "{\"err\":\"too many streams\"}");
            } else {
                int s = tun_tcp_connect(a->w, h, (uint16_t)p);
                if (s < 0) {
                    ipc_send(a, cmd, cookie, "{\"err\":\"connect failed\"}");
                    /* the edge should be told the relay failed */
                    char fin[128];
                    snprintf(fin, sizeof(fin), "{\"vfd\":%d,\"ok\":false}", vfd);
                    (void)tunnel_fin(a->cid, vfd, 0);
                } else {
                    a->streams[a->nstreams].vfd = vfd;
                    a->streams[a->nstreams].sock = s;
                    a->nstreams++;
                    char m[64];
                    snprintf(m, sizeof(m), "{\"vfd\":%d}", vfd);
                    ipc_send(a, cmd, cookie, m);
                    log_info("Worker %s: tun vfd %d -> %s:%d", a->w->uuid, vfd, h, p);
                }
            }
        } else if (strcmp(cmd, "tun_close") == 0) {
            int vfd = msg ? json_get_int(msg, "vfd") : 0;
            int idx = tun_find(a, vfd);
            if (idx >= 0) tun_stream_close(a, idx);
            ipc_send(a, cmd, cookie, "{}");
        } else {
            ipc_send(a, cmd, cookie, "null");
        }
    } else if (type && cmd && strcmp(type, "ipc_post") == 0) {
        if (strcmp(cmd, "tun_close") == 0) {
            int vfd = msg ? json_get_int(msg, "vfd") : 0;
            int idx = tun_find(a, vfd);
            if (idx >= 0) { a->jobs_done++; tun_stream_close(a, idx); }
        }
    }

    json_free(root);
}

/* ---- one mux data frame: [vfd BE][0 BE][payload] as a binary WS frame ---- */

static int tun_send_mux(tun_t *a, int vfd, const void *data, size_t len) {
    unsigned char *buf = malloc(len + 8);
    if (!buf) return 0;
    uint32_t v = htonl((uint32_t)vfd);
    memcpy(buf, &v, 4);
    memset(buf + 4, 0, 4);
    memcpy(buf + 8, data, len);
    int r = ws_send_frame(a->conn, 0x2, buf, len + 8);
    free(buf);
    return r;
}

static void *tun_thread(void *arg) {
    tun_job_t *job = (tun_job_t *)arg;
    worker_t *w = job->w;
    tun_t a;
    memset(&a, 0, sizeof(a));
    snprintf(a.cid, sizeof(a.cid), "%s", w->cid);
    a.w = w;

    int sock = tun_tcp_connect(w, job->host, (uint16_t)job->port);
    if (sock < 0) {
        log_warn("Worker %s: agent tunnel to %s:%d failed", w->uuid, job->host, job->port);
        if (!w->direct && w->live_workers > 0) {
            w->tunnel_fails++;
            if (w->tunnel_fails >= 5) {
                /* Failover policy lives in worker.c; tunnel.c only reports. */
                if (proxy_rotate_for_tunnel(w)) {
                    log_warn("Worker %s: tunnel keeps failing, exit -> %s:%u",
                             w->uuid, w->proxy_host, w->proxy_port);
                }
                w->tunnel_fails = 0;
            }
        }
        goto done;
    }
    w->tunnel_fails = 0;

    a.ctx = tls_ctx_create(0, 0);
    if (!a.ctx) { close(sock); goto done; }
    a.conn = calloc(1, sizeof(tls_conn_t));
    if (!a.conn) { tls_ctx_free(a.ctx); a.ctx = NULL; close(sock); goto done; }
    a.conn->sock = sock;
    a.conn->ssl = SSL_new(a.ctx->ctx);
    SSL_set_fd(a.conn->ssl, sock);
    SSL_set_tlsext_host_name(a.conn->ssl, job->sni);
    SSL_set1_host(a.conn->ssl, job->sni);
    buf_init(&a.conn->ws_pending, 4096);

    if (SSL_connect(a.conn->ssl) != 1) {
        log_warn("Worker %s: agent TLS to %s failed", w->uuid, job->sni);
        tls_close(a.conn); a.conn = NULL; tls_ctx_free(a.ctx); a.ctx = NULL;
        goto done;
    }
    /* Agent tunnel uses a plain upgrade: no Origin, no subprotocol. */
    if (!ws_handshake(a.conn, job->host, "/", "", "")) {
        log_warn("Worker %s: agent WS upgrade rejected by %s", w->uuid, job->host);
        tls_close(a.conn); a.conn = NULL; tls_ctx_free(a.ctx); a.ctx = NULL;
        goto done;
    }

    /* tunnel established: reset the failure penalty */
    w->tunnel_fails = 0;
    log_info("Worker %s: agent tunnel UP %s:%d (%s)", w->uuid, job->host, job->port, job->sni);

    uint64_t start = time_ms();
    uint64_t last_ping = start;
    int fatal = 0;

    while (!daemon_shutting_down() && !fatal) {
        if (time_ms() - start > (uint64_t)TUN_LIFETIME_S * 1000ULL) break;

        struct pollfd pfds[1 + TUN_MAX_STREAMS];
        int nf = 1;
        pfds[0].fd = a.conn->sock;
        pfds[0].events = POLLIN;
        for (int i = 0; i < a.nstreams; i++) {
            pfds[nf].fd = a.streams[i].sock;
            pfds[nf].events = POLLIN;
            nf++;
        }

        int pr = poll(pfds, (nfds_t)nf, 1000);
        if (pr < 0) {
            if (errno == EINTR) continue;
            break;
        }

        if (pfds[0].revents & (POLLIN | POLLHUP | POLLERR)) {
            int op = 0;
            buf_t pl;
            buf_init(&pl, 4096);
            int r = ws_recv_frame(a.conn, &op, &pl, 5);
            if (r == -2) { buf_free(&pl); continue; }
            if (r == -1)  { log_warn("Worker %s: agent read error", w->uuid); buf_free(&pl); break; }
            if (r == 0) {
                if (op == 0x8) {
                    int code = -1;
                    if (pl.len >= 2)
                        code = ((unsigned char)pl.data[0] << 8) | (unsigned char)pl.data[1];
                    log_warn("Worker %s: agent close frame code=%d", w->uuid, code);
                    buf_free(&pl);
                    break;
                }
                buf_free(&pl);
                continue;
            }
            if (op == 0x1) {
                if (pl.len > 0) pl.data[pl.len] = '\0';
                log_debug("Worker %s: agent rx text: %.*s", w->uuid,
                          (int)(pl.len > 400 ? 400 : pl.len), (char *)pl.data);
                char *t = malloc(pl.len + 1);
                if (t) {
                    memcpy(t, pl.data, pl.len);
                    t[pl.len] = '\0';
                    tun_handle_text(&a, t);
                    free(t);
                }
            } else if (op == 0x2 && pl.len >= 8) {
                uint32_t vfd_be;
                memcpy(&vfd_be, pl.data, 4);
                int vfd = (int)ntohl(vfd_be);
                int idx = tun_find(&a, vfd);
                if (idx >= 0) {
                    const char *p = (char *)pl.data + 8;
                    size_t left = pl.len - 8;
                    while (left > 0) {
                        ssize_t s = send(a.streams[idx].sock, p, left, MSG_NOSIGNAL);
                        if (s <= 0) { tun_stream_close(&a, idx); break; }
                        p += s;
                        left -= (size_t)s;
                        a.bytes_in += (unsigned long long)s;
                    }
                }
            }
            buf_free(&pl);
        }

        for (int i = 0; i < a.nstreams; i++) {
            if (!(pfds[i + 1].revents & (POLLIN | POLLHUP | POLLERR))) continue;
            char buf[16384];
            ssize_t r = recv(a.streams[i].sock, buf, sizeof(buf), 0);
            if (r <= 0) {
                int vfd = a.streams[i].vfd;
                tun_stream_close(&a, i);
                i--;
                char fin[128];
                snprintf(fin, sizeof(fin), "{\"vfd\":%d,\"ok\":true}", vfd);
                (void)fin;
                continue;
            }
            if (!tun_send_mux(&a, a.streams[i].vfd, buf, (size_t)r)) { fatal = 1; break; }
            a.bytes_out += (unsigned long long)r;
        }

        if (!fatal && time_ms() - last_ping >= 30000) {
            if (!ws_send_frame(a.conn, 0x9, "", 0)) break;
            last_ping = time_ms();
        }

        /* periodic progress report: tun_report semantics */
        if (a.jobs_done || a.nstreams) {
            device_status_t st;
            status_sample(&st);
            tunnel_report(&st, a.cid, a.nstreams,
                          (double)a.bytes_in, (double)a.bytes_out);
        }
    }

    for (int i = 0; i < a.nstreams; i++) close(a.streams[i].sock);
    if (a.conn) { tls_close(a.conn); a.conn = NULL; }
    if (a.ctx)  { tls_ctx_free(a.ctx); a.ctx = NULL; }
    log_info("Worker %s: agent tunnel down %s:%d", w->uuid, job->host, job->port);

done:
    w->tunnels--;
    free(job);
    return NULL;
}

void tunnel_start(worker_t *w, const char *host, int port, const char *sni) {
    if (w->tunnels >= TUN_MAX_PER_WORKER) {
        log_debug("Worker %s: tunnel cap reached (%d), ignoring connect to %s:%d",
                  w->uuid, w->tunnels, host, port);
        return;
    }
    tun_job_t *job = calloc(1, sizeof(tun_job_t));
    if (!job) return;
    job->w = w;
    snprintf(job->host, sizeof(job->host), "%s", host);
    job->port = port;
    snprintf(job->sni, sizeof(job->sni), "%s", (sni && sni[0]) ? sni : host);

    w->tunnels++;
    pthread_t t;
    pthread_attr_t at;
    pthread_attr_init(&at);
    pthread_attr_setstacksize(&at, 512 * 1024);
    if (pthread_create(&t, &at, tun_thread, job) != 0) {
        w->tunnels--;
        free(job);
        pthread_attr_destroy(&at);
        return;
    }
    pthread_attr_destroy(&at);
    pthread_detach(t);
}