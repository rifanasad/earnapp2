/* tunnel.c — agent tunnel (data plane) with mux lifecycle and flow control.
 *
 * Wire semantics mirror the official SDK / earnapp-rs reference:
 *  - The control WS sends `connect` {host,port,servername}; we open a second
 *    ("agent") TLS WebSocket to that edge and it pushes `tun` jobs.
 *  - Mux data frames are binary WS frames: [u32 BE vfd][u32 BE 0][payload].
 *  - Text frames carry IPC envelopes ({type,cmd,cookie,msg}) or mux control
 *    frames ({vfd,ack}), ({vfd,win_size}), ({vfd,fin}).
 *  - A stream reports timeline milestones (init,dns,connect,up_1b,dn_1b,
 *    dn_1kb,dn_10kb,dn_100kb). Reaching dn_100kb sends `ipc_post tun_report`;
 *    closing sends mux `fin` (when stream_opt.use_ack) and `ipc_post
 *    tun_destroy` with any still-unreported timeline events.
 *  - stream_opt.use_ack enables windowed outbound data and cumulative acks:
 *    the receiver announces win_size once on the first binary frame and acks
 *    bytes written to the target socket; the sender enforces the window once
 *    the peer's first ack arrives.
 *
 * Target opens and DNS lookups run outside the tunnel loop so a slow connect
 * cannot stall unrelated streams. Results are posted through a wake pipe. */

#define _GNU_SOURCE
#include "eapp.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <stdbool.h>
#include <stdint.h>
#include <inttypes.h>
#include <unistd.h>
#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <pthread.h>
#include <stdatomic.h>
#include <sys/socket.h>
#include <sys/types.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <arpa/inet.h>
#include <netdb.h>

#define TUN_MAX_STREAMS       64
#define TUN_MAX_PER_WORKER     8
#define TUN_DEFAULT_WIN_SIZE  1048576ULL
#define TUN_READ_BUF          16384
#define TUN_STREAM_BUF_CAP    (256u * 1024u)
#define TUN_STREAM_IDLE_MS    60000ULL
#define TUN_CONNECT_TIMEOUT_S 12
#define TUN_DNS_RESOLVE_TIMEOUT_MS 5000
#define TUN_MAX_DNS_INFLIGHT  16
#define TUN_MAX_TIMELINE      12
#define TUN_LIFETIME_MS       1800000ULL
#define TUN_UDP_MAX_DGRAM     65535
#define TUN_LOCAL_ADDR_MAX    256

static atomic_int g_allow_loopback = 0;

void tunnel_set_allow_loopback(int allow) {
    atomic_store(&g_allow_loopback, allow ? 1 : 0);
}

/* ===== Timeline milestones ===== */

typedef enum {
    TL_INIT = 0,
    TL_DNS,
    TL_CONNECT,
    TL_UP_1B,
    TL_DN_1B,
    TL_DN_1KB,
    TL_DN_10KB,
    TL_DN_100KB
} tl_kind_t;

static const char *const TL_NAMES[] = {
    "init", "dns", "connect", "up_1b",
    "dn_1b", "dn_1kb", "dn_10kb", "dn_100kb"
};

typedef struct {
    tl_kind_t kind;
    uint64_t ts;
} tl_point_t;

/* ===== Small growable byte buffer (pending window via off..len) ===== */

typedef struct {
    unsigned char *data;
    size_t len;
    size_t off;
    size_t cap;
} sbuf_t;

static size_t sbuf_pending(const sbuf_t *b) {
    return b->len - b->off;
}

static void sbuf_reset(sbuf_t *b) {
    free(b->data);
    memset(b, 0, sizeof(*b));
}

static int sbuf_append(sbuf_t *b, const void *src, size_t n, size_t max_total) {
    if (n == 0) return 0;
    size_t pend = b->len - b->off;
    if (n > max_total || pend > max_total - n) return -1;
    if (b->off > 0 && (b->off == b->len || b->off >= b->cap / 2 ||
                       b->len + n + 1 > b->cap)) {
        if (pend > 0) memmove(b->data, b->data + b->off, pend);
        b->len = pend;
        b->off = 0;
    }
    if (b->len + n + 1 > b->cap) {
        size_t want = b->cap ? b->cap * 2 : 4096;
        size_t need = b->len + n + 1;
        while (want < need) want *= 2;
        if (want > max_total + 1) want = max_total + 1;
        if (want < need) return -1;
        unsigned char *nd = realloc(b->data, want);
        if (!nd) return -1;
        b->data = nd;
        b->cap = want;
    }
    memcpy(b->data + b->len, src, n);
    b->len += n;
    return 0;
}

static void sbuf_consume(sbuf_t *b, size_t n) {
    if (n > b->len - b->off) n = b->len - b->off;
    b->off += n;
    if (b->off >= b->len) {
        b->off = 0;
        b->len = 0;
    }
}

/* ===== Tunnel state ===== */

typedef struct {
    int vfd;
    eapp_stream_t *stream;
    int dead;
    int is_udp;
    int use_ack;
    uint64_t advertised_win_size;
    int win_size_announced;
    uint64_t win_limit;
    uint64_t win_acked;
    uint64_t win_sent;
    int win_enforce;

    tl_point_t tl[TUN_MAX_TIMELINE];
    int tl_count;
    int tl_reported;
    int all_milestones;

    uint64_t dn_bytes;
    uint64_t up_bytes;
    int milestones_reached;
    uint64_t last_activity_ms;

    uint64_t downloaded;
    uint64_t posted_ack;
    uint64_t stream_bytes; /* UDP: all peer->socket stream bytes incl. framing */

    sbuf_t in;   /* peer -> target pending write */
    sbuf_t out;  /* target -> peer pending send */
} tun_stream_t;

typedef struct {
    uint64_t id;
    int active;
    int requested_vfd;
    int use_ack;
    uint64_t advertised_win_size;
} tun_opening_t;

enum {
    MAIL_OPENED = 1,
    MAIL_OPEN_FAILED,
    MAIL_DNS_REPLY
};

typedef struct mail_item {
    struct mail_item *next;
    int kind;
    int is_call;
    char cmd[16];
    long long cookie;
    uint64_t open_id;
    int requested_vfd;
    int use_ack;
    uint64_t advertised_win_size;
    int is_udp;
    eapp_stream_t *stream;
    char resolved_ip[64];
    int port;
    char local_addr[TUN_LOCAL_ADDR_MAX];
    int has_local_addr;
    tl_point_t tl[TUN_MAX_TIMELINE];
    int tl_count;
    char error[192];
    char *dns_json;
} mail_item_t;

typedef struct tun_ctx {
    worker_t *w;
    tls_conn_t *conn;
    tls_ctx_t *ctx;

    tun_stream_t streams[TUN_MAX_STREAMS];
    int nstreams;

    char cid[EAPP_MAX_CID];

    int wake_rd;
    int wake_wr;
    pthread_mutex_t mail_mu;
    mail_item_t *mail_head;
    mail_item_t *mail_tail;
    atomic_int refs;

    tun_opening_t openings[TUN_MAX_STREAMS];
    uint64_t next_open_id;
    int last_vfd;
    unsigned dns_inflight;
    int ws_dead;
    uint64_t last_ping_ms;
} tun_t;

typedef struct {
    worker_t *w;
    char host[EAPP_MAX_HOSTNAME];
    int port;
    char sni[EAPP_MAX_HOSTNAME];
} tun_job_t;

/* ===== JSON helpers ===== */

static int bputs(buf_t *b, const char *s) {
    return buf_append_str(b, s) == 0 ? 0 : -1;
}

static int bput_json_str(buf_t *b, const char *s) {
    if (buf_append_str(b, "\"") != 0) return -1;
    const unsigned char *p = (const unsigned char *)(s ? s : "");
    for (; *p; p++) {
        switch (*p) {
        case '"':  if (bputs(b, "\\\"") != 0) return -1; break;
        case '\\': if (bputs(b, "\\\\") != 0) return -1; break;
        case '\b': if (bputs(b, "\\b") != 0) return -1; break;
        case '\f': if (bputs(b, "\\f") != 0) return -1; break;
        case '\n': if (bputs(b, "\\n") != 0) return -1; break;
        case '\r': if (bputs(b, "\\r") != 0) return -1; break;
        case '\t': if (bputs(b, "\\t") != 0) return -1; break;
        default:
            if (*p < 0x20) {
                char esc[8];
                snprintf(esc, sizeof(esc), "\\u%04x", (unsigned)*p);
                if (bputs(b, esc) != 0) return -1;
            } else if (buf_append(b, p, 1) != 0) {
                return -1;
            }
            break;
        }
    }
    return buf_append_str(b, "\"") == 0 ? 0 : -1;
}

static json_value_t *json_key(json_value_t *obj, const char *key) {
    return json_get_object(obj, key); /* generic value accessor in common.c */
}

static int json_value_u64(json_value_t *v, uint64_t *out) {
    if (!v || v->type != JSON_NUM) return 0;
    double d = v->u.num_val;
    if (!(d >= 0.0) || d > 9007199254740992.0) return 0;
    uint64_t u = (uint64_t)d;
    if ((double)u != d) return 0;
    if (out) *out = u;
    return 1;
}

static int json_u64_field(json_value_t *obj, const char *key, uint64_t *out) {
    return json_value_u64(json_key(obj, key), out);
}

static int json_truthy(json_value_t *v) {
    if (!v) return 0;
    switch (v->type) {
    case JSON_NULL: return 0;
    case JSON_BOOL: return v->u.bool_val != 0;
    case JSON_NUM:  return v->u.num_val != 0.0;
    case JSON_STR:  return v->u.str_val && v->u.str_val[0] != '\0';
    case JSON_ARR:
    case JSON_OBJ:  return 1;
    }
    return 0;
}

/* Optional string field: missing or null is accepted; any other non-string
 * type fails (mirrors serde's Option<String>). */
static int json_opt_string(json_value_t *obj, const char *key,
                           const char **out, int *present) {
    if (present) *present = 0;
    if (out) *out = NULL;
    json_value_t *v = json_key(obj, key);
    if (!v || v->type == JSON_NULL) return 1;
    if (v->type != JSON_STR) return 0;
    if (present) *present = 1;
    if (out) *out = v->u.str_val ? v->u.str_val : "";
    return 1;
}

/* Extract the IPC message object, honoring the official `arg:[msg]` alias. */
static json_value_t *envelope_msg(json_value_t *root) {
    json_value_t *arg = json_key(root, "arg");
    if (arg && arg->type == JSON_ARR) {
        json_value_t *first = json_array_get(arg, 0);
        return (first && first->type == JSON_OBJ) ? first : NULL;
    }
    json_value_t *m = json_key(root, "msg");
    return (m && m->type == JSON_OBJ) ? m : NULL;
}

/* ===== WS send helpers (single writer: the tunnel thread) ===== */

static int send_envelope(tun_t *a, int is_call, const char *cmd, long long cookie,
                         const char *msg_json) {
    if (!a->conn || a->ws_dead) return -1;
    buf_t b;
    if (buf_init(&b, 256) != 0) return -1;
    int rc = -1;
    if (is_call) {
        char ck[32];
        snprintf(ck, sizeof(ck), "%lld", cookie);
        if (bputs(&b, "{\"type\":\"ipc_result\",\"cmd\":") == 0 &&
            bput_json_str(&b, cmd) == 0 &&
            bputs(&b, ",\"cookie\":") == 0 &&
            bputs(&b, ck) == 0 &&
            bputs(&b, ",\"msg\":") == 0 &&
            bputs(&b, msg_json ? msg_json : "null") == 0 &&
            bputs(&b, "}") == 0)
            rc = 0;
    } else {
        if (bputs(&b, "{\"type\":\"ipc_post\",\"cmd\":") == 0 &&
            bput_json_str(&b, cmd) == 0 &&
            bputs(&b, ",\"cookie\":0,\"msg\":") == 0 &&
            bputs(&b, msg_json ? msg_json : "null") == 0 &&
            bputs(&b, "}") == 0)
            rc = 0;
    }
    if (rc == 0) {
        if (!ws_send_frame(a->conn, 0x1, b.data, b.len)) {
            a->ws_dead = 1;
            rc = -1;
        }
    }
    buf_free(&b);
    return rc;
}

static int send_result(tun_t *a, int is_call, const char *cmd, long long cookie,
                       const char *msg_json) {
    if (!is_call) return 0;
    return send_envelope(a, 1, cmd, cookie, msg_json);
}

static int send_post(tun_t *a, const char *cmd, const char *msg_json) {
    return send_envelope(a, 0, cmd, 0, msg_json);
}

static int send_text_raw(tun_t *a, const char *text, size_t len) {
    if (!a->conn || a->ws_dead) return -1;
    if (!ws_send_frame(a->conn, 0x1, text, len)) {
        a->ws_dead = 1;
        return -1;
    }
    return 0;
}

static int send_text_tun(tun_t *a, const char *text) {
    return send_text_raw(a, text, strlen(text));
}

static int bput_timeline(buf_t *b, const tl_point_t *tl, int from, int to) {
    if (bputs(b, "[") != 0) return -1;
    for (int i = from; i < to; i++) {
        if (i > from && bputs(b, ",") != 0) return -1;
        char ev[96];
        int kind = (int)tl[i].kind;
        const char *name = (kind >= 0 && kind <= (int)TL_DN_100KB)
                         ? TL_NAMES[kind] : "?";
        snprintf(ev, sizeof(ev), "{\"ev\":\"%s\",\"ts\":%llu}", name,
                 (unsigned long long)tl[i].ts);
        if (bputs(b, ev) != 0) return -1;
    }
    return bputs(b, "]");
}

/* ===== Stream helpers ===== */

static int stream_find(tun_t *a, int vfd) {
    for (int i = 0; i < a->nstreams; i++)
        if (a->streams[i].vfd == vfd && !a->streams[i].dead)
            return i;
    return -1;
}

static void stream_send_fin(tun_t *a, int vfd) {
    char txt[64];
    snprintf(txt, sizeof(txt), "{\"vfd\":%d,\"fin\":1}", vfd);
    send_text_tun(a, txt);
}

static void stream_push_timeline(tun_t *a, tun_stream_t *s, tl_kind_t kind,
                                 uint64_t ts) {
    if (s->tl_count < TUN_MAX_TIMELINE) {
        s->tl[s->tl_count].kind = kind;
        s->tl[s->tl_count].ts = ts;
        s->tl_count++;
    }
    if (kind == TL_DN_100KB) s->all_milestones = 1;
    if (s->all_milestones && s->tl_reported < s->tl_count) {
        buf_t b;
        if (buf_init(&b, 256) == 0) {
            char head[32];
            snprintf(head, sizeof(head), "{\"vfd\":%d,\"timeline\":", s->vfd);
            if (bputs(&b, head) == 0 &&
                bput_timeline(&b, s->tl, s->tl_reported, s->tl_count) == 0 &&
                bputs(&b, "}") == 0) {
                s->tl_reported = s->tl_count;
                send_post(a, "tun_report", b.data);
            }
            buf_free(&b);
        }
    }
}

static void stream_send_destroy(tun_t *a, const tun_stream_t *s) {
    buf_t b;
    if (buf_init(&b, 256) != 0) return;
    char head[32];
    snprintf(head, sizeof(head), "{\"vfd\":%d", s->vfd);
    if (bputs(&b, head) == 0) {
        if (s->tl_reported < s->tl_count) {
            if (bputs(&b, ",\"timeline\":") != 0 ||
                bput_timeline(&b, s->tl, s->tl_reported, s->tl_count) != 0)
                goto done;
        }
        if (bputs(&b, "}") == 0)
            send_post(a, "tun_destroy", b.data);
    }
done:
    buf_free(&b);
}

static void stream_free(tun_stream_t *s) {
    if (s->stream) eapp_stream_destroy(s->stream);
    sbuf_reset(&s->in);
    sbuf_reset(&s->out);
    s->stream = NULL;
}

static void stream_remove_idx(tun_t *a, int idx, int notify_peer) {
    tun_stream_t *s = &a->streams[idx];
    if (notify_peer) {
        if (s->use_ack) stream_send_fin(a, s->vfd);
        stream_send_destroy(a, s);
    }
    stream_free(s);
    atomic_fetch_sub(&a->w->active_streams, 1);
    for (int j = idx; j < a->nstreams - 1; j++)
        a->streams[j] = a->streams[j + 1];
    a->nstreams--;
    memset(&a->streams[a->nstreams], 0, sizeof(tun_stream_t));
}

static void split_stream_remove(tun_t *a, int idx) {
    stream_remove_idx(a, idx, 1);
}

static void stream_remove(tun_t *a, int idx) {
    split_stream_remove(a, idx);
}

static void close_vfd(tun_t *a, int vfd) {
    if (vfd <= 0) return;
    int cancelled_ack = 0;
    for (int i = 0; i < TUN_MAX_STREAMS; i++) {
        if (a->openings[i].active && a->openings[i].requested_vfd == vfd) {
            if (a->openings[i].use_ack) cancelled_ack = 1;
            a->openings[i].active = 0;
        }
    }
    int idx = stream_find(a, vfd);
    if (idx >= 0) {
        stream_remove(a, idx);
    } else if (cancelled_ack) {
        stream_send_fin(a, vfd);
    }
}

static void reap_dead_streams(tun_t *a) {
    int i = 0;
    while (i < a->nstreams) {
        if (a->streams[i].dead) {
            int vfd = a->streams[i].vfd;
            log_debug("tunnel: closing stream vfd %d", vfd);
            stream_remove(a, i);
        } else {
            i++;
        }
    }
}

/* ===== Mailbox (opener/DNS threads -> tunnel loop) ===== */

static void mail_free(mail_item_t *m) {
    if (!m) return;
    if (m->kind == MAIL_OPENED && m->stream) eapp_stream_destroy(m->stream);
    free(m->dns_json);
    free(m);
}

static void tun_retain(tun_t *a) {
    atomic_fetch_add(&a->refs, 1);
}

static void tun_release(tun_t *a) {
    if (!a) return;
    if (atomic_fetch_sub(&a->refs, 1) != 1) return;
    mail_item_t *m = a->mail_head;
    while (m) {
        mail_item_t *next = m->next;
        mail_free(m);
        m = next;
    }
    a->mail_head = a->mail_tail = NULL;
    if (a->wake_rd >= 0) close(a->wake_rd);
    if (a->wake_wr >= 0) close(a->wake_wr);
    pthread_mutex_destroy(&a->mail_mu);
    free(a);
}

static void tun_post_mail(tun_t *a, mail_item_t *item) {
    pthread_mutex_lock(&a->mail_mu);
    item->next = NULL;
    if (a->mail_tail) a->mail_tail->next = item;
    else a->mail_head = item;
    a->mail_tail = item;
    pthread_mutex_unlock(&a->mail_mu);
    unsigned char wake = 1;
    ssize_t r = write(a->wake_wr, &wake, 1);
    (void)r;
}

static mail_item_t *tun_take_mail(tun_t *a) {
    pthread_mutex_lock(&a->mail_mu);
    mail_item_t *m = a->mail_head;
    if (m) {
        a->mail_head = m->next;
        if (!a->mail_head) a->mail_tail = NULL;
        m->next = NULL;
    }
    pthread_mutex_unlock(&a->mail_mu);
    return m;
}

/* ===== Address validation (SSRF guard, parity with reference) ===== */

static int ipv4_host_blocked(uint32_t ip) {
    static const struct { uint32_t net; unsigned prefix; } table[] = {
        { 0x00000000u, 32 }, /* 0.0.0.0 */
        { 0x0A000000u,  8 }, /* 10.0.0.0/8 */
        { 0xC6120000u, 15 }, /* 198.18.0.0/15 */
        { 0xA9FE0000u, 16 }, /* 169.254.0.0/16 */
        { 0xFFFFFFFFu, 32 }, /* 255.255.255.255 */
        { 0x64400000u, 10 }, /* 100.64.0.0/10 */
        { 0x7F000000u,  8 }, /* 127.0.0.0/8 */
        { 0xAC100000u, 12 }, /* 172.16.0.0/12 */
        { 0xC0A80000u, 16 }, /* 192.168.0.0/16 */
    };
    for (size_t i = 0; i < sizeof(table) / sizeof(table[0]); i++) {
        uint32_t mask = table[i].prefix == 0 ? 0u
                      : (0xFFFFFFFFu << (32 - table[i].prefix));
        if ((ip & mask) == table[i].net) return 1;
    }
    return 0;
}

static int ipv6_bin_blocked(const struct in6_addr *a) {
    if (IN6_IS_ADDR_V4MAPPED(a)) {
        uint32_t v4;
        memcpy(&v4, &a->s6_addr[12], 4);
        return ipv4_host_blocked(ntohl(v4));
    }
    if (IN6_IS_ADDR_UNSPECIFIED(a) || IN6_IS_ADDR_LOOPBACK(a) ||
        IN6_IS_ADDR_LINKLOCAL(a)) return 1;
    if ((a->s6_addr[0] & 0xFE) == 0xFC) return 1;           /* fc00::/7 ULA */
    if (a->s6_addr[0] == 0x20 && a->s6_addr[1] == 0x01 &&
        a->s6_addr[2] == 0x0D && a->s6_addr[3] == 0xB8) return 1; /* doc */
    if (a->s6_addr[0] == 0xFE && (a->s6_addr[1] & 0xC0) == 0xC0) return 1; /* fec0::/10 */
    int all_zero = 1;
    for (int i = 0; i < 12; i++) if (a->s6_addr[i]) { all_zero = 0; break; }
    if (all_zero) return 1; /* ::/96 legacy IPv4-compatible: fail-closed */
    return 0;
}

static int sockaddr_is_loopback(const struct sockaddr *sa) {
    if (sa->sa_family == AF_INET) {
        const struct sockaddr_in *s4 = (const struct sockaddr_in *)sa;
        return (ntohl(s4->sin_addr.s_addr) & 0xFF000000u) == 0x7F000000u;
    }
    if (sa->sa_family == AF_INET6) {
        const struct sockaddr_in6 *s6 = (const struct sockaddr_in6 *)sa;
        if (IN6_IS_ADDR_LOOPBACK(&s6->sin6_addr)) return 1;
        if (IN6_IS_ADDR_V4MAPPED(&s6->sin6_addr)) {
            uint32_t v4;
            memcpy(&v4, &s6->sin6_addr.s6_addr[12], 4);
            return (ntohl(v4) & 0xFF000000u) == 0x7F000000u;
        }
    }
    return 0;
}

static int sockaddr_blocked(const struct sockaddr *sa, int allow_loopback) {
    if (sa->sa_family == AF_INET) {
        const struct sockaddr_in *s4 = (const struct sockaddr_in *)sa;
        uint32_t ip = ntohl(s4->sin_addr.s_addr);
        if (allow_loopback && sockaddr_is_loopback(sa)) return 0;
        return ipv4_host_blocked(ip);
    }
    if (sa->sa_family == AF_INET6) {
        const struct sockaddr_in6 *s6 = (const struct sockaddr_in6 *)sa;
        if (allow_loopback && sockaddr_is_loopback(sa)) return 0;
        return ipv6_bin_blocked(&s6->sin6_addr);
    }
    return 1;
}

/* ===== Opening table ===== */

static int active_openings_count(tun_t *a) {
    int n = 0;
    for (int i = 0; i < TUN_MAX_STREAMS; i++)
        if (a->openings[i].active) n++;
    return n;
}

static tun_opening_t *opening_add(tun_t *a, int requested_vfd, int use_ack,
                                  uint64_t advertised_win_size) {
    for (int i = 0; i < TUN_MAX_STREAMS; i++) {
        if (!a->openings[i].active) {
            a->openings[i].active = 1;
            a->openings[i].id = ++a->next_open_id;
            a->openings[i].requested_vfd = requested_vfd;
            a->openings[i].use_ack = use_ack;
            a->openings[i].advertised_win_size = advertised_win_size;
            return &a->openings[i];
        }
    }
    return NULL;
}

static tun_opening_t *opening_find(tun_t *a, uint64_t id) {
    for (int i = 0; i < TUN_MAX_STREAMS; i++)
        if (a->openings[i].active && a->openings[i].id == id)
            return &a->openings[i];
    return NULL;
}

static int requested_vfd_pending(tun_t *a, int vfd) {
    for (int i = 0; i < TUN_MAX_STREAMS; i++)
        if (a->openings[i].active && a->openings[i].requested_vfd == vfd)
            return 1;
    return 0;
}

/* ===== Target connection opener thread ===== */

typedef struct {
    tun_t *a;
    int is_call;
    long long cookie;
    uint64_t open_id;
    int requested_vfd;
    int use_ack;
    uint64_t advertised_win_size;
    int is_udp;
    char host[EAPP_MAX_HOSTNAME];
    uint16_t port;
    char resolve_type[24];
    int has_resolve_type;
    char local_addr[TUN_LOCAL_ADDR_MAX];
    int has_local_addr;
    int direct;
    proxy_type_t ptype;
    char phost[EAPP_MAX_HOSTNAME];
    uint16_t pport;
    char puser[128];
    char ppass[128];
} open_req_t;

static void tl_add(tl_point_t *tl, int *count, tl_kind_t kind, uint64_t ts) {
    if (*count < TUN_MAX_TIMELINE) {
        tl[*count].kind = kind;
        tl[*count].ts = ts;
        (*count)++;
    }
}

static int parse_local_bind(const char *local, int family,
                            struct sockaddr_storage *ss, socklen_t *len) {
    if (!local || !local[0]) return 0;
    memset(ss, 0, sizeof(*ss));
    if (family == AF_INET) {
        struct sockaddr_in *s4 = (struct sockaddr_in *)ss;
        if (inet_pton(AF_INET, local, &s4->sin_addr) != 1) return 0;
        s4->sin_family = AF_INET;
        s4->sin_port = 0;
        *len = sizeof(*s4);
        return 1;
    }
    if (family == AF_INET6) {
        struct sockaddr_in6 *s6 = (struct sockaddr_in6 *)ss;
        if (inet_pton(AF_INET6, local, &s6->sin6_addr) != 1) return 0;
        s6->sin6_family = AF_INET6;
        s6->sin6_port = 0;
        *len = sizeof(*s6);
        return 1;
    }
    return 0;
}

static int connect_direct_addr(const struct sockaddr *sa, socklen_t salen,
                               const char *local_addr, int timeout_s,
                               char *err, size_t errlen) {
    int fd = socket(sa->sa_family, SOCK_STREAM, 0);
    if (fd < 0) {
        snprintf(err, errlen, "Connection failed: socket error");
        return -1;
    }
    if (local_addr && local_addr[0]) {
        struct sockaddr_storage bss;
        socklen_t blen = 0;
        if (parse_local_bind(local_addr, sa->sa_family, &bss, &blen))
            (void)bind(fd, (struct sockaddr *)&bss, blen);
    }
    int flags = fcntl(fd, F_GETFL, 0);
    if (flags < 0 || fcntl(fd, F_SETFL, flags | O_NONBLOCK) < 0) {
        close(fd);
        snprintf(err, errlen, "Connection failed: fcntl error");
        return -1;
    }
    int rc = connect(fd, sa, salen);
    if (rc != 0 && errno != EINPROGRESS) {
        close(fd);
        snprintf(err, errlen, "Connection failed: connect error");
        return -1;
    }
    if (rc != 0) {
        uint64_t deadline = time_ms() + (uint64_t)timeout_s * 1000ULL;
        for (;;) {
            uint64_t now = time_ms();
            if (now >= deadline) {
                close(fd);
                snprintf(err, errlen, "Connection failed: tcp timeout");
                return -1;
            }
            struct pollfd pfd = { .fd = fd, .events = POLLOUT };
            int pr = poll(&pfd, 1, (int)(deadline - now));
            if (pr > 0) {
                int soerr = 0;
                socklen_t sl = sizeof(soerr);
                if (getsockopt(fd, SOL_SOCKET, SO_ERROR, &soerr, &sl) != 0 ||
                    soerr != 0) {
                    close(fd);
                    snprintf(err, errlen, "Connection failed: connect refused");
                    return -1;
                }
                break;
            }
            if (pr == 0) {
                close(fd);
                snprintf(err, errlen, "Connection failed: tcp timeout");
                return -1;
            }
            if (errno == EINTR) continue;
            close(fd);
            snprintf(err, errlen, "Connection failed: poll error");
            return -1;
        }
    }
    int one = 1;
    setsockopt(fd, IPPROTO_TCP, TCP_NODELAY, &one, sizeof(one));
    return fd; /* stays non-blocking for relay */
}

static int connect_udp_addr(const struct sockaddr *sa, socklen_t salen,
                            const char *local_addr, char *err, size_t errlen) {
    int fd = socket(sa->sa_family, SOCK_DGRAM, 0);
    if (fd < 0) {
        snprintf(err, errlen, "Connection failed: socket error");
        return -1;
    }
    /* Mirror the reference: a parseable local address is bound even when its
     * family differs, which then makes connect() fail. Unparseable values are
     * ignored for the bind but still echoed in sock_opt by the caller. */
    if (local_addr && local_addr[0]) {
        struct sockaddr_storage bss;
        socklen_t blen = 0;
        struct in_addr v4;
        struct in6_addr v6;
        int family = 0;
        if (inet_pton(AF_INET, local_addr, &v4) == 1) family = AF_INET;
        else if (inet_pton(AF_INET6, local_addr, &v6) == 1) family = AF_INET6;
        if (family && family != sa->sa_family) {
            close(fd);
            snprintf(err, errlen, "Connection failed: address family mismatch");
            return -1;
        }
        if (family && parse_local_bind(local_addr, family, &bss, &blen))
            (void)bind(fd, (struct sockaddr *)&bss, blen);
    }
    if (connect(fd, sa, salen) != 0) {
        close(fd);
        snprintf(err, errlen, "Connection failed: connect error");
        return -1;
    }
    int flags = fcntl(fd, F_GETFL, 0);
    if (flags < 0 || fcntl(fd, F_SETFL, flags | O_NONBLOCK) < 0) {
        close(fd);
        snprintf(err, errlen, "Connection failed: fcntl error");
        return -1;
    }
    return fd;
}

static void *tun_opener_thread(void *arg) {
    open_req_t *req = (open_req_t *)arg;
    tun_t *a = req->a;
    tl_point_t tl[TUN_MAX_TIMELINE];
    int tl_count = 0;
    char errmsg[160] = {0};
    eapp_stream_t *stream = NULL;
    char ipstr[64] = {0};

    tl_add(tl, &tl_count, TL_INIT, time_ms());

    struct sockaddr_storage target;
    socklen_t target_len = 0;
    memset(&target, 0, sizeof(target));

    /* Literal IP first (independent of resolve_type, matching reference). */
    struct sockaddr_in s4;
    struct sockaddr_in6 s6;
    memset(&s4, 0, sizeof(s4));
    memset(&s6, 0, sizeof(s6));
    if (inet_pton(AF_INET, req->host, &s4.sin_addr) == 1) {
        s4.sin_family = AF_INET;
        s4.sin_port = htons(req->port);
        memcpy(&target, &s4, sizeof(s4));
        target_len = sizeof(s4);
        if (inet_ntop(AF_INET, &s4.sin_addr, ipstr, sizeof(ipstr)) == NULL)
            ipstr[0] = '\0';
    } else if (inet_pton(AF_INET6, req->host, &s6.sin6_addr) == 1) {
        s6.sin6_family = AF_INET6;
        s6.sin6_port = htons(req->port);
        memcpy(&target, &s6, sizeof(s6));
        target_len = sizeof(s6);
        if (inet_ntop(AF_INET6, &s6.sin6_addr, ipstr, sizeof(ipstr)) == NULL)
            ipstr[0] = '\0';
    } else {
        int family = AF_INET;
        if (req->has_resolve_type) {
            if (strcmp(req->resolve_type, "resolve4") == 0) family = AF_INET;
            else if (strcmp(req->resolve_type, "resolve6") == 0) family = AF_INET6;
            else {
                snprintf(errmsg, sizeof(errmsg),
                         "DNS failed: resolve_type tidak didukung: %s",
                         req->resolve_type);
                goto fail;
            }
        }
        dns_addr_t dns_addrs[DNS_MAX_ADDRS];
        int resolved = dns_resolve_addrs(req->host, NULL, family, SOCK_STREAM,
                                         dns_addrs, DNS_MAX_ADDRS,
                                         TUN_DNS_RESOLVE_TIMEOUT_MS,
                                         DNS_RESOLVE_LOW_PRIORITY);
        if (resolved < 0) {
            snprintf(errmsg, sizeof(errmsg), "DNS failed: %s",
                     daemon_shutting_down() ? "shutting down" :
                     (errno == ETIMEDOUT ? "timed out" : "resolution failed"));
            goto fail;
        }
        tl_add(tl, &tl_count, TL_DNS, time_ms());
        struct sockaddr_storage addrs[64];
        socklen_t lens[64];
        int naddrs = 0;
        for (int i = 0; i < resolved && naddrs < 64; i++) {
            if (dns_addrs[i].family != family) continue;
            if (dns_addrs[i].addrlen == 0 ||
                (size_t)dns_addrs[i].addrlen > sizeof(addrs[0])) continue;
            memcpy(&addrs[naddrs], &dns_addrs[i].addr, dns_addrs[i].addrlen);
            lens[naddrs] = dns_addrs[i].addrlen;
            naddrs++;
        }
        if (naddrs == 0) {
            snprintf(errmsg, sizeof(errmsg), "DNS failed: no results");
            goto fail;
        }
        /* Shuffle-pick one address like the official rand_subset. */
        uint32_t rng = (uint32_t)time_ms() ^ (uint32_t)getpid() ^
                       (uint32_t)(uintptr_t)req;
        if (rng == 0) rng = 0x9E3779B9u;
        for (int i = naddrs - 1; i > 0; i--) {
            rng ^= rng << 13; rng ^= rng >> 17; rng ^= rng << 5;
            int j = (int)(rng % (uint32_t)(i + 1));
            if (j != i) {
                struct sockaddr_storage ts = addrs[i];
                addrs[i] = addrs[j];
                addrs[j] = ts;
                socklen_t tl2 = lens[i]; lens[i] = lens[j]; lens[j] = tl2;
            }
        }
        memcpy(&target, &addrs[0], lens[0]);
        target_len = lens[0];
        if (family == AF_INET) {
            struct sockaddr_in *t4 = (struct sockaddr_in *)&target;
            t4->sin_port = htons(req->port);
            inet_ntop(AF_INET, &t4->sin_addr, ipstr, sizeof(ipstr));
        } else {
            struct sockaddr_in6 *t6 = (struct sockaddr_in6 *)&target;
            t6->sin6_port = htons(req->port);
            inet_ntop(AF_INET6, &t6->sin6_addr, ipstr, sizeof(ipstr));
        }
    }

    if (!ipstr[0]) goto fail_dns;
    if (sockaddr_blocked((struct sockaddr *)&target,
                         atomic_load(&g_allow_loopback))) {
        snprintf(errmsg, sizeof(errmsg), "Blocked IP %s", ipstr);
        goto fail;
    }

    if (req->is_udp) {
        /* UDP streams are always direct: proxies carry TCP only (reference
         * behaviour). */
        int fd = connect_udp_addr((struct sockaddr *)&target, target_len,
                                  req->has_local_addr ? req->local_addr : NULL,
                                  errmsg, sizeof(errmsg));
        if (fd < 0) goto fail;
        stream = eapp_stream_fd(fd);
        if (!stream) {
            snprintf(errmsg, sizeof(errmsg), "Connection failed: out of memory");
            goto fail;
        }
    } else if (req->direct) {
        int fd = connect_direct_addr((struct sockaddr *)&target, target_len,
                                     req->has_local_addr ? req->local_addr : NULL,
                                     TUN_CONNECT_TIMEOUT_S, errmsg, sizeof(errmsg));
        if (fd < 0) goto fail;
        stream = eapp_stream_fd(fd);
        if (!stream) {
            snprintf(errmsg, sizeof(errmsg), "Connection failed: out of memory");
            goto fail;
        }
    } else {
        if (!req->phost[0]) {
            snprintf(errmsg, sizeof(errmsg), "Connection failed: no proxy");
            goto fail;
        }
        /* ipstr is already resolved and SSRF-checked above; passing the IP
         * literal to every dialect keeps remote-DNS proxies from bypassing
         * the tunnel's loopback/RFC1918/reserved-address block. */
        proxy_route_t route = {
            .type = req->ptype,
            .host = req->phost,
            .port = req->pport,
            .user = req->puser[0] ? req->puser : NULL,
            .pass = req->ppass[0] ? req->ppass : NULL,
        };
        stream = proxy_stream_dial(&route, ipstr, req->port,
                                   TUN_CONNECT_TIMEOUT_S, errmsg,
                                   sizeof(errmsg));
        if (!stream) goto fail;
    }
    tl_add(tl, &tl_count, TL_CONNECT, time_ms());

    mail_item_t *m = calloc(1, sizeof(*m));
    if (!m) {
        snprintf(errmsg, sizeof(errmsg), "Connection failed: out of memory");
        goto fail;
    }
    m->kind = MAIL_OPENED;
    m->is_call = req->is_call;
    snprintf(m->cmd, sizeof(m->cmd), "tun");
    m->cookie = req->cookie;
    m->open_id = req->open_id;
    m->requested_vfd = req->requested_vfd;
    m->use_ack = req->use_ack;
    m->advertised_win_size = req->advertised_win_size;
    m->is_udp = req->is_udp;
    m->stream = stream;
    stream = NULL; /* ownership transferred to mail item */
    snprintf(m->resolved_ip, sizeof(m->resolved_ip), "%s", ipstr);
    m->port = req->port;
    if (req->has_local_addr) {
        m->has_local_addr = 1;
        snprintf(m->local_addr, sizeof(m->local_addr), "%s", req->local_addr);
    }
    memcpy(m->tl, tl, (size_t)tl_count * sizeof(tl_point_t));
    m->tl_count = tl_count;
    tun_post_mail(a, m);
    goto done;

fail_dns:
    snprintf(errmsg, sizeof(errmsg), "DNS failed");
fail:
    if (stream) eapp_stream_destroy(stream);
    mail_item_t *f = calloc(1, sizeof(*f));
    if (f) {
        f->kind = MAIL_OPEN_FAILED;
        f->is_call = req->is_call;
        snprintf(f->cmd, sizeof(f->cmd), "tun");
        f->cookie = req->cookie;
        f->open_id = req->open_id;
        f->requested_vfd = req->requested_vfd;
        f->use_ack = req->use_ack;
        snprintf(f->error, sizeof(f->error), "%s",
                 errmsg[0] ? errmsg : "Connection failed");
        tun_post_mail(a, f);
    }
done:
    free(req);
    tun_release(a);
    return NULL;
}

/* ===== DNS request handling (async) ===== */

typedef struct {
    tun_t *a;
    mail_item_t *reply; /* preallocated so every started lookup replies */
    int is_call;
    long long cookie;
    int has_domain;
    char domain[256];
    int has_resolve_type;
    char resolve_type[24];
    int get_servers;
} dns_req_t;

static int dns_type_supported(const char *rt) {
    if (!rt) return 1; /* absent */
    return strcmp(rt, "resolve4") == 0 || strcmp(rt, "resolve6") == 0 ||
           strcmp(rt, "resolve") == 0;
}

static int bput_str_array(buf_t *b, char arr[][INET6_ADDRSTRLEN], int n) {
    if (bputs(b, "[") != 0) return -1;
    for (int i = 0; i < n; i++) {
        if (i > 0 && bputs(b, ",") != 0) return -1;
        if (bput_json_str(b, arr[i]) != 0) return -1;
    }
    return bputs(b, "]");
}

static int bput_obj_array(buf_t *b, char arr[][INET6_ADDRSTRLEN], int n,
                          int family) {
    if (bputs(b, "[") != 0) return -1;
    for (int i = 0; i < n; i++) {
        if (i > 0 && bputs(b, ",") != 0) return -1;
        if (bputs(b, "{\"address\":") != 0 ||
            bput_json_str(b, arr[i]) != 0) return -1;
        char fam[32];
        snprintf(fam, sizeof(fam), ",\"family\":%d}", family);
        if (bputs(b, fam) != 0) return -1;
    }
    return bputs(b, "]");
}

static int append_resolv_servers(buf_t *b) {
    if (bputs(b, ",\"servers\":[") != 0) return -1;
    FILE *fp = fopen("/etc/resolv.conf", "r");
    int count = 0;
    if (fp) {
        char *line = NULL;
        size_t cap = 0;
        ssize_t n;
        while ((n = getline(&line, &cap, fp)) >= 0) {
            char *p = line;
            while (*p == ' ' || *p == '\t') p++;
            if (strncmp(p, "nameserver", 10) != 0) continue;
            p += 10;
            if (*p != ' ' && *p != '\t') continue;
            while (*p == ' ' || *p == '\t') p++;
            char *start = p;
            while (*p && *p != '\n' && *p != '\r' && *p != ' ' && *p != '\t') p++;
            *p = '\0';
            if (!start[0]) continue;
            if (count > 0 && bputs(b, ",") != 0) break;
            if (bput_json_str(b, start) != 0) break;
            count++;
        }
        free(line);
        fclose(fp);
    }
    return bputs(b, "]");
}

static void *tun_dns_thread(void *arg) {
    dns_req_t *req = (dns_req_t *)arg;
    tun_t *a = req->a;

    char v4[32][INET6_ADDRSTRLEN];
    char v6[32][INET6_ADDRSTRLEN];
    int n4 = 0, n6 = 0;
    int lookup_ok = 0;

    const char *dns_rt = req->has_resolve_type ? req->resolve_type : NULL;
    if (req->has_domain && req->domain[0] && dns_type_supported(dns_rt)) {
        dns_addr_t res[DNS_MAX_ADDRS];
        int rn = dns_resolve_addrs(req->domain, NULL, AF_UNSPEC, SOCK_STREAM,
                                   res, DNS_MAX_ADDRS,
                                   TUN_DNS_RESOLVE_TIMEOUT_MS,
                                   DNS_RESOLVE_LOW_PRIORITY);
        if (rn > 0) {
            lookup_ok = 1;
            for (int i = 0; i < rn && (n4 < 32 || n6 < 32); i++) {
                char buf[INET6_ADDRSTRLEN];
                if (res[i].family == AF_INET && n4 < 32 &&
                    res[i].addrlen >= sizeof(struct sockaddr_in)) {
                    const struct sockaddr_in *s4 =
                        (const struct sockaddr_in *)&res[i].addr;
                    if (inet_ntop(AF_INET, &s4->sin_addr, buf, sizeof(buf)))
                        snprintf(v4[n4++], INET6_ADDRSTRLEN, "%s", buf);
                } else if (res[i].family == AF_INET6 && n6 < 32 &&
                           res[i].addrlen >= sizeof(struct sockaddr_in6)) {
                    const struct sockaddr_in6 *s6 =
                        (const struct sockaddr_in6 *)&res[i].addr;
                    if (inet_ntop(AF_INET6, &s6->sin6_addr, buf, sizeof(buf)))
                        snprintf(v6[n6++], INET6_ADDRSTRLEN, "%s", buf);
                }
            }
        }
    }

    const char *rt = dns_rt;
    int supported = lookup_ok && dns_type_supported(rt);
    int want_v4 = 0, want_v6 = 0, as_strings = 0;
    if (supported) {
        if (!rt) { want_v4 = 1; }
        else if (strcmp(rt, "resolve4") == 0) { want_v4 = 1; as_strings = 1; }
        else if (strcmp(rt, "resolve6") == 0) { want_v6 = 1; as_strings = 1; }
        else if (strcmp(rt, "resolve") == 0) { want_v4 = 1; want_v6 = 1; }
    }
    int total = (want_v4 ? n4 : 0) + (want_v6 ? n6 : 0);

    buf_t b;
    int built = 0;
    if (buf_init(&b, 256) == 0) {
        int ok = 1;
        if (total <= 0) {
            ok = bputs(&b, "{\"err\":\"DNS failed\"") == 0;
        } else if (as_strings) {
            char (*arr)[INET6_ADDRSTRLEN] = want_v4 ? v4 : v6;
            int n = want_v4 ? n4 : n6;
            ok = bputs(&b, "{\"res\":") == 0 && bput_str_array(&b, arr, n) == 0;
        } else if (rt && strcmp(rt, "resolve") == 0) {
            ok = bputs(&b, "{\"res\":[") == 0;
            for (int i = 0; i < n4 && ok; i++) {
                if (i > 0) ok = bputs(&b, ",") == 0;
                char obj[128];
                char esc[INET6_ADDRSTRLEN * 2];
                size_t k = 0;
                for (size_t j = 0; v4[i][j] && k + 1 < sizeof(esc); j++) esc[k++] = v4[i][j];
                esc[k] = '\0';
                snprintf(obj, sizeof(obj), "{\"address\":\"%s\",\"family\":4}", esc);
                if (ok) ok = bputs(&b, obj) == 0;
            }
            for (int i = 0; i < n6 && ok; i++) {
                if (n4 > 0 || i > 0) ok = bputs(&b, ",") == 0;
                char obj[160];
                char esc[INET6_ADDRSTRLEN * 2];
                size_t k = 0;
                for (size_t j = 0; v6[i][j] && k + 1 < sizeof(esc); j++) esc[k++] = v6[i][j];
                esc[k] = '\0';
                snprintf(obj, sizeof(obj), "{\"address\":\"%s\",\"family\":6}", esc);
                if (ok) ok = bputs(&b, obj) == 0;
            }
            if (ok) ok = bputs(&b, "]") == 0;
        } else {
            ok = bputs(&b, "{\"res\":") == 0 &&
                 bput_obj_array(&b, v4, n4, 4) == 0;
        }
        if (ok && req->get_servers)
            ok = append_resolv_servers(&b) == 0;
        if (ok && bputs(&b, "}") == 0) built = 1;
        if (!built) {
            buf_clear_drop(&b);
            if (buf_init(&b, 64) == 0 &&
                bputs(&b, "{\"err\":\"DNS failed\"") == 0 &&
                (!req->get_servers || append_resolv_servers(&b) == 0) &&
                bputs(&b, "}") == 0)
                built = 1;
        }
        if (built) {
            req->reply->dns_json =
                strdup(b.data ? b.data : "{\"err\":\"DNS failed\"}");
            /* A failed strdup leaves dns_json NULL; drain_mail still sends a
             * fallback error reply and clears dns_inflight in that case. */
        }
        buf_free(&b);
    }
    tun_post_mail(a, req->reply);
    free(req);
    tun_release(a);
    return NULL;
}

static void handle_dns(tun_t *a, int is_call, long long cookie, json_value_t *msg) {
    if (a->dns_inflight >= TUN_MAX_DNS_INFLIGHT) {
        send_result(a, is_call, "dns", cookie, "{\"err\":\"DNS failed\"}");
        return;
    }
    dns_req_t *req = calloc(1, sizeof(*req));
    mail_item_t *reply = req ? calloc(1, sizeof(*reply)) : NULL;
    if (!req || !reply) {
        free(req);
        free(reply);
        send_result(a, is_call, "dns", cookie, "{\"err\":\"DNS failed\"}");
        return;
    }
    req->a = a;
    req->reply = reply;
    req->is_call = is_call;
    req->cookie = cookie;
    reply->kind = MAIL_DNS_REPLY;
    reply->is_call = is_call;
    snprintf(reply->cmd, sizeof(reply->cmd), "dns");
    reply->cookie = cookie;
    if (msg) {
        const char *domain = json_get_string(msg, "domain");
        if (domain) {
            req->has_domain = 1;
            if (strlen(domain) < sizeof(req->domain))
                snprintf(req->domain, sizeof(req->domain), "%s", domain);
            else
                req->domain[0] = '\0'; /* overlong names cannot resolve */
        }
        const char *rt = json_get_string(msg, "resolve_type");
        if (rt) {
            req->has_resolve_type = 1;
            snprintf(req->resolve_type, sizeof(req->resolve_type), "%s", rt);
        }
        req->get_servers = json_get_bool(msg, "get_servers");
    }
    a->dns_inflight++;
    tun_retain(a);
    pthread_t t;
    pthread_attr_t at;
    pthread_attr_init(&at);
    pthread_attr_setdetachstate(&at, PTHREAD_CREATE_DETACHED);
    pthread_attr_setstacksize(&at, 512 * 1024);
    if (pthread_create(&t, &at, tun_dns_thread, req) != 0) {
        pthread_attr_destroy(&at);
        a->dns_inflight--;
        free(req);
        mail_free(reply);
        send_result(a, is_call, "dns", cookie, "{\"err\":\"DNS failed\"}");
        tun_release(a);
        return;
    }
    pthread_attr_destroy(&at);
}

/* ===== Stream data paths ===== */

static void flush_stream_peer(tun_t *a, int idx) {
    tun_stream_t *s = &a->streams[idx];
    if (s->dead || !a->conn) return;
    while (sbuf_pending(&s->out) > 0) {
        uint64_t avail = UINT64_MAX;
        if (s->use_ack && s->win_enforce) {
            uint64_t inflight = s->win_sent >= s->win_acked
                              ? s->win_sent - s->win_acked : 0;
            avail = s->win_limit > inflight ? s->win_limit - inflight : 0;
            if (avail == 0) break;
        }
        size_t pend = sbuf_pending(&s->out);
        size_t chunk = pend > TUN_READ_BUF ? TUN_READ_BUF : pend;
        if (s->use_ack && s->win_enforce && (uint64_t)chunk > avail)
            chunk = (size_t)avail;
        if (chunk == 0) break;

        unsigned char frame[8 + TUN_READ_BUF];
        uint32_t v = htonl((uint32_t)s->vfd);
        memcpy(frame, &v, 4);
        memset(frame + 4, 0, 4);
        memcpy(frame + 8, s->out.data + s->out.off, chunk);
        if (s->use_ack) s->win_sent += (uint64_t)chunk;
        if (!ws_send_frame(a->conn, 0x2, frame, 8 + chunk)) {
            s->dead = 1;
            a->ws_dead = 1;
            return;
        }
        sbuf_consume(&s->out, chunk);
        uint64_t now = time_ms();
        s->last_activity_ms = now;
        __atomic_store_n(&a->w->last_activity_ms, now, __ATOMIC_RELAXED);
    }
}

static int stream_send_ack(tun_t *a, tun_stream_t *s, uint64_t ack) {
    char txt[96];
    snprintf(txt, sizeof(txt), "{\"vfd\":%d,\"ack\":%llu}",
             s->vfd, (unsigned long long)ack);
    if (send_text_tun(a, txt) != 0) {
        s->dead = 1;
        a->ws_dead = 1;
        return -1;
    }
    s->posted_ack = ack;
    return 0;
}

static void flush_stream_writes(tun_t *a, int idx) {
    tun_stream_t *s = &a->streams[idx];
    if (s->dead) return;
    if (s->is_udp) {
        /* `in` holds the peer datagram stream (2-byte BE length + payload).
         * Emit every complete datagram; an incomplete one stays queued. */
        int blocked = 0;
        while (sbuf_pending(&s->in) >= 2) {
            const unsigned char *p = s->in.data + s->in.off;
            size_t need = 2u + (((size_t)p[0] << 8) | (size_t)p[1]);
            if (sbuf_pending(&s->in) < need) break;
            ssize_t n = eapp_stream_send(s->stream, p + 2, need - 2);
            if (n > 0) {
                sbuf_consume(&s->in, need);
                uint64_t now = time_ms();
                s->last_activity_ms = now;
                __atomic_store_n(&a->w->last_activity_ms, now, __ATOMIC_RELAXED);
                s->downloaded += need - 2;
            } else if (n == 0) {
                blocked = 1;
                break;
            } else {
                s->dead = 1;
                break;
            }
        }
        if (s->dead) return;
        if (!blocked && s->use_ack && s->stream_bytes > s->posted_ack)
            (void)stream_send_ack(a, s, s->stream_bytes);
        return;
    }
    while (sbuf_pending(&s->in) > 0) {
        ssize_t n = eapp_stream_send(s->stream, s->in.data + s->in.off,
                                     sbuf_pending(&s->in));
        if (n > 0) {
            size_t un = (size_t)n;
            sbuf_consume(&s->in, un);
            uint64_t now = time_ms();
            s->last_activity_ms = now;
            __atomic_store_n(&a->w->last_activity_ms, now, __ATOMIC_RELAXED);
            int first_up = (s->dn_bytes == 0 && s->up_bytes == 0);
            s->up_bytes += un;
            if (first_up) stream_push_timeline(a, s, TL_UP_1B, now);
            s->downloaded += un;
        } else if (n == 0) {
            break;
        } else {
            s->dead = 1;
            break;
        }
    }
    if (!s->dead && s->use_ack && s->downloaded > s->posted_ack)
        (void)stream_send_ack(a, s, s->downloaded);
}

static const uint64_t DN_MILESTONES[4] = { 1, 1000, 10000, 100000 };
static const tl_kind_t DN_MILESTONE_KINDS[4] = {
    TL_DN_1B, TL_DN_1KB, TL_DN_10KB, TL_DN_100KB
};

static void read_stream_udp(tun_t *a, int idx) {
    tun_stream_t *s = &a->streams[idx];
    unsigned char buf[TUN_UDP_MAX_DGRAM];
    for (int iter = 0; iter < 4; iter++) {
        if (s->dead) break;
        size_t pend = sbuf_pending(&s->out);
        if (pend + 2u + TUN_UDP_MAX_DGRAM > TUN_STREAM_BUF_CAP) break;
        ssize_t n = eapp_stream_recv(s->stream, buf, sizeof(buf));
        if (n > 0) {
            size_t un = (size_t)n;
            uint64_t now = time_ms();
            s->last_activity_ms = now;
            __atomic_store_n(&a->w->last_activity_ms, now, __ATOMIC_RELAXED);
            s->dn_bytes += un;
            while (s->milestones_reached < 4 &&
                   s->dn_bytes >= DN_MILESTONES[s->milestones_reached]) {
                int mi = s->milestones_reached++;
                stream_push_timeline(a, s, DN_MILESTONE_KINDS[mi], now);
            }
            unsigned char len2[2] = {
                (unsigned char)((un >> 8) & 0xFFu),
                (unsigned char)(un & 0xFFu)
            };
            if (sbuf_append(&s->out, len2, 2, TUN_STREAM_BUF_CAP) != 0 ||
                sbuf_append(&s->out, buf, un, TUN_STREAM_BUF_CAP) != 0) {
                s->dead = 1;
                break;
            }
            flush_stream_peer(a, idx);
            if (s->dead) break;
        } else if (n == 0) {
            break;
        } else {
            s->dead = 1;
            break;
        }
    }
}

static void read_stream_socket(tun_t *a, int idx) {
    tun_stream_t *s = &a->streams[idx];
    if (s->dead) return;
    if (s->is_udp) {
        read_stream_udp(a, idx);
        return;
    }
    unsigned char tmp[TUN_READ_BUF];
    for (int iter = 0; iter < 16; iter++) {
        size_t pend = sbuf_pending(&s->out);
        if (pend >= TUN_STREAM_BUF_CAP) break;
        size_t room = TUN_STREAM_BUF_CAP - pend;
        size_t want = sizeof(tmp);
        if (want > room) want = room; /* backpressure, never overflow cap */
        ssize_t n = eapp_stream_recv(s->stream, tmp, want);
        if (n > 0) {
            size_t un = (size_t)n;
            uint64_t now = time_ms();
            s->last_activity_ms = now;
            __atomic_store_n(&a->w->last_activity_ms, now, __ATOMIC_RELAXED);
            s->dn_bytes += un;
            while (s->milestones_reached < 4 &&
                   s->dn_bytes >= DN_MILESTONES[s->milestones_reached]) {
                int mi = s->milestones_reached++;
                stream_push_timeline(a, s, DN_MILESTONE_KINDS[mi], now);
            }
            if (sbuf_append(&s->out, tmp, un, TUN_STREAM_BUF_CAP) != 0) {
                s->dead = 1;
                break;
            }
            flush_stream_peer(a, idx);
            if (s->dead) break;
        } else if (n == 0) {
            break;
        } else {
            s->dead = 1;
            break;
        }
    }
}

static void handle_binary(tun_t *a, const unsigned char *data, size_t len) {
    if (!data || len < 8) return;
    uint32_t v;
    memcpy(&v, data, 4);
    int vfd = (int)ntohl(v);
    int idx = stream_find(a, vfd);
    if (idx < 0) return;
    tun_stream_t *s = &a->streams[idx];
    uint64_t now = time_ms();
    __atomic_store_n(&a->w->last_activity_ms, now, __ATOMIC_RELAXED);

    if (s->use_ack && !s->win_size_announced) {
        s->win_size_announced = 1;
        char txt[96];
        snprintf(txt, sizeof(txt), "{\"vfd\":%d,\"win_size\":%llu}",
                 vfd, (unsigned long long)s->advertised_win_size);
        if (send_text_tun(a, txt) != 0) {
            s->dead = 1;
            a->ws_dead = 1;
            return;
        }
    }
    size_t plen = len - 8;
    if (plen == 0) return;
    if (sbuf_pending(&s->in) > 0) flush_stream_writes(a, idx);
    if (s->dead) return;
    if (s->is_udp) {
        if (s->dn_bytes == 0 && s->stream_bytes == 0)
            stream_push_timeline(a, s, TL_UP_1B, now);
        s->stream_bytes += plen;
    }
    if (sbuf_append(&s->in, data + 8, plen, TUN_STREAM_BUF_CAP) != 0) {
        log_debug("tunnel: stream vfd %d ingress queue full, closing", vfd);
        s->dead = 1;
        return;
    }
    s->last_activity_ms = now;
    flush_stream_writes(a, idx);
}

/* ===== Text frame handling ===== */

static void handle_mux_control(tun_t *a, json_value_t *root) {
    uint64_t vfd64 = 0;
    if (!json_u64_field(root, "vfd", &vfd64) || vfd64 > 0xFFFFFFFFULL) return;
    int vfd = (int)vfd64;
    int idx = stream_find(a, vfd);

    json_value_t *ackv = json_key(root, "ack");
    if (ackv && json_truthy(ackv)) {
        uint64_t ack = 0;
        if (idx >= 0 && a->streams[idx].use_ack &&
            json_value_u64(ackv, &ack) && ack > 0) {
            tun_stream_t *s = &a->streams[idx];
            if (ack > s->win_acked) s->win_acked = ack;
            s->win_enforce = 1;
        }
        return;
    }
    json_value_t *wv = json_key(root, "win_size");
    if (wv && json_truthy(wv)) {
        uint64_t ws = 0;
        if (idx >= 0 && a->streams[idx].use_ack &&
            json_value_u64(wv, &ws) && ws > 0)
            a->streams[idx].win_limit = ws;
        return;
    }
    json_value_t *fv = json_key(root, "fin");
    if (fv && json_truthy(fv)) {
        const char *err = json_get_string(root, "error");
        if (err)
            log_warn("tunnel: mux fin vfd %d error=%s", vfd, err);
        else
            log_debug("tunnel: mux fin vfd %d", vfd);
        close_vfd(a, vfd);
        return;
    }
}

static void send_tun_bad_request(tun_t *a, int is_call, long long cookie) {
    send_result(a, is_call, "tun", cookie, "{\"err\":\"bad tun request\"}");
}

static void fail_open_immediate(tun_t *a, int is_call, long long cookie,
                                int requested_vfd, int use_ack,
                                const char *error) {
    if (use_ack && requested_vfd > 0) stream_send_fin(a, requested_vfd);
    buf_t b;
    if (buf_init(&b, 128) == 0) {
        if (bputs(&b, "{\"err\":") == 0 && bput_json_str(&b, error) == 0 &&
            bputs(&b, "}") == 0)
            send_result(a, is_call, "tun", cookie, b.data);
        buf_free(&b);
    }
}

static int request_vfd_is_duplicate(tun_t *a, int requested_vfd) {
    if (requested_vfd <= 0) return 0;
    if (stream_find(a, requested_vfd) >= 0) return 1;
    return requested_vfd_pending(a, requested_vfd);
}

static void handle_tun(tun_t *a, int is_call, long long cookie, json_value_t *msg) {
    if (!msg || msg->type != JSON_OBJ) {
        send_tun_bad_request(a, is_call, cookie);
        return;
    }
    /* Mirror serde deserialization of the whole request: any malformed field
     * type is rejected before host/port/port-25/capacity checks. Unknown
     * fields stay allowed. */
    json_value_t *hostv = json_key(msg, "host");
    if (!hostv || hostv->type != JSON_STR || !hostv->u.str_val) {
        send_tun_bad_request(a, is_call, cookie);
        return;
    }
    const char *host = hostv->u.str_val;
    uint64_t port64 = 0;
    if (!json_u64_field(msg, "port", &port64) || port64 > 65535) {
        send_tun_bad_request(a, is_call, cookie);
        return;
    }
    int requested_vfd = 0;
    json_value_t *vfdv = json_key(msg, "vfd");
    if (vfdv && vfdv->type != JSON_NULL) {
        uint64_t v = 0;
        if (!json_value_u64(vfdv, &v) || v > 0x7FFFFFFFULL) {
            send_tun_bad_request(a, is_call, cookie);
            return;
        }
        requested_vfd = (int)v; /* 0 means auto */
    }
    const char *transport = NULL, *resolve_type = NULL, *local_addr = NULL;
    int has_transport = 0, has_resolve_type = 0, has_local_addr = 0;
    if (!json_opt_string(msg, "transport", &transport, &has_transport) ||
        !json_opt_string(msg, "resolve_type", &resolve_type, &has_resolve_type) ||
        !json_opt_string(msg, "local_addr", &local_addr, &has_local_addr)) {
        send_tun_bad_request(a, is_call, cookie);
        return;
    }
    int use_ack = 0;
    uint64_t advertised_win = TUN_DEFAULT_WIN_SIZE;
    json_value_t *optv = json_key(msg, "stream_opt");
    if (optv && optv->type != JSON_NULL) {
        if (optv->type != JSON_OBJ) {
            send_tun_bad_request(a, is_call, cookie);
            return;
        }
        json_value_t *uav = json_key(optv, "use_ack");
        if (uav) {
            if (uav->type != JSON_BOOL) {
                send_tun_bad_request(a, is_call, cookie);
                return;
            }
            use_ack = uav->u.bool_val ? 1 : 0;
        }
        json_value_t *wsv = json_key(optv, "win_size");
        if (wsv && wsv->type != JSON_NULL) {
            uint64_t ws = 0;
            if (!json_value_u64(wsv, &ws)) {
                send_tun_bad_request(a, is_call, cookie);
                return;
            }
            if (ws > 0) advertised_win = ws;
        }
    }

    if (!host[0] || port64 == 0) {
        send_tun_bad_request(a, is_call, cookie);
        return;
    }
    uint16_t port = (uint16_t)port64;
    if (port == 25) {
        send_result(a, is_call, "tun", cookie, "{\"err\":\"Blocked port 25\"}");
        return;
    }
    if (requested_vfd > 0 && requested_vfd > a->last_vfd)
        a->last_vfd = requested_vfd;

    reap_dead_streams(a);
    if (request_vfd_is_duplicate(a, requested_vfd) ||
        a->nstreams + active_openings_count(a) >= TUN_MAX_STREAMS) {
        send_result(a, is_call, "tun", cookie, "{\"err\":\"too many streams\"}");
        return;
    }

    int is_udp = has_transport && transport && strcmp(transport, "udp") == 0;
    json_value_t *skip = json_key(msg, "skip_local_addr");
    int use_local = has_local_addr && local_addr && local_addr[0] &&
                    !(skip && json_truthy(skip));
    if (use_local && strlen(local_addr) >= TUN_LOCAL_ADDR_MAX) {
        fail_open_immediate(a, is_call, cookie, requested_vfd, use_ack,
                            "Connection failed: invalid local_addr");
        return;
    }
    if (strlen(host) >= EAPP_MAX_HOSTNAME) {
        fail_open_immediate(a, is_call, cookie, requested_vfd, use_ack,
                            "DNS failed: name too long");
        return;
    }

    open_req_t *req = calloc(1, sizeof(*req));
    if (!req) {
        fail_open_immediate(a, is_call, cookie, requested_vfd, use_ack,
                            "too many streams");
        return;
    }
    req->a = a;
    req->is_call = is_call;
    req->cookie = cookie;
    req->requested_vfd = requested_vfd;
    req->use_ack = use_ack;
    req->advertised_win_size = advertised_win;
    req->is_udp = is_udp;
    snprintf(req->host, sizeof(req->host), "%s", host);
    req->port = port;
    if (has_resolve_type && resolve_type) {
        req->has_resolve_type = 1;
        snprintf(req->resolve_type, sizeof(req->resolve_type), "%s", resolve_type);
    }
    if (use_local) {
        req->has_local_addr = 1;
        snprintf(req->local_addr, sizeof(req->local_addr), "%s", local_addr);
    }

    pthread_mutex_lock(&a->w->conn_lock);
    req->direct = a->w->direct;
    req->ptype = a->w->proxy_type;
    snprintf(req->phost, sizeof(req->phost), "%s", a->w->proxy_host);
    req->pport = a->w->proxy_port;
    snprintf(req->puser, sizeof(req->puser), "%s", a->w->proxy_user);
    snprintf(req->ppass, sizeof(req->ppass), "%s", a->w->proxy_pass);
    pthread_mutex_unlock(&a->w->conn_lock);

    tun_opening_t *op = opening_add(a, requested_vfd, use_ack, advertised_win);
    if (!op) {
        free(req);
        fail_open_immediate(a, is_call, cookie, requested_vfd, use_ack,
                            "too many streams");
        return;
    }
    req->open_id = op->id;
    tun_retain(a);

    pthread_t t;
    pthread_attr_t at;
    pthread_attr_init(&at);
    pthread_attr_setdetachstate(&at, PTHREAD_CREATE_DETACHED);
    pthread_attr_setstacksize(&at, 512 * 1024);
    if (pthread_create(&t, &at, tun_opener_thread, req) != 0) {
        pthread_attr_destroy(&at);
        tun_opening_t *still = opening_find(a, req->open_id);
        if (still) still->active = 0;
        free(req);
        tun_release(a);
        fail_open_immediate(a, is_call, cookie, requested_vfd, use_ack,
                            "connect failed");
        return;
    }
    pthread_attr_destroy(&at);
}

static void handle_text(tun_t *a, char *text) {
    json_value_t *root = json_parse(text);
    if (!root) return;
    if (root->type != JSON_OBJ) {
        json_free(root);
        return;
    }
    __atomic_store_n(&a->w->last_activity_ms, time_ms(), __ATOMIC_RELAXED);

    int has_envelope = (json_key(root, "cmd") != NULL ||
                        json_key(root, "type") != NULL);
    if (!has_envelope) {
        if (json_key(root, "vfd") != NULL) handle_mux_control(a, root);
        json_free(root);
        return;
    }

    const char *type = json_get_string(root, "type");
    int is_call = 1;
    if (type) {
        if (strcmp(type, "ipc_call") == 0) is_call = 1;
        else if (strcmp(type, "ipc_post") == 0) is_call = 0;
        else { json_free(root); return; } /* ipc_result/ipc_error/unknown */
    }
    const char *cmd = json_get_string(root, "cmd");
    if (!cmd) { json_free(root); return; }
    long long cookie = (long long)json_get_number(root, "cookie", 0);
    json_value_t *msg = envelope_msg(root);

    if (strcmp(cmd, "tunnel_init") == 0) {
        buf_t b;
        if (buf_init(&b, 1024) == 0) {
            if (bputs(&b, "{\"arch\":") == 0 &&
                bput_json_str(&b, EAPP_ARCH) == 0 &&
                bputs(&b, ",\"release\":\"debian_12_") == 0 &&
                bputs(&b, EAPP_ARCH) == 0 &&
                bputs(&b, "\",\"platform\":\"node\",\"sdk_version\":") == 0 &&
                bput_json_str(&b, EAPP_VERSION) == 0 &&
                bputs(&b, ",\"version\":") == 0 &&
                bput_json_str(&b, EAPP_VERSION) == 0 &&
                bputs(&b, ",\"idle\":true,\"confdir\":\"/etc/earnapp\",") == 0 &&
                bputs(&b, "\"old_cid\":") == 0 &&
                (a->cid[0] ? bput_json_str(&b, a->cid)
                           : bputs(&b, "null")) == 0 &&
                bputs(&b, ",\"dca\":false,\"is_tv\":false,") == 0 &&
                bputs(&b, "\"cid\":") == 0 &&
                bput_json_str(&b, a->cid) == 0 &&
                bputs(&b, ",\"appid\":") == 0 &&
                bput_json_str(&b, EAPP_APPID) == 0 &&
                bputs(&b, ",\"partnerid\":\"luminati\",\"uuid\":") == 0 &&
                bput_json_str(&b, a->w->uuid) == 0 &&
                bputs(&b, ",\"ifname\":\"eth0\",\"usage\":{},") == 0 &&
                bputs(&b, "\"ifs\":[{\"name\":\"eth0\",\"addr\":\"0.0.0.0\"}]}") == 0)
                send_result(a, is_call, cmd, cookie, b.data);
            buf_free(&b);
        }
    } else if (strcmp(cmd, "status_get") == 0) {
        device_status_t st;
        status_sample(&st);
        st.num_streams = atomic_load(&a->w->active_streams);
        char body[2048];
        if (status_build_get_reply(&st, body, sizeof(body)) == 0)
            send_result(a, is_call, cmd, cookie, body);
        else
            send_result(a, is_call, cmd, cookie, "{\"idle\":false}");
    } else if (strcmp(cmd, "dns") == 0) {
        handle_dns(a, is_call, cookie, msg);
    } else if (strcmp(cmd, "tun") == 0) {
        handle_tun(a, is_call, cookie, msg);
    } else if (strcmp(cmd, "tun_close") == 0) {
        int vfd = 0;
        if (msg) {
            uint64_t v = 0;
            if (json_u64_field(msg, "vfd", &v) && v > 0 && v <= 0x7FFFFFFFULL)
                vfd = (int)v;
        }
        if (vfd > 0) close_vfd(a, vfd);
        send_result(a, is_call, cmd, cookie, "{}");
    } else {
        send_result(a, is_call, cmd, cookie, "null");
    }
    json_free(root);
}

/* ===== Mail processing inside the tunnel loop ===== */

static int resolve_stream_vfd(tun_t *a, int requested_vfd, int *out_vfd) {
    reap_dead_streams(a);
    if (a->nstreams >= TUN_MAX_STREAMS) return -1;
    if (requested_vfd > 0) {
        if (stream_find(a, requested_vfd) >= 0) return -1;
        *out_vfd = requested_vfd;
        return 0;
    }
    if (a->last_vfd >= 2147483647) return -1;
    int candidate = a->last_vfd + 1;
    for (int attempts = 0; attempts <= TUN_MAX_STREAMS + 1; attempts++) {
        if (candidate <= 0 || candidate == 2147483647) return -1;
        if (stream_find(a, candidate) < 0 &&
            !requested_vfd_pending(a, candidate)) {
            a->last_vfd = candidate;
            *out_vfd = candidate;
            return 0;
        }
        candidate++;
    }
    return -1;
}

static void process_mail_opened(tun_t *a, mail_item_t *m) {
    tun_opening_t *op = opening_find(a, m->open_id);
    if (!op) {
        /* Opening was cancelled by tun_close/mux fin while connecting. */
        return;
    }
    int requested_vfd = op->requested_vfd;
    int use_ack = op->use_ack;
    uint64_t advertised_win = op->advertised_win_size;
    op->active = 0;

    int vfd = 0;
    if (resolve_stream_vfd(a, requested_vfd, &vfd) != 0) {
        if (use_ack && requested_vfd > 0) stream_send_fin(a, requested_vfd);
        send_result(a, m->is_call, "tun", m->cookie,
                    "{\"err\":\"too many streams\"}");
        return;
    }
    if (a->nstreams >= TUN_MAX_STREAMS) return;

    tun_stream_t *s = &a->streams[a->nstreams];
    memset(s, 0, sizeof(*s));
    s->stream = m->stream;
    m->stream = NULL; /* ownership transferred */
    int sfd = eapp_stream_fd_of(s->stream);
    if (sfd >= 0) {
        int flags = fcntl(sfd, F_GETFL, 0);
        if (flags >= 0) fcntl(sfd, F_SETFL, flags | O_NONBLOCK);
    }
    s->vfd = vfd;
    s->is_udp = m->is_udp;
    s->use_ack = use_ack;
    s->advertised_win_size = advertised_win;
    s->win_limit = TUN_DEFAULT_WIN_SIZE;
    s->win_acked = 0;
    s->win_sent = 0;
    s->win_enforce = 0;
    memcpy(s->tl, m->tl, (size_t)m->tl_count * sizeof(tl_point_t));
    s->tl_count = m->tl_count;
    s->tl_reported = m->tl_count; /* open result carries these */
    s->last_activity_ms = time_ms();
    a->nstreams++;
    atomic_fetch_add(&a->w->active_streams, 1);

    buf_t body;
    if (buf_init(&body, 256) == 0) {
        char head[64];
        snprintf(head, sizeof(head), "{\"vfd\":%d,\"timeline\":", vfd);
        int ok = bputs(&body, head) == 0 &&
                 bput_timeline(&body, s->tl, 0, s->tl_count) == 0 &&
                 bputs(&body, ",\"sock_opt\":{\"port\":") == 0;
        char portbuf[16];
        snprintf(portbuf, sizeof(portbuf), "%d", m->port);
        if (ok) ok = bputs(&body, portbuf) == 0 &&
                     bputs(&body, ",\"host\":") == 0 &&
                     bput_json_str(&body, m->resolved_ip) == 0;
        if (ok && m->has_local_addr)
            ok = bputs(&body, ",\"localAddress\":") == 0 &&
                 bput_json_str(&body, m->local_addr) == 0;
        if (ok) ok = bputs(&body, "}}") == 0;
        if (ok)
            send_result(a, m->is_call, "tun", m->cookie, body.data);
        buf_free(&body);
    }
    log_info("Worker %s: tun vfd %d -> %s:%d (%s)", a->w->uuid, vfd,
             m->resolved_ip, m->port, m->has_local_addr ? m->local_addr : "-");
}

static void process_mail_failed(tun_t *a, mail_item_t *m) {
    tun_opening_t *op = opening_find(a, m->open_id);
    if (!op) return;
    int requested_vfd = op->requested_vfd;
    int use_ack = op->use_ack;
    op->active = 0;
    if (use_ack && requested_vfd > 0) stream_send_fin(a, requested_vfd);
    buf_t b;
    if (buf_init(&b, 160) == 0) {
        if (bputs(&b, "{\"err\":") == 0 && bput_json_str(&b, m->error) == 0 &&
            bputs(&b, "}") == 0)
            send_result(a, m->is_call, "tun", m->cookie, b.data);
        buf_free(&b);
    }
    log_warn("Worker %s: tun open failed: %s", a->w->uuid, m->error);
}

static void drain_mail(tun_t *a) {
    mail_item_t *m;
    while ((m = tun_take_mail(a)) != NULL) {
        switch (m->kind) {
        case MAIL_OPENED:     process_mail_opened(a, m); break;
        case MAIL_OPEN_FAILED: process_mail_failed(a, m); break;
        case MAIL_DNS_REPLY:
            if (a->dns_inflight > 0) a->dns_inflight--;
            send_result(a, m->is_call, "dns", m->cookie,
                        m->dns_json ? m->dns_json : "{\"err\":\"DNS failed\"}");
            break;
        default: break;
        }
        mail_free(m);
    }
}

/* ===== Agent tunnel session thread ===== */

static void tun_account_failure(worker_t *w, int direct) {
    if (direct || daemon_shutting_down()) return;
    int fails = atomic_fetch_add(&w->tunnel_fails, 1) + 1;
    /* Two consecutive agent-edge failures mean this exit cannot carry the
     * data plane either: leave it promptly instead of burning five attempts. */
    if (fails >= 2) {
        int rotated = proxy_rotate_for_tunnel(w);
        if (rotated)
            log_warn("Worker %s (w%d): tunnel keeps failing, rotated exit",
                     w->uuid, w->worker_id);
        atomic_store(&w->tunnel_fails, 0);
    }
}

/* Read and dispatch every complete WS frame currently available. Callers only
 * invoke this when the socket is readable or leftover bytes are buffered.
 * Returns 0 on success, -1 when the agent session must end. */
static int ws_drain_frames(tun_t *a) {
    for (;;) {
        if (!a->conn) return -1;
        int op = 0;
        buf_t pl;
        if (buf_init(&pl, 2048) != 0) return -1;
        int rr = ws_recv_frame(a->conn, &op, &pl, 5);
        if (rr == -2) { buf_free(&pl); return 0; }
        if (rr == 0) {
            int code = -1;
            if (op == 0x8 && pl.len >= 2)
                code = ((unsigned char)pl.data[0] << 8) |
                       (unsigned char)pl.data[1];
            log_warn("Worker %s (w%d): agent WS close code=%d",
                     a->w->uuid, a->w->worker_id, code);
            buf_free(&pl);
            return -1;
        }
        if (rr < 0) {
            log_warn("Worker %s: agent read error", a->w->uuid);
            buf_free(&pl);
            return -1;
        }
        if (op == 0x1) {
            if (pl.len > 0) {
                char *text = malloc(pl.len + 1);
                if (text) {
                    memcpy(text, pl.data, pl.len);
                    text[pl.len] = '\0';
                    handle_text(a, text);
                    free(text);
                }
            }
        } else if (op == 0x2) {
            handle_binary(a, (const unsigned char *)pl.data, pl.len);
        }
        buf_free(&pl);
        if (a->ws_dead) return -1;
        int more = 0;
        if (a->conn && a->conn->ssl && SSL_pending(a->conn->ssl) > 0) more = 1;
        if (a->conn && a->conn->ws_pending.len > 0) more = 1;
        if (!more) return 0;
    }
}

static void *tun_thread(void *arg) {
    tun_job_t *job = (tun_job_t *)arg;
    worker_t *w = job->w;
    tun_t *a = calloc(1, sizeof(*a));
    if (!a) {
        atomic_fetch_sub(&w->tunnels, 1);
        free(job);
        return NULL;
    }
    a->w = w;
    a->wake_rd = -1;
    a->wake_wr = -1;
    a->last_vfd = 1;
    int was_up = 0; /* fleet gauge only tracks tunnels that reached UP */
    atomic_init(&a->refs, 1);
    pthread_mutex_init(&a->mail_mu, NULL);
    a->last_ping_ms = time_ms();

    pthread_mutex_lock(&w->conn_lock);
    snprintf(a->cid, sizeof(a->cid), "%s", w->cid);
    int direct = w->direct;
    proxy_type_t ptype = w->proxy_type;
    char phost[EAPP_MAX_HOSTNAME];
    snprintf(phost, sizeof(phost), "%s", w->proxy_host);
    uint16_t pport = w->proxy_port;
    char puser[128], ppass[128];
    snprintf(puser, sizeof(puser), "%s", w->proxy_user);
    snprintf(ppass, sizeof(ppass), "%s", w->proxy_pass);
    pthread_mutex_unlock(&w->conn_lock);

    int pfd[2];
    if (pipe(pfd) != 0) {
        log_warn("Worker %s: pipe failed for tunnel", w->uuid);
        tun_account_failure(w, direct);
        goto done_early;
    }
    fcntl(pfd[0], F_SETFL, fcntl(pfd[0], F_GETFL, 0) | O_NONBLOCK);
    fcntl(pfd[1], F_SETFL, fcntl(pfd[1], F_GETFL, 0) | O_NONBLOCK);
    fcntl(pfd[0], F_SETFD, FD_CLOEXEC);
    fcntl(pfd[1], F_SETFD, FD_CLOEXEC);
    a->wake_rd = pfd[0];
    a->wake_wr = pfd[1];

    const char *sni = job->sni[0] ? job->sni : job->host;
    if (!direct && !phost[0])
        log_warn("Worker %s: agent tunnel skipped: no proxy", w->uuid);
    else {
        a->ctx = tls_ctx_create(1, 1);
        if (a->ctx) {
            proxy_route_t route = {
                .type = ptype,
                .host = phost,
                .port = pport,
                .user = puser[0] ? puser : NULL,
                .pass = ppass[0] ? ppass : NULL,
            };
            a->conn = proxy_tls_dial(a->ctx, direct ? NULL : &route,
                                     job->host, sni, (uint16_t)job->port,
                                     TUN_CONNECT_TIMEOUT_S);
            if (!a->conn) {
                tls_ctx_free(a->ctx);
                a->ctx = NULL;
            }
        }
    }
    if (a->conn && !ws_handshake(a->conn, job->host, "/", "", "")) {
        log_warn("Worker %s: agent WS upgrade rejected by %s", w->uuid, job->host);
        tls_close(a->conn);
        a->conn = NULL;
        tls_ctx_free(a->ctx);
        a->ctx = NULL;
    }
    if (!a->conn) {
        tun_account_failure(w, direct);
        log_warn("Worker %s: agent tunnel to %s:%d failed", w->uuid,
                 job->host, job->port);
        goto cleanup;
    }

    atomic_store(&w->tunnel_fails, 0);
    worker_stat_tunnel_up();
    was_up = 1;
    log_info("Worker %s (w%d): agent tunnel UP %s:%d (%s)", w->uuid,
             w->worker_id,
             job->host, job->port, sni);

    uint64_t started_ms = time_ms();
    int running = 1;
    while (running && !daemon_shutting_down()) {
        drain_mail(a);
        if (a->ws_dead) break;
        if (a->conn && (a->conn->ws_pending.len > 0 ||
                        (a->conn->ssl && SSL_pending(a->conn->ssl) > 0))) {
            if (ws_drain_frames(a) != 0) { running = 0; break; }
        }
        reap_dead_streams(a);
        /* TLS-backed proxy streams can retain decoded bytes in OpenSSL's
         * buffer with no new socket event; drain them before sleeping. */
        for (int i = 0; i < a->nstreams; i++) {
            tun_stream_t *s = &a->streams[i];
            if (s->dead || !s->stream || !eapp_stream_has_pending(s->stream))
                continue;
            size_t outp = sbuf_pending(&s->out);
            if (s->is_udp) {
                if (outp + 2u + TUN_UDP_MAX_DGRAM <= TUN_STREAM_BUF_CAP)
                    read_stream_socket(a, i);
            } else if (outp < TUN_STREAM_BUF_CAP) {
                read_stream_socket(a, i);
            }
        }

        struct pollfd pfds[2 + TUN_MAX_STREAMS];
        int tags[2 + TUN_MAX_STREAMS];
        nfds_t nf = 0;
        pfds[nf].fd = a->wake_rd;
        pfds[nf].events = POLLIN;
        pfds[nf].revents = 0;
        tags[nf++] = -1;
        if (a->conn) {
            int cfd = tls_poll_fd(a->conn);
            if (cfd >= 0) {
                pfds[nf].fd = cfd;
                pfds[nf].events = POLLIN;
                pfds[nf].revents = 0;
                tags[nf++] = -2;
            }
        }
        for (int i = 0; i < a->nstreams && nf < (nfds_t)(2 + TUN_MAX_STREAMS); i++) {
            tun_stream_t *s = &a->streams[i];
            if (s->dead) continue;
            short ev = 0;
            size_t outp = sbuf_pending(&s->out);
            if (s->is_udp) {
                if (outp + 2u + TUN_UDP_MAX_DGRAM <= TUN_STREAM_BUF_CAP)
                    ev |= POLLIN;
                size_t inp = sbuf_pending(&s->in);
                if (inp >= 2) {
                    const unsigned char *p = s->in.data + s->in.off;
                    size_t need = 2u + (((size_t)p[0] << 8) | (size_t)p[1]);
                    if (inp >= need) ev |= POLLOUT;
                }
            } else {
                if (outp < TUN_STREAM_BUF_CAP) ev |= POLLIN;
                if (sbuf_pending(&s->in) > 0) ev |= POLLOUT;
            }
            int sfd = eapp_stream_fd_of(s->stream);
            if (!ev || sfd < 0) continue;
            pfds[nf].fd = sfd;
            pfds[nf].events = ev;
            pfds[nf].revents = 0;
            tags[nf++] = s->vfd;
        }

        int pr = poll(pfds, nf, 500);
        if (pr < 0) {
            if (errno == EINTR) continue;
            break;
        }

        for (nfds_t pi = 0; pi < nf && pr > 0; pi++) {
            if (!pfds[pi].revents) continue;
            int tag = tags[pi];
            if (tag == -1) {
                unsigned char tmp[64];
                while (read(a->wake_rd, tmp, sizeof(tmp)) > 0) {}
            } else if (tag == -2) {
                if (ws_drain_frames(a) != 0) running = 0;
            } else {
                int idx = stream_find(a, tag);
                if (idx < 0) continue;
                short rev = pfds[pi].revents;
                if (rev & POLLOUT)
                    flush_stream_writes(a, idx);
                idx = stream_find(a, tag);
                if (idx >= 0 && (rev & (POLLIN | POLLHUP | POLLERR)))
                    read_stream_socket(a, idx);
                idx = stream_find(a, tag);
                if (idx >= 0)
                    flush_stream_peer(a, idx);
            }
            if (!running) break;
        }

        drain_mail(a);
        for (int i = 0; i < a->nstreams; i++)
            if (!a->streams[i].dead) flush_stream_peer(a, i);

        uint64_t now = time_ms();
        for (int i = 0; i < a->nstreams; i++) {
            tun_stream_t *s = &a->streams[i];
            if (!s->dead && !s->is_udp && now > s->last_activity_ms &&
                now - s->last_activity_ms > TUN_STREAM_IDLE_MS) {
                log_debug("tunnel: stream vfd %d idle timeout", s->vfd);
                s->dead = 1;
            }
        }
        reap_dead_streams(a);

        if (now > a->last_ping_ms && now - a->last_ping_ms >= 30000) {
            if (!ws_send_frame(a->conn, 0x9, "", 0)) {
                a->ws_dead = 1;
                break;
            }
            a->last_ping_ms = now;
        }
        if (a->ws_dead) break;
        if (now - started_ms >= TUN_LIFETIME_MS) {
            log_info("Worker %s: agent tunnel lifetime reached, reconnecting",
                     w->uuid);
            break;
        }
    }

cleanup:
    for (int i = 0; i < a->nstreams; i++) {
        stream_free(&a->streams[i]);
        atomic_fetch_sub(&w->active_streams, 1);
    }
    a->nstreams = 0;
    {
        mail_item_t *m;
        while ((m = tun_take_mail(a)) != NULL) mail_free(m);
    }
    if (a->conn && !a->ws_dead) {
        static const unsigned char close_1000[2] = { 0x03, 0xe8 };
        (void)ws_send_frame(a->conn, 0x8, close_1000, sizeof(close_1000));
    }
    if (a->conn) { tls_close(a->conn); a->conn = NULL; }
    if (a->ctx) { tls_ctx_free(a->ctx); a->ctx = NULL; }
    if (was_up) worker_stat_tunnel_down();
    log_info("Worker %s: agent tunnel down %s:%d", w->uuid, job->host, job->port);

done_early:
    tun_release(a);
    atomic_fetch_sub(&w->tunnels, 1);
    free(job);
    return NULL;
}

void tunnel_start(worker_t *w, const char *host, int port, const char *sni) {
    if (!w || !host || !host[0] || port <= 0 || port > 65535) return;
    int cur = atomic_load(&w->tunnels);
    for (;;) {
        if (cur >= TUN_MAX_PER_WORKER) {
            log_debug("Worker %s: tunnel cap reached (%d), ignoring connect to %s:%d",
                      w->uuid, cur, host, port);
            return;
        }
        if (atomic_compare_exchange_weak(&w->tunnels, &cur, cur + 1))
            break;
    }
    tun_job_t *job = calloc(1, sizeof(*job));
    if (!job) {
        atomic_fetch_sub(&w->tunnels, 1);
        return;
    }
    job->w = w;
    snprintf(job->host, sizeof(job->host), "%s", host);
    job->port = port;
    snprintf(job->sni, sizeof(job->sni), "%s",
             (sni && sni[0]) ? sni : host);
    pthread_t t;
    pthread_attr_t at;
    pthread_attr_init(&at);
    pthread_attr_setdetachstate(&at, PTHREAD_CREATE_DETACHED);
    pthread_attr_setstacksize(&at, 512 * 1024);
    if (pthread_create(&t, &at, tun_thread, job) != 0) {
        pthread_attr_destroy(&at);
        atomic_fetch_sub(&w->tunnels, 1);
        free(job);
        return;
    }
    pthread_attr_destroy(&at);
}
