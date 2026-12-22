#define _GNU_SOURCE
#include "eapp.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdarg.h>
#include <unistd.h>
#include <fcntl.h>
#include <errno.h>
#include <time.h>
#include <pthread.h>
#include <poll.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/select.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <arpa/inet.h>
#include <netdb.h>
#include <openssl/ssl.h>
#include <openssl/err.h>
#include <openssl/x509v3.h>
#include <openssl/sha.h>
#include <openssl/evp.h>
#include <openssl/rand.h>

/* ===== Buffer =====
 * Invariant: when data != NULL, capacity is the number of payload bytes that
 * fit, data[len] is always '\0', and len <= capacity. This lets callers treat
 * every buffer as a C string without poking at capacity themselves. */

int buf_init(buf_t *buf, size_t initial_cap) {
    if (!buf) return -1;
    size_t cap = initial_cap ? initial_cap : 64;
    if (cap > SIZE_MAX - 1) return -1;
    buf->data = malloc(cap + 1);
    if (!buf->data) {
        buf->len = 0;
        buf->capacity = 0;
        return -1;
    }
    buf->data[0] = '\0';
    buf->len = 0;
    buf->capacity = cap;
    return 0;
}

void buf_free(buf_t *buf) {
    if (!buf) return;
    free(buf->data);
    buf->data = NULL;
    buf->len = 0;
    buf->capacity = 0;
}

int buf_append(buf_t *buf, const void *data, size_t len) {
    if (!buf) return -1;
    if (len == 0) {
        /* Appending nothing still guarantees an allocated, terminated buffer. */
        if (!buf->data) return buf_init(buf, 64);
        return 0;
    }
    if (!data) return -1;
    if (len > SIZE_MAX - 1 - buf->len) return -1;

    size_t need = buf->len + len;
    if (!buf->data || need > buf->capacity) {
        size_t new_cap = buf->capacity ? buf->capacity : 64;
        while (new_cap < need) {
            if (new_cap > (SIZE_MAX - 1) / 2) { new_cap = need; break; }
            new_cap *= 2;
        }
        if (new_cap > SIZE_MAX - 1) return -1;
        void *new_data = realloc(buf->data, new_cap + 1);
        if (!new_data) return -1;
        buf->data = new_data;
        buf->capacity = new_cap;
    }
    memcpy(buf->data + buf->len, data, len);
    buf->len = need;
    buf->data[buf->len] = '\0';
    return 0;
}

int buf_append_str(buf_t *buf, const char *str) {
    if (!str) return 0;
    return buf_append(buf, str, strlen(str));
}

void buf_clear_drop(buf_t *buf) {
    if (!buf) return;
    buf->len = 0;
    if (buf->data) buf->data[0] = '\0';
}

const char *buf_cstr(const buf_t *buf) {
    if (!buf || !buf->data) return "";
    return buf->data;
}

/* ===== DNS Resolution =====
 * Primary path is the system resolver (getaddrinfo: multi-A, honors hosts and
 * platform DNS caching). If it returns nothing we fall back to raw DNS over
 * UDP against public resolvers, with a validating parser and a small TTL
 * cache so repeated lookups for proxy/tunnel hosts do not block workers. */

#define DNS_MAX_CACHE 64
#define DNS_MAX_IPS 4
#define DNS_UDP_TIMEOUT_MS 1500

typedef struct {
    char host[EAPP_MAX_HOSTNAME];
    char ips[DNS_MAX_IPS][16];
    size_t count;
    uint64_t expires_ms;
    int used;
} dns_cache_entry_t;

static dns_cache_entry_t g_dns_cache[DNS_MAX_CACHE];
static pthread_mutex_t g_dns_cache_mutex = PTHREAD_MUTEX_INITIALIZER;
/* Serializes network lookups so 25 workers asking for the same host at once
 * collapse into one query instead of a thundering herd. */
static pthread_mutex_t g_dns_resolve_mutex = PTHREAD_MUTEX_INITIALIZER;

void dns_cache_clear(void) {
    pthread_mutex_lock(&g_dns_cache_mutex);
    memset(g_dns_cache, 0, sizeof(g_dns_cache));
    pthread_mutex_unlock(&g_dns_cache_mutex);
}

size_t dns_cache_size(void) {
    size_t n = 0;
    pthread_mutex_lock(&g_dns_cache_mutex);
    for (size_t i = 0; i < DNS_MAX_CACHE; i++) if (g_dns_cache[i].used) n++;
    pthread_mutex_unlock(&g_dns_cache_mutex);
    return n;
}

static int dns_cache_lookup(const char *host, char ips[][16], size_t max,
                            size_t *count, int *found) {
    *count = 0;
    *found = 0;
    uint64_t now = time_ms();
    int ok = 0;
    pthread_mutex_lock(&g_dns_cache_mutex);
    for (size_t i = 0; i < DNS_MAX_CACHE; i++) {
        dns_cache_entry_t *e = &g_dns_cache[i];
        if (!e->used) continue;
        if (e->expires_ms <= now) { e->used = 0; continue; }
        if (strcasecmp(e->host, host) != 0) continue;
        size_t n = e->count < max ? e->count : max;
        for (size_t k = 0; k < n; k++) {
            memcpy(ips[k], e->ips[k], 16);
        }
        *count = n;
        *found = 1;
        ok = 1;
        break;
    }
    pthread_mutex_unlock(&g_dns_cache_mutex);
    return ok ? 0 : -1;
}

static void dns_cache_store(const char *host, char ips[][16], size_t count,
                            uint32_t ttl) {
    if (!host || !count || ttl == 0) return;
    if (ttl > 3600) ttl = 3600;
    if (ttl < 1) ttl = 1;
    uint64_t expires = time_ms() + (uint64_t)ttl * 1000ULL;
    if (count > DNS_MAX_IPS) count = DNS_MAX_IPS;

    pthread_mutex_lock(&g_dns_cache_mutex);
    /* Replace an existing entry for this host, else reuse a free/expired slot,
     * else evict the soonest-expiring entry. */
    dns_cache_entry_t *slot = NULL;
    uint64_t oldest = UINT64_MAX;
    for (size_t i = 0; i < DNS_MAX_CACHE; i++) {
        dns_cache_entry_t *e = &g_dns_cache[i];
        if (e->used && strcasecmp(e->host, host) == 0) { slot = e; break; }
        if (!e->used) { slot = e; break; }
        if (e->expires_ms < oldest) { oldest = e->expires_ms; slot = e; }
    }
    if (slot) {
        memset(slot, 0, sizeof(*slot));
        snprintf(slot->host, sizeof(slot->host), "%s", host);
        for (size_t k = 0; k < count; k++)
            memcpy(slot->ips[k], ips[k], 16);
        slot->count = count;
        slot->expires_ms = expires;
        slot->used = 1;
    }
    pthread_mutex_unlock(&g_dns_cache_mutex);
}

/* Build a wire-format query into pkt. Returns length or -1 on invalid name. */
static int dns_build_query(const char *hostname, uint16_t tid, unsigned char *pkt,
                           size_t pkt_len) {
    if (!hostname || !hostname[0]) return -1;
    size_t hlen = strlen(hostname);
    if (hlen > 253) return -1;
    if (pkt_len < 12 + hlen + 2 + 4) return -1;

    size_t pos = 0;
    pkt[pos++] = (unsigned char)(tid >> 8);
    pkt[pos++] = (unsigned char)(tid & 0xFF);
    pkt[pos++] = 0x01;  /* RD */
    pkt[pos++] = 0x00;
    pkt[pos++] = 0x00; pkt[pos++] = 0x01;  /* QDCOUNT = 1 */
    pkt[pos++] = 0x00; pkt[pos++] = 0x00;  /* ANCOUNT = 0 */
    pkt[pos++] = 0x00; pkt[pos++] = 0x00;  /* NSCOUNT = 0 */
    pkt[pos++] = 0x00; pkt[pos++] = 0x00;  /* ARCOUNT = 0 */

    const char *p = hostname;
    while (*p) {
        const char *dot = strchr(p, '.');
        size_t len = dot ? (size_t)(dot - p) : strlen(p);
        if (len == 0 || len > 63) return -1;
        if (pos + 1 + len + 5 > pkt_len) return -1;
        pkt[pos++] = (unsigned char)len;
        memcpy(pkt + pos, p, len);
        pos += len;
        if (dot) {
            if (dot[1] == '\0') break; /* tolerate trailing dot */
            p = dot + 1;
        } else {
            break;
        }
    }
    pkt[pos++] = 0x00;
    pkt[pos++] = 0x00; pkt[pos++] = 0x01;  /* QTYPE = A */
    pkt[pos++] = 0x00; pkt[pos++] = 0x01;  /* QCLASS = IN */
    return (int)pos;
}

/* Skip a possibly-compressed DNS name starting at pos. Returns 0 and stores
 * the offset immediately after the name in *next on success. Rejects loops,
 * forward pointers, reserved label bits and out-of-bounds labels. */
static int dns_skip_name(const unsigned char *msg, size_t len, size_t pos,
                         size_t *next) {
    size_t p = pos;
    int jumped = 0;
    int labels = 0;
    while (p < len) {
        unsigned char c = msg[p];
        if (c == 0) {
            p++;
            if (!jumped && next) *next = p;
            return 0;
        }
        if ((c & 0xC0) == 0xC0) {
            if (p + 1 >= len) return -1;
            if (!jumped) { if (next) *next = p + 2; jumped = 1; }
            size_t ptr = ((size_t)(c & 0x3F) << 8) | msg[p + 1];
            /* Pointers must point strictly backwards; this also makes loops
             * impossible because the offset decreases on every jump. */
            if (ptr >= p || ptr >= len) return -1;
            p = ptr;
            if (++labels > 127) return -1;
            continue;
        }
        if (c & 0xC0) return -1; /* 0x40/0x80 reserved label types */
        if (c > 63) return -1;
        if (p + 1 + c > len) return -1;
        p += 1 + (size_t)c;
        if (++labels > 127) return -1;
    }
    return -1;
}

/* Parse a DNS response packet and extract A records. Validates the TXID, QR
 * bit, RCODE and bounds of every section. Exposed in eapp.h for unit tests. */
int dns_parse_response(const unsigned char *pkt, size_t len, uint16_t expect_tid,
                       char ips[][16], size_t max_ips, size_t *count,
                       uint32_t *ttl) {
    if (count) *count = 0;
    if (ttl) *ttl = 0;
    if (!pkt || len < 12 || !ips || !count) return -1;

    uint16_t tid = (uint16_t)((pkt[0] << 8) | pkt[1]);
    if (tid != expect_tid) return -1;
    uint16_t flags = (uint16_t)((pkt[2] << 8) | pkt[3]);
    if (!(flags & 0x8000)) return -1;           /* must be a response */
    if ((flags & 0x000F) != 0) return -1;       /* RCODE != NOERROR */
    if (flags & 0x0200) return -1;              /* truncated: retry elsewhere */

    uint16_t qd = (uint16_t)((pkt[4] << 8) | pkt[5]);
    uint16_t an = (uint16_t)((pkt[6] << 8) | pkt[7]);
    size_t pos = 12;

    for (uint16_t i = 0; i < qd; i++) {
        size_t next = 0;
        if (dns_skip_name(pkt, len, pos, &next) != 0) return -1;
        if (next + 4 > len) return -1;
        pos = next + 4;
    }

    size_t found = 0;
    uint32_t min_ttl = UINT32_MAX;
    for (uint16_t i = 0; i < an; i++) {
        size_t next = 0;
        if (dns_skip_name(pkt, len, pos, &next) != 0) return -1;
        if (next + 10 > len) return -1;
        pos = next;
        uint16_t type = (uint16_t)((pkt[pos] << 8) | pkt[pos + 1]);
        uint16_t cls = (uint16_t)((pkt[pos + 2] << 8) | pkt[pos + 3]);
        uint32_t rttl = ((uint32_t)pkt[pos + 4] << 24) | ((uint32_t)pkt[pos + 5] << 16) |
                        ((uint32_t)pkt[pos + 6] << 8) | (uint32_t)pkt[pos + 7];
        uint16_t rdlen = (uint16_t)((pkt[pos + 8] << 8) | pkt[pos + 9]);
        pos += 10;
        if (pos + rdlen > len) return -1;

        if (type == 1 && cls == 1 && rdlen == 4) {
            if (found < max_ips) {
                snprintf(ips[found], 16, "%u.%u.%u.%u",
                         pkt[pos], pkt[pos + 1], pkt[pos + 2], pkt[pos + 3]);
                int dup = 0;
                for (size_t k = 0; k < found; k++)
                    if (strcmp(ips[k], ips[found]) == 0) { dup = 1; break; }
                if (!dup) found++;
            }
            if (rttl < min_ttl) min_ttl = rttl;
        }
        pos += rdlen;
    }

    if (found == 0) return -1;
    *count = found;
    if (ttl) *ttl = (min_ttl == UINT32_MAX) ? 60 : min_ttl;
    return 0;
}

static int dns_query_a_multi_udp(const char *hostname, const char *dns_server,
                                 char ips[][16], size_t max_ips, size_t *count,
                                 uint32_t *ttl_out) {
    *count = 0;
    if (daemon_shutting_down()) return -1;
    int sock = socket(AF_INET, SOCK_DGRAM, 0);
    if (sock < 0) return -1;

    struct sockaddr_in dns_addr = {0};
    dns_addr.sin_family = AF_INET;
    dns_addr.sin_port = htons(53);
    if (inet_pton(AF_INET, dns_server, &dns_addr.sin_addr) <= 0) {
        close(sock);
        return -1;
    }

    unsigned char rnd[2] = {0, 0};
    if (RAND_bytes(rnd, sizeof(rnd)) != 1)
        rnd[0] = (unsigned char)(time(NULL) ^ getpid());
    uint16_t tid = (uint16_t)((rnd[0] << 8) | rnd[1]);

    unsigned char pkt[512];
    int qlen = dns_build_query(hostname, tid, pkt, sizeof(pkt));
    if (qlen < 0) { close(sock); return -1; }

    if (daemon_shutting_down()) { close(sock); return -1; }
    if (sendto(sock, pkt, (size_t)qlen, 0,
               (struct sockaddr *)&dns_addr, sizeof(dns_addr)) < 0) {
        close(sock);
        return -1;
    }

    unsigned char resp[1500];
    uint64_t deadline = time_ms() + DNS_UDP_TIMEOUT_MS;
    for (;;) {
        if (daemon_shutting_down()) { close(sock); return -1; }
        uint64_t now = time_ms();
        if (now >= deadline) break;
        /* Poll in short slices so daemon shutdown is observed promptly. */
        uint64_t remain = deadline - now;
        int slice = remain > 250 ? 250 : (int)remain;
        struct pollfd pfd = { .fd = sock, .events = POLLIN };
        int pr = poll(&pfd, 1, slice);
        if (pr < 0) {
            if (errno == EINTR) continue;
            break;
        }
        if (pr == 0) continue; /* slice timeout: re-check deadline/shutdown */
        struct sockaddr_in from = {0};
        socklen_t fromlen = sizeof(from);
        ssize_t rlen = recvfrom(sock, resp, sizeof(resp), 0,
                                (struct sockaddr *)&from, &fromlen);
        if (rlen < 0) {
            if (errno == EINTR) continue;
            break;
        }
        if (from.sin_addr.s_addr != dns_addr.sin_addr.s_addr ||
            from.sin_port != dns_addr.sin_port)
            continue;
        size_t n = 0;
        uint32_t ttl = 0;
        if (dns_parse_response(resp, (size_t)rlen, tid, ips, max_ips, &n, &ttl) == 0) {
            *count = n;
            if (ttl_out) *ttl_out = ttl;
            close(sock);
            return 0;
        }
        /* Wrong TXID or malformed packet: keep waiting until deadline, our
         * genuine answer may still arrive. */
    }
    close(sock);
    return -1;
}

/* System resolver: gather IPv4 addresses. Returns count (0 on failure). */
static size_t dns_system_lookup(const char *hostname, char ips[][16], size_t max) {
    struct addrinfo hints = {0}, *res = NULL;
    hints.ai_family = AF_INET;
    hints.ai_socktype = SOCK_STREAM;
    if (getaddrinfo(hostname, NULL, &hints, &res) != 0 || !res) return 0;

    size_t found = 0;
    for (struct addrinfo *ai = res; ai && found < max; ai = ai->ai_next) {
        if (ai->ai_family != AF_INET || !ai->ai_addr) continue;
        char buf[INET_ADDRSTRLEN] = {0};
        struct sockaddr_in *sin = (struct sockaddr_in *)ai->ai_addr;
        if (!inet_ntop(AF_INET, &sin->sin_addr, buf, sizeof(buf))) continue;
        int dup = 0;
        for (size_t k = 0; k < found; k++)
            if (strcmp(ips[k], buf) == 0) { dup = 1; break; }
        if (dup) continue;
        snprintf(ips[found], 16, "%s", buf);
        found++;
    }
    freeaddrinfo(res);
    return found;
}

static int dns_resolve_cached(const char *hostname, char ips[][16], size_t max,
                              size_t *count) {
    if (!hostname || !hostname[0] || !ips || !count) return -1;
    if (max == 0) { *count = 0; return -1; }
    *count = 0;

    int found = 0;
    size_t cached_n = 0;
    char cached[DNS_MAX_IPS][16] = {{0}};
    (void)dns_cache_lookup(hostname, cached, sizeof(cached) / sizeof(cached[0]),
                           &cached_n, &found);
    if (found) {
        size_t n = cached_n < max ? cached_n : max;
        for (size_t i = 0; i < n; i++) memcpy(ips[i], cached[i], 16);
        *count = n;
        return 0;
    }

    pthread_mutex_lock(&g_dns_resolve_mutex);
    /* Re-check after acquiring the lookup lock: another thread may have just
     * populated the cache for this host. */
    found = 0;
    cached_n = 0;
    memset(cached, 0, sizeof(cached));
    (void)dns_cache_lookup(hostname, cached, sizeof(cached) / sizeof(cached[0]),
                           &cached_n, &found);
    if (found) {
        size_t n = cached_n < max ? cached_n : max;
        for (size_t i = 0; i < n; i++) memcpy(ips[i], cached[i], 16);
        *count = n;
        pthread_mutex_unlock(&g_dns_resolve_mutex);
        return 0;
    }
    if (daemon_shutting_down()) {
        pthread_mutex_unlock(&g_dns_resolve_mutex);
        return -1;
    }

    char tmp[DNS_MAX_IPS][16] = {{0}};
    size_t n = dns_system_lookup(hostname, tmp, DNS_MAX_IPS);
    uint32_t ttl = 60;
    if (n == 0 && !daemon_shutting_down()) {
        static const char *dns_servers[] = {"8.8.8.8", "1.1.1.1", "9.9.9.9"};
        for (size_t i = 0; i < sizeof(dns_servers) / sizeof(dns_servers[0]); i++) {
            if (daemon_shutting_down()) break;
            if (dns_query_a_multi_udp(hostname, dns_servers[i], tmp, DNS_MAX_IPS,
                                      &n, &ttl) == 0 && n > 0)
                break;
        }
    } else if (n > 0) {
        log_debug("DNS(system): %s -> %s", hostname, tmp[0]);
    }

    if (n > 0) dns_cache_store(hostname, tmp, n, ttl);
    if (n > 0) {
        size_t take = n < max ? n : max;
        for (size_t i = 0; i < take; i++) memcpy(ips[i], tmp[i], 16);
        *count = take;
        log_debug("DNS: %s -> %s (%zu records)", hostname, ips[0], n);
    }
    pthread_mutex_unlock(&g_dns_resolve_mutex);
    if (n == 0) {
        log_warn("DNS: failed to resolve %s", hostname);
        return -1;
    }
    return 0;
}

int dns_resolve_a(const char *hostname, char *ip_out, size_t ip_out_len) {
    if (!hostname || !ip_out || ip_out_len == 0) return -1;

    /* Already an IPv4 literal. */
    struct in_addr addr;
    if (inet_pton(AF_INET, hostname, &addr) == 1) {
        snprintf(ip_out, ip_out_len, "%s", hostname);
        return 0;
    }

    char ips[DNS_MAX_IPS][16] = {{0}};
    size_t n = 0;
    if (dns_resolve_cached(hostname, ips, DNS_MAX_IPS, &n) != 0 || n == 0)
        return -1;
    snprintf(ip_out, ip_out_len, "%s", ips[0]);
    return 0;
}

int dns_resolve_a_multi(const char *hostname, char **ips, size_t max_ips, size_t *count) {
    if (!hostname || !ips || !count || max_ips == 0) return -1;
    *count = 0;

    char tmp[DNS_MAX_IPS][16] = {{0}};
    size_t n = 0;
    struct in_addr addr;
    if (inet_pton(AF_INET, hostname, &addr) == 1) {
        snprintf(tmp[0], sizeof(tmp[0]), "%s", hostname);
        n = 1;
    } else if (dns_resolve_cached(hostname, tmp, DNS_MAX_IPS, &n) != 0) {
        return -1;
    }

    size_t take = n < max_ips ? n : max_ips;
    for (size_t i = 0; i < take; i++) {
        ips[i] = strdup(tmp[i]);
        if (!ips[i]) {
            for (size_t k = 0; k < i; k++) { free(ips[k]); ips[k] = NULL; }
            return -1;
        }
        (*count)++;
    }
    return *count > 0 ? 0 : -1;
}

/* ===== JSON Parser ===== */

#define JSON_MAX_DEPTH 64

typedef struct {
    const char *p;
    int depth;
} jparse_t;

static void json_skip_ws(jparse_t *j) {
    while (*j->p == ' ' || *j->p == '\t' || *j->p == '\n' || *j->p == '\r') j->p++;
}

static json_value_t *json_parse_value(jparse_t *j);

static int hex_val(char c) {
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    return -1;
}

static int json_parse_hex4(const char *p, uint32_t *out) {
    uint32_t v = 0;
    for (int i = 0; i < 4; i++) {
        int h = hex_val(p[i]);
        if (h < 0) return -1;
        v = (v << 4) | (uint32_t)h;
    }
    *out = v;
    return 0;
}

static int json_utf8_put(char *dst, uint32_t cp) {
    if (cp <= 0x7F) {
        dst[0] = (char)cp;
        return 1;
    }
    if (cp <= 0x7FF) {
        dst[0] = (char)(0xC0 | (cp >> 6));
        dst[1] = (char)(0x80 | (cp & 0x3F));
        return 2;
    }
    if (cp <= 0xFFFF) {
        dst[0] = (char)(0xE0 | (cp >> 12));
        dst[1] = (char)(0x80 | ((cp >> 6) & 0x3F));
        dst[2] = (char)(0x80 | (cp & 0x3F));
        return 3;
    }
    if (cp <= 0x10FFFF) {
        dst[0] = (char)(0xF0 | (cp >> 18));
        dst[1] = (char)(0x80 | ((cp >> 12) & 0x3F));
        dst[2] = (char)(0x80 | ((cp >> 6) & 0x3F));
        dst[3] = (char)(0x80 | (cp & 0x3F));
        return 4;
    }
    return -1;
}

/* Parse a JSON string token. Returns a JSON_STR value or NULL. */
static json_value_t *json_parse_string(jparse_t *j) {
    if (*j->p != '"') return NULL;
    const char *start = j->p + 1;
    const char *q = start;
    while (*q && *q != '"') {
        unsigned char c = (unsigned char)*q;
        if (c < 0x20) return NULL;          /* unescaped control char */
        if (c == '\\') {
            q++;
            if (!*q) return NULL;
            if (*q == 'u') {
                uint32_t cp;
                if (json_parse_hex4(q + 1, &cp) != 0) return NULL;
                q += 5;
                if (cp >= 0xD800 && cp <= 0xDBFF) {
                    /* high surrogate must be followed by a low surrogate */
                    if (q[0] != '\\' || q[1] != 'u') return NULL;
                    uint32_t lo;
                    if (json_parse_hex4(q + 2, &lo) != 0) return NULL;
                    if (lo < 0xDC00 || lo > 0xDFFF) return NULL;
                    q += 6;
                } else if (cp >= 0xDC00 && cp <= 0xDFFF) {
                    return NULL;
                }
                continue;
            }
            if (!strchr("\"\\/bfnrt", *q)) return NULL;
            q++;
            continue;
        }
        q++;
    }
    if (*q != '"') return NULL;

    size_t raw_len = (size_t)(q - start);
    char *unescaped = malloc(raw_len + 1);
    if (!unescaped) return NULL;
    char *dst = unescaped;
    const char *src = start;
    while (src < q) {
        if (*src == '\\') {
            src++;
            switch (*src) {
                case 'n': *dst++ = '\n'; src++; break;
                case 't': *dst++ = '\t'; src++; break;
                case 'r': *dst++ = '\r'; src++; break;
                case 'b': *dst++ = '\b'; src++; break;
                case 'f': *dst++ = '\f'; src++; break;
                case '"': *dst++ = '"'; src++; break;
                case '\\': *dst++ = '\\'; src++; break;
                case '/': *dst++ = '/'; src++; break;
                case 'u': {
                    uint32_t cp = 0;
                    json_parse_hex4(src + 1, &cp);
                    src += 5;
                    if (cp >= 0xD800 && cp <= 0xDBFF) {
                        uint32_t lo = 0;
                        json_parse_hex4(src + 2, &lo);
                        src += 6;
                        cp = 0x10000 + ((cp - 0xD800) << 10) + (lo - 0xDC00);
                    }
                    int n = json_utf8_put(dst, cp);
                    if (n < 0) { free(unescaped); return NULL; }
                    dst += n;
                    break;
                }
                default: free(unescaped); return NULL;
            }
        } else {
            *dst++ = *src++;
        }
    }
    *dst = '\0';

    json_value_t *v = calloc(1, sizeof(json_value_t));
    if (!v) { free(unescaped); return NULL; }
    v->type = JSON_STRING;
    v->u.str_val = unescaped;
    j->p = q + 1;
    return v;
}

static int json_validate_number(const char *p, const char **end_out) {
    const char *s = p;
    if (*s == '-') s++;
    if (*s == '0') {
        s++;
        if (*s >= '0' && *s <= '9') return -1; /* leading zero */
    } else if (*s >= '1' && *s <= '9') {
        while (*s >= '0' && *s <= '9') s++;
    } else {
        return -1;
    }
    if (*s == '.') {
        s++;
        if (!(*s >= '0' && *s <= '9')) return -1;
        while (*s >= '0' && *s <= '9') s++;
    }
    if (*s == 'e' || *s == 'E') {
        s++;
        if (*s == '+' || *s == '-') s++;
        if (!(*s >= '0' && *s <= '9')) return -1;
        while (*s >= '0' && *s <= '9') s++;
    }
    *end_out = s;
    return 0;
}

static json_value_t *json_parse_number(jparse_t *j) {
    const char *end = NULL;
    if (json_validate_number(j->p, &end) != 0) return NULL;
    char *tmp = malloc((size_t)(end - j->p) + 1);
    if (!tmp) return NULL;
    memcpy(tmp, j->p, (size_t)(end - j->p));
    tmp[end - j->p] = '\0';
    char *stop = NULL;
    double val = strtod(tmp, &stop);
    int bad = (stop == tmp || *stop != '\0');
    free(tmp);
    if (bad) return NULL;
    /* JSON has no NaN/Inf; overflow to infinity is rejected. */
    if (val != val || val > 1.7976931348623157e308 || val < -1.7976931348623157e308)
        return NULL;

    json_value_t *v = calloc(1, sizeof(json_value_t));
    if (!v) return NULL;
    v->type = JSON_NUMBER;
    v->u.num_val = val;
    j->p = end;
    return v;
}

static json_value_t *json_parse_object(jparse_t *j) {
    if (*j->p != '{') return NULL;
    if (j->depth >= JSON_MAX_DEPTH) return NULL;
    j->p++;
    j->depth++;

    json_value_t *v = calloc(1, sizeof(json_value_t));
    if (!v) { j->depth--; return NULL; }
    v->type = JSON_OBJECT;

    json_skip_ws(j);
    if (*j->p == '}') { j->p++; j->depth--; return v; }

    for (;;) {
        json_skip_ws(j);
        if (*j->p != '"') goto fail;
        json_value_t *key = json_parse_string(j);
        if (!key) goto fail;

        json_skip_ws(j);
        if (*j->p != ':') { json_free(key); goto fail; }
        j->p++;

        json_value_t *val = json_parse_value(j);
        if (!val) { json_free(key); goto fail; }

        if (v->u.object.count >= v->u.object.capacity) {
            size_t ncap = v->u.object.capacity ? v->u.object.capacity * 2 : 8;
            char **nk = realloc(v->u.object.keys, ncap * sizeof(char *));
            if (!nk) { json_free(key); json_free(val); goto fail; }
            v->u.object.keys = nk;
            json_value_t **nv = realloc(v->u.object.values, ncap * sizeof(json_value_t *));
            if (!nv) { json_free(key); json_free(val); goto fail; }
            v->u.object.values = nv;
            v->u.object.capacity = ncap;
        }
        v->u.object.keys[v->u.object.count] = key->u.str_val;
        v->u.object.values[v->u.object.count] = val;
        v->u.object.count++;
        free(key); /* key struct only; its string moved into the object */

        json_skip_ws(j);
        if (*j->p == ',') { j->p++; continue; }
        if (*j->p == '}') { j->p++; j->depth--; return v; }
        goto fail;
    }

fail:
    j->depth--;
    json_free(v);
    return NULL;
}

static json_value_t *json_parse_array(jparse_t *j) {
    if (*j->p != '[') return NULL;
    if (j->depth >= JSON_MAX_DEPTH) return NULL;
    j->p++;
    j->depth++;

    json_value_t *v = calloc(1, sizeof(json_value_t));
    if (!v) { j->depth--; return NULL; }
    v->type = JSON_ARRAY;

    json_skip_ws(j);
    if (*j->p == ']') { j->p++; j->depth--; return v; }

    for (;;) {
        json_value_t *item = json_parse_value(j);
        if (!item) goto fail;

        if (v->u.array.count >= v->u.array.capacity) {
            size_t ncap = v->u.array.capacity ? v->u.array.capacity * 2 : 8;
            json_value_t **ni = realloc(v->u.array.items, ncap * sizeof(json_value_t *));
            if (!ni) { json_free(item); goto fail; }
            v->u.array.items = ni;
            v->u.array.capacity = ncap;
        }
        v->u.array.items[v->u.array.count++] = item;

        json_skip_ws(j);
        if (*j->p == ',') { j->p++; continue; }
        if (*j->p == ']') { j->p++; j->depth--; return v; }
        goto fail;
    }

fail:
    j->depth--;
    json_free(v);
    return NULL;
}

static json_value_t *json_parse_value(jparse_t *j) {
    json_skip_ws(j);
    char c = *j->p;
    if (c == '\0') return NULL;

    if (c == 'n' && strncmp(j->p, "null", 4) == 0) {
        j->p += 4;
        json_value_t *v = calloc(1, sizeof(json_value_t));
        if (!v) return NULL;
        v->type = JSON_NULL;
        return v;
    }
    if (c == 't' && strncmp(j->p, "true", 4) == 0) {
        j->p += 4;
        json_value_t *v = calloc(1, sizeof(json_value_t));
        if (!v) return NULL;
        v->type = JSON_BOOL;
        v->u.bool_val = 1;
        return v;
    }
    if (c == 'f' && strncmp(j->p, "false", 5) == 0) {
        j->p += 5;
        json_value_t *v = calloc(1, sizeof(json_value_t));
        if (!v) return NULL;
        v->type = JSON_BOOL;
        v->u.bool_val = 0;
        return v;
    }
    if (c == '"') return json_parse_string(j);
    if (c == '{') return json_parse_object(j);
    if (c == '[') return json_parse_array(j);
    if (c == '-' || (c >= '0' && c <= '9')) return json_parse_number(j);
    return NULL;
}

json_value_t *json_parse(const char *str) {
    if (!str) return NULL;
    jparse_t j = { .p = str, .depth = 0 };
    json_value_t *v = json_parse_value(&j);
    if (!v) return NULL;
    json_skip_ws(&j);
    if (*j.p != '\0') {
        json_free(v);
        return NULL;
    }
    return v;
}

void json_free(json_value_t *v) {
    if (!v) return;
    switch (v->type) {
        case JSON_STRING: free(v->u.str_val); break;
        case JSON_ARRAY:
            for (size_t i = 0; i < v->u.array.count; i++) json_free(v->u.array.items[i]);
            free(v->u.array.items); break;
        case JSON_OBJECT:
            for (size_t i = 0; i < v->u.object.count; i++) {
                free(v->u.object.keys[i]);
                json_free(v->u.object.values[i]);
            }
            free(v->u.object.keys);
            free(v->u.object.values); break;
        default: break;
    }
    free(v);
}

const char *json_get_string(json_value_t *obj, const char *key) {
    if (!obj || obj->type != JSON_OBJECT || !key) return NULL;
    for (size_t i = 0; i < obj->u.object.count; i++) {
        if (strcmp(obj->u.object.keys[i], key) == 0) {
            json_value_t *v = obj->u.object.values[i];
            return (v && v->type == JSON_STRING) ? v->u.str_val : NULL;
        }
    }
    return NULL;
}

int json_get_int(json_value_t *obj, const char *key) {
    if (!obj || obj->type != JSON_OBJECT || !key) return 0;
    for (size_t i = 0; i < obj->u.object.count; i++) {
        if (strcmp(obj->u.object.keys[i], key) == 0) {
            json_value_t *v = obj->u.object.values[i];
            if (!v) return 0;
            if (v->type == JSON_NUMBER) return (int)v->u.num_val;
            if (v->type == JSON_STRING) return atoi(v->u.str_val);
            return 0;
        }
    }
    return 0;
}

double json_get_number(json_value_t *obj, const char *key, double def) {
    if (!obj || obj->type != JSON_OBJECT || !key) return def;
    for (size_t i = 0; i < obj->u.object.count; i++) {
        if (strcmp(obj->u.object.keys[i], key) != 0) continue;
        json_value_t *v = obj->u.object.values[i];
        if (!v) return def;
        if (v->type == JSON_NUMBER) return v->u.num_val;
        if (v->type == JSON_STRING) {
            char *end = NULL;
            double d = strtod(v->u.str_val, &end);
            if (end == v->u.str_val || *end != '\0') return def;
            if (d != d) return def;
            return d;
        }
        return def;
    }
    return def;
}

int json_get_bool(json_value_t *obj, const char *key) {
    if (!obj || obj->type != JSON_OBJECT || !key) return 0;
    for (size_t i = 0; i < obj->u.object.count; i++) {
        if (strcmp(obj->u.object.keys[i], key) == 0) {
            json_value_t *v = obj->u.object.values[i];
            if (!v) return 0;
            /* Real JSON booleans (true/false) parse to JSON_BOOL. */
            if (v->type == JSON_BOOL) return v->u.bool_val;
            /* Tolerate string-encoded booleans ("true"/"1"). */
            if (v->type == JSON_STRING)
                return (strcmp(v->u.str_val, "true") == 0 || strcmp(v->u.str_val, "1") == 0);
            return 0;
        }
    }
    return 0;
}

json_value_t *json_get_object(json_value_t *obj, const char *key) {
    if (!obj || obj->type != JSON_OBJECT || !key) return NULL;
    for (size_t i = 0; i < obj->u.object.count; i++) {
        if (strcmp(obj->u.object.keys[i], key) == 0) {
            return obj->u.object.values[i];
        }
    }
    return NULL;
}

json_value_t *json_get_array(json_value_t *obj, const char *key) {
    return json_get_object(obj, key);
}

size_t json_array_size(json_value_t *arr) {
    return (arr && arr->type == JSON_ARRAY) ? arr->u.array.count : 0;
}

json_value_t *json_array_get(json_value_t *arr, size_t idx) {
    return (arr && arr->type == JSON_ARRAY && idx < arr->u.array.count) ? arr->u.array.items[idx] : NULL;
}

/* ===== JSON Stringify ===== */

static int json_stringify_str(const char *s, buf_t *buf) {
    if (buf_append_str(buf, "\"") != 0) return -1;
    for (const unsigned char *p = (const unsigned char *)s; *p; p++) {
        unsigned char c = *p;
        char esc[8];
        switch (c) {
            case '"': if (buf_append_str(buf, "\\\"") != 0) return -1; break;
            case '\\': if (buf_append_str(buf, "\\\\") != 0) return -1; break;
            case '\b': if (buf_append_str(buf, "\\b") != 0) return -1; break;
            case '\f': if (buf_append_str(buf, "\\f") != 0) return -1; break;
            case '\n': if (buf_append_str(buf, "\\n") != 0) return -1; break;
            case '\r': if (buf_append_str(buf, "\\r") != 0) return -1; break;
            case '\t': if (buf_append_str(buf, "\\t") != 0) return -1; break;
            default:
                if (c < 0x20) {
                    snprintf(esc, sizeof(esc), "\\u%04x", c);
                    if (buf_append_str(buf, esc) != 0) return -1;
                } else if (buf_append(buf, &c, 1) != 0) {
                    return -1;
                }
                break;
        }
    }
    return buf_append_str(buf, "\"");
}

int json_append_string(buf_t *buf, const char *s) {
    if (!buf || !s) return -1;
    return json_stringify_str(s, buf);
}

static int json_stringify_val(json_value_t *v, buf_t *buf, int depth);

static int json_stringify_obj(json_value_t *v, buf_t *buf, int depth) {
    if (buf_append_str(buf, "{") != 0) return -1;
    for (size_t i = 0; i < v->u.object.count; i++) {
        if (i > 0 && buf_append_str(buf, ",") != 0) return -1;
        if (json_stringify_str(v->u.object.keys[i], buf) != 0) return -1;
        if (buf_append_str(buf, ":") != 0) return -1;
        if (json_stringify_val(v->u.object.values[i], buf, depth + 1) != 0) return -1;
    }
    return buf_append_str(buf, "}");
}

static int json_stringify_arr(json_value_t *v, buf_t *buf, int depth) {
    if (buf_append_str(buf, "[") != 0) return -1;
    for (size_t i = 0; i < v->u.array.count; i++) {
        if (i > 0 && buf_append_str(buf, ",") != 0) return -1;
        if (json_stringify_val(v->u.array.items[i], buf, depth + 1) != 0) return -1;
    }
    return buf_append_str(buf, "]");
}

static int json_stringify_val(json_value_t *v, buf_t *buf, int depth) {
    if (depth > JSON_MAX_DEPTH) return -1;
    if (!v) return buf_append_str(buf, "null");
    switch (v->type) {
        case JSON_NULL: return buf_append_str(buf, "null");
        case JSON_BOOL: return buf_append_str(buf, v->u.bool_val ? "true" : "false");
        case JSON_NUMBER: {
            char tmp[64];
            double d = v->u.num_val;
            if (d != d || d > 1.7976931348623157e308 || d < -1.7976931348623157e308)
                return buf_append_str(buf, "null");
            snprintf(tmp, sizeof(tmp), "%.17g", d);
            return buf_append_str(buf, tmp);
        }
        case JSON_STRING: return json_stringify_str(v->u.str_val ? v->u.str_val : "", buf);
        case JSON_ARRAY: return json_stringify_arr(v, buf, depth);
        case JSON_OBJECT: return json_stringify_obj(v, buf, depth);
    }
    return -1;
}

char *json_stringify(json_value_t *v) {
    buf_t buf;
    if (buf_init(&buf, 256) != 0) return NULL;
    if (json_stringify_val(v, &buf, 0) != 0) {
        buf_free(&buf);
        return NULL;
    }
    char *result = malloc(buf.len + 1);
    if (!result) { buf_free(&buf); return NULL; }
    memcpy(result, buf.data, buf.len + 1);
    buf_free(&buf);
    return result;
}
