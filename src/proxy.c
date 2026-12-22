#define _GNU_SOURCE
#include "eapp.h"
#include <zlib.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <time.h>
#include <pthread.h>
#include <ctype.h>
#include <sys/socket.h>
#include <netinet/in.h>
#include <arpa/inet.h>
#include <netdb.h>
#include <fcntl.h>
#include <errno.h>
#include <regex.h>
#include <openssl/ssl.h>
#include <openssl/err.h>
#include <openssl/sha.h>
#include <openssl/evp.h>
#include <openssl/rand.h>

#define _GNU_SOURCE


#include <zlib.h>

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <time.h>
#include <pthread.h>
#include <sys/socket.h>
#include <netinet/in.h>
#include <arpa/inet.h>
#include <netdb.h>
#include <fcntl.h>
#include <errno.h>
#include <ctype.h>
#include <regex.h>
#include <openssl/sha.h>
#include <openssl/evp.h>

/* ===== Proxy Pool - Fetch Sources ===== */

static const char *proxy_sources[] = {
    "https://raw.githubusercontent.com/TheSpeedX/PROXY-List/master/http.txt",
    "https://raw.githubusercontent.com/TheSpeedX/PROXY-List/master/socks5.txt",
    "https://raw.githubusercontent.com/monosans/proxy-list/main/proxies/http.txt",
    "https://raw.githubusercontent.com/monosans/proxy-list/main/proxies/socks5.txt",
    "https://raw.githubusercontent.com/proxifly/free-proxy-list/main/proxies/http.txt",
    "https://raw.githubusercontent.com/proxifly/free-proxy-list/main/proxies/socks5.txt",
    "https://raw.githubusercontent.com/hookzof/socks5_list/master/proxy.txt",
    "https://raw.githubusercontent.com/ShiftyTR/Proxy-List/master/http.txt",
    "https://raw.githubusercontent.com/ShiftyTR/Proxy-List/master/socks5.txt",
    "https://raw.githubusercontent.com/sunny9577/proxy-scraper/main/proxies/http.txt",
    "https://raw.githubusercontent.com/sunny9577/proxy-scraper/main/proxies/socks5.txt",
    "https://raw.githubusercontent.com/rdavydov/proxy-list/main/proxies/http.txt",
    "https://raw.githubusercontent.com/rdavydov/proxy-list/main/proxies/socks5.txt",
    "https://raw.githubusercontent.com/jetkai/proxy-list/main/online-proxies/txt/proxies-http.txt",
    "https://raw.githubusercontent.com/jetkai/proxy-list/main/online-proxies/txt/proxies-socks5.txt",
    "https://raw.githubusercontent.com/roosterkid/openproxylist/main/HTTP_RAW.txt",
    "https://raw.githubusercontent.com/roosterkid/openproxylist/main/SOCKS5_RAW.txt",
    "https://raw.githubusercontent.com/mmpx12/proxy-list/master/http.txt",
    "https://raw.githubusercontent.com/mmpx12/proxy-list/master/socks5.txt",
    "https://raw.githubusercontent.com/prxos/free-proxy-list/main/http.txt",
    "https://raw.githubusercontent.com/prxos/free-proxy-list/main/socks5.txt",
    "https://api.proxyscrape.com/v2/?request=getproxies&protocol=http&timeout=10000&country=all&ssl=all&anonymity=all",
    "https://api.proxyscrape.com/v2/?request=getproxies&protocol=socks5&timeout=10000&country=all&ssl=all&anonymity=all",
    "https://www.proxy-list.download/api/v1/get?type=http",
    "https://www.proxy-list.download/api/v1/get?type=socks5",
    "https://proxylist.geonode.com/api/proxy-list?limit=500&page=1&sort_by=lastChecked&sort_type=desc&protocols=http",
    "https://proxylist.geonode.com/api/proxy-list?limit=500&page=1&sort_by=lastChecked&sort_type=desc&protocols=socks5",
    "https://openproxylist.xyz/http.txt",
    "https://openproxylist.xyz/socks5.txt",
    "https://raw.githubusercontent.com/Zaeem20/FREE_PROXIES_LIST/master/http.txt",
    "https://raw.githubusercontent.com/Zaeem20/FREE_PROXIES_LIST/master/socks5.txt",
    "https://raw.githubusercontent.com/UptimerBot/proxy-list/main/proxies/http.txt",
    "https://raw.githubusercontent.com/UptimerBot/proxy-list/main/proxies/socks5.txt",
    "https://raw.githubusercontent.com/ErcinDedeoglu/proxies/main/proxies/http.txt",
    "https://raw.githubusercontent.com/ErcinDedeoglu/proxies/main/proxies/socks5.txt",
    "https://raw.githubusercontent.com/Anonym0usWork1221/Free-Proxies/main/proxies/http.txt",
    "https://raw.githubusercontent.com/Anonym0usWork1221/Free-Proxies/main/proxies/socks5.txt",
    "https://raw.githubusercontent.com/proxy4parsing/proxy-list/main/http.txt",
    "https://raw.githubusercontent.com/proxy4parsing/proxy-list/main/socks5.txt",
    "https://raw.githubusercontent.com/VoileLab/proxy-list/main/http.txt",
    "https://raw.githubusercontent.com/VoileLab/proxy-list/main/socks5.txt",
    "https://raw.githubusercontent.com/officialputuid/KangProxy/KangProxy/http/http.txt",
    "https://raw.githubusercontent.com/officialputuid/KangProxy/KangProxy/socks5/socks5.txt",
    "https://raw.githubusercontent.com/ahmedshafik/proxy-list/main/http.txt",
    "https://raw.githubusercontent.com/ahmedshafik/proxy-list/main/socks5.txt",
    "https://raw.githubusercontent.com/mertguvencli/http-proxy-list/main/proxy-list/data.txt",
    "https://raw.githubusercontent.com/mertguvencli/socks5-proxy-list/main/proxy-list/data.txt",
    "https://raw.githubusercontent.com/saisuiu/Lion/main/http.txt",
    "https://raw.githubusercontent.com/saisuiu/Lion/main/socks5.txt",
    "https://raw.githubusercontent.com/hookzof/socks5_list/main/socks5.txt",
    "https://raw.githubusercontent.com/monalisa56/proxy-list/main/http.txt",
    "https://raw.githubusercontent.com/monalisa56/proxy-list/main/socks5.txt",
    "https://raw.githubusercontent.com/obada404/proxy-list/main/http.txt",
    "https://raw.githubusercontent.com/obada404/proxy-list/main/socks5.txt",
    "https://raw.githubusercontent.com/vakhov/fresh-proxy-list/main/http.txt",
    "https://raw.githubusercontent.com/vakhov/fresh-proxy-list/main/socks5.txt",
    "https://raw.githubusercontent.com/kh4sh3i/proxy-list/main/http.txt",
    "https://raw.githubusercontent.com/kh4sh3i/proxy-list/main/socks5.txt",
    NULL
};

typedef struct {
    const char *url;
    proxy_type_t type;
    int *count;
    pthread_mutex_t *mutex;
    proxy_pool_t *pool;
} fetch_args_t;

static int fetch_single_source(const char *url, proxy_type_t type, proxy_pool_t *pool, pthread_mutex_t *mutex) {
    /* Parse URL */
    char host[256];
    char path[512] = "/";
    uint16_t port = 443;
    
    const char *p = url;
    if (strncmp(p, "https://", 8) == 0) p += 8;
    else if (strncmp(p, "http://", 7) == 0) { p += 7; port = 80; }
    
    const char *slash = strchr(p, '/');
    if (slash) {
        size_t host_len = slash - p;
        if (host_len >= sizeof(host)) return 0;
        memcpy(host, p, host_len);
        host[host_len] = '\0';
        strncpy(path, slash, sizeof(path) - 1);
    } else {
        strncpy(host, p, sizeof(host) - 1);
    }
    
    /* Resolve and connect */
    char ip[64];
    if (dns_resolve_a(host, ip, sizeof(ip)) != 0) return 0;
    
    tls_ctx_t *ctx = tls_ctx_create(1, 0);
    if (!ctx) return 0;
    
    tls_conn_t *conn = tls_connect(ctx, ip, port, 15);
    if (!conn) { tls_ctx_free(ctx); return 0; }
    
    /* Send request (http_request initializes resp internally) */
    http_resp_t resp;
    
    int ret = http_request(conn, "GET", path, host, NULL, NULL, 0, NULL, &resp);
    
    int added = 0;
    if (ret == 0 && resp.status_code == 200) {
        /* Parse lines (strtok_r: thread-safe) */
        char *saveptr = NULL;
        char *line = strtok_r(resp.body.data, "\n\r", &saveptr);
        while (line) {
            /* Trim */
            while (*line && (*line == ' ' || *line == '\t')) line++;
            size_t llen = strlen(line);
            if (llen > 0) {
                char *end = line + llen - 1;
                while (end > line && (*end == ' ' || *end == '\t' || *end == '\r')) *end-- = '\0';
            }
            
            if (strlen(line) > 0 && strchr(line, ':')) {
                /* Parse host:port */
                char *colon = strrchr(line, ':');
                if (colon) {
                    *colon = '\0';
                    int pnum = atoi(colon + 1);
                    /* Reject garbage: port must be 1-65535, host must look like IPv4/hostname */
                    if (pnum <= 0 || pnum > 65535) { line = strtok_r(NULL, "\n\r", &saveptr); continue; }
                    if (strchr(line, ' ')) { line = strtok_r(NULL, "\n\r", &saveptr); continue; }
                    pthread_mutex_lock(mutex);
                    proxy_pool_add(pool, type, line, (uint16_t)pnum);
                    pthread_mutex_unlock(mutex);
                    added++;
                }
            }
            line = strtok_r(NULL, "\n\r", &saveptr);
        }
    }
    
    http_resp_free(&resp);
    tls_close(conn);
    tls_ctx_free(ctx);
    
    log_debug("Fetched %d proxies from %s", added, url);
    return added;
}

/* ===== JSON API sources =====
 * Free pools that expose structured metadata (country, datacenter flag,
 * protocols). Fetching them from inside the daemon keeps the pool alive with no
 * external script: the maintainer thread refills itself when it runs dry. */

typedef enum {
    API_TIPROUTER = 0,
    API_HPROXY,
    API_IMTAQIN
} api_kind_t;

static const struct {
    const char *url;
    api_kind_t kind;
} proxy_api_sources[] = {
    {"https://tiprouter.my.id/api/proxies?page=1&limit=10000", API_TIPROUTER},
    {"https://hproxy.com/api/proxy-list?format=json", API_HPROXY},
    {"https://imtaqin.id/api/proxies", API_IMTAQIN},
    {NULL, API_TIPROUTER}
};

/* HTTPS GET -> body. Returns 0 on HTTP 200. */
static int http_get_body(const char *url, buf_t *out) {
    char host[256];
    char path[1024] = "/";
    uint16_t port = 443;

    const char *p = url;
    if (strncmp(p, "https://", 8) == 0) p += 8;
    else if (strncmp(p, "http://", 7) == 0) { p += 7; port = 80; }

    const char *slash = strchr(p, '/');
    if (slash) {
        size_t hl = (size_t)(slash - p);
        if (hl >= sizeof(host)) return -1;
        memcpy(host, p, hl);
        host[hl] = '\0';
        snprintf(path, sizeof(path), "%s", slash);
    } else {
        snprintf(host, sizeof(host), "%s", p);
    }

    char ip[64];
    if (dns_resolve_a(host, ip, sizeof(ip)) != 0) {
        log_warn("API GET %s: DNS resolve failed", host);
        return -1;
    }

    tls_ctx_t *ctx = tls_ctx_create(1, 0);
    if (!ctx) return -1;
    tls_conn_t *conn = tls_connect_sni(ctx, ip, host, port, 20);
    if (!conn) {
        log_warn("API GET %s: TLS connect failed", host);
        tls_ctx_free(ctx);
        return -1;
    }

    http_resp_t resp;
    int ret = http_request(conn, "GET", path, host, NULL, NULL, 0, NULL, &resp);
    int ok = -1;
    if (ret == 0 && resp.status_code == 200 && resp.body.len > 0) {
        /* Decode HTTP chunked transfer-encoding before anything else. hproxy
         * replies chunked (no Content-Length), so the raw body starts with a
         * hex chunk size like "14839\r\n" which breaks gzip/JSON parsing. */
        char hdr[8192];
        size_t hn = resp.headers.len < sizeof(hdr) - 1 ? resp.headers.len : sizeof(hdr) - 1;
        if (hn) memcpy(hdr, resp.headers.data, hn);
        hdr[hn] = '\0';
        int chunked = 0;
        for (char *q = hdr; *q; q++) {
            if (strncasecmp(q, "transfer-encoding:", 18) == 0) {
                char *e = strchr(q, '\n');
                size_t ll = e ? (size_t)(e - q) : strlen(q);
                if (ll < 255) {
                    char line[256];
                    snprintf(line, sizeof(line), "%.*s", (int)ll, q);
                    if (strcasestr(line, "chunked")) chunked = 1;
                }
                break;
            }
        }
        if (chunked) {
            buf_t dec;
            buf_init(&dec, 65536);
            const char *s = resp.body.data;
            const char *end = s + resp.body.len;
            int chunks = 0;
            while (s < end) {
                char *ep = NULL;
                long sz = strtol(s, &ep, 16);
                if (ep == s || sz < 0) break;
                s = ep;
                while (s < end && (*s == '\r' || *s == '\n')) s++;
                if (sz == 0) break;
                if (s + sz > end) sz = (long)(end - s);
                buf_append(&dec, s, (size_t)sz);
                chunks++;
                s += sz;
                while (s < end && (*s == '\r' || *s == '\n')) s++;
            }
            buf_free(&resp.body);
            resp.body = dec;
            log_info("API %s: dechunked %d chunks -> %zu bytes", host, chunks, resp.body.len);
        }
        const unsigned char *bd = (const unsigned char *)resp.body.data;
        if (resp.body.len >= 2 && bd[0] == 0x1f && bd[1] == 0x8b) {
            /* gzip-compressed body (hproxy sends gzip): inflate into out */
            z_stream zs;
            memset(&zs, 0, sizeof(zs));
            if (inflateInit2(&zs, 15 + 16) == Z_OK) {
                zs.next_in = (Bytef *)resp.body.data;
                zs.avail_in = (uInt)resp.body.len;
                unsigned char buf[16384];
                int zr;
                do {
                    zs.next_out = buf;
                    zs.avail_out = sizeof(buf);
                    zr = inflate(&zs, Z_NO_FLUSH);
                    if (zr == Z_STREAM_ERROR || zr == Z_DATA_ERROR || zr == Z_MEM_ERROR)
                        break;
                    size_t have = sizeof(buf) - zs.avail_out;
                    if (have > 0) buf_append(out, buf, have);
                } while (zr != Z_STREAM_END);
                inflateEnd(&zs);
                if (zr == Z_STREAM_END) ok = 0;
                log_info("API %s: gunzip %zu -> %zu bytes", host, resp.body.len, out->len);
            }
        } else {
            if (resp.body.len > 0) buf_append(out, resp.body.data, resp.body.len);
            ok = 0;
        }
    } else {
        log_warn("API GET %s: ret=%d status=%d body=%zu", host, ret,
                 resp.status_code, resp.body.len);
    }
    http_resp_free(&resp);
    tls_close(conn);
    tls_ctx_free(ctx);
    return ok;
}

/* ===== Country blocklist (EarnApp suspended/restricted regions) ===== */

static const char *blocked_countries[] = {
    "AF", /* Afghanistan */
    "BA", /* Bosnia and Herzegovina */
    "CF", /* Central African Republic */
    "CD", /* Democratic Republic of the Congo */
    "IN", /* India */
    "LY", /* Libya */
    "ML", /* Mali */
    "MM", /* Myanmar */
    "NI", /* Nicaragua */
    "SO", /* Somalia */
    "SS", /* South Sudan */
    "SD", /* Sudan */
    "VE", /* Venezuela */
    "IR", /* Iran */
    "IQ", /* Iraq */
    "LB", /* Lebanon */
    "CU", /* Cuba */
    "KP", /* North Korea */
    "PS", /* Palestine */
    "RU", /* Russia */
    "SY", /* Syria */
    "VN", /* Vietnam (only iOS/macOS devices allowed) */
    "ID", /* Indonesia (declined in practice; pool is ID-heavy) */
    NULL
};

/* Allow-list override: set to "US" (or any ISO code) so ONLY that country's
 * exits are accepted. Empty = use the blocklist above. Set once at startup. */
static char g_only_country[3] = {0};

void proxy_set_only_country(const char *cc) {
    if (!cc || !cc[0]) { g_only_country[0] = '\0'; return; }
    g_only_country[0] = (char)toupper((unsigned char)cc[0]);
    g_only_country[1] = (char)toupper((unsigned char)cc[1]);
    g_only_country[2] = '\0';
}

int proxy_only_country_active(void) {
    return g_only_country[0] != '\0';
}

int proxy_country_blocked(const char *cc) {
    if (!cc || !cc[0]) return 0;
    /* Allow-list mode: anything that is not the required country is blocked. */
    if (g_only_country[0] && strcasecmp(cc, g_only_country) != 0) return 1;
    for (size_t i = 0; blocked_countries[i]; i++)
        if (strcasecmp(cc, blocked_countries[i]) == 0) return 1;
    return 0;
}

static int is_socks_proto(const char *p) {
    if (!p) return 0;
    return strncmp(p, "socks", 5) == 0 || strncmp(p, "SOCKS", 5) == 0;
}

static int api_add_items(proxy_pool_t *pool, pthread_mutex_t *mutex,
                         json_value_t *arr, api_kind_t kind, int *added) {
    size_t n = json_array_size(arr);
    for (size_t i = 0; i < n; i++) {
        json_value_t *it = json_array_get(arr, i);
        if (!it || it->type != JSON_OBJECT) continue;

        const char *ip = json_get_string(it, "ip");
        int port = json_get_int(it, "port");
        if (!ip || !ip[0] || port <= 0 || port > 65535) continue;

        const char *cc = json_get_string(it, "country_code");
        if (!cc || !cc[0]) cc = json_get_string(it, "countryCode");
        if (!cc || !cc[0]) cc = json_get_string(it, "country");
        /* EarnApp suspends whole regions: no point validating an exit IP from
         * a country where the product is unavailable or restricted. */
        if (cc && cc[0] && proxy_country_blocked(cc)) continue;
        /* Some sources leave the country empty. Accepting those blindly floods
         * the pool with Indonesian exit IPs (imtaqin is ID-focused), which
         * EarnApp declines and bans. Require a known non-ID country for
         * imtaqin; tiprouter/hproxy carry reliable country metadata. */
        if (kind == API_IMTAQIN && (!cc || !cc[0])) continue;

        proxy_type_t type = PROXY_HTTP;

        if (kind == API_HPROXY) {
            if (json_get_bool(it, "is_datacenter")) continue;
            const char *st = json_get_string(it, "status");
            if (!st || strcmp(st, "alive") != 0) continue;
            json_value_t *protos = json_get_array(it, "protocols");
            int has_http = 0, has_socks = 0;
            for (size_t k = 0; k < json_array_size(protos); k++) {
                json_value_t *pr = json_array_get(protos, k);
                if (!pr || pr->type != JSON_STRING) continue;
                if (!strcmp(pr->u.str_val, "http") || !strcmp(pr->u.str_val, "https"))
                    has_http = 1;
                else if (is_socks_proto(pr->u.str_val))
                    has_socks = 1;
            }
            if (has_http) type = PROXY_HTTP;
            else if (has_socks) type = PROXY_SOCKS5;
            else continue;
        } else if (kind == API_IMTAQIN) {
            /* Transparent proxies leak the client IP and are useless for
             * earning; skip them outright. */
            const char *anon = json_get_string(it, "anonymity");
            if (anon && strcmp(anon, "transparent") == 0) continue;
            if (!json_get_bool(it, "https") && !is_socks_proto(json_get_string(it, "protocol")))
                continue;
            if (is_socks_proto(json_get_string(it, "protocol")))
                type = PROXY_SOCKS5;
        } else { /* tiprouter */
            if (is_socks_proto(json_get_string(it, "protocol")))
                type = PROXY_SOCKS5;
        }

        pthread_mutex_lock(mutex);
        int rc = proxy_pool_add(pool, type, ip, (uint16_t)port);
        pthread_mutex_unlock(mutex);
        if (rc == 0) (*added)++;
    }
    return 0;
}

static int fetch_api_source(const char *url, api_kind_t kind,
                            proxy_pool_t *pool, pthread_mutex_t *mutex) {
    buf_t body;
    if (buf_init(&body, 1 << 20) != 0) return 0;

    int added = 0;
    if (http_get_body(url, &body) == 0) {
        log_info("API %s: body %zu bytes", url, body.len);
        char snippet[128];
        size_t sn = body.len < 120 ? body.len : 120;
        memcpy(snippet, body.data, sn);
        snippet[sn] = '\0';
        log_info("API %s: head=%s", url, snippet);
        char *txt = malloc(body.len + 1);
        if (txt) {
            memcpy(txt, body.data, body.len);
            txt[body.len] = '\0';
            json_value_t *root = json_parse(txt);
            if (root) {
                json_value_t *arr = NULL;
                if (root->type == JSON_ARRAY)
                    arr = root;
                else if (kind == API_TIPROUTER)
                    arr = json_get_array(root, "items");
                else
                    arr = json_get_array(root, "proxies");
                log_info("API %s: root=%d arr=%zu", url, root->type,
                         arr ? json_array_size(arr) : 0);
                if (arr) api_add_items(pool, mutex, arr, kind, &added);
                json_free(root);
            } else {
                log_warn("API %s: JSON parse failed", url);
            }
            free(txt);
        }
    }
    buf_free(&body);
    log_info("API source %s: +%d candidates", url, added);
    return added;
}

int proxy_pool_fetch_api_sources(proxy_pool_t *pool) {
    pthread_mutex_t mutex = PTHREAD_MUTEX_INITIALIZER;
    int total = 0;
    for (size_t i = 0; proxy_api_sources[i].url; i++)
        total += fetch_api_source(proxy_api_sources[i].url, proxy_api_sources[i].kind,
                                  pool, &mutex);
    pthread_mutex_destroy(&mutex);
    log_info("Fetched %d candidates from %zu JSON API sources", total,
             sizeof(proxy_api_sources) / sizeof(proxy_api_sources[0]) - 1);
    return total;
}

static void *fetch_worker(void *arg) {
    fetch_args_t *args = (fetch_args_t*)arg;
    
    int added = fetch_single_source(args->url, args->type, args->pool, args->mutex);
    
    pthread_mutex_lock(args->mutex);
    *args->count += added;
    pthread_mutex_unlock(args->mutex);
    
    return NULL;
}

int proxy_pool_fetch_sources(proxy_pool_t *pool) {
    log_info("Fetching proxies from %zu sources...", (sizeof(proxy_sources)/sizeof(proxy_sources[0])) - 1);
    
    size_t source_count = 0;
    while (proxy_sources[source_count]) source_count++;
    
    pthread_t *threads = calloc(source_count, sizeof(pthread_t));
    fetch_args_t *args = calloc(source_count, sizeof(fetch_args_t));
    int total = 0;
    pthread_mutex_t mutex = PTHREAD_MUTEX_INITIALIZER;
    
    for (size_t i = 0; i < source_count; i++) {
        args[i].url = proxy_sources[i];
        args[i].type = (strstr(proxy_sources[i], "socks5") != NULL) ? PROXY_SOCKS5 : PROXY_HTTP;
        args[i].count = &total;
        args[i].mutex = &mutex;
        args[i].pool = pool;
        pthread_create(&threads[i], NULL, fetch_worker, &args[i]);
    }
    
    for (size_t i = 0; i < source_count; i++) {
        pthread_join(threads[i], NULL);
    }
    
    log_info("Fetched %d total proxies", total);
    
    free(threads);
    free(args);
    pthread_mutex_destroy(&mutex);
    
    return total;
}

/* ===== Proxy Testing ===== */

typedef struct {
    proxy_pool_t *pool;
    size_t start_idx;
    size_t end_idx;
    int timeout_sec;
    int *alive_count;
    pthread_mutex_t *mutex;
    const char *test_url;
} test_args_t;

static int test_proxy_single(const proxy_t *proxy, int timeout_sec) {
    /* Resolve proxy host - check if already an IP address */
    char ip[64];
    if (inet_pton(AF_INET, proxy->host, &(struct in_addr){0}) == 1) {
        /* Already an IP address */
        strncpy(ip, proxy->host, sizeof(ip) - 1);
        ip[sizeof(ip) - 1] = '\0';
    } else if (dns_resolve_a(proxy->host, ip, sizeof(ip)) != 0) {
        return 0;
    }
    
    /* Connect to proxy */
    int sock = socket(AF_INET, SOCK_STREAM, 0);
    if (sock < 0) return 0;
    
    struct timeval tv = {timeout_sec, 0};
    setsockopt(sock, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
    setsockopt(sock, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv));
    
    struct sockaddr_in addr = {0};
    addr.sin_family = AF_INET;
    addr.sin_port = htons(proxy->port);
    inet_pton(AF_INET, ip, &addr.sin_addr);
    
    /* Non-blocking connect with timeout */
    int flags = fcntl(sock, F_GETFL, 0);
    fcntl(sock, F_SETFL, flags | O_NONBLOCK);
    
    int ret = connect(sock, (struct sockaddr*)&addr, sizeof(addr));
    if (ret < 0 && errno != EINPROGRESS) {
        close(sock);
        return 0;
    }
    
    if (ret != 0) {
        fd_set wfds;
        FD_ZERO(&wfds);
        FD_SET(sock, &wfds);
        ret = select(sock + 1, NULL, &wfds, NULL, &tv);
        if (ret <= 0) { close(sock); return 0; }
        
        int so_error = 0;
        socklen_t len = sizeof(so_error);
        getsockopt(sock, SOL_SOCKET, SO_ERROR, &so_error, &len);
        if (so_error != 0) { close(sock); return 0; }
    }
    
    fcntl(sock, F_SETFL, flags);
    
    /* Handshake */
    int ok = 0;
    if (proxy->type == PROXY_SOCKS5) {
        ok = socks5_handshake(sock, "proxyjs.brdtnet.com", 443, timeout_sec);
    } else {
        ok = http_connect_handshake(sock, "proxyjs.brdtnet.com", 443, timeout_sec);
    }
    
    if (!ok) { close(sock); return 0; }
    
    /* TLS over proxy - verify TLS handshake works */
        tls_ctx_t *tls_ctx = tls_ctx_create(1, 0);
        if (!tls_ctx) { close(sock); return 0; }

        tls_conn_t *conn = calloc(1, sizeof(tls_conn_t));
        if (!conn) { tls_ctx_free(tls_ctx); close(sock); return 0; }
        conn->sock = sock;
        conn->ssl = SSL_new(tls_ctx->ctx);
        SSL_set_fd(conn->ssl, sock);
        SSL_set_tlsext_host_name(conn->ssl, "proxyjs.brdtnet.com");
    
    tv.tv_sec = timeout_sec;
    tv.tv_usec = 0;
    setsockopt(sock, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
    setsockopt(sock, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv));
    
    ret = SSL_connect(conn->ssl);
    if (ret != 1) {
        log_debug("Proxy %s:%d TLS failed", proxy->host, proxy->port);
        tls_close(conn);
        tls_ctx_free(tls_ctx);
        return 0;
    }
    
    /* WebSocket handshake test - same as worker does */
        unsigned char key_bytes[16];
        RAND_bytes(key_bytes, 16);

        char key[32];
        EVP_EncodeBlock((unsigned char *)key, key_bytes, 16);
        key[24] = '\0';

        const char *ws_guid = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11";
        unsigned char combined[64];
        size_t key_len = strlen(key);
        memcpy(combined, key, key_len);
        memcpy(combined + key_len, ws_guid, strlen(ws_guid));

        unsigned char sha1_hash[SHA_DIGEST_LENGTH];
        SHA1(combined, key_len + strlen(ws_guid), sha1_hash);

        char expected_accept[32];
        EVP_EncodeBlock((unsigned char *)expected_accept, sha1_hash, SHA_DIGEST_LENGTH);
        expected_accept[28] = '\0';

        char ws_req[1024];
        int ws_len = snprintf(ws_req, sizeof(ws_req),
            "GET / HTTP/1.1\r\n"
            "Host: proxyjs.brdtnet.com\r\n"
            "Upgrade: websocket\r\n"
            "Connection: Upgrade\r\n"
            "Sec-WebSocket-Version: 13\r\n"
            "Sec-WebSocket-Key: %s\r\n"
            "User-Agent: Luminati/1.665.73 (sdk; )\r\n"
            "\r\n", key);

        if (SSL_write(conn->ssl, ws_req, ws_len) != ws_len) {
            tls_close(conn);
            tls_ctx_free(tls_ctx);
            return 0;
        }

        /* Read HTTP response headers */
        char buf[4096];
        size_t pos = 0;
        while (pos < sizeof(buf) - 1) {
            int r = SSL_read(conn->ssl, buf + pos, 1);
            if (r <= 0) {
                tls_close(conn);
                tls_ctx_free(tls_ctx);
                return 0;
            }
            pos++;
            if (pos >= 4 && memcmp(buf + pos - 4, "\r\n\r\n", 4) == 0) break;
        }
        buf[pos] = '\0';

        /* Check for 101 Switching Protocols and validate Sec-WebSocket-Accept */
        char *status = strstr(buf, " 101 ");
        if (!status) {
            log_debug("Proxy %s:%d WS handshake failed: %s", proxy->host, proxy->port, buf);
            tls_close(conn);
            tls_ctx_free(tls_ctx);
            return 0;
        }

        char *accept_header = strstr(buf, "Sec-WebSocket-Accept:");
        if (accept_header) {
            accept_header += strlen("Sec-WebSocket-Accept:");
            while (*accept_header == ' ' || *accept_header == '\t') accept_header++;

            char *accept_end = strstr(accept_header, "\r\n");
            if (accept_end) {
                size_t accept_len = accept_end - accept_header;
                if (accept_len == strlen(expected_accept) && strncmp(accept_header, expected_accept, accept_len) == 0) {
                    ok = 1;
                }
            }
        }

        if (!ok) {
            log_debug("Proxy %s:%d WS handshake validation failed: %s", proxy->host, proxy->port, buf);
        }

        tls_close(conn);
        tls_ctx_free(tls_ctx);
        if (!ok) return 0;

        /* Data-plane probe. A proxy that only reaches proxyjs.brdtnet.com can
         * carry the dashboard control WS but can never carry the agent tunnel
         * to brdtnet edges, so it earns nothing and just burns the fleet's
         * time. Require a CONNECT to an unrelated host as well. The daemon
         * observed exactly this: control OK, tunnel_init OK, then every
         * `agent tunnel to <edge>` refused. */
        {
            int dp = socket(AF_INET, SOCK_STREAM, 0);
            if (dp < 0) return 0;
            struct timeval dp_tv = {timeout_sec, 0};
            setsockopt(dp, SOL_SOCKET, SO_RCVTIMEO, &dp_tv, sizeof(dp_tv));
            setsockopt(dp, SOL_SOCKET, SO_SNDTIMEO, &dp_tv, sizeof(dp_tv));
            int dp_flags = fcntl(dp, F_GETFL, 0);
            fcntl(dp, F_SETFL, dp_flags | O_NONBLOCK);
            int dpr = connect(dp, (struct sockaddr*)&addr, sizeof(addr));
            if (dpr < 0 && errno != EINPROGRESS) { close(dp); return 0; }
            if (dpr != 0) {
                fd_set dp_fds; FD_ZERO(&dp_fds); FD_SET(dp, &dp_fds);
                dpr = select(dp + 1, NULL, &dp_fds, NULL, &dp_tv);
                if (dpr <= 0) { close(dp); return 0; }
                int so2 = 0; socklen_t sl2 = sizeof(so2);
                getsockopt(dp, SOL_SOCKET, SO_ERROR, &so2, &sl2);
                if (so2 != 0) { close(dp); return 0; }
            }
            fcntl(dp, F_SETFL, dp_flags);
            int dp_ok;
            if (proxy->type == PROXY_SOCKS5)
                dp_ok = socks5_handshake(dp, "1.1.1.1", 443, timeout_sec);
            else
                dp_ok = http_connect_handshake(dp, "1.1.1.1", 443, timeout_sec);
            close(dp);
            if (!dp_ok) {
                log_debug("Proxy %s:%d control-only: CONNECT 1.1.1.1:443 refused (no data plane)",
                          proxy->host, proxy->port);
                return 0;
            }
            log_debug("Proxy %s:%d data-plane OK", proxy->host, proxy->port);
        }
        return 1;
    }

static void *test_worker(void *arg) {
    test_args_t *args = (test_args_t*)arg;
    
    for (size_t i = args->start_idx; i < args->end_idx; i++) {
        proxy_t *p = &args->pool->proxies[i];
        uint64_t start = time_ms();
        int alive = test_proxy_single(p, args->timeout_sec);
        uint64_t elapsed = time_ms() - start;
        
        pthread_mutex_lock(args->mutex);
        p->alive = alive;
        p->last_check = time(NULL);
        if (alive) {
            p->latency = elapsed / 1000.0;
            (*args->alive_count)++;
        }
        pthread_mutex_unlock(args->mutex);
    }
    
    return NULL;
}

int proxy_pool_test_all(proxy_pool_t *pool, int workers, int timeout_sec, int sample) {
    if (pool->count == 0) return 0;
    
    size_t test_count = pool->count;
    if (sample > 0 && (size_t)sample < test_count) test_count = sample;
    
    log_info("Testing %zu proxies with %d workers (timeout=%ds)...", test_count, workers, timeout_sec);
    
    int alive_count = 0;
    pthread_mutex_t mutex = PTHREAD_MUTEX_INITIALIZER;
    
    if (workers > (int)test_count) workers = test_count;
    if (workers < 1) workers = 1;
    
    pthread_t *threads = calloc(workers, sizeof(pthread_t));
    test_args_t *args = calloc(workers, sizeof(test_args_t));
    
    size_t per_worker = (test_count + workers - 1) / workers;
    
    for (int i = 0; i < workers; i++) {
        args[i].pool = pool;
        args[i].start_idx = i * per_worker;
        args[i].end_idx = (i + 1) * per_worker;
        if (args[i].end_idx > test_count) args[i].end_idx = test_count;
        args[i].timeout_sec = timeout_sec;
        args[i].alive_count = &alive_count;
        args[i].mutex = &mutex;
        args[i].test_url = "https://api.ipify.org";
        pthread_create(&threads[i], NULL, test_worker, &args[i]);
    }
    
    for (int i = 0; i < workers; i++) {
        pthread_join(threads[i], NULL);
    }

    /* Mark untested proxies (beyond sample) as dead so they are not saved.
     * Without this, a sample run leaves the rest alive=1 and rank_and_save
     * exports the whole untested pool (O(n²) maintainer freeze). */
    if (test_count < pool->count) {
        for (size_t i = test_count; i < pool->count; i++)
            pool->proxies[i].alive = 0;
    }

    log_info("Proxy test done: %d alive out of %zu tested", alive_count, test_count);
    
    free(threads);
    free(args);
    pthread_mutex_destroy(&mutex);
    
    return alive_count;
}

/* ===== Filter Residential (geoip check) ===== */

static int http_get_json(const char *url, char *buf, size_t bufsz) {
    int sock = -1;
    char host[256] = {0}, path[512] = {0};
    char request[1024];
    int port = 80;
    char ip[64];

    /* Parse URL: http://host/path */
    if (strncmp(url, "http://", 7) != 0) return -1;
    const char *p = url + 7;
    const char *slash = strchr(p, '/');
    if (!slash) return -1;
    size_t host_len = slash - p;
    if (host_len >= sizeof(host)) return -1;
    strncpy(host, p, host_len);
    strncpy(path, slash, sizeof(path) - 1);

    /* Resolve host using custom DNS resolver */
    if (dns_resolve_a(host, ip, sizeof(ip)) != 0) return -1;

    struct sockaddr_in addr = {0};
    addr.sin_family = AF_INET;
    addr.sin_port = htons(port);
    if (inet_pton(AF_INET, ip, &addr.sin_addr) != 1) return -1;

    sock = socket(AF_INET, SOCK_STREAM, 0);
    if (sock < 0) return -1;

    struct timeval tv = { .tv_sec = 5, .tv_usec = 0 };
    setsockopt(sock, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
    setsockopt(sock, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv));

    if (connect(sock, (struct sockaddr*)&addr, sizeof(addr)) < 0) {
        close(sock); return -1;
    }

    snprintf(request, sizeof(request),
        "GET %s HTTP/1.1\r\n"
        "Host: %s\r\n"
        "Connection: close\r\n"
        "User-Agent: earnapp-proxy/1.0\r\n"
        "\r\n", path, host);

    if (send(sock, request, strlen(request), 0) < 0) {
        close(sock); return -1;
    }

    size_t total = 0;
    char *body_start = NULL;
    while (total < bufsz - 1) {
        ssize_t n = recv(sock, buf + total, bufsz - 1 - total, 0);
        if (n <= 0) break;
        total += n;
        buf[total] = '\0';
        if (!body_start) {
            body_start = strstr(buf, "\r\n\r\n");
            if (body_start) body_start += 4;
        }
    }
    close(sock);

    if (body_start) {
        memmove(buf, body_start, total - (body_start - buf) + 1);
    }
    return 0;
}

static int check_ip_geo(const char *ip) {
    /* Quick check for private/reserved IPs */
    struct in_addr addr;
    inet_pton(AF_INET, ip, &addr);
    uint32_t ip_int = ntohl(addr.s_addr);

    /* Private ranges */
    if ((ip_int & 0xFF000000) == 0x0A000000) return 0;      /* 10.0.0.0/8 */
    if ((ip_int & 0xFFF00000) == 0xAC100000) return 0;      /* 172.16.0.0/12 */
    if ((ip_int & 0xFFFF0000) == 0xC0A80000) return 0;      /* 192.168.0.0/16 */
    if ((ip_int & 0xFFFF0000) == 0xA9FE0000) return 0;      /* 169.254.0.0/16 */
    if ((ip_int & 0xFF000000) == 0x7F000000) return 0;      /* 127.0.0.0/8 */
    if ((ip_int & 0xF0000000) == 0xE0000000) return 0;      /* 224.0.0.0/4 multicast */
    if ((ip_int & 0xF0000000) == 0xF0000000) return 0;      /* 240.0.0.0/4 reserved */

    /* GeoIP lookup via ip-api.com using system DNS */
    char url[512];
    char response[2048];
    snprintf(url, sizeof(url), "http://ip-api.com/json/%s?fields=countryCode,hosting,proxy", ip);
    
    int sock = -1;
    struct addrinfo hints = {0}, *res = NULL;
    char host[256] = "ip-api.com";
    char request[1024];
    int port = 80;

    hints.ai_family = AF_INET;
    hints.ai_socktype = SOCK_STREAM;
    char port_str[16];
    snprintf(port_str, sizeof(port_str), "%d", port);
    if (getaddrinfo(host, port_str, &hints, &res) != 0) return 0; /* fail closed */

    sock = socket(res->ai_family, res->ai_socktype, res->ai_protocol);
    if (sock < 0) { freeaddrinfo(res); return 0; }

    struct timeval tv = { .tv_sec = 5, .tv_usec = 0 };
    setsockopt(sock, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
    setsockopt(sock, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv));

    if (connect(sock, res->ai_addr, res->ai_addrlen) < 0) {
        close(sock); freeaddrinfo(res); return 0;
    }
    freeaddrinfo(res);

    /* Extract path from URL (skip http://ip-api.com) */
    const char *path = strstr(url, "/json/");
    snprintf(request, sizeof(request),
        "GET %s HTTP/1.1\r\n"
        "Host: %s\r\n"
        "Connection: close\r\n"
        "User-Agent: earnapp-proxy/1.0\r\n"
        "\r\n", path, host);

    if (send(sock, request, strlen(request), 0) < 0) {
        close(sock); return 0;
    }
    log_debug("check_ip_geo: %s -> request sent", ip);

    /* Read response (headers + body) */
    size_t total = 0;
    while (total < sizeof(response) - 1) {
        ssize_t n = recv(sock, response + total, sizeof(response) - 1 - total, 0);
        if (n <= 0) break;
        total += n;
        response[total] = '\0';
    }
    close(sock);
    if (total == 0) return 0; /* No response: unverified, reject. */

    /* Reject exits from EarnApp-suspended/restricted regions. ip-api returns
     * {"countryCode":"XX"} only for public IPs we asked about. */
    char cc[3] = {0};
    const char *ccp = strstr(response, "\"countryCode\":\"");
    if (ccp) {
        cc[0] = ccp[15];
        cc[1] = ccp[16];
        if (proxy_country_blocked(cc)) {
            log_info("check_ip_geo: %s -> REJECT (country=%s blocked)", ip, cc);
            return 0;
        }
    }
    /* Reject datacenter / VPN / proxy-flagged exits so EarnApp's quality gate
     * never sees them as proxy/vpn (the ip_quality.vpn / ip_type.dch declines).
     * Require explicit false flags and a country: an incomplete response is not
     * evidence that an exit is residential. */
    int is_hosting = strstr(response, "\"hosting\":true") != NULL;
    int is_proxy   = strstr(response, "\"proxy\":true") != NULL;
    int hosting_false = strstr(response, "\"hosting\":false") != NULL;
    int proxy_false   = strstr(response, "\"proxy\":false") != NULL;
    if (!cc[0] || !hosting_false || !proxy_false || is_hosting || is_proxy) {
        log_info("check_ip_geo: %s -> REJECT (cc=%s hosting=%d proxy=%d verified=%d%d)",
                 ip, cc[0] ? cc : "?", is_hosting, is_proxy,
                 hosting_false, proxy_false);
        return 0;
    }
    log_info("check_ip_geo: %s -> ACCEPT (clean residential, %s)", ip, cc);
    return 1;
}

/* ===== Filter Residential (geoip check) — PARALLEL ===== */

typedef struct {
    proxy_pool_t *pool;
    size_t start_idx;
    size_t end_idx;
    int *filtered;
    pthread_mutex_t *mutex;
} geo_args_t;

static void *geo_worker(void *arg) {
    geo_args_t *a = (geo_args_t*)arg;
    for (size_t i = a->start_idx; i < a->end_idx && i < a->pool->count; i++) {
        if (!a->pool->proxies[i].alive) continue;

        char ip[64];
        if (inet_pton(AF_INET, a->pool->proxies[i].host, &(struct in_addr){0}) == 1) {
            strncpy(ip, a->pool->proxies[i].host, sizeof(ip) - 1);
            ip[sizeof(ip) - 1] = '\0';
        } else if (dns_resolve_a(a->pool->proxies[i].host, ip, sizeof(ip)) != 0) {
            continue;
        }
        if (!check_ip_geo(ip)) {
            a->pool->proxies[i].alive = 0;
            pthread_mutex_lock(a->mutex);
            (*a->filtered)++;
            pthread_mutex_unlock(a->mutex);
        }
    }
    return NULL;
}

int proxy_pool_filter_residential(proxy_pool_t *pool) {
    log_info("Filtering residential proxies (parallel)...");

    int filtered = 0;
    pthread_mutex_t mutex = PTHREAD_MUTEX_INITIALIZER;

    /* Count alive proxies to size the worker pool */
    size_t alive = 0;
    for (size_t i = 0; i < pool->count; i++)
        if (pool->proxies[i].alive) alive++;
    if (alive == 0) { pthread_mutex_destroy(&mutex); return 0; }

    int workers = 100;
    if ((size_t)workers > alive) workers = (int)alive;
    if (workers < 1) workers = 1;

    pthread_t *threads = calloc(workers, sizeof(pthread_t));
    geo_args_t *args = calloc(workers, sizeof(geo_args_t));
    size_t per_worker = (pool->count + workers - 1) / workers;

    for (int i = 0; i < workers; i++) {
        args[i].pool = pool;
        args[i].start_idx = i * per_worker;
        args[i].end_idx = (i + 1) * per_worker;
        if (args[i].end_idx > pool->count) args[i].end_idx = pool->count;
        args[i].filtered = &filtered;
        args[i].mutex = &mutex;
        pthread_create(&threads[i], NULL, geo_worker, &args[i]);
    }
    for (int i = 0; i < workers; i++)
        pthread_join(threads[i], NULL);

    log_info("Filtered %d non-residential proxies", filtered);
    free(threads);
    free(args);
    pthread_mutex_destroy(&mutex);
    return filtered;
}

/* Parse "HTTP/1.1 200 OK" from a raw response. */
static int http_status_ok(const char *resp) {
    const char *sp = strchr(resp, ' ');
    return sp && atoi(sp + 1) == 200;
}

/* Plain-HTTP POST with a JSON body (ip-api batch endpoint is HTTP only). */
static int http_post_simple(const char *host, const char *path, const char *body,
                            char *out, size_t outsz) {
    struct addrinfo hints = {0}, *res = NULL;
    hints.ai_family = AF_INET;
    hints.ai_socktype = SOCK_STREAM;
    int gai = getaddrinfo(host, "80", &hints, &res);
    if (gai != 0) {
        log_warn("http_post_simple: getaddrinfo(%s) failed: %s", host, gai_strerror(gai));
        return -1;
    }

    int sock = socket(res->ai_family, res->ai_socktype, res->ai_protocol);
    if (sock < 0) {
        log_warn("http_post_simple: socket failed errno=%d", errno);
        freeaddrinfo(res);
        return -1;
    }

    struct timeval tv = { .tv_sec = 10, .tv_usec = 0 };
    setsockopt(sock, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
    setsockopt(sock, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv));

    if (connect(sock, res->ai_addr, res->ai_addrlen) < 0) {
        log_warn("http_post_simple: connect(%s) failed errno=%d", host, errno);
        close(sock); freeaddrinfo(res); return -1;
    }
    freeaddrinfo(res);

    char req[8192];
    int rl = snprintf(req, sizeof(req),
        "POST %s HTTP/1.1\r\n"
        "Host: %s\r\n"
        "Content-Type: application/json\r\n"
        "Content-Length: %zu\r\n"
        "Connection: close\r\n"
        "User-Agent: earnapp-proxy/1.0\r\n"
        "\r\n%s", path, host, strlen(body), body);
    if (rl <= 0 || rl >= (int)sizeof(req)) { close(sock); return -1; }
    if (send(sock, req, (size_t)rl, 0) != rl) { close(sock); return -1; }

    size_t total = 0;
    while (total < outsz - 1) {
        ssize_t n = recv(sock, out + total, outsz - 1 - total, 0);
        if (n <= 0) break;
        total += (size_t)n;
        out[total] = '\0';
    }
    close(sock);
    if (total == 0) {
        log_warn("http_post_simple: empty response from %s", host);
        return -1;
    }
    if (!http_status_ok(out)) {
        char line[120];
        size_t i = 0;
        while (i < sizeof(line) - 1 && out[i] && out[i] != '\r' && out[i] != '\n') {
            line[i] = out[i];
            i++;
        }
        line[i] = '\0';
        log_warn("http_post_simple: %s returned '%s'", host, line);
        return -1;
    }

    char *body_start = strstr(out, "\r\n\r\n");
    if (!body_start) return -1;
    body_start += 4;
    memmove(out, body_start, strlen(body_start) + 1);
    return 0;
}

/* Drop alive proxies whose exit IP sits in a country where EarnApp is
 * suspended. Uses ip-api's batch endpoint (100 IPs/request, 15 req/min) so a
 * pool of a few hundred survivors costs a handful of requests instead of one
 * per proxy. Fails open: an unreachable geo API must not empty the pool. */
int proxy_pool_filter_countries(proxy_pool_t *pool) {
    if (!pool || pool->count == 0) return 0;

    size_t alive = 0;
    for (size_t i = 0; i < pool->count; i++)
        if (pool->proxies[i].alive) alive++;
    if (alive == 0) return 0;

    log_info("Geo filter: checking %zu alive proxies (country + hosting/proxy)...", alive);

    int removed = 0, batches = 0;
    size_t *bidx = malloc(sizeof(size_t) * 100);
    char (*bips)[20] = malloc(sizeof(char[20]) * 100);
    char *body = malloc(256 * 100);
    char *resp = malloc(32768);
    if (!bidx || !bips || !body || !resp) {
        free(bidx); free(bips); free(body); free(resp);
        return 0;
    }

    size_t n = 0;
    for (size_t i = 0; i <= pool->count; i++) {
        if (i < pool->count && pool->proxies[i].alive &&
            inet_pton(AF_INET, pool->proxies[i].host, &(struct in_addr){0}) == 1) {
            strncpy(bips[n], pool->proxies[i].host, 19);
            bips[n][19] = '\0';
            bidx[n] = i;
            n++;
        }
        if (n > 0 && (n == 100 || i == pool->count)) {
            size_t off = 0;
            off += (size_t)snprintf(body + off, 4096 - off, "[");
            for (size_t k = 0; k < n; k++)
                off += (size_t)snprintf(body + off, 4096 - off, "%s\"%s\"",
                                        k ? "," : "", bips[k]);
            off += (size_t)snprintf(body + off, 4096 - off, "]");

            batches++;
            int parsed_ok = 0;
            int post_rc = -1;
            for (int attempt = 0; attempt < 3 && post_rc != 0; attempt++) {
                if (attempt) sleep(1);
                post_rc = http_post_simple("ip-api.com",
                                           "/batch?fields=query,countryCode,hosting,proxy",
                                           body, resp, 32768);
            }
            if (post_rc == 0) {
                json_value_t *root = json_parse(resp);
                if (root && root->type == JSON_ARRAY) {
                    unsigned char seen[100] = {0};
                    parsed_ok = 1;
                    for (size_t k = 0; k < json_array_size(root); k++) {
                        json_value_t *it = json_array_get(root, k);
                        const char *q = json_get_string(it, "query");
                        if (!q) continue;
                        const char *cc = json_get_string(it, "countryCode");
                        int blocked = (cc && proxy_country_blocked(cc));
                        int hosting = json_get_bool(it, "hosting");
                        int proxyf  = json_get_bool(it, "proxy");
                        for (size_t m = 0; m < n; m++) {
                            if (strcmp(bips[m], q) != 0) continue;
                            seen[m] = 1;
                            if (!cc || blocked || hosting || proxyf) {
                                const char *why = !cc ? "unverified" :
                                                  blocked ? cc : (hosting ? "hosting" : "proxy");
                                pool->proxies[bidx[m]].alive = 0;
                                removed++;
                                log_info("Geo filter: drop %s (%s)", q, why);
                            }
                            break;
                        }
                    }
                    json_free(root);
                    /* A missing answer is not proof that an exit is clean. */
                    for (size_t m = 0; m < n; m++) {
                        if (seen[m] || !pool->proxies[bidx[m]].alive) continue;
                        pool->proxies[bidx[m]].alive = 0;
                        removed++;
                        log_info("Geo filter: drop %s (unverified)", bips[m]);
                    }
                }
            }
            if (!parsed_ok) {
                /* Geo providers can become unreachable (rate-limited IP,
                 * egress block). Without an allow-list, defer to EarnApp's own
                 * gate (it bans VPN/DCH on the first decline) so the pool does
                 * not starve. WITH an allow-list (e.g. US-only) an unverified
                 * exit cannot be proven to be in the required country, so it
                 * must be dropped — otherwise every other country leaks back
                 * into the pool through this path. */
                if (proxy_only_country_active()) {
                    log_warn("Geo filter: geo API unavailable; dropping %zu unverified exits (allow-list requires verified country)", n);
                    for (size_t m = 0; m < n; m++) {
                        if (!pool->proxies[bidx[m]].alive) continue;
                        pool->proxies[bidx[m]].alive = 0;
                        removed++;
                    }
                } else {
                    log_warn("Geo filter: geo API unavailable; deferring %zu exits to EarnApp gate", n);
                }
            }
            n = 0;
            /* ip-api free tier: <=15 batch calls/minute. */
            if (batches % 12 == 0) sleep(5);
        }
    }

    free(bidx); free(bips); free(body); free(resp);
    log_info("Geo filter: dropped %d proxies (blocked country / hosting / proxy) in %d batches",
             removed, batches);
    return removed;
}

/* ===== Rank and Save ===== */

static int proxy_cmp(const void *a, const void *b) {
    const proxy_t *pa = (const proxy_t*)a;
    const proxy_t *pb = (const proxy_t*)b;
    
    if (!pa->alive && !pb->alive) return 0;
    if (!pa->alive) return 1;
    if (!pb->alive) return -1;
    
    if (pa->latency < pb->latency) return -1;
    if (pa->latency > pb->latency) return 1;
    return 0;
}

int proxy_pool_rank_and_save(proxy_pool_t *pool, int keep_max) {
    log_info("Ranking proxies and keeping top %d...", keep_max);
    
    qsort(pool->proxies, pool->count, sizeof(proxy_t), proxy_cmp);
    
    int kept = 0;
    for (size_t i = 0; i < pool->count && kept < keep_max; i++) {
        if (pool->proxies[i].alive) kept++;
    }
    
    proxy_pool_save(EAPP_PROXY_FILE, pool);
    
    log_info("Saved %d proxies to %s", kept, EAPP_PROXY_FILE);
    return kept;
}

int proxy_pool_add(proxy_pool_t *pool, proxy_type_t type, const char *host, uint16_t port) {
    if (pool->count >= pool->capacity) {
        size_t new_cap = pool->capacity ? pool->capacity * 2 : 128;
        proxy_t *new_proxies = realloc(pool->proxies, new_cap * sizeof(proxy_t));
        if (!new_proxies) return -1;
        pool->proxies = new_proxies;
        pool->capacity = new_cap;
    }
    
    proxy_t *p = &pool->proxies[pool->count++];
    p->type = type;
    strncpy(p->host, host, EAPP_MAX_HOSTNAME - 1);
    p->host[EAPP_MAX_HOSTNAME - 1] = '\0';
    p->port = port;
    p->latency = 0;
    p->last_check = 0;
    p->alive = 1; /* Set alive=1 by default; validation will set to 0 for failed */
    p->banned = 0;
    p->success = 0;
    return 0;
}

int proxy_pool_load(const char *path, proxy_pool_t *pool) {
    FILE *f = fopen(path, "r");
    if (!f) return 0;
    
    char line[512];
    int count = 0;
    while (fgets(line, sizeof(line), f)) {
        char *p = line;
        while (*p && (*p == ' ' || *p == '\t' || *p == '\n' || *p == '\r')) p++;
        if (!*p || *p == '#') continue;
        
        char *end = p + strlen(p) - 1;
        while (end > p && (*end == '\n' || *end == '\r' || *end == ' ' || *end == '\t')) *end-- = '\0';
        
        proxy_type_t type = PROXY_HTTP;
        char host[EAPP_MAX_HOSTNAME];
        uint16_t port = 0;
        char *user = NULL, *pass = NULL;
        
        if (strncmp(p, "socks5://", 9) == 0) {
            type = PROXY_SOCKS5;
            p += 9;
        } else if (strncmp(p, "http://", 7) == 0) {
            type = PROXY_HTTP;
            p += 7;
        } else if (strncmp(p, "socks4://", 9) == 0) {
            type = PROXY_SOCKS5;  /* treat as socks5 */
            p += 9;
        }
        
        char *at = strrchr(p, '@');
        if (at) {
            *at = '\0';
            user = p;
            char *colon = strchr(user, ':');
            if (colon) {
                *colon = '\0';
                pass = colon + 1;
            }
            p = at + 1;
        }
        
        char *colon = strrchr(p, ':');
        if (colon) {
            *colon = '\0';
            port = (uint16_t)atoi(colon + 1);
            strncpy(host, p, EAPP_MAX_HOSTNAME - 1);
            host[EAPP_MAX_HOSTNAME - 1] = '\0';
        } else {
            continue;
        }
        
        proxy_pool_add(pool, type, host, port);
        count++;
    }
    
    fclose(f);
    
    /* Mark already-banned proxies as banned+dead so they're never used again.
     * Read the ban file once (not per-proxy) to avoid O(N*M) file opens. */
    char (*ban_list)[64] = NULL;
    size_t ban_count = 0, ban_cap = 0;
    FILE *bf = fopen("proxies_banned.txt", "r");
    if (bf) {
        char bline[128];
        while (fgets(bline, sizeof(bline), bf)) {
            size_t l = strlen(bline);
            while (l > 0 && (bline[l-1] == '\n' || bline[l-1] == '\r')) bline[--l] = '\0';
            if (l == 0) continue;
            if (ban_count >= ban_cap) {
                ban_cap = ban_cap ? ban_cap * 2 : 64;
                char (*tmp)[64] = realloc(ban_list, ban_cap * 64);
                if (!tmp) break;
                ban_list = tmp;
            }
            strncpy(ban_list[ban_count], bline, 63);
            ban_list[ban_count][63] = '\0';
            ban_count++;
        }
        fclose(bf);
    }
    int banned_loaded = 0;
    if (ban_count > 0) {
        for (size_t i = 0; i < pool->count; i++) {
            char key[64];
            snprintf(key, sizeof(key), "%s:%u", pool->proxies[i].host, pool->proxies[i].port);
            for (size_t b = 0; b < ban_count; b++) {
                if (strcmp(ban_list[b], key) == 0) {
                    pool->proxies[i].banned = 1;
                    pool->proxies[i].alive = 0;
                    banned_loaded++;
                    break;
                }
            }
        }
        free(ban_list);
    }
    if (banned_loaded > 0) log_info("Skipped %d previously-banned proxies", banned_loaded);
    
    log_info("Loaded %d proxies from %s", count, path);
    return count;
}

int proxy_pool_save(const char *path, const proxy_pool_t *pool) {
    char tmp_path[512];
    snprintf(tmp_path, sizeof(tmp_path), "%s.tmp", path);
    
    FILE *f = fopen(tmp_path, "w");
    if (!f) return -1;
    
    int saved = 0;
    for (size_t i = 0; i < pool->count; i++) {
        const proxy_t *p = &pool->proxies[i];
        if (!p->alive) continue;
        
        const char *scheme = (p->type == PROXY_SOCKS5) ? "socks5://" : "http://";
        fprintf(f, "%s%s:%u\n", scheme, p->host, p->port);
        saved++;
    }
    
    fclose(f);
    rename(tmp_path, path);
    log_info("Saved %d proxies to %s", saved, path);
    return saved;
}

void proxy_pool_free(proxy_pool_t *pool) {
    if (pool->proxies) {
        free(pool->proxies);
        pool->proxies = NULL;
    }
    pool->count = 0;
    pool->capacity = 0;
}

void proxy_pool_ban(proxy_pool_t *pool, const char *host, uint16_t port) {
    int persisted = 0;
    for (size_t i = 0; i < pool->count; i++) {
        proxy_t *p = &pool->proxies[i];
        if (strcmp(p->host, host) == 0 && p->port == port) {
            if (p->banned) continue; /* duplicate already banned */
            p->banned = 1;
            p->alive = 0;
            /* Only persist first-time bans to avoid log spam.
             * The file is read at startup to skip known-bad proxies. */
            if (!persisted) {
                FILE *f = fopen("proxies_banned.txt", "a");
                if (f) {
                    fprintf(f, "%s:%u\n", host, port);
                    fclose(f);
                }
                persisted = 1;
            }
        }
    }
}

int proxy_pool_is_banned(const char *host, uint16_t port) {
    FILE *f = fopen("proxies_banned.txt", "r");
    if (!f) return 0;
    char line[256];
    int banned = 0;
    while (fgets(line, sizeof(line), f)) {
        char *colon = strrchr(line, ':');
        if (!colon) continue;
        *colon = '\0';
        int p = atoi(colon + 1);
        if (strcmp(line, host) == 0 && p == (int)port) { banned = 1; break; }
    }
    fclose(f);
    return banned;
}