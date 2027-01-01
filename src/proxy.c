#define _GNU_SOURCE
#include "eapp.h"
#include <zlib.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <unistd.h>
#include <time.h>
#include <pthread.h>
#include <stdatomic.h>
#include <ctype.h>
#include <sys/socket.h>
#include <netinet/in.h>
#include <arpa/inet.h>
#include <netdb.h>
#include <poll.h>
#include <fcntl.h>
#include <errno.h>
#include <regex.h>
#include <openssl/ssl.h>
#include <openssl/err.h>
#include <openssl/sha.h>
#include <openssl/evp.h>
#include <openssl/rand.h>

/* ===== Shutdown-aware waiting ===== */

/* Wait for socket readiness until an absolute deadline, polling in short
 * slices and aborting on shutdown. Returns 1 ready, 0 timeout, -1 error. */
static int proxy_wait_fd(int sock, short events, uint64_t deadline) {
    for (;;) {
        if (daemon_shutting_down()) return -1;
        uint64_t now = time_ms();
        if (now >= deadline) return 0;
        uint64_t remain = deadline - now;
        struct pollfd pfd = { .fd = sock, .events = events };
        int pr = poll(&pfd, 1, remain > 250 ? 250 : (int)remain);
        if (pr > 0) return 1;
        if (pr == 0) continue;
        if (errno == EINTR) continue;
        return -1;
    }
}

/* ===== Shared validation ===== */

/* Proxy endpoints are plain hostnames or IPv4 literals. Reject anything with
 * whitespace, control chars, credentials/scheme delimiters or IPv6 brackets so
 * a malformed pool line can never be re-emitted into an HTTP/SOCKS request. */
int proxy_host_valid(const char *host) {
    if (!host || !host[0]) return 0;
    size_t n = strlen(host);
    if (n >= EAPP_MAX_HOSTNAME) return 0;
    struct in_addr a4;
    if (inet_pton(AF_INET, host, &a4) == 1) return 1;
    if (host[0] == '.' || host[0] == '-') return 0;
    int label_len = 0, all_numeric = 1;
    for (size_t i = 0; i < n; i++) {
        unsigned char c = (unsigned char)host[i];
        if (c == '.') {
            if (label_len == 0 || label_len > 63 || i + 1 == n) return 0;
            label_len = 0;
            continue;
        }
        if (!isalnum(c) && c != '-') return 0;
        if (c == '-' && label_len == 0) return 0;
        if (!isdigit(c)) all_numeric = 0;
        if (++label_len > 63) return 0;
    }
    /* Dotted-numeric strings that failed inet_pton are malformed IPv4. */
    if (all_numeric) return 0;
    return label_len > 0;
}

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
    size_t start;
    size_t stride;
    size_t total;
    uint64_t deadline_ms;   /* 0 = none; stop starting new sources after it */
} fetch_args_t;

static int fetch_single_source(const char *url, proxy_type_t type, proxy_pool_t *pool, pthread_mutex_t *mutex) {
    if (daemon_shutting_down()) return 0;
    /* Parse URL */
    char host[256];
    char path[512] = "/";
    uint16_t port = 443;

    const char *p = url;
    if (strncmp(p, "https://", 8) == 0) p += 8;
    else if (strncmp(p, "http://", 7) == 0) { p += 7; port = 80; }

    const char *slash = strchr(p, '/');
    if (slash) {
        size_t host_len = (size_t)(slash - p);
        if (host_len == 0 || host_len >= sizeof(host)) return 0;
        memcpy(host, p, host_len);
        host[host_len] = '\0';
        snprintf(path, sizeof(path), "%s", slash);
    } else {
        if (!p[0] || strlen(p) >= sizeof(host)) return 0;
        snprintf(host, sizeof(host), "%s", p);
    }

    tls_ctx_t *ctx = tls_ctx_create(1, 1);
    if (!ctx) return 0;
    /* Connect by resolved address but verify/SNI against the hostname. */
    tls_conn_t *conn = tls_connect(ctx, host, port, 15);
    if (!conn) { tls_ctx_free(ctx); return 0; }

    http_resp_t resp;
    memset(&resp, 0, sizeof(resp));
    int ret = http_request(conn, "GET", path, host, NULL, NULL, 0, NULL, &resp);

    int added = 0;
    if (ret == 0 && resp.status_code == 200 && resp.body.data) {
        char *saveptr = NULL;
        char *line = strtok_r(resp.body.data, "\n\r", &saveptr);
        size_t parsed_lines = 0;
        while (line) {
            /* Bound per-source parsing: a global list can serve a multi-MB body
             * (HTTP_MAX_RESPONSE is 16 MB ~ hundreds of thousands of lines). Each
             * line is parsed and added under the shared pool mutex, so one huge
             * source can hold the mutex and spin for a very long time while the
             * other fetch workers futex-wait on it and the joiner blocks — the
             * bootstrap fetch then never completes. Cap it; any legitimate list
             * fits well under this. */
            if (++parsed_lines > 8000) break;
            while (*line == ' ' || *line == '\t') line++;
            size_t llen = strlen(line);
            while (llen > 0 && (line[llen - 1] == ' ' || line[llen - 1] == '\t'))
                line[--llen] = '\0';
            if (llen == 0 || line[0] == '#') {
                line = strtok_r(NULL, "\n\r", &saveptr);
                continue;
            }
            proxy_type_t ptype = type;
            char phost[EAPP_MAX_HOSTNAME];
            uint16_t pport = 0;
            char puser[128], ppass[128];
            int has_scheme = strstr(line, "://") != NULL;
            if (proxy_parse_url(line, &ptype, phost, sizeof(phost), &pport,
                                puser, sizeof(puser), ppass, sizeof(ppass)) == 0) {
                /* A bare line inherits the source list's dialect as its probe
                 * seed; explicit schemes (and credentials) always win. */
                if (!has_scheme) ptype = type;
                pthread_mutex_lock(mutex);
                int rc = proxy_pool_add_ex(pool, ptype, phost, pport, puser, ppass);
                pthread_mutex_unlock(mutex);
                if (rc == 0) added++;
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
    API_IMTAQIN,
    API_PROXIFLY,
    API_PROXYSCRAPE,
    API_THORDATA,
    API_PROXMINT
} api_kind_t;

static const struct {
    const char *url;
    api_kind_t kind;
} proxy_api_sources[] = {
    {"https://tiprouter.my.id/api/proxies?page=1&limit=10000", API_TIPROUTER},
    {"https://hproxy.com/api/proxy-list?format=json", API_HPROXY},
    {"https://imtaqin.id/api/proxies", API_IMTAQIN},
    /* Country-scoped JSON lists (proxifly, ProxyScrape, plus Thordata and
     * proxmint metadata) are fetched by fetch_country_api_sources() when an
     * allow-list is active; their entries carry country/protocol metadata so
     * unusable exits never consume probe slots. */
    {NULL, API_TIPROUTER}
};

/* HTTPS GET -> body. Returns 0 on HTTP 200. */
#define PROXY_HTTP_BODY_MAX (16u * 1024u * 1024u)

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

    tls_ctx_t *ctx = tls_ctx_create(1, 1);
    if (!ctx) return -1;
    tls_conn_t *conn = tls_connect_sni(ctx, ip, host, port, 20);
    if (!conn) {
        log_warn("API GET %s: TLS connect failed", host);
        tls_ctx_free(ctx);
        return -1;
    }

    http_resp_t resp;
    memset(&resp, 0, sizeof(resp));
    int ret = http_request(conn, "GET", path, host, NULL, NULL, 0, NULL, &resp);
    int ok = -1;
    if (ret == 0 && resp.status_code == 200 && resp.body.len > 0) {
        /* http_request already de-chunks Transfer-Encoding: chunked bodies. */
        const unsigned char *bd = (const unsigned char *)resp.body.data;
        if (resp.body.len >= 2 && bd[0] == 0x1f && bd[1] == 0x8b) {
            /* gzip-compressed body (hproxy sends gzip): inflate into out,
             * bounded so a malformed or hostile stream cannot exhaust RAM
             * or spin when the input is truncated. */
            z_stream zs;
            memset(&zs, 0, sizeof(zs));
            if (inflateInit2(&zs, 15 + 16) == Z_OK) {
                zs.next_in = (Bytef *)resp.body.data;
                zs.avail_in = (uInt)resp.body.len;
                unsigned char buf[16384];
                int zr = Z_OK;
                for (;;) {
                    zs.next_out = buf;
                    zs.avail_out = sizeof(buf);
                    zr = inflate(&zs, Z_NO_FLUSH);
                    if (zr != Z_OK && zr != Z_STREAM_END) break;
                    size_t have = sizeof(buf) - zs.avail_out;
                    if (have > 0) {
                        if (out->len + have > PROXY_HTTP_BODY_MAX ||
                            buf_append(out, buf, have) != 0) {
                            zr = Z_MEM_ERROR;
                            break;
                        }
                    }
                    if (zr == Z_STREAM_END) break;
                    if (have == 0 && zs.avail_in == 0) {
                        zr = Z_BUF_ERROR;
                        break;
                    }
                }
                inflateEnd(&zs);
                if (zr == Z_STREAM_END) ok = 0;
                else log_warn("API %s: gunzip failed rc=%d", host, zr);
                log_info("API %s: gunzip %zu -> %zu bytes", host, resp.body.len, out->len);
            }
        } else if (resp.body.len <= PROXY_HTTP_BODY_MAX &&
                   buf_append(out, resp.body.data, resp.body.len) == 0) {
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

/* ISO 3166-1 alpha-2 assigned codes (same set the reference accepts). Padded
 * to 3 bytes per code so validation is a simple scan. */
static const char iso_country_codes[] =
    "AD AE AF AG AI AL AM AO AQ AR AS AT AU AW AX AZ BA BB BD BE BF BG BH BI BJ "
    "BL BM BN BO BQ BR BS BT BV BW BY BZ CA CC CD CF CG CH CI CK CL CM CN CO CR "
    "CU CV CW CX CY CZ DE DJ DK DM DO DZ EC EE EG EH ER ES ET FI FJ FK FM FO FR "
    "GA GB GD GE GF GG GH GI GL GM GN GP GQ GR GS GT GU GW GY HK HM HN HR HT HU "
    "ID IE IL IM IN IO IQ IR IS IT JE JM JO JP KE KG KH KI KM KN KP KR KW KY KZ "
    "LA LB LC LI LK LR LS LT LU LV LY MA MC MD ME MF MG MH MK ML MM MN MO MP MQ "
    "MR MS MT MU MV MW MX MY MZ NA NC NE NF NG NI NL NO NP NR NU NZ OM PA PE PF "
    "PG PH PK PL PM PN PR PS PT PW PY QA RE RO RS RU RW SA SB SC SD SE SG SH SI "
    "SJ SK SL SM SN SO SR SS ST SV SX SY SZ TC TD TF TG TH TJ TK TL TM TN TO TR "
    "TT TV TW TZ UA UG UM US UY UZ VA VC VE VG VI VN VU WF WS YE YT ZA ZM ZW ";

/* Normalise and validate an ISO 3166-1 alpha-2 code. Writes uppercase code to
 * out (size >= 3). Returns 0 on success, -1 on invalid shape/unknown code. */
int proxy_validate_country(const char *cc, char out[3]) {
    if (!cc || !out) return -1;
    while (*cc == ' ' || *cc == '\t' || *cc == '\r' || *cc == '\n') cc++;
    size_t len = strlen(cc);
    while (len > 0 && (cc[len - 1] == ' ' || cc[len - 1] == '\t' ||
                       cc[len - 1] == '\r' || cc[len - 1] == '\n'))
        len--;
    if (len != 2) return -1;
    char a = (char)toupper((unsigned char)cc[0]);
    char b = (char)toupper((unsigned char)cc[1]);
    if (a < 'A' || a > 'Z' || b < 'A' || b > 'Z') return -1;
    for (const char *p = iso_country_codes; p[0]; p += 3) {
        if (p[0] == a && p[1] == b) {
            out[0] = a;
            out[1] = b;
            out[2] = '\0';
            return 0;
        }
    }
    return -1;
}

/* Allow-list override: set to "US" (or any ISO code) so ONLY that country's
 * exits are accepted. Empty = use the blocklist above. Set once at startup.
 * Returns 0 on success (empty clears), -1 when the code is not ISO alpha-2. */
static char g_only_country[3] = {0};

int proxy_set_only_country(const char *cc) {
    if (!cc || !cc[0]) {
        g_only_country[0] = '\0';
        return 0;
    }
    char norm[3];
    if (proxy_validate_country(cc, norm) != 0) return -1;
    memcpy(g_only_country, norm, sizeof(g_only_country));
    return 0;
}

int proxy_only_country_active(void) {
    return g_only_country[0] != '\0';
}

/* ------------------------------------------------------------------ exit geo
 * verification

 * The host-IP geo filter resolves the proxy's host address, but on gateways
 * and chained relays the host IP is not necessarily the EXIT IP that EarnApp
 * sees. These helpers query an IP-echo service (ip-api.com/json/ = caller's
 * own IP + country, one request) THROUGH the proxy and enforce the allow-list
 * fail-closed on the observed exit. */

static proxy_exit_geo_fn g_exit_geo_hook = NULL;

void proxy_set_exit_geo_test_hook(proxy_exit_geo_fn fn) {
    g_exit_geo_hook = fn;
}

int proxy_exit_geo_parse_body(const char *body, char cc_out[3], char ip_out[46]) {
    if (!body || !cc_out || !ip_out) return -1;
    cc_out[0] = '\0';
    ip_out[0] = '\0';
    json_value_t *v = json_parse(body);
    if (!v) return -1;
    int rc = -1;
    const char *status = json_get_string(v, "status");
    if (status && strcmp(status, "success") == 0) {
        const char *cc = json_get_string(v, "countryCode");
        const char *ip = json_get_string(v, "query");
        char norm[3];
        if (cc && ip && ip[0] && strlen(ip) < 46 &&
            proxy_validate_country(cc, norm) == 0) {
            cc_out[0] = norm[0];
            cc_out[1] = norm[1];
            cc_out[2] = '\0';
            snprintf(ip_out, 46, "%s", ip);
            rc = 0;
        }
    }
    json_free(v);
    return rc;
}

int proxy_exit_geo_check(proxy_t *p, char cc_out[3], char ip_out[46], int timeout_sec) {
    if (!p) return -1;
    if (cc_out) cc_out[0] = '\0';
    if (ip_out) ip_out[0] = '\0';
    if (g_exit_geo_hook) return g_exit_geo_hook(p, cc_out, ip_out);
    if (!proxy_host_valid(p->host) || p->port == 0) return -1;
    if (daemon_shutting_down()) return -1;
    proxy_route_t route = {
        .type = p->type,
        .host = p->host,
        .port = p->port,
        .user = p->user[0] ? p->user : NULL,
        .pass = p->pass[0] ? p->pass : NULL,
    };
    tls_ctx_t *ctx = tls_ctx_create(1, 1);
    if (!ctx) return -1;
    tls_conn_t *conn = proxy_tls_dial(ctx, &route, "ip-api.com", "ip-api.com", 443,
                                      timeout_sec > 0 ? timeout_sec : 8);
    int rc = -1;
    if (conn) {
        http_resp_t resp;
        memset(&resp, 0, sizeof(resp));
        if (http_request(conn, "GET", "/json/", "ip-api.com", NULL, NULL, 0,
                         EAPP_UA, &resp) == 0 &&
            resp.status_code == 200 && resp.body.len > 0 && resp.body.len < 4096) {
            char body[4096];
            memcpy(body, resp.body.data, resp.body.len);
            body[resp.body.len] = '\0';
            rc = proxy_exit_geo_parse_body(body, cc_out, ip_out);
        }
        http_resp_free(&resp);
        tls_close(conn);
    }
    tls_ctx_free(ctx);
    return rc;
}

int proxy_pool_verify_exit_geo(proxy_pool_t *pool, uint64_t deadline_ms) {
    if (!pool) return -1;
    int dropped = 0;
    const int allowlist = proxy_only_country_active();
    char want[3] = {0};
    if (allowlist) memcpy(want, g_only_country, sizeof(want));
    for (size_t i = 0; i < pool->count; i++) {
        if (deadline_ms && (long long)time_ms() >= (long long)deadline_ms) break;
        proxy_t *p = &pool->proxies[i];
        if (!p->alive || p->banned) continue;
        char cc[3] = {0}, ip[46] = {0};
        if (proxy_exit_geo_check(p, cc, ip, 8) == 0) {
            p->exit_verified = 1;
            snprintf(p->exit_ip, sizeof(p->exit_ip), "%s", ip);
            if (proxy_country_blocked(cc)) {
                log_warn("Proxy %s:%u exit %s country %s is blocked — dropped",
                         p->host, p->port, ip, cc);
                p->alive = 0;
                p->exit_verified = 0;
                dropped++;
            } else if (allowlist && (cc[0] != want[0] || cc[1] != want[1])) {
                log_warn("Proxy %s:%u exit %s country %s != allow-list %s — dropped (fail-closed)",
                         p->host, p->port, ip, cc, want);
                p->alive = 0;
                p->exit_verified = 0;
                dropped++;
            } else {
                log_debug("Proxy %s:%u exit verified %s (%s)", p->host, p->port, ip, cc);
            }
        } else if (allowlist && p->geo_ok) {
            /* Host-IP fallback: the robust batch filter already confirmed this
             * proxy's host IP (or provider metadata) sits in the allowed country
             * before this pass ran. For direct proxies the host IP IS the exit
             * EarnApp sees, so a flaky through-proxy exit echo (ip-api rate
             * limit, transient timeout) must not false-drop a genuinely allowed
             * exit — that starvation was emptying the fleet. A chained relay
             * whose real exit differs is still caught by EarnApp's own gate.
             * Truly unverified exits (no geo_ok) keep the fail-closed drop. */
            log_info("Proxy %s:%u exit echo unverifiable but host-IP verified "
                     "in %s — kept (best-effort)",
                     p->host, p->port, g_only_country);
            /* alive stays 1; exit_verified stays 0 (exit not independently re-confirmed) */
        } else if (allowlist) {
            /* Fail-closed under allow-list: an unverifiable exit cannot be
             * proven to sit in the required country. */
            log_warn("Proxy %s:%u exit geo unverifiable under allow-list — dropped",
                     p->host, p->port);
            p->alive = 0;
            p->exit_verified = 0;
            dropped++;
        } else {
            log_debug("Proxy %s:%u exit geo lookup failed — kept (best-effort)",
                      p->host, p->port);
        }
    }
    if (dropped)
        log_info("Exit geo verification: %d proxy(es) dropped", dropped);
    return dropped;
}

/* ===== EarnApp IP quality gate =====
 * EarnApp rejects exits it rates as datacenter / VPN / CDN / blacklisted
 * (ip_blocked != false). The daemon used to burn tunnels on every alive proxy,
 * so most connections were declined (ip_quality.vpn / ip_type.dch) and the
 * fleet churned without earning. This gate asks EarnApp's own public check
 * (earnapp.com/dashboard/api/check_ip/<ip>) for each survivor's exit IP and
 * keeps only the ones EarnApp classifies clean (~30% of free lists). Fail-OPEN
 * on API error / timeout so a transient EarnApp or rate-limit outage never
 * empties the pool. */
static int earnapp_ip_verdict(const char *ip, uint64_t deadline_ms) {
    if (!ip || !ip[0]) return -1;
    char path[160];
    snprintf(path, sizeof(path), "/dashboard/api/check_ip/%s", ip);
    buf_t body;
    if (buf_init(&body, 256) != 0) return -1;
    int verdict = -1;
    int rc = https_get_deadline("earnapp.com", 443, path, &body, deadline_ms);
    if (rc == 0 && body.data && body.len > 0) {
        char tmp[256];
        size_t n = body.len < sizeof(tmp) - 1 ? body.len : sizeof(tmp) - 1;
        memcpy(tmp, body.data, n);
        tmp[n] = '\0';
        if (strstr(tmp, "\"ip_blocked\":false") || strstr(tmp, "\"ip_blocked\": false"))
            verdict = 1;              /* clean: EarnApp accepts this exit */
        else if (strstr(tmp, "ip_blocked"))
            verdict = 0;              /* flagged: vpn/dch/cdn/blacklist */
    }
    buf_free(&body);
    return verdict;
}

int proxy_pool_filter_earnapp_quality(proxy_pool_t *pool, uint64_t deadline_ms) {
    if (!pool || !pool->proxies) return 0;
    int kept = 0, dropped = 0, apierr = 0;
    for (size_t i = 0; i < pool->count; i++) {
        proxy_t *p = &pool->proxies[i];
        if (!p->alive || p->banned) continue;
        uint64_t now = time_ms();
        if (deadline_ms && now >= deadline_ms) break;
        uint64_t call_dl = now + 15000ULL;           /* per-call cap */
        if (deadline_ms && call_dl > deadline_ms) call_dl = deadline_ms;
        const char *ip = p->exit_ip[0] ? p->exit_ip : p->host;
        int v = earnapp_ip_verdict(ip, call_dl);
        if (v == 1) kept++;
        else if (v == 0) { p->alive = 0; dropped++; } /* EarnApp would decline */
        else { kept++; apierr++; }                    /* fail-open on API error */
    }
    log_info("EarnApp quality gate: clean=%d flagged_dropped=%d api_err_kept=%d",
             kept, dropped, apierr);
    return dropped;
}

/* Best-effort country targeting for source URLs. When an allow-list is active,
 * rewrite the source families that accept a country filter (proxyscrape
 * country=all, geonode/proxy-list.download/hproxy country=) so the fetch
 * itself requests that country (fewer irrelevant candidates). Pure and
 * reentrant: writes into out and returns it. The socks5/http substring used by
 * fetch_worker for type inference is preserved. A wrong guess only zeroes that
 * one source; the geo filter remains the hard guarantee. */
const char *proxy_source_url_for_country(const char *url, char *out, size_t outsz) {
    if (!out || outsz == 0) return url;
    if (!url) { out[0] = '\0'; return out; }
    if (!proxy_only_country_active()) {
        snprintf(out, outsz, "%s", url);
        return out;
    }
    const char *ca = strstr(url, "country=all");
    if (ca) {
        size_t pre = (size_t)(ca - url);
        size_t plen = strlen("country=all");
        int n = snprintf(out, outsz, "%.*scountry=%s%s",
                         (int)pre, url, g_only_country, ca + plen);
        if (n < 0 || (size_t)n >= outsz) snprintf(out, outsz, "%s", url);
        return out;
    }
    if (strstr(url, "proxylist.geonode.com/api/proxy-list") &&
        !strstr(url, "country=")) {
        /* geonode's country filter is `country=CC`; `filter[country]` is
         * silently ignored and returns every country. */
        int n = snprintf(out, outsz, "%s&country=%s", url, g_only_country);
        if (n < 0 || (size_t)n >= outsz) snprintf(out, outsz, "%s", url);
        return out;
    }
    if (strstr(url, "proxy-list.download/api/v1/get") &&
        !strstr(url, "country=")) {
        int n = snprintf(out, outsz, "%s&country=%s", url, g_only_country);
        if (n < 0 || (size_t)n >= outsz) snprintf(out, outsz, "%s", url);
        return out;
    }
    if (strstr(url, "hproxy.com/api/proxy-list") && !strstr(url, "country=")) {
        int n = snprintf(out, outsz, "%s&country=%s", url, g_only_country);
        if (n < 0 || (size_t)n >= outsz) snprintf(out, outsz, "%s", url);
        return out;
    }
    snprintf(out, outsz, "%s", url);
    return out;
}

int proxy_country_blocked(const char *cc) {
    if (!cc || !cc[0]) return 0;
    /* Allow-list mode: anything that is not the required country is blocked. */
    if (g_only_country[0] && strcasecmp(cc, g_only_country) != 0) return 1;
    for (size_t i = 0; blocked_countries[i]; i++)
        if (strcasecmp(cc, blocked_countries[i]) == 0) return 1;
    return 0;
}

/* Map any provider protocol label to the transport seed we will probe. The
 * label is only a seed: probes revalidate the wire dialect and fall back to a
 * sibling dialect, so stale or wrong metadata never rejects a working exit. */
static int proto_label_to_type(const char *p, proxy_type_t *out) {
    if (!p || !p[0]) return -1;
    if (strcasecmp(p, "http") == 0 || strcasecmp(p, "http/1.1") == 0)
        *out = PROXY_HTTP;
    else if (strcasecmp(p, "https") == 0 || strcasecmp(p, "ssl") == 0 ||
             strcasecmp(p, "tls") == 0)
        *out = PROXY_HTTPS;
    else if (strcasecmp(p, "socks4") == 0)
        *out = PROXY_SOCKS4;
    else if (strcasecmp(p, "socks4a") == 0)
        *out = PROXY_SOCKS4A;
    else if (strcasecmp(p, "socks5") == 0 || strcasecmp(p, "socks") == 0)
        *out = PROXY_SOCKS5;
    else if (strcasecmp(p, "socks5h") == 0)
        *out = PROXY_SOCKS5H;
    else
        return -1;
    return 0;
}

static int json_label_to_type(json_value_t *it, const char *key,
                              proxy_type_t *out) {
    const char *s = json_get_string(it, key);
    if (s && proto_label_to_type(s, out) == 0) return 0;
    json_value_t *arr = json_get_array(it, key);
    for (size_t i = 0; arr && i < json_array_size(arr); i++) {
        json_value_t *el = json_array_get(arr, i);
        if (!el || el->type != JSON_STR || !el->u.str_val) continue;
        if (proto_label_to_type(el->u.str_val, out) == 0) return 0;
    }
    return -1;
}

static int api_add_items(proxy_pool_t *pool, pthread_mutex_t *mutex,
                         json_value_t *arr, int *added) {
    size_t n = json_array_size(arr);
    for (size_t i = 0; i < n; i++) {
        json_value_t *it = json_array_get(arr, i);
        if (!it || it->type != JSON_OBJECT) continue;

        /* Prefer a complete proxy URL when the provider exposes one; it may
         * carry scheme and credentials that the flat ip/port fields lack. */
        char host[EAPP_MAX_HOSTNAME] = {0};
        uint16_t port = 0;
        char user[128] = {0}, pass[128] = {0};
        proxy_type_t type = PROXY_HTTP;
        int have_endpoint = 0;

        const char *purl = json_get_string(it, "proxy");
        if (purl && strstr(purl, "://")) {
            if (proxy_parse_url(purl, &type, host, sizeof(host), &port,
                                user, sizeof(user), pass, sizeof(pass)) == 0)
                have_endpoint = 1;
        }
        if (!have_endpoint) {
            const char *ip = json_get_string(it, "ip");
            int pnum = json_get_int(it, "port");
            if (!ip || !ip[0] || pnum <= 0 || pnum > 65535) continue;
            if (!proxy_host_valid(ip)) continue;
            snprintf(host, sizeof(host), "%s", ip);
            port = (uint16_t)pnum;
            /* Seed the dialect from whichever metadata label exists; a missing
             * or unknown label defaults to HTTP and probes still validate it. */
            if (json_label_to_type(it, "protocols", &type) != 0 &&
                json_label_to_type(it, "protocol", &type) != 0 &&
                json_label_to_type(it, "type", &type) != 0) {
                type = json_get_bool(it, "https") ? PROXY_HTTPS : PROXY_HTTP;
            }
        }

        const char *cc = json_get_string(it, "country_code");
        if (!cc || !cc[0]) cc = json_get_string(it, "countryCode");
        if (!cc || !cc[0]) cc = json_get_string(it, "country");
        if (!cc || !cc[0]) {
            json_value_t *geo = json_get_object(it, "geolocation");
            if (geo) cc = json_get_string(geo, "country");
        }
        /* EarnApp suspends whole regions: no point validating an exit IP from
         * a country where the product is unavailable or restricted. */
        if (cc && cc[0] && proxy_country_blocked(cc)) continue;
        char norm_cc[3];
        int have_cc = cc && cc[0] &&
                      proxy_validate_country(cc, norm_cc) == 0;

        pthread_mutex_lock(mutex);
        int rc = proxy_pool_add_ex(pool, type, host, port, user, pass);
        if (rc == 0) {
            (*added)++;
            /* Remember provider-supplied country metadata as a soft verdict:
             * the geo filter still asks the lookup API when reachable, but an
             * API outage can fall back to this instead of emptying the pool. */
            if (have_cc && !proxy_country_blocked(norm_cc))
                pool->proxies[pool->count - 1].geo_ok = 1;
        }
        pthread_mutex_unlock(mutex);
    }
    return 0;
}

int proxy_pool_add_api_items(proxy_pool_t *pool, json_value_t *arr) {
    if (!pool || !arr || arr->type != JSON_ARRAY) return 0;
    pthread_mutex_t mutex = PTHREAD_MUTEX_INITIALIZER;
    int added = 0;
    api_add_items(pool, &mutex, arr, &added);
    pthread_mutex_destroy(&mutex);
    return added;
}

static int fetch_api_source(const char *url, api_kind_t kind,
                            proxy_pool_t *pool, pthread_mutex_t *mutex) {
    if (daemon_shutting_down()) return 0;
    buf_t body;
    if (buf_init(&body, 1 << 20) != 0) return 0;

    char curl_url[768];
    const char *fetch_url = proxy_source_url_for_country(url, curl_url,
                                                         sizeof(curl_url));
    int added = 0;
    if (http_get_body(fetch_url, &body) == 0) {
        log_info("API %s: body %zu bytes", fetch_url, body.len);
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
                if (arr) api_add_items(pool, mutex, arr, &added);
                json_free(root);
            } else {
                log_warn("API %s: JSON parse failed", fetch_url);
            }
            free(txt);
        }
    }
    buf_free(&body);
    log_info("API source %s: +%d candidates", fetch_url, added);
    return added;
}

typedef struct {
    char url[768];
    api_kind_t kind;
    proxy_pool_t pool;
    pthread_mutex_t mutex;
    uint64_t deadline_ms;   /* 0 = none; skip the request at/after this mark */
    int added;
} api_fetch_task_t;

static void *api_fetch_worker(void *arg) {
    api_fetch_task_t *task = (api_fetch_task_t *)arg;
    if (task->deadline_ms && time_ms() >= task->deadline_ms) return NULL;
    task->added = fetch_api_source(task->url, task->kind, &task->pool, &task->mutex);
    return NULL;
}

static void api_task_add(api_fetch_task_t *tasks, size_t *ntasks,
                         const char *url, api_kind_t kind, uint64_t deadline_ms) {
    if (!url || !url[0] || daemon_shutting_down()) return;
    if (deadline_ms && time_ms() >= deadline_ms) return;
    api_fetch_task_t *task = &tasks[*ntasks];
    int n = snprintf(task->url, sizeof(task->url), "%s", url);
    if (n <= 0 || n >= (int)sizeof(task->url)) return;
    memset(&task->pool, 0, sizeof(task->pool));
    pthread_mutex_init(&task->mutex, NULL);
    task->kind = kind;
    task->deadline_ms = deadline_ms;
    task->added = 0;
    (*ntasks)++;
}

/* All provider JSON endpoints are independent; fetching them sequentially made
 * startup wait for the sum of every connect/TLS/read timeout (worse under -c
 * with four country sources). Fetch concurrently into per-source pools and
 * merge in source order so the resulting candidate order stays deterministic.
 * deadline_ms (0 = none) stops new source requests at the overall budget. */
static int proxy_pool_fetch_api_sources_until(proxy_pool_t *pool,
                                              uint64_t deadline_ms) {
    if (!pool || daemon_shutting_down()) return 0;
    if (deadline_ms && time_ms() >= deadline_ms) return 0;
    size_t max_tasks = 0;
    while (proxy_api_sources[max_tasks].url) max_tasks++;
    if (proxy_only_country_active()) max_tasks += 4;
    if (max_tasks == 0) return 0;

    api_fetch_task_t *tasks = calloc(max_tasks, sizeof(*tasks));
    if (!tasks) {
        log_warn("API fetch: out of memory");
        return 0;
    }
    size_t ntasks = 0;
    for (size_t i = 0; proxy_api_sources[i].url; i++)
        api_task_add(tasks, &ntasks, proxy_api_sources[i].url, proxy_api_sources[i].kind, deadline_ms);

    if (proxy_only_country_active() && !daemon_shutting_down()) {
        char lower[3] = { g_only_country[0], g_only_country[1], '\0' };
        for (int i = 0; lower[i]; i++) {
            if (lower[i] >= 'A' && lower[i] <= 'Z') lower[i] += 'a' - 'A';
        }
        char url[512];
        int n = snprintf(url, sizeof(url),
            "https://raw.githubusercontent.com/proxifly/free-proxy-list/main/proxies/countries/%s/data.json",
            g_only_country);
        if (n > 0 && (size_t)n < sizeof(url))
            api_task_add(tasks, &ntasks, url, API_PROXIFLY, deadline_ms);
        n = snprintf(url, sizeof(url),
            "https://raw.githubusercontent.com/ProxyScrape/free-proxy-list/main/proxies/countries/%s/data.json",
            lower);
        if (n > 0 && (size_t)n < sizeof(url))
            api_task_add(tasks, &ntasks, url, API_PROXYSCRAPE, deadline_ms);
        api_task_add(tasks, &ntasks,
            "https://raw.githubusercontent.com/Thordata/awesome-free-proxy-list/main/proxies/json/all.json",
            API_THORDATA, deadline_ms);
        api_task_add(tasks, &ntasks,
            "https://raw.githubusercontent.com/proxmint/free-proxy-list/main/proxies/all.json",
            API_PROXMINT, deadline_ms);
    }

    pthread_t *threads = ntasks ? calloc(ntasks, sizeof(*threads)) : NULL;
    size_t started = 0;
    for (size_t i = 0; i < ntasks; i++) {
        if (daemon_shutting_down()) break;
        if (threads && pthread_create(&threads[started], NULL, api_fetch_worker,
                                      &tasks[i]) == 0) {
            started++;
        } else {
            api_fetch_worker(&tasks[i]);
        }
    }
    for (size_t i = 0; i < started; i++)
        pthread_join(threads[i], NULL);
    free(threads);

    int total = 0;
    for (size_t i = 0; i < ntasks; i++) {
        if (!daemon_shutting_down()) {
            for (size_t j = 0; j < tasks[i].pool.count; j++) {
                proxy_t *p = &tasks[i].pool.proxies[j];
                if (proxy_pool_add_ex(pool, p->type, p->host, p->port,
                                      p->user, p->pass) == 0) {
                    pool->proxies[pool->count - 1].geo_ok = p->geo_ok;
                    total++;
                }
            }
        }
        proxy_pool_free(&tasks[i].pool);
        pthread_mutex_destroy(&tasks[i].mutex);
    }
    free(tasks);
    log_info("Fetched %d candidates from %zu JSON API sources", total, ntasks);
    return total;
}

int proxy_pool_fetch_api_sources_deadline(proxy_pool_t *pool, uint64_t deadline_ms) {
    return proxy_pool_fetch_api_sources_until(pool, deadline_ms);
}

int proxy_pool_fetch_api_sources(proxy_pool_t *pool) {
    return proxy_pool_fetch_api_sources_until(pool, 0);
}

static void *fetch_worker(void *arg) {
    fetch_args_t *args = (fetch_args_t*)arg;
    int added = 0;
    for (size_t i = args->start; i < args->total; i += args->stride) {
        if (daemon_shutting_down()) break;
        if (args->deadline_ms && time_ms() >= args->deadline_ms) break;
        char curl[640];
        const char *url = proxy_source_url_for_country(proxy_sources[i], curl, sizeof(curl));
        /* Under a country allow-list, skip global lists that ignore the
         * country parameter: their US fraction is tiny and they would crowd
         * country-targeted candidates out of the probe budget. */
        if (proxy_only_country_active() && strcmp(url, proxy_sources[i]) == 0)
            continue;
        proxy_type_t type = (strstr(url, "socks5") != NULL) ? PROXY_SOCKS5 : PROXY_HTTP;
        added += fetch_single_source(url, type, args->pool, args->mutex);
    }
    pthread_mutex_lock(args->mutex);
    *args->count += added;
    pthread_mutex_unlock(args->mutex);
    return NULL;
}

static int proxy_pool_fetch_sources_until(proxy_pool_t *pool, uint64_t deadline_ms) {
    if (daemon_shutting_down()) return 0;
    if (deadline_ms && time_ms() >= deadline_ms) return 0;
    size_t source_count = 0;
    while (proxy_sources[source_count]) source_count++;
    if (source_count == 0) return 0;

    /* Bound concurrent source fetches: each opens a TLS connection and on
     * mobile every extra socket costs battery and file descriptors. */
    size_t workers = source_count < 12 ? source_count : 12;
    log_info("Fetching proxies from %zu sources with %zu workers...",
             source_count, workers);

    pthread_t *threads = calloc(workers, sizeof(pthread_t));
    fetch_args_t *args = calloc(workers, sizeof(fetch_args_t));
    int total = 0;
    pthread_mutex_t mutex = PTHREAD_MUTEX_INITIALIZER;
    if (!threads || !args) {
        free(threads); free(args);
        pthread_mutex_destroy(&mutex);
        return 0;
    }

    size_t started = 0;
    for (size_t i = 0; i < workers; i++) {
        if (daemon_shutting_down()) break;
        args[i].count = &total;
        args[i].mutex = &mutex;
        args[i].pool = pool;
        args[i].start = i;
        args[i].stride = workers;
        args[i].total = source_count;
        args[i].deadline_ms = deadline_ms;
        if (pthread_create(&threads[started], NULL, fetch_worker, &args[i]) == 0)
            started++;
        else
            fetch_worker(&args[i]);
    }

    for (size_t i = 0; i < started; i++)
        pthread_join(threads[i], NULL);

    log_info("Fetched %d total proxies", total);
    free(threads);
    free(args);
    pthread_mutex_destroy(&mutex);
    return total;
}

int proxy_pool_fetch_sources_deadline(proxy_pool_t *pool, uint64_t deadline_ms) {
    return proxy_pool_fetch_sources_until(pool, deadline_ms);
}

int proxy_pool_fetch_sources(proxy_pool_t *pool) {
    return proxy_pool_fetch_sources_until(pool, 0);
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
    uint64_t deadline_ms;   /* 0 = no deadline; probing stops at/after this */
} test_args_t;

static const char *const PROXY_TEST_CONTROL_HOST = "proxyjs.brdtnet.com";

/* Candidate dialects for one probe: the metadata seed first, then one (or two
 * for remote-DNS SOCKS5h) sibling dialect. Provider "https" labels in the wild
 * commonly accept plaintext HTTP CONNECT, so both HTTP/HTTPS seeds try HTTP
 * first and fall back to TLS-to-proxy. The validated dialect is written back
 * to proxy_t.type by test_proxy_single(). */
static int probe_candidates(proxy_type_t seed, proxy_type_t out[3]) {
    switch (seed) {
    case PROXY_HTTP:
    case PROXY_HTTPS:
        out[0] = PROXY_HTTP;
        out[1] = PROXY_HTTPS;
        return 2;
    case PROXY_SOCKS5:
        out[0] = PROXY_SOCKS5;
        out[1] = PROXY_SOCKS4;
        return 2;
    case PROXY_SOCKS5H:
        out[0] = PROXY_SOCKS5H;
        out[1] = PROXY_SOCKS5;
        out[2] = PROXY_SOCKS4;
        return 3;
    case PROXY_SOCKS4:
        out[0] = PROXY_SOCKS4;
        out[1] = PROXY_SOCKS5;
        return 2;
    case PROXY_SOCKS4A:
        out[0] = PROXY_SOCKS4A;
        out[1] = PROXY_SOCKS5;
        return 2;
    }
    out[0] = PROXY_HTTP;
    out[1] = PROXY_SOCKS5;
    return 2;
}

/* Probe one dialect end to end: verified TLS + validated WebSocket upgrade to
 * the control host, then a CONNECT to an unrelated host (data plane). Route
 * dialing goes through the same proxy_tls_dial()/proxy_stream_dial() path the
 * workers use, so credentials, HTTPS nesting and remote-DNS dialects are
 * exercised exactly as in production. */
static int probe_one_type(const proxy_t *proxy, proxy_type_t type,
                          int timeout_sec) {
    proxy_route_t route = {
        .type = type,
        .host = proxy->host,
        .port = proxy->port,
        .user = proxy->user[0] ? proxy->user : NULL,
        .pass = proxy->pass[0] ? proxy->pass : NULL,
    };

    tls_ctx_t *ctx = tls_ctx_create(1, 1);
    if (!ctx) return 0;
    tls_conn_t *conn = proxy_tls_dial(ctx, &route, PROXY_TEST_CONTROL_HOST,
                                      PROXY_TEST_CONTROL_HOST, 443, timeout_sec);
    int ok = 0;
    if (conn) {
        ok = ws_handshake(conn, PROXY_TEST_CONTROL_HOST, "/", NULL, NULL);
        tls_close(conn);
    }
    tls_ctx_free(ctx);
    if (!ok) return 0;

    char errmsg[128];
    eapp_stream_t *stream = proxy_stream_dial(&route, "1.1.1.1", 443,
                                              timeout_sec, errmsg,
                                              sizeof(errmsg));
    if (!stream) {
        log_debug("Proxy %s:%u %s control-only: CONNECT 1.1.1.1:443 refused (%s)",
                  proxy->host, proxy->port, proxy_type_name(type), errmsg);
        return 0;
    }
    eapp_stream_destroy(stream);
    return 1;
}

static int test_proxy_single(proxy_t *proxy, int timeout_sec,
                             uint64_t deadline_ms) {
    if (!proxy || !proxy_host_valid(proxy->host) || proxy->port == 0) return 0;
    proxy_type_t cands[3];
    int nc = probe_candidates(proxy->type, cands);
    for (int i = 0; i < nc; i++) {
        if (daemon_shutting_down()) return 0;
        if (deadline_ms) {
            uint64_t now = time_ms();
            if (now >= deadline_ms) return 0;
            uint64_t rem_sec = (deadline_ms - now + 999ULL) / 1000ULL;
            if (rem_sec < 1) rem_sec = 1;
            if (rem_sec < (uint64_t)timeout_sec) timeout_sec = (int)rem_sec;
        }
        if (probe_one_type(proxy, cands[i], timeout_sec)) {
            if (proxy->type != cands[i]) {
                log_info("Proxy %s:%u validated as %s (metadata said %s)",
                         proxy->host, proxy->port, proxy_type_name(cands[i]),
                         proxy_type_name(proxy->type));
                proxy->type = cands[i];
            }
            log_debug("Proxy %s:%u data-plane OK (%s)", proxy->host,
                      proxy->port, proxy_type_name(cands[i]));
            return 1;
        }
    }
    log_debug("Proxy %s:%u probes failed (%s)", proxy->host, proxy->port,
              proxy_type_name(proxy->type));
    return 0;
}

static void *test_worker(void *arg) {
    test_args_t *args = (test_args_t*)arg;
    
    for (size_t i = args->start_idx; i < args->end_idx; i++) {
        if (daemon_shutting_down()) break;
        if (args->deadline_ms && time_ms() >= args->deadline_ms) break;
        int timeout_sec = args->timeout_sec;
        if (args->deadline_ms) {
            uint64_t now = time_ms();
            if (now >= args->deadline_ms) break;
            uint64_t rem_sec = (args->deadline_ms - now + 999ULL) / 1000ULL;
            if (rem_sec < 1) rem_sec = 1;
            if (rem_sec < (uint64_t)timeout_sec) timeout_sec = (int)rem_sec;
        }
        proxy_t *p = &args->pool->proxies[i];
        uint64_t start = time_ms();
        int alive = test_proxy_single(p, timeout_sec, args->deadline_ms);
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

#define PROXY_TEST_MAX_WORKERS 256

int proxy_pool_test_all(proxy_pool_t *pool, int workers, int timeout_sec, int sample,
                        uint64_t deadline_ms) {
    if (!pool || pool->count == 0 || daemon_shutting_down()) return 0;

    size_t test_count = pool->count;
    if (sample > 0 && (size_t)sample < test_count) test_count = sample;

    if (workers > (int)test_count) workers = (int)test_count;
    if (workers > PROXY_TEST_MAX_WORKERS) workers = PROXY_TEST_MAX_WORKERS;
    if (workers < 1) workers = 1;
    if (timeout_sec <= 0) timeout_sec = 8;

    log_info("Testing %zu proxies with %d workers (timeout=%ds)...", test_count, workers, timeout_sec);

    int alive_count = 0;
    pthread_mutex_t mutex = PTHREAD_MUTEX_INITIALIZER;

    pthread_t *threads = calloc((size_t)workers, sizeof(pthread_t));
    test_args_t *args = calloc((size_t)workers, sizeof(test_args_t));
    if (!threads || !args) {
        free(threads);
        free(args);
        pthread_mutex_destroy(&mutex);
        log_warn("proxy_pool_test_all: out of memory");
        return 0;
    }

    size_t per_worker = (test_count + (size_t)workers - 1) / (size_t)workers;
    int started = 0;
    for (int i = 0; i < workers; i++) {
        if (daemon_shutting_down()) break;
        args[i].pool = pool;
        args[i].start_idx = (size_t)i * per_worker;
        args[i].end_idx = ((size_t)i + 1) * per_worker;
        if (args[i].end_idx > test_count) args[i].end_idx = test_count;
        args[i].timeout_sec = timeout_sec;
        args[i].alive_count = &alive_count;
        args[i].mutex = &mutex;
        args[i].test_url = "https://api.ipify.org";
        args[i].deadline_ms = deadline_ms;
        if (args[i].start_idx >= args[i].end_idx) continue;
        if (pthread_create(&threads[started], NULL, test_worker, &args[i]) == 0)
            started++;
        else
            test_worker(&args[i]);
    }

    for (int i = 0; i < started; i++)
        pthread_join(threads[i], NULL);

    /* Mark every proxy that was never actually probed dead: those beyond
     * `sample`, plus any skipped by the deadline or shutdown (last_check stays
     * 0 from proxy_pool_add). Without this, rank_and_save would persist them
     * as if validated, and a sample/deadline-truncated run would export the
     * whole untested pool. */
    for (size_t i = 0; i < pool->count; i++)
        if (pool->proxies[i].last_check == 0)
            pool->proxies[i].alive = 0;

    log_info("Proxy test done: %d alive out of %zu tested", alive_count, test_count);
    
    free(threads);
    free(args);
    pthread_mutex_destroy(&mutex);
    
    return alive_count;
}

/* Parse "HTTP/1.x 200 ..." from a raw response. Only an exact 200 status on
 * an HTTP/1.x status line counts (atoi/strstr would accept "HTTP/1.1 2000"
 * or a " 200 " embedded in a header). */
static int http_status_ok(const char *resp) {
    if (!resp || strncmp(resp, "HTTP/1.", 7) != 0) return 0;
    const char *sp = strchr(resp, ' ');
    if (!sp) return 0;
    return sp[1] == '2' && sp[2] == '0' && sp[3] == '0' &&
           (sp[4] == ' ' || sp[4] == '\r' || sp[4] == '\n' || sp[4] == '\0');
}

/* Plain-HTTP POST with a JSON body (ip-api batch endpoint is HTTP only).
 * deadline_ms (0 = none) caps DNS/connect/write/read waits so a bootstrap or
 * refill walk can stop at its overall wall-clock budget. The individual
 * connect/I/O caps stay short so a blackholed host falls through quickly to
 * the HTTPS geo provider chain instead of eating the whole geo budget. */
#define GEO_POST_CONNECT_MAX_MS 3500ULL
#define GEO_POST_IO_MAX_MS 7000ULL

static int http_post_simple(const char *host, const char *path, const char *body,
                            char *out, size_t outsz, uint64_t deadline_ms) {
    if (!host || !path || !body || !out || outsz < 2) return -1;
    if (daemon_shutting_down()) return -1;
    if (deadline_ms && time_ms() >= deadline_ms) return -1;
    int dns_ms = 4000;
    if (deadline_ms) {
        uint64_t rem = deadline_ms - time_ms();
        if (rem < (uint64_t)dns_ms) dns_ms = rem > 0 ? (int)rem : 1;
    }
    dns_addr_t resolved[4];
    int rn = dns_resolve_addrs(host, "80", AF_INET, SOCK_STREAM, resolved, 4,
                               dns_ms, 0);
    if (rn <= 0) {
        log_warn("http_post_simple: resolve(%s) failed errno=%d", host, errno);
        return -1;
    }
    if (deadline_ms && time_ms() >= deadline_ms) return -1;

    int sock = socket(resolved[0].family, resolved[0].socktype,
                      resolved[0].protocol);
    if (sock < 0) {
        log_warn("http_post_simple: socket failed errno=%d", errno);
        return -1;
    }
    int flags = fcntl(sock, F_GETFL, 0);
    if (flags < 0 || fcntl(sock, F_SETFL, flags | O_NONBLOCK) < 0) {
        log_warn("http_post_simple: fcntl failed errno=%d", errno);
        close(sock); return -1;
    }

    int cres = connect(sock, (struct sockaddr *)&resolved[0].addr,
                       resolved[0].addrlen);
    if (cres < 0 && errno != EINPROGRESS) {
        log_warn("http_post_simple: connect(%s) failed errno=%d", host, errno);
        close(sock); return -1;
    }
    if (cres != 0) {
        uint64_t deadline = time_ms() + GEO_POST_CONNECT_MAX_MS;
        if (deadline_ms && deadline_ms < deadline) deadline = deadline_ms;
        int connected = 0;
        for (;;) {
            int wr = proxy_wait_fd(sock, POLLOUT, deadline);
            if (wr < 0) { close(sock); return -1; }
            if (wr == 0) break;
            connected = 1;
            break;
        }
        int so_error = 0;
        socklen_t slen = sizeof(so_error);
        if (!connected ||
            getsockopt(sock, SOL_SOCKET, SO_ERROR, &so_error, &slen) != 0 ||
            so_error != 0) {
            log_warn("http_post_simple: connect(%s) failed errno=%d%s", host,
                     so_error, connected ? "" : " (timeout)");
            close(sock); return -1;
        }
    }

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
    uint64_t io_deadline = time_ms() + GEO_POST_IO_MAX_MS;
    if (deadline_ms && deadline_ms < io_deadline) io_deadline = deadline_ms;
    size_t sent = 0;
    while (sent < (size_t)rl) {
        if (daemon_shutting_down()) { close(sock); return -1; }
        ssize_t n = send(sock, req + sent, (size_t)rl - sent, MSG_NOSIGNAL);
        if (n > 0) { sent += (size_t)n; continue; }
        if (n < 0 && errno == EINTR) continue;
        if (n < 0 && (errno == EAGAIN || errno == EWOULDBLOCK)) {
            if (proxy_wait_fd(sock, POLLOUT, io_deadline) != 1) {
                close(sock);
                return -1;
            }
            continue;
        }
        close(sock);
        return -1;
    }

    size_t total = 0;
    while (total < outsz - 1) {
        if (daemon_shutting_down()) { close(sock); return -1; }
        ssize_t n = recv(sock, out + total, outsz - 1 - total, 0);
        if (n > 0) {
            total += (size_t)n;
            out[total] = '\0';
            continue;
        }
        if (n == 0) break;
        if (errno == EINTR) continue;
        if (errno == EAGAIN || errno == EWOULDBLOCK) {
            int wr = proxy_wait_fd(sock, POLLIN, io_deadline);
            if (wr == 0) break;
            if (wr < 0) { close(sock); return -1; }
            continue;
        }
        break;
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

/* ===== Geo country resolution (ip-api batch + HTTPS provider fallback) ===== */

#define GEO_IPAPI_MAX_REQUEST_MS 8000ULL
#define GEO_HTTPS_REQ_MAX_MS     3500ULL
#define GEO_HTTPS_WORKERS        24
#define GEO_PROVIDER_COUNT       5
#define GEO_PROVIDER_FAIL_LIMIT  3

typedef struct {
    const char *host;
    const char *path_fmt;   /* single %s slot for the IP literal */
    const char *field;      /* JSON country field in the response */
    int require_success;    /* ipwho.is: ignore success=false payloads */
} geo_provider_t;

static const geo_provider_t g_geo_providers[GEO_PROVIDER_COUNT] = {
    { "get.geojs.io", "/v1/ip/country/%s.json", "country", 0 },
    { "ipwho.is", "/%s", "country_code", 1 },
    { "api.country.is", "/%s", "country", 0 },
    { "ipinfo.io", "/%s/json", "country", 0 },
    { "api.iplocation.net", "/?ip=%s", "country_code2", 0 },
};

static proxy_geo_resolver_fn g_geo_test_hook;

void proxy_set_geo_resolver_test_hook(proxy_geo_resolver_fn fn) {
    g_geo_test_hook = fn;
}

/* Normalize a provider country value into cc_out; 1 when it is a valid ISO
 * alpha-2 code, 0 otherwise. */
static int geo_parse_country(const char *raw, char cc_out[3]) {
    char norm[3];
    if (!raw || proxy_validate_country(raw, norm) != 0) return 0;
    memcpy(cc_out, norm, 3);
    return 1;
}

/* ip-api batch lookup for up to 100 IPs. Fills cc_out entries on success and
 * returns how many were filled, or -1 when the endpoint is unusable (network
 * error, non-200, parse failure) so the caller can skip it for the rest of the
 * pass and rely on the HTTPS provider chain. */
static int geo_ipapi_batch(const char *const *ips, char (*cc_out)[3],
                           size_t ip_count, uint64_t deadline_ms) {
    if (ip_count == 0) return 0;
    if (ip_count > 100) ip_count = 100;
    char body[256 * 100 + 16];
    int bl = snprintf(body, sizeof(body), "[");
    if (bl <= 0) return -1;
    size_t off = (size_t)bl;
    for (size_t k = 0; k < ip_count; k++) {
        int n = snprintf(body + off, sizeof(body) - off, "%s\"%s\"",
                         k ? "," : "", ips[k]);
        if (n <= 0 || (size_t)n >= sizeof(body) - off) return -1;
        off += (size_t)n;
    }
    bl = snprintf(body + off, sizeof(body) - off, "]");
    if (bl <= 0 || (size_t)bl >= sizeof(body) - off) return -1;

    uint64_t req_deadline = time_ms() + GEO_IPAPI_MAX_REQUEST_MS;
    if (deadline_ms && deadline_ms < req_deadline) req_deadline = deadline_ms;
    char *resp = malloc(32768);
    if (!resp) return -1;
    int rc = http_post_simple("ip-api.com",
                              "/batch?fields=query,countryCode",
                              body, resp, 32768, req_deadline);
    if (rc != 0) {
        free(resp);
        return -1;
    }
    json_value_t *root = json_parse(resp);
    free(resp);
    if (!root || root->type != JSON_ARRAY) {
        json_free(root);
        return -1;
    }
    int filled = 0;
    for (size_t k = 0; k < json_array_size(root); k++) {
        json_value_t *it = json_array_get(root, k);
        const char *q = json_get_string(it, "query");
        if (!q) continue;
        char cc[3];
        if (!geo_parse_country(json_get_string(it, "countryCode"), cc))
            continue;
        for (size_t m = 0; m < ip_count; m++) {
            if (strcmp(ips[m], q) != 0) continue;
            if (!cc_out[m][0]) {
                memcpy(cc_out[m], cc, 3);
                filled++;
            }
            break;
        }
    }
    json_free(root);
    return filled;
}

/* One single-IP HTTPS lookup against provider p. Returns 1 when a valid
 * country was parsed, 0 when the provider answered but had no usable country
 * for this IP (try the next provider), -1 on transport/HTTP/parse failure
 * (counts toward the provider circuit breaker). */
static int geo_https_lookup(const geo_provider_t *p, const char *ip,
                            char cc_out[3], uint64_t deadline_ms) {
    char path[128];
    int n = snprintf(path, sizeof(path), p->path_fmt, ip);
    if (n <= 0 || (size_t)n >= sizeof(path)) return -1;

    uint64_t req_deadline = time_ms() + GEO_HTTPS_REQ_MAX_MS;
    if (deadline_ms && deadline_ms < req_deadline) req_deadline = deadline_ms;
    buf_t body;
    if (buf_init(&body, 512) != 0) return -1;
    int rc = https_get_deadline(p->host, 443, path, &body, req_deadline);
    if (rc != 0) {
        buf_free(&body);
        /* rc == 1: provider answered with a non-200 status (e.g. 404 for an
         * IP it does not know) — move on to the next provider without
         * penalising this one's circuit breaker. */
        return rc == 1 ? 0 : -1;
    }
    json_value_t *root = json_parse(body.data ? body.data : "");
    buf_free(&body);
    if (!root || root->type != JSON_OBJECT) {
        json_free(root);
        return -1;
    }
    if (p->require_success && !json_get_bool(root, "success")) {
        json_free(root);
        return 0;
    }
    int got = geo_parse_country(json_get_string(root, p->field), cc_out);
    json_free(root);
    return got ? 1 : 0;
}

typedef struct {
    const char *const *ips;
    char (*cc_out)[3];
    size_t count;
    uint64_t deadline_ms;
    atomic_size_t next;
    atomic_int fail[GEO_PROVIDER_COUNT];
    atomic_int disabled[GEO_PROVIDER_COUNT];
} geo_https_ctx_t;

static void *geo_https_worker(void *arg) {
    geo_https_ctx_t *ctx = (geo_https_ctx_t *)arg;
    for (;;) {
        if (daemon_shutting_down()) break;
        if (ctx->deadline_ms && time_ms() >= ctx->deadline_ms) break;
        size_t i = atomic_fetch_add(&ctx->next, 1);
        if (i >= ctx->count) break;
        for (int p = 0; p < GEO_PROVIDER_COUNT; p++) {
            if (daemon_shutting_down()) break;
            if (ctx->deadline_ms && time_ms() >= ctx->deadline_ms) break;
            if (atomic_load(&ctx->disabled[p])) continue;
            int r = geo_https_lookup(&g_geo_providers[p], ctx->ips[i],
                                     ctx->cc_out[i], ctx->deadline_ms);
            if (r == 1) {
                atomic_store(&ctx->fail[p], 0);
                break;
            }
            if (r < 0 &&
                atomic_fetch_add(&ctx->fail[p], 1) + 1 >= GEO_PROVIDER_FAIL_LIMIT)
                atomic_store(&ctx->disabled[p], 1);
        }
    }
    return NULL;
}

/* Resolve country codes for count IPs through the HTTPS provider chain using a
 * bounded worker pool. Stores "" for unresolved entries and returns how many
 * entries were filled. */
static int geo_https_resolve(const char *const *ips, size_t count,
                             char (*cc_out)[3], uint64_t deadline_ms) {
    if (!ips || !cc_out || count == 0) return 0;
    memset(cc_out, 0, count * sizeof(*cc_out));
    if (daemon_shutting_down()) return 0;
    if (deadline_ms && time_ms() >= deadline_ms) return 0;

    geo_https_ctx_t ctx;
    memset(&ctx, 0, sizeof(ctx));
    ctx.ips = ips;
    ctx.cc_out = cc_out;
    ctx.count = count;
    ctx.deadline_ms = deadline_ms;
    atomic_init(&ctx.next, 0);
    for (int p = 0; p < GEO_PROVIDER_COUNT; p++) {
        atomic_init(&ctx.fail[p], 0);
        atomic_init(&ctx.disabled[p], 0);
    }

    size_t nthreads = count < GEO_HTTPS_WORKERS ? count : GEO_HTTPS_WORKERS;
    pthread_t threads[GEO_HTTPS_WORKERS];
    size_t started = 0;
    for (size_t t = 0; t < nthreads; t++) {
        if (pthread_create(&threads[started], NULL, geo_https_worker, &ctx) == 0) {
            started++;
        } else if (started == 0) {
            geo_https_worker(&ctx);
            break;
        } else {
            break;
        }
    }
    for (size_t t = 0; t < started; t++)
        pthread_join(threads[t], NULL);

    int resolved = 0;
    for (size_t i = 0; i < count; i++)
        if (cc_out[i][0]) resolved++;
    return resolved;
}

static int geo_resolve_real(const char *const *ips, size_t count,
                            char (*cc_out)[3], uint64_t deadline_ms) {
    if (!ips || !cc_out || count == 0) return 0;
    memset(cc_out, 0, count * sizeof(*cc_out));
    if (daemon_shutting_down()) return 0;
    if (deadline_ms && time_ms() >= deadline_ms) return 0;

    int resolved = 0;
    int ipapi_dead = 0;
    for (size_t off = 0; off < count && !ipapi_dead; off += 100) {
        if (daemon_shutting_down()) return resolved;
        if (deadline_ms && time_ms() >= deadline_ms) return resolved;
        size_t n = count - off < 100 ? count - off : 100;
        int filled = geo_ipapi_batch(ips + off, cc_out + off, n, deadline_ms);
        if (filled < 0) {
            ipapi_dead = 1;
            log_warn("Geo filter: ip-api batch unavailable; using HTTPS geo providers");
            break;
        }
        resolved += filled;
    }
    if (daemon_shutting_down()) return resolved;
    if (deadline_ms && time_ms() >= deadline_ms) return resolved;

    size_t nu = 0;
    for (size_t i = 0; i < count; i++)
        if (!cc_out[i][0]) nu++;
    if (nu == 0) return resolved;
    const char **uips = malloc(nu * sizeof(*uips));
    char (*ucc)[3] = calloc(nu, sizeof(*ucc));
    if (!uips || !ucc) {
        free(uips);
        free(ucc);
        return resolved;
    }
    size_t k = 0;
    for (size_t i = 0; i < count; i++)
        if (!cc_out[i][0]) uips[k++] = ips[i];
    int got = geo_https_resolve(uips, nu, ucc, deadline_ms);
    if (got > 0) {
        k = 0;
        for (size_t i = 0; i < count; i++) {
            if (cc_out[i][0]) continue;
            if (ucc[k][0]) {
                memcpy(cc_out[i], ucc[k], 3);
                resolved++;
            }
            k++;
        }
    }
    free(uips);
    free(ucc);
    return resolved;
}

/* Drop alive proxies whose exit IP sits in a country where EarnApp is
 * suspended, or outside the allow-list when one is active. Primary resolver is
 * ip-api's batch endpoint (100 IPs/request); when it is unreachable the HTTPS
 * provider chain resolves each IP. Provider-supplied country metadata recorded
 * in proxy_t.geo_ok is used as a soft fallback when lookups fail for an entry,
 * and a complete lookup outage in allow-list mode keeps the alive IPv4 pool
 * rather than emptying it. deadline_ms (0 = none) bounds the pass; once a
 * bounded pass times out, alive entries not positively verified are dropped. */
static int proxy_pool_filter_countries_until(proxy_pool_t *pool,
                                             uint64_t deadline_ms) {
    if (!pool || pool->count == 0 || daemon_shutting_down()) return 0;

    size_t alive = 0;
    for (size_t i = 0; i < pool->count; i++)
        if (pool->proxies[i].alive) alive++;
    if (alive == 0) return 0;
    if (deadline_ms && time_ms() >= deadline_ms) {
        int removed = 0;
        for (size_t i = 0; i < pool->count; i++) {
            if (!pool->proxies[i].alive) continue;
            pool->proxies[i].alive = 0;
            removed++;
        }
        log_info("Geo filter: deadline reached before verification; dropped %d proxies", removed);
        return removed;
    }

    int allow_only = proxy_only_country_active();
    log_info("Geo filter: checking %zu alive proxies (country only)...", alive);

    size_t nip = 0;
    for (size_t i = 0; i < pool->count; i++) {
        struct in_addr a4;
        if (pool->proxies[i].alive &&
            inet_pton(AF_INET, pool->proxies[i].host, &a4) == 1)
            nip++;
    }
    const char **ips = malloc((nip ? nip : 1) * sizeof(*ips));
    size_t *pidx = malloc((nip ? nip : 1) * sizeof(*pidx));
    char (*cc)[3] = calloc(nip ? nip : 1, sizeof(*cc));
    unsigned char *verified = calloc(pool->count, 1);
    if (!ips || !pidx || !cc || !verified) {
        free(ips); free(pidx); free(cc); free(verified);
        log_warn("Geo filter: out of memory");
        return 0;
    }

    size_t k = 0;
    for (size_t i = 0; i < pool->count; i++) {
        struct in_addr a4;
        if (!pool->proxies[i].alive) continue;
        if (inet_pton(AF_INET, pool->proxies[i].host, &a4) != 1) continue;
        pidx[k] = i;
        ips[k] = pool->proxies[i].host;
        k++;
    }

    int resolved = 0;
    if (nip > 0) {
        proxy_geo_resolver_fn hook = g_geo_test_hook;
        if (hook)
            resolved = hook(ips, nip, cc, deadline_ms);
        else
            resolved = geo_resolve_real(ips, nip, cc, deadline_ms);
        if (resolved < 0) resolved = 0;
        if (resolved > (int)nip) resolved = (int)nip;
    }

    int removed = 0;
    size_t metadata_kept = 0;
    for (size_t m = 0; m < nip; m++) {
        size_t i = pidx[m];
        proxy_t *p = &pool->proxies[i];
        char norm[3];
        if (cc[m][0] && proxy_validate_country(cc[m], norm) == 0) {
            if (proxy_country_blocked(norm)) {
                p->alive = 0;
                removed++;
                log_info("Geo filter: drop %s (%s)", p->host, norm);
            } else {
                verified[i] = 1;
                p->geo_ok = 1;
            }
        } else if (p->geo_ok) {
            verified[i] = 1;
            metadata_kept++;
        }
    }
    if (metadata_kept > 0)
        log_info("Geo filter: retained %zu proxies via provider country metadata",
                 metadata_kept);

    /* Complete geo-lookup outage in allow-list mode: if no IP received any
     * country verdict and no metadata confirmed an allowed country, keeping
     * the alive IPv4 exits is strictly better than leaving every node offline.
     * Traffic still leaves through these proxies (never the host IP) and
     * EarnApp's own gate rejects disallowed exits. */
    int outage_last_resort = 0;
    if (allow_only && nip > 0 && resolved == 0 && metadata_kept == 0) {
        outage_last_resort = 1;
        size_t kept = 0;
        for (size_t m = 0; m < nip; m++) {
            size_t i = pidx[m];
            if (!pool->proxies[i].alive) continue;
            verified[i] = 1;
            kept++;
        }
        log_warn("Geo filter: all country lookups unavailable; keeping %zu "
                 "unverified IPv4 exits as last resort", kept);
    }

    int expired = (deadline_ms && time_ms() >= deadline_ms);
    size_t dropped_unverified = 0;
    for (size_t i = 0; i < pool->count; i++) {
        proxy_t *p = &pool->proxies[i];
        if (!p->alive || verified[i]) continue;
        struct in_addr a4;
        int is_ipv4 = inet_pton(AF_INET, p->host, &a4) == 1;
        if (allow_only && !is_ipv4) {
            /* Allow-list mode cannot prove the country of a hostname exit. */
            p->alive = 0;
            removed++;
            log_info("Geo filter: drop %s (allow-list requires a verifiable IPv4 exit)",
                     p->host);
            continue;
        }
        if (allow_only || expired || resolved > 0) {
            p->alive = 0;
            removed++;
            dropped_unverified++;
            if (!allow_only)
                log_info("Geo filter: drop %s (unverified)", p->host);
        }
        /* No allow-list and no geo verdict at all: defer to EarnApp's gate. */
    }
    if (!allow_only && resolved == 0) {
        size_t deferred = 0;
        for (size_t i = 0; i < pool->count; i++)
            if (pool->proxies[i].alive && !verified[i]) deferred++;
        if (deferred > 0)
            log_warn("Geo filter: geo API unavailable; deferring %zu exits to EarnApp gate",
                     deferred);
    }
    if (expired && dropped_unverified > 0)
        log_info("Geo filter: stopped at deadline; dropped %zu unverified exits",
                 dropped_unverified);
    if (allow_only && !outage_last_resort && dropped_unverified > 0)
        log_warn("Geo filter: country lookup unavailable for %zu exits; dropped "
                 "(allow-list requires verified country)", dropped_unverified);

    free(ips); free(pidx); free(cc); free(verified);
    log_info("Geo filter: dropped %d proxies (blocked/unverified/wrong country); "
             "resolved %d/%zu exit IPs", removed, resolved, nip);
    return removed;
}

int proxy_pool_filter_countries_deadline(proxy_pool_t *pool, uint64_t deadline_ms) {
    return proxy_pool_filter_countries_until(pool, deadline_ms);
}

int proxy_pool_filter_countries(proxy_pool_t *pool) {
    return proxy_pool_filter_countries_until(pool, 0);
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
    if (!pool) return 0;
    log_info("Ranking proxies and keeping top %d...", keep_max);

    qsort(pool->proxies, pool->count, sizeof(proxy_t), proxy_cmp);

    int kept = 0;
    for (size_t i = 0; i < pool->count; i++) {
        if (!pool->proxies[i].alive) continue;
        if (keep_max > 0 && kept >= keep_max) {
            pool->proxies[i].alive = 0;
            continue;
        }
        kept++;
    }

    int saved = proxy_pool_save(EAPP_PROXY_FILE, pool);
    if (saved < 0)
        log_warn("Failed to save ranked proxies to %s", EAPP_PROXY_FILE);
    else
        log_info("Saved %d proxies to %s", saved, EAPP_PROXY_FILE);
    return kept;
}

#define PROXY_BOOTSTRAP_MAX_CANDIDATES 12000
#define PROXY_GEO_RESERVE_MAX_MS 45000ULL
#define PROXY_FETCH_MIN_MS 30000ULL
#define PROXY_FETCH_MAX_MS 90000ULL

/* Bootstrap the pool from providers when proxies.txt is missing or thin; main()
 * calls this synchronously at startup before starting workers. Bounded by
 * budget_sec wall-clock and shutdown-aware. Fetches API+raw sources
 * (country-aware via proxy_source_url_for_country), caps candidates, liveness
 * tests with a hard deadline (untested -> dead), geo-filters within the
 * remaining budget (unverified at deadline -> dead), and persists the survivors
 * to EAPP_PROXY_FILE. Returns the usable (alive) count, or 0 on
 * shutdown/offline/empty. */
int proxy_pool_bootstrap(proxy_pool_t *pool, int budget_sec) {
    if (!pool || daemon_shutting_down()) return 0;
    if (budget_sec <= 0) budget_sec = 120;
    uint64_t deadline = time_ms() + (uint64_t)budget_sec * 1000ULL;

    log_info("Bootstrap: fetching proxy candidates from providers (budget %ds)...",
             budget_sec);
    /* Reserve time for the two later phases: at most a third of the budget (and
     * never more than 90s) goes to source fetching, while the geo filter keeps
     * up to a quarter (max 30s) of what remains after fetching. */
    uint64_t now = time_ms();
    uint64_t fetch_budget = (deadline > now) ? (deadline - now) / 3 : 0;
    if (fetch_budget < PROXY_FETCH_MIN_MS) fetch_budget = PROXY_FETCH_MIN_MS;
    if (fetch_budget > PROXY_FETCH_MAX_MS) fetch_budget = PROXY_FETCH_MAX_MS;
    if (fetch_budget > (deadline > now ? deadline - now : 0))
        fetch_budget = (deadline > now) ? deadline - now : 0;
    uint64_t fetch_deadline = now + fetch_budget;

    proxy_pool_fetch_api_sources_deadline(pool, fetch_deadline);
    if (!daemon_shutting_down() && time_ms() < fetch_deadline)
        proxy_pool_fetch_sources_deadline(pool, fetch_deadline);
    if (daemon_shutting_down()) return 0;

    if (pool->count > PROXY_BOOTSTRAP_MAX_CANDIDATES)
        pool->count = PROXY_BOOTSTRAP_MAX_CANDIDATES;

    /* Always liveness-test (deadline-bounded); the post-join sweep marks any
     * proxy not actually probed dead so nothing unvalidated is persisted.
     * Keep a third of the remaining budget (30-45s, but at most half of a
     * small budget) for the geo verification pass so proxies proven alive
     * late can still be qualified even if a provider is slow. */
    now = time_ms();
    uint64_t probe_deadline = deadline;
    if (now < deadline) {
        uint64_t remain = deadline - now;
        uint64_t reserve = remain / 3;
        if (reserve < 30000ULL) reserve = 30000ULL;
        if (reserve > PROXY_GEO_RESERVE_MAX_MS) reserve = PROXY_GEO_RESERVE_MAX_MS;
        if (reserve > remain / 2) reserve = remain / 2;
        probe_deadline = deadline - reserve;
    }
    proxy_pool_test_all(pool, PROXY_TEST_MAX_WORKERS, 8, 0, probe_deadline);
    if (daemon_shutting_down()) return 0;

    /* Single geo-filter authority for the bootstrap; main() must not re-filter
     * (a rate-limited second pass could empty a pool bootstrap just filled).
     * A deadline-bound timeout drops every alive entry not positively verified
     * clean, so nothing unchecked is returned or persisted. */
    proxy_pool_filter_countries_until(pool, deadline);

    size_t usable = 0;
    for (size_t i = 0; i < pool->count; i++)
        if (pool->proxies[i].alive) usable++;
    if (usable > 0)
        proxy_pool_rank_and_save(pool, 0);   /* keep all survivors, persist */
    log_info("Bootstrap: %zu usable proxies", usable);
    return (int)usable;
}

static int cred_field_clean(const char *s) {
    if (!s) return 1;
    for (const unsigned char *p = (const unsigned char *)s; *p; p++)
        if (*p < 0x20 || *p == 0x7f) return 0;
    return 1;
}

int proxy_pool_add_ex(proxy_pool_t *pool, proxy_type_t type, const char *host,
                      uint16_t port, const char *user, const char *pass) {
    if (!pool || !proxy_host_valid(host) || port == 0) return -1;
    if ((int)type < (int)PROXY_HTTP || (int)type > (int)PROXY_SOCKS5H)
        return -1;
    if (!cred_field_clean(user) || !cred_field_clean(pass)) return -1;
    if ((!user || !user[0]) && pass && pass[0]) return -1;
    /* Dedup by host:port — multiple workers landing on the same flaky exit
     * wastes pool capacity and causes correlated failures. */
    for (size_t i = 0; i < pool->count; i++) {
        const proxy_t *ex = &pool->proxies[i];
        if (ex->port == port && strcmp(ex->host, host) == 0)
            return 0; /* already present; caller treats as success */
    }
    if (pool->count >= pool->capacity) {
        size_t new_cap = pool->capacity ? pool->capacity * 2 : 128;
        if (new_cap > SIZE_MAX / sizeof(proxy_t)) return -1;
        proxy_t *new_proxies = realloc(pool->proxies, new_cap * sizeof(proxy_t));
        if (!new_proxies) return -1;
        pool->proxies = new_proxies;
        pool->capacity = new_cap;
    }

    proxy_t *p = &pool->proxies[pool->count++];
    memset(p, 0, sizeof(*p));
    p->type = type;
    snprintf(p->host, sizeof(p->host), "%s", host);
    p->port = port;
    if (user) snprintf(p->user, sizeof(p->user), "%s", user);
    if (pass) snprintf(p->pass, sizeof(p->pass), "%s", pass);
    p->alive = 1; /* validation flips this to 0 on failure */
    return 0;
}

int proxy_pool_add(proxy_pool_t *pool, proxy_type_t type, const char *host,
                   uint16_t port) {
    return proxy_pool_add_ex(pool, type, host, port, NULL, NULL);
}

static int parse_port_strict(const char *s, uint16_t *out) {
    if (!s || !*s || !out) return -1;
    unsigned long v = 0;
    for (const char *p = s; *p; p++) {
        if (*p < '0' || *p > '9') return -1;
        v = v * 10 + (unsigned long)(*p - '0');
        if (v > 65535UL) return -1;
    }
    if (v == 0) return -1;
    *out = (uint16_t)v;
    return 0;
}

static int cmp_str64(const void *a, const void *b) {
    return strcmp((const char *)a, (const char *)b);
}

int proxy_pool_load(const char *path, proxy_pool_t *pool) {
    if (!path || !pool) return 0;
    FILE *f = fopen(path, "r");
    if (!f) return 0;

    char line[2048];
    int count = 0;
    while (fgets(line, sizeof(line), f)) {
        size_t raw_len = strlen(line);
        if ((raw_len == 0 || line[raw_len - 1] != '\n') && !feof(f)) {
            /* Oversized line: drain the remainder and skip the whole entry
             * instead of splitting it into bogus follow-up candidates. */
            int ch;
            while ((ch = fgetc(f)) != EOF && ch != '\n') {}
            continue;
        }
        char *p = line;
        while (*p == ' ' || *p == '\t') p++;
        size_t len = strlen(p);
        while (len > 0 && (p[len - 1] == '\n' || p[len - 1] == '\r' ||
                           p[len - 1] == ' ' || p[len - 1] == '\t'))
            p[--len] = '\0';
        if (len == 0 || p[0] == '#') continue;

        proxy_type_t type = PROXY_HTTP;
        char host[EAPP_MAX_HOSTNAME];
        uint16_t port = 0;
        char user[128] = {0}, pass[128] = {0};
        if (proxy_parse_url(p, &type, host, sizeof(host), &port,
                            user, sizeof(user), pass, sizeof(pass)) != 0)
            continue;

        if (proxy_pool_add_ex(pool, type, host, port, user, pass) == 0) count++;
    }
    fclose(f);

    /* Mark already-banned proxies as banned+dead so they're never used again.
     * Read the ban file once, sort it, then binary-search each proxy. */
    char (*ban_list)[64] = NULL;
    size_t ban_count = 0, ban_cap = 0;
    FILE *bf = fopen(EAPP_BANNED_FILE, "r");
    if (bf) {
        char bline[128];
        while (fgets(bline, sizeof(bline), bf)) {
            char *b = bline;
            while (*b == ' ' || *b == '\t') b++;
            size_t l = strlen(b);
            while (l > 0 && (b[l - 1] == '\n' || b[l - 1] == '\r' ||
                             b[l - 1] == ' ' || b[l - 1] == '\t'))
                b[--l] = '\0';
            if (l == 0 || l >= 64) continue;
            if (ban_count >= ban_cap) {
                size_t ncap = ban_cap ? ban_cap * 2 : 64;
                char (*tmp)[64] = realloc(ban_list, ncap * sizeof(*ban_list));
                if (!tmp) break;
                ban_list = tmp;
                ban_cap = ncap;
            }
            memcpy(ban_list[ban_count], b, l + 1);
            ban_count++;
        }
        fclose(bf);
    }
    int banned_loaded = 0;
    if (ban_count > 0) {
        qsort(ban_list, ban_count, sizeof(*ban_list), cmp_str64);
        for (size_t i = 0; i < pool->count; i++) {
            char key[EAPP_MAX_HOSTNAME + 8];
            snprintf(key, sizeof(key), "%s:%u", pool->proxies[i].host,
                     (unsigned)pool->proxies[i].port);
            if (bsearch(key, ban_list, ban_count, sizeof(*ban_list), cmp_str64)) {
                pool->proxies[i].banned = 1;
                pool->proxies[i].alive = 0;
                banned_loaded++;
            }
        }
    }
    free(ban_list);
    if (banned_loaded > 0) log_info("Skipped %d previously-banned proxies", banned_loaded);

    log_info("Loaded %d proxies from %s", count, path ? path : "(null)");
    return count;
}

int proxy_pool_save(const char *path, const proxy_pool_t *pool) {
    if (!path || !pool) return -1;
    buf_t out;
    if (buf_init(&out, 4096) != 0) return -1;

    int saved = 0;
    for (size_t i = 0; i < pool->count; i++) {
        const proxy_t *p = &pool->proxies[i];
        if (!p->alive || p->banned) continue;
        char userenc[3 * sizeof(p->user) + 1];
        char passenc[3 * sizeof(p->pass) + 1];
        if (!proxy_urlencode_creds(p->user, userenc, sizeof(userenc)) ||
            !proxy_urlencode_creds(p->pass, passenc, sizeof(passenc)))
            continue;
        char entry[EAPP_MAX_HOSTNAME + sizeof(userenc) + sizeof(passenc) + 64];
        int n;
        if (userenc[0] && passenc[0]) {
            n = snprintf(entry, sizeof(entry), "%s://%s:%s@%s:%u\n",
                         proxy_type_name(p->type), userenc, passenc,
                         p->host, (unsigned)p->port);
        } else if (userenc[0]) {
            n = snprintf(entry, sizeof(entry), "%s://%s@%s:%u\n",
                         proxy_type_name(p->type), userenc, p->host,
                         (unsigned)p->port);
        } else {
            n = snprintf(entry, sizeof(entry), "%s://%s:%u\n",
                         proxy_type_name(p->type), p->host,
                         (unsigned)p->port);
        }
        if (n <= 0 || n >= (int)sizeof(entry)) continue;
        if (buf_append(&out, entry, (size_t)n) != 0) {
            buf_free(&out);
            return -1;
        }
        saved++;
    }

    int rc = file_write_all(path, out.data ? out.data : "", out.len);
    buf_free(&out);
    if (rc != 0) {
        log_warn("proxy_pool_save: atomic write to %s failed", path);
        return -1;
    }
    log_info("Saved %d proxies to %s", saved, path);
    return saved;
}

/* ===== Gate-proven scores (persisted across runs) =====
 *
 * Which exits EarnApp's IP gate actually accepted (success counts bumped in
 * handle_connect_cmd) is knowledge the fleet earns at runtime. Without
 * persistence every run re-learns it from zero, so the whole fleet burns its
 * first minutes on gate-flagged exits. Format: one "host port score" line per
 * exit with score > 0; malformed lines are skipped on load. */

#define PROVEN_SCORE_MAX 1000000

int proxy_proven_save(const char *path, const proxy_pool_t *pool) {
    if (!path || !pool) return -1;
    buf_t out;
    if (buf_init(&out, 1024) != 0) return -1;
    for (size_t i = 0; i < pool->count; i++) {
        const proxy_t *p = &pool->proxies[i];
        if (p->success <= 0) continue;
        char entry[EAPP_MAX_HOSTNAME + 32];
        int n = snprintf(entry, sizeof(entry), "%s %u %d\n", p->host,
                         (unsigned)p->port, p->success);
        if (n <= 0 || n >= (int)sizeof(entry)) continue;
        if (buf_append(&out, entry, (size_t)n) != 0) {
            buf_free(&out);
            return -1;
        }
    }
    int rc = file_write_all(path, out.data ? out.data : "", out.len);
    buf_free(&out);
    if (rc != 0) {
        log_warn("proxy_proven_save: atomic write to %s failed", path);
        return -1;
    }
    return 0;
}

int proxy_proven_load(const char *path, proxy_pool_t *pool) {
    if (!path || !pool) return -1;
    char *data = NULL;
    size_t len = 0;
    /* Absent file is not an error: a first run simply has no history. */
    if (file_read_all(path, &data, &len) != 0) return 0;
    int attached = 0;
    char *save = NULL;
    for (char *line = strtok_r(data, "\n", &save); line;
         line = strtok_r(NULL, "\n", &save)) {
        /* "host port score": the last two space-separated tokens are port
         * and score; hostnames/IP literals never contain spaces. */
        char *sp3 = strrchr(line, ' ');
        if (!sp3) continue;
        *sp3 = '\0';
        char *sp2 = strrchr(line, ' ');
        if (!sp2) continue;
        *sp2 = '\0';
        char *ep = NULL;
        long port = strtol(sp2 + 1, &ep, 10);
        if (ep == sp2 + 1 || *ep != '\0' || port <= 0 || port > 65535)
            continue;
        ep = NULL;
        long score = strtol(sp3 + 1, &ep, 10);
        if (ep == sp3 + 1 || *ep != '\0' || score <= 0) continue;
        if (score > PROVEN_SCORE_MAX) score = PROVEN_SCORE_MAX;
        const char *host = line;
        if (!host[0]) continue;
        for (size_t i = 0; i < pool->count; i++) {
            proxy_t *p = &pool->proxies[i];
            if (p->port != (uint16_t)port || strcmp(p->host, host) != 0)
                continue;
            if (score > p->success) p->success = (int)score;
            attached++;
            break;
        }
    }
    free(data);
    return attached;
}

int proxy_pool_merge_alive(proxy_pool_t *dest, const proxy_pool_t *cand,
                           size_t max_merge, const char *save_path) {
    if (!dest || !cand) return 0;
    int merged = 0;
    for (size_t i = 0; i < cand->count; i++) {
        if (max_merge && (size_t)merged >= max_merge) break;
        const proxy_t *cp = &cand->proxies[i];
        if (!cp->alive) continue;
        int dup = 0;
        for (size_t j = 0; j < dest->count; j++) {
            proxy_t *p = &dest->proxies[j];
            if (p->port == cp->port && strcmp(p->host, cp->host) == 0) {
                dup = 1;
                if (!p->alive && !p->banned) {
                    p->alive = 1;
                    p->last_check = time(NULL);
                    p->type = cp->type;
                    p->geo_ok = cp->geo_ok;
                    snprintf(p->user, sizeof(p->user), "%s", cp->user);
                    snprintf(p->pass, sizeof(p->pass), "%s", cp->pass);
                    merged++;
                }
                break;
            }
        }
        if (dup) continue;
        if (proxy_pool_add_ex(dest, cp->type, cp->host, cp->port,
                              cp->user, cp->pass) == 0) {
            dest->proxies[dest->count - 1].geo_ok = cp->geo_ok;
            merged++;
        }
    }
    if (merged > 0 && save_path && save_path[0])
        proxy_pool_save(save_path, dest);
    return merged;
}

void proxy_pool_free(proxy_pool_t *pool) {
    if (!pool) return;
    if (pool->proxies) {
        free(pool->proxies);
        pool->proxies = NULL;
    }
    pool->count = 0;
    pool->capacity = 0;
}

void proxy_pool_ban(proxy_pool_t *pool, const char *host, uint16_t port) {
    if (!pool || !host || !host[0] || port == 0) return;
    int persisted = 0;
    for (size_t i = 0; i < pool->count; i++) {
        proxy_t *p = &pool->proxies[i];
        if (p->port != port || strcmp(p->host, host) != 0) continue;
        if (p->banned) continue;
        p->banned = 1;
        p->alive = 0;
        if (!persisted && !proxy_pool_is_banned(host, port)) {
            char entry[EAPP_MAX_HOSTNAME + 16];
            int n = snprintf(entry, sizeof(entry), "%s:%u", host, (unsigned)port);
            if (n > 0 && n < (int)sizeof(entry))
                file_append_line(EAPP_BANNED_FILE, entry);
            persisted = 1;
        }
    }
}

int proxy_pool_is_banned(const char *host, uint16_t port) {
    if (!host || port == 0) return 0;
    FILE *f = fopen(EAPP_BANNED_FILE, "r");
    if (!f) return 0;
    char line[256];
    int banned = 0;
    while (fgets(line, sizeof(line), f)) {
        char *p = line;
        while (*p == ' ' || *p == '\t') p++;
        size_t l = strlen(p);
        while (l > 0 && (p[l - 1] == '\n' || p[l - 1] == '\r' ||
                         p[l - 1] == ' ' || p[l - 1] == '\t'))
            p[--l] = '\0';
        char *colon = strrchr(p, ':');
        if (!colon || colon == p) continue;
        *colon = '\0';
        uint16_t bp = 0;
        if (parse_port_strict(colon + 1, &bp) != 0) continue;
        if (bp == port && strcmp(p, host) == 0) { banned = 1; break; }
    }
    fclose(f);
    return banned;
}
