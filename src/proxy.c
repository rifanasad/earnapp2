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

/* Sleep up to ms in short slices; returns 1 when the daemon is stopping so
 * long pool maintenance walks can bail out promptly. */
static int proxy_sleep_ms(uint64_t ms) {
    uint64_t deadline = time_ms() + ms;
    for (;;) {
        if (daemon_shutting_down()) return 1;
        uint64_t now = time_ms();
        if (now >= deadline) return 0;
        uint64_t left = deadline - now;
        sleep_ms((long)(left > 100 ? 100 : left));
    }
}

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
        while (line) {
            while (*line == ' ' || *line == '\t') line++;
            size_t llen = strlen(line);
            while (llen > 0 && (line[llen - 1] == ' ' || line[llen - 1] == '\t'))
                line[--llen] = '\0';
            if (llen == 0 || line[0] == '#') {
                line = strtok_r(NULL, "\n\r", &saveptr);
                continue;
            }
            char *colon = strrchr(line, ':');
            if (colon && colon != line) {
                *colon = '\0';
                char *end = NULL;
                long pnum = strtol(colon + 1, &end, 10);
                if (end && *end == '\0' && pnum > 0 && pnum <= 65535 &&
                    proxy_host_valid(line)) {
                    pthread_mutex_lock(mutex);
                    int rc = proxy_pool_add(pool, type, line, (uint16_t)pnum);
                    pthread_mutex_unlock(mutex);
                    if (rc == 0) added++;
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

/* Match SOCKS5 only: SOCKS4 entries cannot be driven by socks5_handshake
 * and would just fail every probe. */
static int is_socks5_proto(const char *p) {
    if (!p) return 0;
    return strncasecmp(p, "socks5", 6) == 0;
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
        if ((!cc || !cc[0]) && kind == API_PROXIFLY) {
            json_value_t *geo = json_get_object(it, "geolocation");
            if (geo) cc = json_get_string(geo, "country");
        }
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
            /* hproxy probes TLS interception: an intercepted exit presents a
             * forged certificate and can never pass our CA-verified probe. */
            if (json_get_bool(it, "tls_intercepted")) continue;
            const char *st = json_get_string(it, "status");
            if (!st || strcmp(st, "alive") != 0) continue;
            json_value_t *protos = json_get_array(it, "protocols");
            int has_http = 0, has_socks = 0;
            for (size_t k = 0; k < json_array_size(protos); k++) {
                json_value_t *pr = json_array_get(protos, k);
                if (!pr || pr->type != JSON_STRING) continue;
                if (!strcmp(pr->u.str_val, "http") || !strcmp(pr->u.str_val, "https"))
                    has_http = 1;
                else if (is_socks5_proto(pr->u.str_val))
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
            const char *proto = json_get_string(it, "protocol");
            if (!json_get_bool(it, "https") && !is_socks5_proto(proto))
                continue;
            if (is_socks5_proto(proto))
                type = PROXY_SOCKS5;
        } else if (kind == API_THORDATA) {
            /* Thordata tags datacenter exits outright; skip them so probes
             * focus on residential/unknown candidates. */
            const char *ipt = json_get_string(it, "ip_type");
            if (ipt && strcasecmp(ipt, "datacenter") == 0) continue;
            const char *proto = json_get_string(it, "type");
            if (is_socks5_proto(proto)) type = PROXY_SOCKS5;
            else if (proto && strncasecmp(proto, "http", 4) == 0) type = PROXY_HTTP;
            else continue;
        } else { /* tiprouter, proxifly, proxyscrape repo, proxmint */
            const char *proto = json_get_string(it, "protocol");
            if (is_socks5_proto(proto)) type = PROXY_SOCKS5;
            else if (proto && strncasecmp(proto, "http", 4) == 0) type = PROXY_HTTP;
            else continue;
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
    if (daemon_shutting_down()) return 0;
    buf_t body;
    if (buf_init(&body, 1 << 20) != 0) return 0;

    char curl_url[768];
    const char *fetch_url = proxy_source_url_for_country(url, curl_url,
                                                         sizeof(curl_url));
    int added = 0;
    if (http_get_body(fetch_url, &body) == 0) {
        log_info("API %s: body %zu bytes", fetch_url, body.len);
        char snippet[128];
        size_t sn = body.len < 120 ? body.len : 120;
        memcpy(snippet, body.data, sn);
        snippet[sn] = '\0';
        log_info("API %s: head=%s", fetch_url, snippet);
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
                log_info("API %s: root=%d arr=%zu", fetch_url, root->type,
                         arr ? json_array_size(arr) : 0);
                if (arr) api_add_items(pool, mutex, arr, kind, &added);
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

static int fetch_country_api_sources(proxy_pool_t *pool, pthread_mutex_t *mutex) {
    if (!proxy_only_country_active() || daemon_shutting_down()) return 0;
    char lower[3] = { g_only_country[0], g_only_country[1], '\0' };
    for (int i = 0; lower[i]; i++) {
        if (lower[i] >= 'A' && lower[i] <= 'Z') lower[i] += 'a' - 'A';
    }
    char url[512];
    int total = 0;
    int n = snprintf(url, sizeof(url),
        "https://raw.githubusercontent.com/proxifly/free-proxy-list/main/proxies/countries/%s/data.json",
        g_only_country);
    if (n > 0 && (size_t)n < sizeof(url) && !daemon_shutting_down())
        total += fetch_api_source(url, API_PROXIFLY, pool, mutex);
    n = snprintf(url, sizeof(url),
        "https://raw.githubusercontent.com/ProxyScrape/free-proxy-list/main/proxies/countries/%s/data.json",
        lower);
    if (n > 0 && (size_t)n < sizeof(url) && !daemon_shutting_down())
        total += fetch_api_source(url, API_PROXYSCRAPE, pool, mutex);
    if (!daemon_shutting_down())
        total += fetch_api_source(
            "https://raw.githubusercontent.com/Thordata/awesome-free-proxy-list/main/proxies/json/all.json",
            API_THORDATA, pool, mutex);
    if (!daemon_shutting_down())
        total += fetch_api_source(
            "https://raw.githubusercontent.com/proxmint/free-proxy-list/main/proxies/all.json",
            API_PROXMINT, pool, mutex);
    return total;
}

int proxy_pool_fetch_api_sources(proxy_pool_t *pool) {
    pthread_mutex_t mutex = PTHREAD_MUTEX_INITIALIZER;
    int total = 0;
    size_t sources = 0;
    for (size_t i = 0; proxy_api_sources[i].url; i++) {
        if (daemon_shutting_down()) break;
        total += fetch_api_source(proxy_api_sources[i].url, proxy_api_sources[i].kind,
                                  pool, &mutex);
        sources++;
    }
    if (!daemon_shutting_down()) {
        int extra = fetch_country_api_sources(pool, &mutex);
        total += extra;
        if (proxy_only_country_active()) sources += 4;
    }
    pthread_mutex_destroy(&mutex);
    log_info("Fetched %d candidates from %zu JSON API sources", total, sources);
    return total;
}

static void *fetch_worker(void *arg) {
    fetch_args_t *args = (fetch_args_t*)arg;
    int added = 0;
    for (size_t i = args->start; i < args->total; i += args->stride) {
        if (daemon_shutting_down()) break;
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

int proxy_pool_fetch_sources(proxy_pool_t *pool) {
    if (daemon_shutting_down()) return 0;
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

/* TCP connect to a proxy endpoint (IPv4 or hostname) with timeout. Returns a
 * blocking fd on success, -1 on failure. */
static int proxy_tcp_connect(const char *host, uint16_t port, int timeout_sec) {
    if (daemon_shutting_down()) return -1;
    char ip[64];
    if (inet_pton(AF_INET, host, &(struct in_addr){0}) == 1) {
        snprintf(ip, sizeof(ip), "%s", host);
    } else if (dns_resolve_a(host, ip, sizeof(ip)) != 0) {
        return -1;
    }

    if (timeout_sec <= 0) timeout_sec = 8;
    int sock = socket(AF_INET, SOCK_STREAM, 0);
    if (sock < 0) return -1;
    struct timeval tv = { timeout_sec, 0 };
    setsockopt(sock, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
    setsockopt(sock, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv));

    struct sockaddr_in addr = {0};
    addr.sin_family = AF_INET;
    addr.sin_port = htons(port);
    if (inet_pton(AF_INET, ip, &addr.sin_addr) != 1) {
        close(sock);
        return -1;
    }

    int flags = fcntl(sock, F_GETFL, 0);
    if (flags < 0 || fcntl(sock, F_SETFL, flags | O_NONBLOCK) < 0) {
        close(sock);
        return -1;
    }
    int ret = connect(sock, (struct sockaddr *)&addr, sizeof(addr));
    if (ret < 0 && errno != EINPROGRESS) { close(sock); return -1; }
    if (ret != 0) {
        uint64_t deadline = time_ms() + (uint64_t)timeout_sec * 1000ULL;
        int connected = 0;
        for (;;) {
            if (daemon_shutting_down()) { close(sock); return -1; }
            uint64_t now = time_ms();
            if (now >= deadline) break;
            uint64_t remain = deadline - now;
            struct pollfd pfd = { .fd = sock, .events = POLLOUT };
            int pr = poll(&pfd, 1, remain > 250 ? 250 : (int)remain);
            if (pr > 0) { connected = 1; break; }
            if (pr < 0 && errno != EINTR) break;
        }
        if (!connected) { close(sock); return -1; }
        int so_error = 0;
        socklen_t len = sizeof(so_error);
        if (getsockopt(sock, SOL_SOCKET, SO_ERROR, &so_error, &len) != 0 ||
            so_error != 0) {
            close(sock);
            return -1;
        }
    }
    if (fcntl(sock, F_SETFL, flags) < 0) { close(sock); return -1; }
    return sock;
}

/* Control-plane probe: verified TLS + validated WebSocket upgrade through the
 * candidate proxy to proxyjs.brdtnet.com. */
static int proxy_probe_control(const proxy_t *proxy, int timeout_sec) {
    int sock = proxy_tcp_connect(proxy->host, proxy->port, timeout_sec);
    if (sock < 0) return 0;

    int ok = (proxy->type == PROXY_SOCKS5)
        ? socks5_handshake(sock, PROXY_TEST_CONTROL_HOST, 443, timeout_sec)
        : http_connect_handshake(sock, PROXY_TEST_CONTROL_HOST, 443, timeout_sec);
    if (!ok) { close(sock); return 0; }

    tls_ctx_t *ctx = tls_ctx_create(1, 1);
    if (!ctx) { close(sock); return 0; }
    tls_conn_t *conn = tls_attach_socket(ctx, sock, PROXY_TEST_CONTROL_HOST, timeout_sec);
    if (!conn) { tls_ctx_free(ctx); return 0; }

    ok = ws_handshake(conn, PROXY_TEST_CONTROL_HOST, "/", NULL, NULL);
    tls_close(conn);
    tls_ctx_free(ctx);
    return ok;
}

/* Data-plane probe: a proxy that only reaches proxyjs.brdtnet.com can carry
 * the dashboard WS but never the agent tunnel to brdtnet edges, so it earns
 * nothing and just burns the fleet's time. Require a CONNECT to an unrelated
 * host as well. */
static int proxy_probe_dataplane(const proxy_t *proxy, int timeout_sec) {
    int sock = proxy_tcp_connect(proxy->host, proxy->port, timeout_sec);
    if (sock < 0) return 0;
    int ok = (proxy->type == PROXY_SOCKS5)
        ? socks5_handshake(sock, "1.1.1.1", 443, timeout_sec)
        : http_connect_handshake(sock, "1.1.1.1", 443, timeout_sec);
    close(sock);
    return ok;
}

static int test_proxy_single(const proxy_t *proxy, int timeout_sec) {
    if (!proxy || !proxy_host_valid(proxy->host) || proxy->port == 0) return 0;
    if (!proxy_probe_control(proxy, timeout_sec)) {
        log_debug("Proxy %s:%u control probe failed", proxy->host, proxy->port);
        return 0;
    }
    if (!proxy_probe_dataplane(proxy, timeout_sec)) {
        log_debug("Proxy %s:%u control-only: CONNECT 1.1.1.1:443 refused (no data plane)",
                  proxy->host, proxy->port);
        return 0;
    }
    log_debug("Proxy %s:%u data-plane OK", proxy->host, proxy->port);
    return 1;
}

static void *test_worker(void *arg) {
    test_args_t *args = (test_args_t*)arg;
    
    for (size_t i = args->start_idx; i < args->end_idx; i++) {
        if (daemon_shutting_down()) break;
        if (args->deadline_ms && time_ms() >= args->deadline_ms) break;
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

#define PROXY_TEST_MAX_WORKERS 128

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

/* Plain-HTTP POST with a JSON body (ip-api batch endpoint is HTTP only). */
static int http_post_simple(const char *host, const char *path, const char *body,
                            char *out, size_t outsz) {
    if (!host || !path || !body || !out || outsz < 2) return -1;
    if (daemon_shutting_down()) return -1;
    dns_addr_t resolved[4];
    int rn = dns_resolve_addrs(host, "80", AF_INET, SOCK_STREAM, resolved, 4,
                               5000, 0);
    if (rn <= 0) {
        log_warn("http_post_simple: resolve(%s) failed errno=%d", host, errno);
        return -1;
    }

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
        uint64_t deadline = time_ms() + 10000ULL;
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
            log_warn("http_post_simple: connect(%s) failed errno=%d", host, so_error);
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
    uint64_t io_deadline = time_ms() + 10000ULL;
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

/* Drop alive proxies whose exit IP sits in a country where EarnApp is
 * suspended. Uses ip-api's batch endpoint (100 IPs/request, 15 req/min) so a
 * pool of a few hundred survivors costs a handful of requests instead of one
 * per proxy. Fails open: an unreachable geo API must not empty the pool. */
int proxy_pool_filter_countries(proxy_pool_t *pool) {
    if (!pool || pool->count == 0 || daemon_shutting_down()) return 0;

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
        if (daemon_shutting_down()) break;
        if (i < pool->count && pool->proxies[i].alive &&
            inet_pton(AF_INET, pool->proxies[i].host, &(struct in_addr){0}) == 1) {
            snprintf(bips[n], sizeof(bips[n]), "%s", pool->proxies[i].host);
            bidx[n] = i;
            n++;
        }
        if (n > 0 && (n == 100 || i == pool->count)) {
            const size_t bodycap = 256 * 100;
            size_t off = 0;
            int bl = snprintf(body + off, bodycap - off, "[");
            if (bl < 0 || (size_t)bl >= bodycap - off) { n = 0; continue; }
            off += (size_t)bl;
            for (size_t k = 0; k < n; k++) {
                bl = snprintf(body + off, bodycap - off, "%s\"%s\"",
                              k ? "," : "", bips[k]);
                if (bl < 0 || (size_t)bl >= bodycap - off) { off = bodycap; break; }
                off += (size_t)bl;
            }
            if (off < bodycap) {
                bl = snprintf(body + off, bodycap - off, "]");
                if (bl > 0 && (size_t)bl < bodycap - off) off += (size_t)bl;
            }
            if (off >= bodycap) { n = 0; continue; }

            batches++;
            int parsed_ok = 0;
            int post_rc = -1;
            for (int attempt = 0; attempt < 3 && post_rc != 0; attempt++) {
                if (attempt && proxy_sleep_ms(1000)) break;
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
            if (batches % 12 == 0 && i < pool->count && proxy_sleep_ms(5000)) break;
        }
    }

    /* Allow-list mode cannot prove the country of a hostname exit (the geo
     * probe only batches IPv4 literals), so drop alive proxies that are not
     * IPv4 literals. Losing hostname exits here is the correct strict trade:
     * an unverifiable exit must not leak into a CC-only pool. */
    if (proxy_only_country_active()) {
        for (size_t i = 0; i < pool->count; i++) {
            if (!pool->proxies[i].alive) continue;
            struct in_addr a4;
            if (inet_pton(AF_INET, pool->proxies[i].host, &a4) != 1) {
                pool->proxies[i].alive = 0;
                removed++;
                log_info("Geo filter: drop %s (allow-list requires a verifiable IPv4 exit)",
                         pool->proxies[i].host);
            }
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

/* Bootstrap the pool from providers when proxies.txt is empty/missing. Bounded
 * by budget_sec wall-clock and shutdown-aware. Fetches API+raw sources
 * (country-aware via proxy_source_url_for_country), caps candidates, liveness
 * tests with a hard deadline (untested -> dead), geo-filters, and persists the
 * survivors to EAPP_PROXY_FILE. Returns the usable (alive) count, or 0 on
 * shutdown/offline/empty. The caller decides whether to exit. */
int proxy_pool_bootstrap(proxy_pool_t *pool, int budget_sec) {
    if (!pool || daemon_shutting_down()) return 0;
    if (budget_sec <= 0) budget_sec = 120;
    uint64_t deadline = time_ms() + (uint64_t)budget_sec * 1000ULL;

    log_info("Bootstrap: fetching proxy candidates from providers (budget %ds)...",
             budget_sec);
    proxy_pool_fetch_api_sources(pool);
    if (!daemon_shutting_down() && time_ms() < deadline)
        proxy_pool_fetch_sources(pool);
    if (daemon_shutting_down()) return 0;

    if (pool->count > PROXY_BOOTSTRAP_MAX_CANDIDATES)
        pool->count = PROXY_BOOTSTRAP_MAX_CANDIDATES;

    /* Always liveness-test (deadline-bounded); the post-join sweep marks any
     * proxy not actually probed dead so nothing unvalidated is persisted. */
    proxy_pool_test_all(pool, PROXY_TEST_MAX_WORKERS, 8, 0, deadline);
    if (daemon_shutting_down()) return 0;

    /* Single geo-filter authority for the bootstrap; main() must not re-filter
     * (a rate-limited second pass could empty a pool bootstrap just filled). */
    proxy_pool_filter_countries(pool);

    size_t usable = 0;
    for (size_t i = 0; i < pool->count; i++)
        if (pool->proxies[i].alive) usable++;
    if (usable > 0)
        proxy_pool_rank_and_save(pool, 0);   /* keep all survivors, persist */
    log_info("Bootstrap: %zu usable proxies", usable);
    return (int)usable;
}

int proxy_pool_add(proxy_pool_t *pool, proxy_type_t type, const char *host, uint16_t port) {
    if (!pool || !proxy_host_valid(host) || port == 0) return -1;
    if (pool->count >= pool->capacity) {
        size_t new_cap = pool->capacity ? pool->capacity * 2 : 128;
        if (new_cap > SIZE_MAX / sizeof(proxy_t)) return -1;
        proxy_t *new_proxies = realloc(pool->proxies, new_cap * sizeof(proxy_t));
        if (!new_proxies) return -1;
        pool->proxies = new_proxies;
        pool->capacity = new_cap;
    }

    proxy_t *p = &pool->proxies[pool->count++];
    p->type = (type == PROXY_SOCKS5) ? PROXY_SOCKS5 : PROXY_HTTP;
    snprintf(p->host, sizeof(p->host), "%s", host);
    p->port = port;
    p->latency = 0;
    p->last_check = 0;
    p->alive = 1; /* validation flips this to 0 on failure */
    p->banned = 0;
    p->success = 0;
    p->geo_ok = 0;
    return 0;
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

    char line[512];
    int count = 0;
    while (fgets(line, sizeof(line), f)) {
        char *p = line;
        while (*p == ' ' || *p == '\t') p++;
        size_t len = strlen(p);
        while (len > 0 && (p[len - 1] == '\n' || p[len - 1] == '\r' ||
                           p[len - 1] == ' ' || p[len - 1] == '\t'))
            p[--len] = '\0';
        if (len == 0 || p[0] == '#') continue;

        proxy_type_t type = PROXY_HTTP;
        if (strncmp(p, "socks5://", 9) == 0) {
            type = PROXY_SOCKS5;
            p += 9;
        } else if (strncmp(p, "http://", 7) == 0) {
            type = PROXY_HTTP;
            p += 7;
        } else if (strncmp(p, "socks4://", 9) == 0 ||
                   strncmp(p, "socks4a://", 10) == 0 ||
                   strncmp(p, "https://", 8) == 0) {
            /* Unsupported proxy transports: never silently speak SOCKS5 or
             * plaintext to a TLS/SOCKS4 proxy endpoint. */
            continue;
        } else if (strstr(p, "://") != NULL) {
            continue;
        }

        /* Embedded credentials are not supported by the handshakes. */
        if (strchr(p, '@') != NULL) continue;

        char *colon = strrchr(p, ':');
        if (!colon || colon == p) continue;
        *colon = '\0';
        uint16_t port = 0;
        if (parse_port_strict(colon + 1, &port) != 0) continue;
        if (!proxy_host_valid(p)) continue;

        if (proxy_pool_add(pool, type, p, port) == 0) count++;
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
        char entry[EAPP_MAX_HOSTNAME + 16];
        int n = snprintf(entry, sizeof(entry), "%s%s:%u\n",
                         (p->type == PROXY_SOCKS5) ? "socks5://" : "http://",
                         p->host, (unsigned)p->port);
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
