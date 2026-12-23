/* main.c — CLI entry: register nodes, run the peer daemon.
 *
 * Flags (kept compatible with the old daemon so existing service units work):
 *   -n N, --new N     register N NEW nodes (adds devices), print their claim
 *                     URLs, and exit; run the daemon separately (no -n) to start
 *   -c CC, --country CC  allow-list a single ISO 3166-1 alpha-2 country, e.g. -c US
 *   --direct          run without a proxy (home IP) — disabled by default here
 *
 * Default (no flags): load every proxy from proxies.txt, spread workers over
 * them, and run every active node in nodes.txt.
 */

#define _GNU_SOURCE
#include "eapp.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <signal.h>
#include <time.h>
#include <errno.h>
#include <sys/stat.h>

/* Wall-clock budget for the startup proxy bootstrap (non-direct mode, empty
 * proxies.txt). Bounded so a dead/slow provider set cannot hang startup; the
 * maintainer thread keeps refilling afterwards. */
#define PROXY_BOOTSTRAP_BUDGET_SEC 120

static void usage(const char *prog) {
    fprintf(stderr,
        "Usage: %s [options]\n"
        "  -n N, --new N      register N new nodes (registration only: prints claim\n"
        "                     URLs, waits until they are linked, then exits)\n"
        "  -c CC, --country CC  only accept exits from this ISO country (e.g. US)\n"
        "  --direct           use home IP directly (no proxy)\n"
        "  -nf, --nodes-file P   nodes file path (default ~/.earnapp/nodes.txt)\n"
        "  -pf, --proxy-file P   user proxy file path (skips provider fetch/bootstrap)\n"
        "  -h, --help         show this help\n", prog);
}

static void on_signal(int sig) {
    (void)sig;
    /* Async-signal-safe: only flips the shutdown flag observed by all loops. */
    workers_request_shutdown();
}

static int parse_positive_int(const char *s, int *out) {
    if (!s || !*s) return -1;
    errno = 0;
    char *end = NULL;
    long v = strtol(s, &end, 10);
    if (errno != 0 || !end || *end != '\0' || v <= 0 || v > 100000) return -1;
    *out = (int)v;
    return 0;
}

/* Extract the uuids of nodes registered during THIS -n run. Claim URLs are
 * appended to new_node_urls.txt (one "https://earnapp.com/r/<uuid>" line per
 * success), so the bytes after `prev_size` are exactly this run's additions —
 * robust across re-runs and partial rounds (no tail-N guessing). Returns a
 * malloc'd array of malloc'd uuid strings (caller frees both); *out_n is the
 * count (0 => NULL). */
static char **collect_new_node_uuids(long prev_size, int *out_n) {
    *out_n = 0;
    char *data = NULL;
    size_t len = 0;
    if (file_read_all(EAPP_NEW_NODE_URLS_FILE, &data, &len) != 0) return NULL;
    if ((long)len <= prev_size) { free(data); return NULL; }

    static const char PREFIX[] = "https://earnapp.com/r/";
    const size_t plen = sizeof(PREFIX) - 1;
    const char *base = data + prev_size;
    const size_t rem = len - (size_t)prev_size;

    char **uuids = NULL;
    int n = 0, cap = 0;
    size_t off = 0;
    while (off < rem) {
        const char *line = base + off;
        const char *nl = memchr(line, '\n', rem - off);
        size_t line_len = nl ? (size_t)(nl - line) : (rem - off);
        if (line_len > plen && memcmp(line, PREFIX, plen) == 0) {
            size_t ulen = line_len - plen;
            if (ulen > 0 && ulen < EAPP_MAX_UUID) {
                if (n >= cap) {
                    int nc = cap ? cap * 2 : 16;
                    char **nb = realloc(uuids, (size_t)nc * sizeof(char *));
                    if (!nb) break;
                    uuids = nb; cap = nc;
                }
                char *u = malloc(ulen + 1);
                if (!u) break;
                memcpy(u, line + plen, ulen);
                u[ulen] = '\0';
                uuids[n++] = u;
            }
        }
        if (!nl) break;
        off += line_len + 1;
    }
    free(data);
    *out_n = n;
    return uuids;
}

int main(int argc, char **argv) {
    int new_nodes = 0;
    int direct = 0;
    const char *country = NULL;
    const char *nodes_file = NULL;
    const char *proxy_file = NULL;

    for (int i = 1; i < argc; i++) {
        if (strcmp(argv[i], "-h") == 0 || strcmp(argv[i], "--help") == 0) {
            usage(argv[0]);
            return 0;
        } else if (strcmp(argv[i], "-n") == 0 || strcmp(argv[i], "--new") == 0) {
            if (i + 1 >= argc || parse_positive_int(argv[i + 1], &new_nodes) != 0) {
                fprintf(stderr, "%s: option %s requires a positive integer\n",
                        argv[0], argv[i]);
                usage(argv[0]);
                return 2;
            }
            i++;
        } else if (strcmp(argv[i], "-c") == 0 || strcmp(argv[i], "--country") == 0) {
            if (i + 1 >= argc) {
                fprintf(stderr, "%s: option %s requires a country code\n", argv[0], argv[i]);
                usage(argv[0]);
                return 2;
            }
            country = argv[++i];
        } else if (strcmp(argv[i], "--direct") == 0) {
            direct = 1;
        } else if (strcmp(argv[i], "-nf") == 0 || strcmp(argv[i], "--nodes-file") == 0) {
            if (i + 1 >= argc) {
                fprintf(stderr, "%s: option %s requires a path\n", argv[0], argv[i]);
                usage(argv[0]);
                return 2;
            }
            nodes_file = argv[++i];
        } else if (strcmp(argv[i], "-pf") == 0 || strcmp(argv[i], "--proxy-file") == 0) {
            if (i + 1 >= argc) {
                fprintf(stderr, "%s: option %s requires a path\n", argv[0], argv[i]);
                usage(argv[0]);
                return 2;
            }
            proxy_file = argv[++i];
        } else {
            fprintf(stderr, "%s: unknown option '%s'\n", argv[0], argv[i]);
            usage(argv[0]);
            return 2;
        }
    }

    /* Treat an empty -nf/-pf value as "not provided" so the override decision
     * and the migrate flags (which key off != NULL) stay consistent. */
    if (nodes_file && !nodes_file[0]) nodes_file = NULL;
    if (proxy_file && !proxy_file[0]) proxy_file = NULL;

    log_init(LOG_INFO);

    struct sigaction sa;
    memset(&sa, 0, sizeof(sa));
    sa.sa_handler = on_signal;
    sigemptyset(&sa.sa_mask);
    sa.sa_flags = 0;
    sigaction(SIGINT, &sa, NULL);
    sigaction(SIGTERM, &sa, NULL);
    sigaction(SIGPIPE, &(struct sigaction){ .sa_handler = SIG_IGN }, NULL);

    if (country) {
        char norm[3];
        if (proxy_validate_country(country, norm) != 0) {
            fprintf(stderr, "%s: invalid country code '%s' (expected ISO 3166-1 alpha-2)\n",
                    argv[0], country);
            return 2;
        }
        if (proxy_set_only_country(norm) != 0) {
            fprintf(stderr, "%s: cannot apply country policy '%s'\n", argv[0], norm);
            return 2;
        }
        log_info("Country allow-list: %s", norm);
    }

    if (proxy_file && direct) {
        fprintf(stderr, "%s: -pf/--proxy-file is meaningless with --direct (no proxy is used)\n",
                argv[0]);
        return 2;
    }
    /* Resolve state paths (~/.earnapp default, -nf/-pf overrides) and migrate any
     * legacy CWD-relative state files before the registry/proxy code reads them. */
    if (eapp_state_init(nodes_file, proxy_file) != 0) {
        fprintf(stderr, "%s: cannot initialise state paths (path too long or mkdir failed)\n",
                argv[0]);
        return 1;
    }
    eapp_state_migrate_legacy(nodes_file != NULL, proxy_file != NULL);

    srand((unsigned)time(NULL) ^ (unsigned)getpid());

    if (new_nodes > 0) {
        /* -n is REGISTRATION-ONLY: register N devices, print their claim URLs,
         * wait until they are linked, then exit. Running the daemon is a
         * separate invocation (no -n). */
        long prev_size = 0;
        struct stat stbuf;
        if (stat(EAPP_NEW_NODE_URLS_FILE, &stbuf) == 0 && stbuf.st_size > 0) {
            /* Guarantee a newline boundary before this run appends. A legacy
             * file whose last line lacks '\n' (hand-edited / externally
             * produced; migration copies bytes verbatim) would otherwise glue
             * the first new URL onto it and silently lose that uuid. */
            char *tail = NULL;
            size_t tlen = 0;
            if (file_read_all(EAPP_NEW_NODE_URLS_FILE, &tail, &tlen) == 0 &&
                tail && tlen > 0 && tail[tlen - 1] != '\n')
                file_append_line(EAPP_NEW_NODE_URLS_FILE, "");   /* appends "\n" */
            free(tail);
            if (stat(EAPP_NEW_NODE_URLS_FILE, &stbuf) == 0)
                prev_size = (long)stbuf.st_size;
        }

        node_registry_t tmp;
        if (registry_load(EAPP_REGISTRY_FILE, &tmp) != 0) {
            log_warn("Could not load %s; starting from an empty registry",
                     EAPP_REGISTRY_FILE);
        }
        int existing = 0;
        for (size_t i = 0; i < tmp.count; i++)
            if (tmp.nodes[i].active) existing++;
        registry_free(&tmp);
        log_info("Registering %d new nodes on top of %d existing...", new_nodes, existing);
        int rrc = registration_daemon(existing + new_nodes, new_nodes * 3 + 6);
        if (rrc != 0)
            log_warn("Registration round did not complete cleanly (rc=%d); "
                     "reporting whatever was registered", rrc);
        if (daemon_shutting_down()) return 0;

        int n_new = 0;
        char **uuids = collect_new_node_uuids(prev_size, &n_new);
        if (n_new <= 0) {
            log_error("No new nodes were registered (see warnings above).");
            return 1;
        }
        log_info("Registered %d new node(s). Link each one in your EarnApp account:",
                 n_new);
        for (int i = 0; i < n_new; i++)
            log_info("  https://earnapp.com/r/%s", uuids[i]);

        log_info("Waiting for the nodes to be linked (Ctrl-C to stop)...");
        registration_wait_linked(uuids, n_new);

        for (int i = 0; i < n_new; i++) free(uuids[i]);
        free(uuids);
        return 0;
    }

    node_registry_t reg;
    if (registry_load(EAPP_REGISTRY_FILE, &reg) != 0) {
        log_error("No nodes registered. Run with --new N first.");
        return 1;
    }
    int active_nodes = 0;
    for (size_t i = 0; i < reg.count; i++)
        if (reg.nodes[i].active) active_nodes++;
    if (active_nodes == 0) {
        log_error("No active nodes registered. Run with --new N first.");
        registry_free(&reg);
        return 1;
    }

    proxy_pool_t pool;
    memset(&pool, 0, sizeof(pool));
    if (!direct) {
        int bootstrapped = 0;
        if (proxy_pool_load(EAPP_PROXY_FILE, &pool) <= 0) {
            if (eapp_proxy_user_provided()) {
                log_error("No usable proxies in user-provided %s; refusing to fetch "
                          "from providers because -pf was given", EAPP_PROXY_FILE);
                registry_free(&reg);
                return 1;
            }
            log_info("No usable proxies in %s; bootstrapping from providers...",
                     EAPP_PROXY_FILE);
            if (proxy_pool_bootstrap(&pool, PROXY_BOOTSTRAP_BUDGET_SEC) <= 0) {
                log_error("No usable proxies after bootstrap (offline, or the "
                          "country allow-list emptied the pool); giving up");
                registry_free(&reg);
                return 1;
            }
            bootstrapped = 1;
        }
        /* Spread workers randomly so no single host gets hammered. */
        for (size_t i = pool.count; i > 1; i--) {
            size_t j = (size_t)rand() % i;
            proxy_t t = pool.proxies[i-1];
            pool.proxies[i-1] = pool.proxies[j];
            pool.proxies[j] = t;
        }
        /* The bootstrap already geo-filtered (and persisted) its pool; running
         * the filter again under an allow-list risks a rate-limited second pass
         * emptying a pool bootstrap just succeeded on. */
        if (!bootstrapped)
            proxy_pool_filter_countries(&pool);

        /* No destructive startup probe: the maintainer thread validates/refills
         * every ~2 min. A probe here would mark the whole first-sample dead
         * (the file's head is stale) and leave the daemon with zero exits. */
    } else {
        log_info("Direct mode: no proxy, using home IP");
    }

    int rc = workers_run(&reg, &pool, direct);
    registry_free(&reg);
    proxy_pool_free(&pool);
    return rc;
}
