/* main.c — CLI entry: register nodes, run the peer daemon.
 *
 * Flags (kept compatible with the old daemon so existing service units work):
 *   -n N, --new N     ensure N unlinked nodes: reuse pending claim URLs from
 *                     wait_for_linked.txt (show up to N of them), register
 *                     only the shortfall, print new claim URLs, wait until
 *                     linked, then exit
 *   -c CC, --country CC  allow-list a single ISO 3166-1 alpha-2 country, e.g. -c US
 *   --direct          run without a proxy (home IP) — disabled by default here
 *
 * Default (no flags): fetch and validate a proxy list into proxies.txt when
 * the pool is empty or thin, then start every active node in nodes.txt
 * together over it.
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

/* In normal (non-direct) mode a fresh proxy list is fetched, validated and
 * saved to proxies.txt before any node starts, so the fleet comes online
 * together over a ready pool instead of trickling in behind the maintainer. */

static void usage(const char *prog) {
    fprintf(stderr,
        "Usage: %s [options]\n"
        "  -n N, --new N      ensure N unlinked nodes (show up to N pending\n"
        "                     URLs from wait_for_linked.txt, register only the\n"
        "                     shortfall, wait until linked, then exit)\n"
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

/* Parse claim URLs ("https://earnapp.com/r/<uuid>", one per line) from the
 * wait_for_linked.txt bytes starting at `prev_size` (0 = all pending URLs;
 * current size = this run's additions). Used both to reuse pending unlinked
 * nodes on -n and to identify urls registered in THIS run. Returns a malloc'd
 * array of malloc'd uuid strings (caller frees both); *out_n is count (0=>NULL). */
static char **collect_new_node_uuids(long prev_size, int *out_n) {
    *out_n = 0;
    char *data = NULL;
    size_t len = 0;
    if (file_read_all(EAPP_WAIT_LINKED_FILE, &data, &len) != 0) return NULL;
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

static int cmp_str_ptr(const void *a, const void *b) {
    return strcmp(*(const char *const *)a, *(const char *const *)b);
}

/* Drop duplicate uuids in place (sorts the array). Frees duplicates; returns
 * the new count. Used so one linked uuid cannot satisfy more than one -n slot. */
static int dedupe_uuids(char **uuids, int n) {
    if (!uuids || n <= 1) return n;
    qsort(uuids, (size_t)n, sizeof(*uuids), cmp_str_ptr);
    int w = 1;
    for (int i = 1; i < n; i++) {
        if (strcmp(uuids[i], uuids[w - 1]) == 0) free(uuids[i]);
        else uuids[w++] = uuids[i];
    }
    return w;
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
        /* -n is REGISTRATION-ONLY and reuses pending unlinked nodes.
         * wait_for_linked.txt parks claim URLs of registered-but-unlinked
         * nodes: show up to N of them immediately, register ONLY the
         * shortfall so at least N unlinked nodes are available (nothing when
         * >= N are already pending), print new claim URLs, then wait until
         * the N displayed/new nodes are linked. Each node is promoted from
         * wait_for_linked.txt into nodes.txt only when /is_linked confirms
         * it; hidden pending entries are left for later -n runs. */
        struct stat stbuf;
        if (stat(EAPP_WAIT_LINKED_FILE, &stbuf) == 0 && stbuf.st_size > 0) {
            /* Guarantee a newline boundary before this run appends. A legacy
             * file whose last line lacks '\n' (hand-edited / externally
             * produced; migration copies bytes verbatim) would otherwise glue
             * the first new URL onto it and silently lose that uuid. */
            char *tail = NULL;
            size_t tlen = 0;
            if (file_read_all(EAPP_WAIT_LINKED_FILE, &tail, &tlen) == 0 &&
                tail && tlen > 0 && tail[tlen - 1] != '\n')
                file_append_line(EAPP_WAIT_LINKED_FILE, "");   /* appends "\n" */
            free(tail);
        }
        long prev_size = 0;
        if (stat(EAPP_WAIT_LINKED_FILE, &stbuf) == 0)
            prev_size = (long)stbuf.st_size;

        int n_pending = 0;
        char **pending_uuids = collect_new_node_uuids(0, &n_pending);
        n_pending = dedupe_uuids(pending_uuids, n_pending);
        int wait_pending = n_pending < new_nodes ? n_pending : new_nodes;
        if (n_pending > 0) {
            if (wait_pending < n_pending)
                log_info("Pending unlinked node(s) from %s (showing %d of %d):",
                         EAPP_WAIT_LINKED_FILE, wait_pending, n_pending);
            else
                log_info("Pending unlinked node(s) from %s (%d):",
                         EAPP_WAIT_LINKED_FILE, n_pending);
            for (int i = 0; i < wait_pending; i++)
                log_info("  https://earnapp.com/r/%s", pending_uuids[i]);
        }

        int shortfall = new_nodes - n_pending;
        if (shortfall < 0) shortfall = 0;
        if (shortfall > 0) {
            log_info("Registering %d new node(s) to reach %d unlinked node(s)...",
                     shortfall, new_nodes);
            int rrc = registration_daemon(shortfall, shortfall * 3 + 6);
            if (rrc != 0)
                log_warn("Registration round did not complete cleanly (rc=%d); "
                         "reporting whatever was registered", rrc);
            if (daemon_shutting_down()) {
                for (int i = 0; i < n_pending; i++) free(pending_uuids ? pending_uuids[i] : NULL);
                free(pending_uuids);
                return 0;
            }
        } else if (n_pending > 0) {
            log_info("Nothing to register: %d unlinked node(s) already pending "
                     "(requested %d).", n_pending, new_nodes);
        }

        int n_new = 0;
        char **new_uuids = collect_new_node_uuids(prev_size, &n_new);
        if (n_pending == 0 && n_new == 0) {
            log_error("No new nodes were registered (see warnings above).");
            for (int i = 0; i < n_new; i++) free(new_uuids ? new_uuids[i] : NULL);
            free(new_uuids);
            for (int i = 0; i < n_pending; i++) free(pending_uuids ? pending_uuids[i] : NULL);
            free(pending_uuids);
            return 1;
        }
        if (n_new > 0) {
            log_info("Registered %d new node(s). Link each one in your EarnApp account:",
                     n_new);
            for (int i = 0; i < n_new; i++)
                log_info("  https://earnapp.com/r/%s", new_uuids[i]);
        }

        /* Only track the displayed pending URLs plus any newly registered
         * ones. Scanning all hidden pending entries each pass made a link
         * done mid-pass take minutes to notice (and starved the API). */
        int total = wait_pending + n_new;
        char **all = calloc((size_t)total, sizeof(char *));
        if (!all) {
            log_error("Out of memory preparing link wait");
            for (int i = 0; i < n_pending; i++) free(pending_uuids ? pending_uuids[i] : NULL);
            for (int i = 0; i < n_new; i++) free(new_uuids ? new_uuids[i] : NULL);
            free(pending_uuids);
            free(new_uuids);
            return 1;
        }
        for (int i = 0; i < wait_pending; i++) all[i] = pending_uuids[i];
        for (int i = 0; i < n_new; i++) all[wait_pending + i] = new_uuids[i];

        log_info("Waiting for %d node(s) to be linked (Ctrl-C to stop)...", total);
        registration_wait_linked(all, total, total);

        free(all);
        for (int i = 0; i < n_pending; i++) free(pending_uuids ? pending_uuids[i] : NULL);
        for (int i = 0; i < n_new; i++) free(new_uuids ? new_uuids[i] : NULL);
        free(pending_uuids);
        free(new_uuids);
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
    int fresh_filled = 0;
    if (!direct) {
        int loaded = proxy_pool_load(EAPP_PROXY_FILE, &pool);
        if (loaded <= 0 && eapp_proxy_user_provided()) {
            log_error("No usable proxies in user-provided %s; refusing to fetch "
                      "from providers because -pf was given", EAPP_PROXY_FILE);
            registry_free(&reg);
            return 1;
        }
        size_t alive = 0;
        for (size_t i = 0; i < pool.count; i++)
            if (pool.proxies[i].alive && !pool.proxies[i].banned) alive++;

        /* Fetch a fresh validated list and persist it before any node starts.
         * Otherwise the fleet sits waiting on the background maintainer while
         * stale exits get handed out, and proxies.txt only appears minutes
         * later. */
        if (!eapp_proxy_user_provided() && alive < 80 &&
            !daemon_shutting_down()) {
            log_info("Startup: fetching fresh proxy list and saving to %s "
                     "(current alive: %zu)...", EAPP_PROXY_FILE, alive);
            proxy_pool_t fresh;
            memset(&fresh, 0, sizeof(fresh));
            int usable = proxy_pool_bootstrap(&fresh, 120);
            if (usable > 0) {
                proxy_pool_free(&pool);
                pool = fresh;   /* ownership moved */
                memset(&fresh, 0, sizeof(fresh));
                fresh_filled = 1;
                log_info("Startup: %d validated proxies saved to %s; starting "
                         "all nodes together", usable, EAPP_PROXY_FILE);
            } else {
                log_warn("Startup: fresh proxy fill found no usable exits; %s",
                         loaded > 0 ? "keeping the existing pool"
                                    : "retrying in the background");
            }
            proxy_pool_free(&fresh);
        }
        if (daemon_shutting_down()) {
            proxy_pool_free(&pool);
            registry_free(&reg);
            return 0;
        }

        /* Spread workers randomly so no single host gets hammered. */
        for (size_t i = pool.count; i > 1; i--) {
            size_t j = (size_t)rand() % i;
            proxy_t t = pool.proxies[i-1];
            pool.proxies[i-1] = pool.proxies[j];
            pool.proxies[j] = t;
        }
        /* The startup fill already geo-filtered (and persisted) its pool; running
         * the filter again under an allow-list risks a rate-limited second pass
         * emptying a pool bootstrap just succeeded on. */
        if (!fresh_filled)
            proxy_pool_filter_countries(&pool);

        /* No destructive startup probe of a loaded file: the startup fill and
         * the loop maintainer validate/refill on their own schedule. */
    } else {
        log_info("Direct mode: no proxy, using home IP");
    }

    int rc = workers_run(&reg, &pool, direct, fresh_filled);
    registry_free(&reg);
    proxy_pool_free(&pool);
    return rc;
}
