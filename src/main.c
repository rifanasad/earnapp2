/* main.c — CLI entry: register nodes, run the peer daemon.
 *
 * Flags (kept compatible with the old daemon so existing service units work):
 *   -n N, --new N     register N NEW nodes first, then run every active node
 *                     (so the user can keep adding devices to the account)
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

/* Wall-clock budget for the startup proxy bootstrap (non-direct mode, empty
 * proxies.txt). Bounded so a dead/slow provider set cannot hang startup; the
 * maintainer thread keeps refilling afterwards. */
#define PROXY_BOOTSTRAP_BUDGET_SEC 120

static void usage(const char *prog) {
    fprintf(stderr,
        "Usage: %s [options]\n"
        "  -n N, --new N      register N new nodes first (adds devices)\n"
        "  -c CC, --country CC  only accept exits from this ISO country (e.g. US)\n"
        "  --direct           use home IP directly (no proxy)\n"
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

int main(int argc, char **argv) {
    int new_nodes = 0;
    int direct = 0;
    const char *country = NULL;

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
        } else {
            fprintf(stderr, "%s: unknown option '%s'\n", argv[0], argv[i]);
            usage(argv[0]);
            return 2;
        }
    }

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

    srand((unsigned)time(NULL) ^ (unsigned)getpid());

    if (new_nodes > 0) {
        /* --new N means ADD N devices on top of the existing registry,
         * not "run only if fewer than N exist". */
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
                     "continuing with any existing nodes", rrc);
        if (daemon_shutting_down()) return 0;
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
