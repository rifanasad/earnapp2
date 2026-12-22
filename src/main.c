/* main.c — CLI entry: register nodes, run the peer daemon.
 *
 * Flags (kept compatible with the old daemon so existing service units work):
 *   -n N, --new N     register N NEW nodes first, then run every active node
 *                     (so the user can keep adding devices to the account)
 *   -c CC, --country CC  allow-list a single country, e.g. -c US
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

static void usage(const char *prog) {
    fprintf(stderr,
        "Usage: %s [options]\n"
        "  -n N, --new N      register N new nodes first (adds devices)\n"
        "  -c CC, --country CC  only accept exits from this country (e.g. US)\n"
        "  --direct           use home IP directly (no proxy)\n"
        "  -h, --help         show this help\n", prog);
}

int main(int argc, char **argv) {
    int new_nodes = 0;
    int direct = 0;

    for (int i = 1; i < argc; i++) {
        if (strcmp(argv[i], "-h") == 0 || strcmp(argv[i], "--help") == 0) {
            usage(argv[0]);
            return 0;
        } else if ((strcmp(argv[i], "-n") == 0 || strcmp(argv[i], "--new") == 0) &&
                   i + 1 < argc) {
            new_nodes = atoi(argv[++i]);
        } else if ((strcmp(argv[i], "-c") == 0 || strcmp(argv[i], "--country") == 0) &&
                   i + 1 < argc) {
            proxy_set_only_country(argv[++i]);
        } else if (strcmp(argv[i], "--direct") == 0) {
            direct = 1;
        }
    }

    log_init(LOG_INFO);
    signal(SIGPIPE, SIG_IGN);
    signal(SIGINT, SIG_IGN);
    signal(SIGTERM, SIG_IGN);

    if (new_nodes > 0) {
        /* --new N means ADD N devices on top of the existing registry,
         * not "run only if fewer than N exist". */
        node_registry_t tmp;
        registry_load(EAPP_REGISTRY_FILE, &tmp);
        int existing = 0;
        for (size_t i = 0; i < tmp.count; i++)
            if (tmp.nodes[i].active) existing++;
        registry_free(&tmp);
        log_info("Registering %d new nodes on top of %d existing...", new_nodes, existing);
        registration_daemon(existing + new_nodes, new_nodes * 3 + 6);
    }

    node_registry_t reg;
    registry_load(EAPP_REGISTRY_FILE, &reg);
    if (reg.count == 0) {
        log_error("No nodes registered. Run with --new N first.");
        return 1;
    }

    proxy_pool_t pool;
    memset(&pool, 0, sizeof(pool));
    if (!direct) {
        if (proxy_pool_load(EAPP_PROXY_FILE, &pool) <= 0) {
            log_error("No proxies available in %s", EAPP_PROXY_FILE);
            registry_free(&reg);
            return 1;
        }
        /* Spread workers randomly so no single host gets hammered. */
        srand((unsigned)time(NULL) ^ (unsigned)getpid());
        for (size_t i = pool.count; i > 1; i--) {
            size_t j = (size_t)rand() % i;
            proxy_t t = pool.proxies[i-1];
            pool.proxies[i-1] = pool.proxies[j];
            pool.proxies[j] = t;
        }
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
