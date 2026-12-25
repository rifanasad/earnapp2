#define _GNU_SOURCE
#include "eapp.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <fcntl.h>
#include <errno.h>
#include <time.h>
#include <pthread.h>
#include <sys/stat.h>
#include <openssl/rand.h>

/* ===== Registry ===== */

int registry_load(const char *path, node_registry_t *reg) {
    if (!reg) return -1;
    reg->nodes = NULL;
    reg->count = 0;
    reg->capacity = 0;

    FILE *f = fopen(path, "r");
    if (!f) return 0;  /* Not an error if file doesn't exist */

    char *line = NULL;
    size_t linecap = 0;
    ssize_t nread;
    int rc = 0;
    while ((nread = getline(&line, &linecap, f)) >= 0) {
        while (nread > 0 && (line[nread - 1] == '\n' || line[nread - 1] == '\r'))
            line[--nread] = '\0';
        if (nread == 0) continue;
        if ((size_t)nread >= EAPP_MAX_UUID) {
            log_warn("registry: ignoring over-long entry (%zd bytes) in %s", nread, path);
            continue;
        }
        if (registry_add(reg, line) != 0) { rc = -1; break; }
    }
    free(line);
    fclose(f);
    if (rc != 0) registry_free(reg);
    return rc;
}

int registry_save(const char *path, const node_registry_t *reg) {
    if (!path || !reg) return -1;
    buf_t out;
    if (buf_init(&out, 1024) != 0) return -1;
    for (size_t i = 0; i < reg->count; i++) {
        if (!reg->nodes[i].active) continue;
        if (buf_append_str(&out, reg->nodes[i].uuid) != 0 ||
            buf_append_str(&out, "\n") != 0) {
            buf_free(&out);
            return -1;
        }
    }
    int rc = file_write_all(path, out.data ? out.data : "", out.len);
    buf_free(&out);
    return rc;
}

int registry_add(node_registry_t *reg, const char *uuid) {
    if (!reg || !uuid || !uuid[0] || strlen(uuid) >= EAPP_MAX_UUID) return -1;
    /* Check if already exists */
    for (size_t i = 0; i < reg->count; i++) {
        if (strcmp(reg->nodes[i].uuid, uuid) == 0) return 0;
    }

    if (reg->count >= reg->capacity) {
        size_t new_cap = reg->capacity ? reg->capacity * 2 : 32;
        if (new_cap < reg->capacity || new_cap > SIZE_MAX / sizeof(node_t)) return -1;
        node_t *nn = realloc(reg->nodes, new_cap * sizeof(node_t));
        if (!nn) return -1;
        memset(nn + reg->capacity, 0, (new_cap - reg->capacity) * sizeof(node_t));
        reg->nodes = nn;
        reg->capacity = new_cap;
    }
    node_t *n = &reg->nodes[reg->count];
    memset(n, 0, sizeof(*n));
    snprintf(n->uuid, EAPP_MAX_UUID, "%s", uuid);
    n->registered = time(NULL);
    n->active = 1;
    reg->count++;
    return 0;
}

void registry_free(node_registry_t *reg) {
    if (!reg) return;
    free(reg->nodes);
    reg->nodes = NULL;
    reg->count = 0;
    reg->capacity = 0;
}

/* ===== File helpers ===== */

static int write_all_fd(int fd, const void *data, size_t len) {
    const char *p = (const char *)data;
    size_t off = 0;
    while (off < len) {
        ssize_t n = write(fd, p + off, len - off);
        if (n > 0) { off += (size_t)n; continue; }
        if (n < 0 && errno == EINTR) continue;
        return -1;
    }
    return 0;
}

static void fsync_parent_dir(const char *path) {
    char dir[512];
    if (snprintf(dir, sizeof(dir), "%s", path) >= (int)sizeof(dir)) return;
    char *slash = strrchr(dir, '/');
    if (!slash) return;
    if (slash == dir) slash[1] = '\0';
    else *slash = '\0';
    int dfd = open(dir, O_RDONLY | O_DIRECTORY);
    if (dfd >= 0) {
        fsync(dfd);
        close(dfd);
    }
}

char *generate_uuid(void) {
    unsigned char rand_bytes[16];
    if (RAND_bytes(rand_bytes, sizeof(rand_bytes)) != 1) {
        int fd = open("/dev/urandom", O_RDONLY);
        ssize_t got = (fd >= 0) ? read(fd, rand_bytes, sizeof(rand_bytes)) : -1;
        if (fd >= 0) close(fd);
        if (got != (ssize_t)sizeof(rand_bytes)) {
            for (size_t i = 0; i < sizeof(rand_bytes); i++)
                rand_bytes[i] = (unsigned char)(rand() ^ (int)(time(NULL) + i * 31));
        }
    }

    char *uuid = malloc(EAPP_MAX_UUID);
    if (!uuid) return NULL;
    static const char hex[] = "0123456789abcdef";
    memcpy(uuid, "sdk-node-", 9);
    for (int i = 0; i < 16; i++) {
        uuid[9 + i * 2] = hex[(rand_bytes[i] >> 4) & 0x0F];
        uuid[9 + i * 2 + 1] = hex[rand_bytes[i] & 0x0F];
    }
    uuid[9 + 32] = '\0';
    return uuid;
}

int file_read_all(const char *path, char **out, size_t *len) {
    if (!path || !out || !len) return -1;
    *out = NULL;
    *len = 0;
    int fd = open(path, O_RDONLY | O_CLOEXEC);
    if (fd < 0) return -1;

    size_t cap = 4096;
    struct stat st;
    if (fstat(fd, &st) == 0 && S_ISREG(st.st_mode) && st.st_size > 0) {
        if ((uintmax_t)st.st_size >= SIZE_MAX - 2) { close(fd); return -1; }
        cap = (size_t)st.st_size + 1;
    }
    char *buf = malloc(cap);
    if (!buf) { close(fd); return -1; }

    size_t used = 0;
    for (;;) {
        if (used + 1 >= cap) {
            if (cap > SIZE_MAX / 2) { free(buf); close(fd); return -1; }
            size_t ncap = cap * 2;
            char *nb = realloc(buf, ncap);
            if (!nb) { free(buf); close(fd); return -1; }
            buf = nb;
            cap = ncap;
        }
        ssize_t n = read(fd, buf + used, cap - used - 1);
        if (n > 0) { used += (size_t)n; continue; }
        if (n == 0) break;
        if (errno == EINTR) continue;
        free(buf);
        close(fd);
        return -1;
    }
    close(fd);
    buf[used] = '\0';
    *out = buf;
    *len = used;
    return 0;
}

int file_write_all(const char *path, const char *data, size_t len) {
    if (!path || (!data && len > 0)) return -1;
    char tmp_path[600];
    int n = snprintf(tmp_path, sizeof(tmp_path), "%s.tmp.%ld", path, (long)getpid());
    if (n <= 0 || n >= (int)sizeof(tmp_path)) return -1;

    int fd = open(tmp_path, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0644);
    if (fd < 0) return -1;
    if (write_all_fd(fd, data, len) != 0 || fsync(fd) != 0) {
        int saved = errno;
        close(fd);
        unlink(tmp_path);
        errno = saved;
        return -1;
    }
    if (close(fd) != 0) {
        unlink(tmp_path);
        return -1;
    }
    if (rename(tmp_path, path) != 0) {
        int saved = errno;
        unlink(tmp_path);
        errno = saved;
        return -1;
    }
    fsync_parent_dir(path);
    return 0;
}

int file_append_line(const char *path, const char *line) {
    if (!path || !line) return -1;
    static pthread_mutex_t append_mu = PTHREAD_MUTEX_INITIALIZER;
    size_t len = strlen(line);

    pthread_mutex_lock(&append_mu);
    int fd = open(path, O_WRONLY | O_CREAT | O_APPEND | O_CLOEXEC, 0644);
    int rc = -1;
    if (fd >= 0) {
        if (write_all_fd(fd, line, len) == 0 && write_all_fd(fd, "\n", 1) == 0)
            rc = 0;
        close(fd);
    }
    pthread_mutex_unlock(&append_mu);
    return rc;
}

int mkdir_p(const char *path, mode_t mode) {
    if (!path || !path[0]) return -1;
    char *p = strdup(path);
    if (!p) return -1;
    char *sep = p;
    while ((sep = strchr(sep + 1, '/'))) {
        *sep = '\0';
        if (mkdir(p, mode) != 0 && errno != EEXIST) { free(p); return -1; }
        *sep = '/';
    }
    int rc = (mkdir(p, mode) == 0 || errno == EEXIST) ? 0 : -1;
    free(p);
    return rc;
}

/* ===== State file paths (~/.earnapp default; -nf/-pf / EAPP_STATE_DIR) =====
 * Resolved once by eapp_state_init() before any thread starts. The accessors
 * fall back to the legacy CWD-relative names when not initialised, so unit
 * tests that chdir into a temp dir and never call eapp_state_init() keep
 * exercising the pool/ban/registry helpers against their own sandbox, and no
 * test or library path can ever touch (or migrate) the real ~/.earnapp state. */

#define EAPP_STATE_PATH_MAX 400

static char g_state_nodes[EAPP_STATE_PATH_MAX];
static char g_state_proxy[EAPP_STATE_PATH_MAX];
static char g_state_banned[EAPP_STATE_PATH_MAX];
static char g_state_proven[EAPP_STATE_PATH_MAX];
static char g_state_urls[EAPP_STATE_PATH_MAX];
static int g_state_inited = 0;
static int g_proxy_user_provided = 0;

const char *eapp_nodes_file(void) { return g_state_inited ? g_state_nodes : "nodes.txt"; }
const char *eapp_proxy_file(void) { return g_state_inited ? g_state_proxy : "proxies.txt"; }
const char *eapp_banned_file(void) { return g_state_inited ? g_state_banned : "proxies_banned.txt"; }
const char *eapp_proven_file(void) { return g_state_inited ? g_state_proven : "proxy_proven.txt"; }
const char *eapp_wait_linked_file(void) { return g_state_inited ? g_state_urls : "wait_for_linked.txt"; }
int eapp_proxy_user_provided(void) { return g_proxy_user_provided; }

/* Create the parent directory of an override path (its own dirname). */
static int ensure_parent_dir(const char *path) {
    char tmp[EAPP_STATE_PATH_MAX];
    snprintf(tmp, sizeof(tmp), "%s", path);
    char *slash = strrchr(tmp, '/');
    if (!slash || slash == tmp) return 0;   /* no parent-dir component */
    *slash = '\0';
    return mkdir_p(tmp, 0700);
}

int eapp_state_init(const char *nodes_override, const char *proxy_override) {
    if (nodes_override && strlen(nodes_override) >= EAPP_STATE_PATH_MAX) return -1;
    if (proxy_override && strlen(proxy_override) >= EAPP_STATE_PATH_MAX) return -1;

    /* 32 bytes of headroom so the "<statedir>/<suffix>" joins below can never
     * exceed EAPP_STATE_PATH_MAX (the suffixes are at most 20 chars). */
    char statedir[EAPP_STATE_PATH_MAX - 32];
    const char *env_dir = getenv("EAPP_STATE_DIR");
    if (env_dir && env_dir[0]) {
        if (strlen(env_dir) >= EAPP_STATE_PATH_MAX - 32) return -1;
        snprintf(statedir, sizeof(statedir), "%s", env_dir);
    } else {
        const char *home = getenv("HOME");
        if (!home || !home[0]) home = ".";
        /* 48 = 32 headroom + 10 for the trailing "/.earnapp". */
        if (strlen(home) >= EAPP_STATE_PATH_MAX - 48) return -1;
        snprintf(statedir, sizeof(statedir), "%s/.earnapp", home);
    }
    if (mkdir_p(statedir, 0700) != 0) return -1;

    if (nodes_override && nodes_override[0]) {
        snprintf(g_state_nodes, sizeof(g_state_nodes), "%s", nodes_override);
        if (ensure_parent_dir(g_state_nodes) != 0) return -1;
    } else {
        snprintf(g_state_nodes, sizeof(g_state_nodes), "%s/nodes.txt", statedir);
    }

    if (proxy_override && proxy_override[0]) {
        g_proxy_user_provided = 1;
        snprintf(g_state_proxy, sizeof(g_state_proxy), "%s", proxy_override);
        if (ensure_parent_dir(g_state_proxy) != 0) return -1;
    } else {
        snprintf(g_state_proxy, sizeof(g_state_proxy), "%s/proxies.txt", statedir);
    }

    snprintf(g_state_banned, sizeof(g_state_banned), "%s/proxies_banned.txt", statedir);
    snprintf(g_state_proven, sizeof(g_state_proven), "%s/proxy_proven.txt", statedir);
    snprintf(g_state_urls, sizeof(g_state_urls), "%s/wait_for_linked.txt", statedir);
    g_state_inited = 1;
    return 0;
}

/* Copy one legacy CWD file into the state dir only when the target is missing
 * (never clobber). Atomic via file_write_all. */
static void migrate_state_file(const char *target, const char *legacy_name) {
    if (!target || !target[0] || !legacy_name) return;
    if (access(target, F_OK) == 0) return;          /* target exists: leave it */
    if (access(legacy_name, F_OK) != 0) return;     /* no legacy file in CWD */
    char *data = NULL;
    size_t len = 0;
    if (file_read_all(legacy_name, &data, &len) != 0) return;
    if (file_write_all(target, data, len) != 0)
        log_warn("state: failed to migrate %s -> %s", legacy_name, target);
    else
        log_info("state: migrated %s -> %s", legacy_name, target);
    free(data);
}

/* Move the old state-dir new_node_urls.txt to wait_for_linked.txt (same dir).
 * The old name was misleading: the file only parks claim URLs of registered
 * nodes that are not linked yet, and entries leave it when promoted. */
static void migrate_state_wait_linked_old(void) {
    if (access(g_state_urls, F_OK) == 0) return;
    char old[EAPP_STATE_PATH_MAX];
    if (snprintf(old, sizeof(old), "%s", g_state_urls) >= (int)sizeof(old)) return;
    char *slash = strrchr(old, '/');
    if (!slash) return;
    static const char OLD_NAME[] = "new_node_urls.txt";
    size_t dlen = (size_t)(slash - old) + 1;
    if (dlen + sizeof(OLD_NAME) > sizeof(old)) return;
    memcpy(slash + 1, OLD_NAME, sizeof(OLD_NAME));
    if (access(old, F_OK) != 0) return;
    if (rename(old, g_state_urls) == 0) {
        log_info("state: renamed %s -> %s", old, g_state_urls);
        return;
    }
    char *data = NULL;
    size_t len = 0;
    if (file_read_all(old, &data, &len) != 0) return;
    if (file_write_all(g_state_urls, data, len) == 0) {
        unlink(old);
        log_info("state: migrated %s -> %s", old, g_state_urls);
    } else {
        log_warn("state: failed to migrate %s -> %s", old, g_state_urls);
    }
    free(data);
}

void eapp_state_migrate_legacy(int nodes_overridden, int proxy_overridden) {
    if (!g_state_inited) return;
    migrate_state_wait_linked_old();
    if (!nodes_overridden) migrate_state_file(g_state_nodes, "nodes.txt");
    if (!proxy_overridden) migrate_state_file(g_state_proxy, "proxies.txt");
    migrate_state_file(g_state_banned, "proxies_banned.txt");
    migrate_state_file(g_state_urls, "wait_for_linked.txt");
    /* Legacy CWD name from pre-rename installs; only used if neither a state-dir
     * file nor wait_for_linked.txt exists there. */
    migrate_state_file(g_state_urls, "new_node_urls.txt");
}
