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
