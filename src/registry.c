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

/* ===== Registry ===== */
int registry_load(const char *path, node_registry_t *reg) {
    reg->nodes = NULL;
    reg->count = 0;
    reg->capacity = 0;
    
    FILE *f = fopen(path, "r");
    if (!f) return 0;  /* Not an error if file doesn't exist */
    
    char line[EAPP_MAX_UUID];
    while (fgets(line, sizeof(line), f)) {
        char *nl = strchr(line, '\n');
        if (nl) *nl = '\0';
        if (strlen(line) == 0) continue;
        
        if (reg->count >= reg->capacity) {
            reg->capacity = reg->capacity ? reg->capacity * 2 : 32;
            reg->nodes = realloc(reg->nodes, reg->capacity * sizeof(node_t));
        }
        strncpy(reg->nodes[reg->count].uuid, line, EAPP_MAX_UUID - 1);
        reg->nodes[reg->count].uuid[EAPP_MAX_UUID - 1] = '\0';
        reg->nodes[reg->count].registered = time(NULL);
        reg->nodes[reg->count].active = 1;
        reg->count++;
    }
    fclose(f);
    return 0;
}

int registry_save(const char *path, const node_registry_t *reg) {
    FILE *f = fopen(path, "w");
    if (!f) return -1;
    for (size_t i = 0; i < reg->count; i++) {
        if (reg->nodes[i].active) {
            fprintf(f, "%s\n", reg->nodes[i].uuid);
        }
    }
    fclose(f);
    return 0;
}

int registry_add(node_registry_t *reg, const char *uuid) {
    /* Check if already exists */
    for (size_t i = 0; i < reg->count; i++) {
        if (strcmp(reg->nodes[i].uuid, uuid) == 0) return 0;
    }
    
    if (reg->count >= reg->capacity) {
        reg->capacity = reg->capacity ? reg->capacity * 2 : 32;
        reg->nodes = realloc(reg->nodes, reg->capacity * sizeof(node_t));
    }
    strncpy(reg->nodes[reg->count].uuid, uuid, EAPP_MAX_UUID - 1);
    reg->nodes[reg->count].uuid[EAPP_MAX_UUID - 1] = '\0';
    reg->nodes[reg->count].registered = time(NULL);
    reg->nodes[reg->count].active = 1;
    reg->count++;
    return 0;
}

void registry_free(node_registry_t *reg) {
    free(reg->nodes);
    reg->nodes = NULL;
    reg->count = 0;
    reg->capacity = 0;
}

/* ===== Proxy Pool (moved to proxy_pool.c) ===== */

/* ===== Utility ===== */
char *generate_uuid(void) {
    unsigned char rand_bytes[16];
    RAND_bytes(rand_bytes, 16);
    
    char *uuid = malloc(EAPP_MAX_UUID);
    snprintf(uuid, EAPP_MAX_UUID, "sdk-node-");
    for (int i = 0; i < 16; i++) {
        snprintf(uuid + 9 + i * 2, 3, "%02x", rand_bytes[i]);
    }
    return uuid;
}

int file_read_all(const char *path, char **out, size_t *len) {
    FILE *f = fopen(path, "rb");
    if (!f) return -1;
    fseek(f, 0, SEEK_END);
    long flen = ftell(f);
    fseek(f, 0, SEEK_SET);
    if (flen < 0) { fclose(f); return -1; }
    
    *out = malloc(flen + 1);
    *len = fread(*out, 1, flen, f);
    (*out)[*len] = '\0';
    fclose(f);
    return 0;
}

int file_write_all(const char *path, const char *data, size_t len) {
    char tmp_path[512];
    snprintf(tmp_path, sizeof(tmp_path), "%s.tmp", path);
    FILE *f = fopen(tmp_path, "wb");
    if (!f) return -1;
    fwrite(data, 1, len, f);
    fclose(f);
    return rename(tmp_path, path);
}

int file_append_line(const char *path, const char *line) {
    FILE *f = fopen(path, "a");
    if (!f) return -1;
    fprintf(f, "%s\n", line);
    fclose(f);
    return 0;
}

int mkdir_p(const char *path, mode_t mode) {
    char *p = strdup(path);
    char *sep = p;
    while ((sep = strchr(sep + 1, '/'))) {
        *sep = '\0';
        mkdir(p, mode);
        *sep = '/';
    }
    mkdir(p, mode);
    free(p);
    return 0;
}


