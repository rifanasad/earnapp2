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

/* ===== Buffer ===== */
int buf_init(buf_t *buf, size_t initial_cap) {
    buf->data = malloc(initial_cap);
    if (!buf->data) return -1;
    buf->len = 0;
    buf->capacity = initial_cap;
    return 0;
}

void buf_free(buf_t *buf) {
    free(buf->data);
    buf->data = NULL;
    buf->len = 0;
    buf->capacity = 0;
}

int buf_append(buf_t *buf, const void *data, size_t len) {
    if (buf->len + len >= buf->capacity) {
        size_t new_cap = buf->capacity * 2;
        while (buf->len + len >= new_cap) new_cap *= 2;
        void *new_data = realloc(buf->data, new_cap);
        if (!new_data) return -1;
        buf->data = new_data;
        buf->capacity = new_cap;
    }
    memcpy(buf->data + buf->len, data, len);
    buf->len += len;
    return 0;
}

int buf_append_str(buf_t *buf, const char *str) {
    return buf_append(buf, str, strlen(str));
}

void buf_clear_drop(buf_t *buf) {
    buf->len = 0;
}

/* ===== DNS Resolution ===== */
static int dns_query_a(const char *hostname, const char *dns_server, char *ip_out, size_t ip_out_len) {
    int sock = socket(AF_INET, SOCK_DGRAM, 0);
    if (sock < 0) return -1;
    
    struct timeval tv = {3, 0};
    setsockopt(sock, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
    
    struct sockaddr_in dns_addr = {0};
    dns_addr.sin_family = AF_INET;
    dns_addr.sin_port = htons(53);
    if (inet_pton(AF_INET, dns_server, &dns_addr.sin_addr) <= 0) {
        close(sock);
        return -1;
    }
    
    /* Build DNS query */
    uint16_t tid = (uint16_t)(time(NULL) ^ getpid() ^ (uintptr_t)hostname);
    unsigned char pkt[512];
    size_t pos = 0;
    
    /* Header */
    pkt[pos++] = (tid >> 8) & 0xFF;
    pkt[pos++] = tid & 0xFF;
    pkt[pos++] = 0x01;  /* standard query */
    pkt[pos++] = 0x00;
    pkt[pos++] = 0x00;  /* QDCOUNT = 1 */
    pkt[pos++] = 0x01;
    pkt[pos++] = 0x00;  /* ANCOUNT = 0 */
    pkt[pos++] = 0x00;
    pkt[pos++] = 0x00;  /* NSCOUNT = 0 */
    pkt[pos++] = 0x00;
    pkt[pos++] = 0x00;  /* ARCOUNT = 0 */
    pkt[pos++] = 0x00;
    
    /* Question */
    const char *p = hostname;
    while (*p) {
        const char *dot = strchr(p, '.');
        size_t len = dot ? (dot - p) : strlen(p);
        pkt[pos++] = (unsigned char)len;
        memcpy(pkt + pos, p, len);
        pos += len;
        if (dot) p = dot + 1;
        else break;
    }
    pkt[pos++] = 0x00;  /* end of name */
    pkt[pos++] = 0x00; pkt[pos++] = 0x01;  /* QTYPE = A */
    pkt[pos++] = 0x00; pkt[pos++] = 0x01;  /* QCLASS = IN */
    
    if (sendto(sock, pkt, pos, 0, (struct sockaddr*)&dns_addr, sizeof(dns_addr)) < 0) {
        close(sock);
        return -1;
    }
    
    unsigned char resp[1500];
    socklen_t addrlen = sizeof(dns_addr);
    ssize_t rlen = recvfrom(sock, resp, sizeof(resp), 0, (struct sockaddr*)&dns_addr, &addrlen);
    close(sock);
    
    if (rlen < 12) return -1;
    
    uint16_t ancount = (resp[6] << 8) | resp[7];
    if (ancount == 0) return -1;
    
    pos = 12;
    /* Skip question */
    while (pos < (size_t)rlen && resp[pos]) {
        if (resp[pos] & 0xC0) { pos += 2; break; }
        pos += 1 + resp[pos];
    }
    if (pos < (size_t)rlen && resp[pos] == 0) pos++;  /* skip terminating zero */
    pos += 4;  /* QTYPE + QCLASS */
    
    for (uint16_t i = 0; i < ancount && pos < (size_t)rlen; i++) {
        /* Skip name */
        if (resp[pos] & 0xC0) pos += 2;
        else {
            while (pos < (size_t)rlen && resp[pos]) pos += 1 + resp[pos];
            pos++;
        }
#define DNS_SERVERS_COUNT 3
        if (pos + 10 > (size_t)rlen) break;
        
        uint16_t type = (resp[pos] << 8) | resp[pos+1];
        uint16_t rdlen = (resp[pos+8] << 8) | resp[pos+9];
        pos += 10;
        
        if (type == 1 && rdlen == 4 && pos + 4 <= (size_t)rlen) {
            snprintf(ip_out, ip_out_len, "%d.%d.%d.%d",
                     resp[pos], resp[pos+1], resp[pos+2], resp[pos+3]);
            return 0;
        }
        pos += rdlen;
    }
    return -1;
}

int dns_resolve_a(const char *hostname, char *ip_out, size_t ip_out_len) {
    /* Check if already an IP address */
    struct in_addr addr;
    if (inet_pton(AF_INET, hostname, &addr) == 1) {
        strncpy(ip_out, hostname, ip_out_len - 1);
        ip_out[ip_out_len - 1] = '\0';
        log_debug("DNS: %s is already an IP", hostname);
        return 0;
    }
    
    static const char *dns_servers[] = {"8.8.8.8", "1.1.1.1", "9.9.9.9"};
    for (int i = 0; i < DNS_SERVERS_COUNT; i++) {
        if (dns_query_a(hostname, dns_servers[i], ip_out, ip_out_len) == 0) {
            log_debug("DNS: %s -> %s (via %s)", hostname, ip_out, dns_servers[i]);
            return 0;
        }
    }
    log_warn("DNS: failed to resolve %s", hostname);
    return -1;
}

int dns_resolve_a_multi(const char *hostname, char **ips, size_t max_ips, size_t *count) {
    *count = 0;
    static const char *dns_servers[] = {"8.8.8.8", "1.1.1.1", "9.9.9.9"};
    
    for (int i = 0; i < DNS_SERVERS_COUNT && *count < max_ips; i++) {
        char ip[64];
        if (dns_query_a(hostname, dns_servers[i], ip, sizeof(ip)) == 0) {
            int found = 0;
            for (size_t j = 0; j < *count; j++) {
                if (strcmp(ips[j], ip) == 0) { found = 1; break; }
            }
            if (!found) {
                ips[*count] = strdup(ip);
                (*count)++;
            }
        }
    }
    return *count > 0 ? 0 : -1;
}

/* ===== Simple JSON Parser ===== */

static void json_skip_whitespace(const char **p) {
    while (**p && (**p == ' ' || **p == '\t' || **p == '\n' || **p == '\r')) (*p)++;
}

static json_value_t *json_parse_value(const char **p);
static json_value_t *json_parse_string(const char **p);
static json_value_t *json_parse_number(const char **p);
static json_value_t *json_parse_object(const char **p);
static json_value_t *json_parse_array(const char **p);

json_value_t *json_parse(const char *str) {
    const char *p = str;
    json_skip_whitespace(&p);
    return json_parse_value(&p);
}

static json_value_t *json_parse_value(const char **p) {
    json_skip_whitespace(p);
    
    if (**p == '\0') return NULL;
    
    if (**p == 'n' && strncmp(*p, "null", 4) == 0) {
        *p += 4;
        json_value_t *v = calloc(1, sizeof(json_value_t));
        v->type = JSON_NULL;
        return v;
    }
    if (**p == 't' && strncmp(*p, "true", 4) == 0) {
        *p += 4;
        json_value_t *v = calloc(1, sizeof(json_value_t));
        v->type = JSON_BOOL;
        v->u.bool_val = 1;
        return v;
    }
    if (**p == 'f' && strncmp(*p, "false", 5) == 0) {
        *p += 5;
        json_value_t *v = calloc(1, sizeof(json_value_t));
        v->type = JSON_BOOL;
        v->u.bool_val = 0;
        return v;
    }
    if (**p == '"') return json_parse_string(p);
    if (**p == '{') return json_parse_object(p);
    if (**p == '[') return json_parse_array(p);
    if ((**p >= '0' && **p <= '9') || **p == '-') return json_parse_number(p);
    
    return NULL;
}

static json_value_t *json_parse_string(const char **p) {
    (*p)++;  /* skip " */
    const char *start = *p;
    size_t len = 0;
    while (**p && **p != '"') {
        if (**p == '\\') { (*p)++; if (**p) (*p)++; }
        else (*p)++;
        len++;
    }
    if (**p != '"') return NULL;
    
    char *unescaped = malloc(len + 1);
    char *dst = unescaped;
    const char *src = start;
    while (src < *p) {
        if (*src == '\\') {
            src++;
            switch (*src) {
                case 'n': *dst++ = '\n'; break;
                case 't': *dst++ = '\t'; break;
                case 'r': *dst++ = '\r'; break;
                case '"': *dst++ = '"'; break;
                case '\\': *dst++ = '\\'; break;
                case '/': *dst++ = '/'; break;
                case 'b': *dst++ = '\b'; break;
                case 'f': *dst++ = '\f'; break;
                default: *dst++ = *src; break;
            }
        } else {
            *dst++ = *src;
        }
        src++;
    }
    *dst = '\0';
    (*p)++;  /* skip closing " */
    
    json_value_t *v = calloc(1, sizeof(json_value_t));
    v->type = JSON_STRING;
    v->u.str_val = unescaped;
    return v;
}

static json_value_t *json_parse_number(const char **p) {
    char *end;
    double val = strtod(*p, &end);
    *p = end;
    
    json_value_t *v = calloc(1, sizeof(json_value_t));
    v->type = JSON_NUMBER;
    v->u.num_val = val;
    return v;
}

static json_value_t *json_parse_object(const char **p) {
    (*p)++;  /* skip { */
    json_value_t *v = calloc(1, sizeof(json_value_t));
    v->type = JSON_OBJECT;
    v->u.object.capacity = 8;
    v->u.object.keys = calloc(8, sizeof(char*));
    v->u.object.values = calloc(8, sizeof(json_value_t*));
    
    while (1) {
        json_skip_whitespace(p);
        if (**p == '}') { (*p)++; break; }
        
        json_value_t *key = json_parse_string(p);
        if (!key) break;
        
        json_skip_whitespace(p);
        if (**p != ':') { json_free(key); break; }
        (*p)++;
        
        json_value_t *val = json_parse_value(p);
        if (!val) { json_free(key); break; }
        
        if (v->u.object.count >= v->u.object.capacity) {
            v->u.object.capacity *= 2;
            v->u.object.keys = realloc(v->u.object.keys, v->u.object.capacity * sizeof(char*));
            v->u.object.values = realloc(v->u.object.values, v->u.object.capacity * sizeof(json_value_t*));
        }
        v->u.object.keys[v->u.object.count] = key->u.str_val;
        v->u.object.values[v->u.object.count] = val;
        v->u.object.count++;
        
        free(key);  /* key struct only, string moved to object */
        
        json_skip_whitespace(p);
        if (**p == ',') { (*p)++; continue; }
        if (**p == '}') { (*p)++; break; }
    }
    return v;
}

static json_value_t *json_parse_array(const char **p) {
    (*p)++;  /* skip [ */
    json_value_t *v = calloc(1, sizeof(json_value_t));
    v->type = JSON_ARRAY;
    v->u.array.capacity = 8;
    v->u.array.items = calloc(8, sizeof(json_value_t*));
    
    while (1) {
        json_skip_whitespace(p);
        if (**p == ']') { (*p)++; break; }
        
        json_value_t *item = json_parse_value(p);
        if (!item) break;
        
        if (v->u.array.count >= v->u.array.capacity) {
            v->u.array.capacity *= 2;
            v->u.array.items = realloc(v->u.array.items, v->u.array.capacity * sizeof(json_value_t*));
        }
        v->u.array.items[v->u.array.count++] = item;
        
        json_skip_whitespace(p);
        if (**p == ',') { (*p)++; continue; }
        if (**p == ']') { (*p)++; break; }
    }
    return v;
}

void json_free(json_value_t *v) {
    if (!v) return;
    switch (v->type) {
        case JSON_STRING: free(v->u.str_val); break;
        case JSON_ARRAY:
            for (size_t i = 0; i < v->u.array.count; i++) json_free(v->u.array.items[i]);
            free(v->u.array.items); break;
        case JSON_OBJECT:
            for (size_t i = 0; i < v->u.object.count; i++) {
                free(v->u.object.keys[i]);
                json_free(v->u.object.values[i]);
            }
            free(v->u.object.keys);
            free(v->u.object.values); break;
        default: break;
    }
    free(v);
}

const char *json_get_string(json_value_t *obj, const char *key) {
    if (!obj || obj->type != JSON_OBJECT) return NULL;
    for (size_t i = 0; i < obj->u.object.count; i++) {
        if (strcmp(obj->u.object.keys[i], key) == 0) {
            json_value_t *v = obj->u.object.values[i];
            return (v && v->type == JSON_STRING) ? v->u.str_val : NULL;
        }
    }
    return NULL;
}

int json_get_int(json_value_t *obj, const char *key) {
    if (!obj || obj->type != JSON_OBJECT) return 0;
    for (size_t i = 0; i < obj->u.object.count; i++) {
        if (strcmp(obj->u.object.keys[i], key) == 0) {
            json_value_t *v = obj->u.object.values[i];
            if (!v) return 0;
            if (v->type == JSON_NUMBER) return (int)v->u.num_val;
            if (v->type == JSON_STRING) return atoi(v->u.str_val);
            return 0;
        }
    }
    return 0;
}

int json_get_bool(json_value_t *obj, const char *key) {
    if (!obj || obj->type != JSON_OBJECT) return 0;
    for (size_t i = 0; i < obj->u.object.count; i++) {
        if (strcmp(obj->u.object.keys[i], key) == 0) {
            json_value_t *v = obj->u.object.values[i];
            if (!v) return 0;
            /* Real JSON booleans (true/false) parse to JSON_BOOL. */
            if (v->type == JSON_BOOL) return v->u.bool_val;
            /* Tolerate string-encoded booleans ("true"/"1"). */
            if (v->type == JSON_STRING)
                return (strcmp(v->u.str_val, "true") == 0 || strcmp(v->u.str_val, "1") == 0);
            return 0;
        }
    }
    return 0;
}

json_value_t *json_get_object(json_value_t *obj, const char *key) {
    if (!obj || obj->type != JSON_OBJECT) return NULL;
    for (size_t i = 0; i < obj->u.object.count; i++) {
        if (strcmp(obj->u.object.keys[i], key) == 0) {
            return obj->u.object.values[i];
        }
    }
    return NULL;
}

json_value_t *json_get_array(json_value_t *obj, const char *key) {
    return json_get_object(obj, key);
}

size_t json_array_size(json_value_t *arr) {
    return (arr && arr->type == JSON_ARRAY) ? arr->u.array.count : 0;
}

json_value_t *json_array_get(json_value_t *arr, size_t idx) {
    return (arr && arr->type == JSON_ARRAY && idx < arr->u.array.count) ? arr->u.array.items[idx] : NULL;
}

/* Simple JSON stringify for requests */
static void json_stringify_val(json_value_t *v, buf_t *buf);

static void json_stringify_obj(json_value_t *v, buf_t *buf) {
    buf_append_str(buf, "{");
    for (size_t i = 0; i < v->u.object.count; i++) {
        if (i > 0) buf_append_str(buf, ",");
        buf_append_str(buf, "\"");
        buf_append_str(buf, v->u.object.keys[i]);
        buf_append_str(buf, "\":");
        json_stringify_val(v->u.object.values[i], buf);
    }
    buf_append_str(buf, "}");
}

static void json_stringify_arr(json_value_t *v, buf_t *buf) {
    buf_append_str(buf, "[");
    for (size_t i = 0; i < v->u.array.count; i++) {
        if (i > 0) buf_append_str(buf, ",");
        json_stringify_val(v->u.array.items[i], buf);
    }
    buf_append_str(buf, "]");
}

static void json_stringify_val(json_value_t *v, buf_t *buf) {
    if (!v) { buf_append_str(buf, "null"); return; }
    switch (v->type) {
        case JSON_NULL: buf_append_str(buf, "null"); break;
        case JSON_BOOL: buf_append_str(buf, v->u.bool_val ? "true" : "false"); break;
        case JSON_NUMBER: {
            char tmp[64];
            snprintf(tmp, sizeof(tmp), "%g", v->u.num_val);
            buf_append_str(buf, tmp);
            break;
        }
        case JSON_STRING:
            buf_append_str(buf, "\"");
            buf_append_str(buf, v->u.str_val);
            buf_append_str(buf, "\"");
            break;
        case JSON_ARRAY: json_stringify_arr(v, buf); break;
        case JSON_OBJECT: json_stringify_obj(v, buf); break;
    }
}

char *json_stringify(json_value_t *v) {
    buf_t buf;
    buf_init(&buf, 256);
    json_stringify_val(v, &buf);
    char *result = malloc(buf.len + 1);
    memcpy(result, buf.data, buf.len);
    result[buf.len] = '\0';
    buf_free(&buf);
    return result;
}
