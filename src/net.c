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

/* ===== Proxy Protocol ===== */
int socks5_handshake(int sock, const char *target_host, uint16_t target_port, int timeout_sec) {
    struct timeval tv = {timeout_sec, 0};
    setsockopt(sock, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
    setsockopt(sock, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv));
    
    /* Method selection: no auth */
    unsigned char req[] = {0x05, 0x01, 0x00};
    if (send(sock, req, sizeof(req), 0) != sizeof(req)) return 0;
    
    unsigned char resp[2];
    if (recv(sock, resp, 2, 0) != 2) return 0;
    if (resp[0] != 0x05 || resp[1] != 0x00) return 0;
    
    /* Connect request. SOCKS5 ATYP=3 carries a length-prefixed domain name
     * (max 255 bytes), so the buffer must hold 4 + 1 + name + 2. Refuse hosts
     * that do not fit instead of writing past the stack buffer — an unbounded
     * memcpy here is what produced "*** buffer overflow detected ***" aborts
     * under -O2 (fortify) on long/corrupt hostnames. */
    size_t host_len = strlen(target_host);
    unsigned char connect_req[256];
    if (host_len == 0 || host_len + 5 + 2 > sizeof(connect_req)) {
        log_warn("socks5: refusing over-long target host (%zu bytes)", host_len);
        return 0;
    }
    connect_req[0] = 0x05;  /* VER */
    connect_req[1] = 0x01;  /* CMD = CONNECT */
    connect_req[2] = 0x00;  /* RSV */
    connect_req[3] = 0x03;  /* ATYP = DOMAINNAME */
    connect_req[4] = (unsigned char)host_len;
    memcpy(connect_req + 5, target_host, host_len);
    connect_req[5 + host_len] = (target_port >> 8) & 0xFF;
    connect_req[6 + host_len] = target_port & 0xFF;
    
    if (send(sock, connect_req, 7 + host_len, 0) != (int)(7 + host_len)) return 0;
    
    unsigned char connect_resp[4];
    if (recv(sock, connect_resp, 4, 0) != 4) return 0;
    if (connect_resp[0] != 0x05 || connect_resp[1] != 0x00) return 0;
    
    /* Skip BND.ADDR */
    unsigned char atyp = connect_resp[3];
    if (atyp == 0x01) {  /* IPv4 */
        recv(sock, connect_resp, 4, 0);
    } else if (atyp == 0x04) {  /* IPv6 */
        recv(sock, connect_resp, 16, 0);
    } else if (atyp == 0x03) {  /* Domain */
        unsigned char len;
        recv(sock, &len, 1, 0);
        recv(sock, connect_resp, len, 0);
    }
    /* Skip BND.PORT */
    recv(sock, connect_resp, 2, 0);
    
    return 1;
}

int http_connect_handshake(int sock, const char *target_host, uint16_t target_port, int timeout_sec) {
    struct timeval tv = {timeout_sec, 0};
    setsockopt(sock, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
    setsockopt(sock, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv));
    
    char req[512];
    int len = snprintf(req, sizeof(req),
        "CONNECT %s:%d HTTP/1.1\r\n"
        "Host: %s:%d\r\n"
        "Proxy-Connection: keep-alive\r\n"
        "\r\n",
        target_host, target_port, target_host, target_port);
    
    if (send(sock, req, len, 0) != len) return 0;
    
    /* Read response headers */
    char buf[1024];
    size_t pos = 0;
    while (pos < sizeof(buf) - 1) {
        int r = recv(sock, buf + pos, 1, 0);
        if (r <= 0) return 0;
        pos++;
        if (pos >= 4 && memcmp(buf + pos - 4, "\r\n\r\n", 4) == 0) break;
    }
    buf[pos] = '\0';
    
    return (strstr(buf, " 200 ") != NULL || strstr(buf, " 200\r\n") != NULL);
}

