#define _GNU_SOURCE
#include "eapp.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <openssl/ssl.h>
#include <openssl/err.h>
#include <openssl/sha.h>
#include <openssl/evp.h>
#include <openssl/rand.h>

int ws_handshake(tls_conn_t *conn, const char *host, const char *path, const char *origin, const char *subprotocol) {
    unsigned char key_bytes[16];
    RAND_bytes(key_bytes, 16);
    
    /* Base64 encode the key (WebSocket requires base64-encoded 16-byte key) */
    char key[32];
    EVP_EncodeBlock((unsigned char *)key, key_bytes, 16);
    key[24] = '\0';
    
    /* Compute expected Sec-WebSocket-Accept for validation */
    const char *ws_guid = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11";
    unsigned char combined[64];
    size_t key_len = strlen(key);
    memcpy(combined, key, key_len);
    memcpy(combined + key_len, ws_guid, strlen(ws_guid));
    
    unsigned char sha1_hash[SHA_DIGEST_LENGTH];
    SHA1(combined, key_len + strlen(ws_guid), sha1_hash);
    
    char expected_accept[32];
    EVP_EncodeBlock((unsigned char *)expected_accept, sha1_hash, SHA_DIGEST_LENGTH);
    expected_accept[28] = '\0';
    
    /* Origin/subprotocol are caller-supplied: the control channel uses
     * Origin https://client.earnapp.com + x-token, while the npm `ws` client
     * the real SDK uses for the AGENT tunnel sends a plain upgrade. */
    const char *use_origin = (origin && origin[0]) ? origin : "https://client.earnapp.com";
    const char *use_subproto = (subprotocol && subprotocol[0]) ? subprotocol : "x-token";

    char req[1200];
    int len = snprintf(req, sizeof(req),
        "GET %s HTTP/1.1\r\n"
        "Host: %s\r\n"
        "Upgrade: websocket\r\n"
        "Connection: Upgrade\r\n"
        "Sec-WebSocket-Version: 13\r\n"
        "Sec-WebSocket-Key: %s\r\n"
        "Sec-WebSocket-Protocol: %s\r\n"
        "User-Agent: %s\r\n"
        "Origin: %s\r\n"
        "\r\n",
        path, host, key, use_subproto, EAPP_UA, use_origin);
    
    if (tls_write(conn, req, len) != len) return 0;
    
    buf_t resp_buf;
        buf_init(&resp_buf, 4096);

        if (tls_read_until(conn, &resp_buf, "\r\n\r\n", 8192) < 0) {
            log_debug("ws_handshake: tls_read_until failed");
            buf_free(&resp_buf);
            return 0;
        }

        /* tls_read_until returns position after marker; save leftover data */
        char *marker_pos = memmem(resp_buf.data, resp_buf.len, "\r\n\r\n", 4);
        if (marker_pos) {
            size_t header_end = (marker_pos - (char*)resp_buf.data) + 4;
            if (resp_buf.len > header_end) {
                size_t leftover = resp_buf.len - header_end;
                buf_append(&conn->ws_pending, resp_buf.data + header_end, leftover);
                log_debug("ws_handshake: saved %zu leftover bytes", leftover);
            }
        }

        char *status = strstr(resp_buf.data, " 101 ");
        if (!status) {
            buf_free(&resp_buf);
            return 0;
        }
    
    /* Validate Sec-WebSocket-Accept header */
        char *accept_header = strstr(resp_buf.data, "Sec-WebSocket-Accept:");
        if (accept_header) {
            accept_header += strlen("Sec-WebSocket-Accept:");
            while (*accept_header == ' ' || *accept_header == '\t') accept_header++;

            char *accept_end = strstr(accept_header, "\r\n");
            if (accept_end) {
                size_t accept_len = accept_end - accept_header;
                if (accept_len == strlen(expected_accept) && strncmp(accept_header, expected_accept, accept_len) == 0) {
                    buf_free(&resp_buf);
                    return 1;
                }
            }
        }

        /* Debug: log raw response to understand failure */
        resp_buf.data[resp_buf.len] = '\0';
        log_debug("ws_handshake failed. Response: %s", resp_buf.data);

        buf_free(&resp_buf);
        return 0;
}

int ws_send_frame(tls_conn_t *conn, int opcode, const void *data, size_t len) {
    unsigned char header[14];
    size_t hlen = 0;
    
    header[hlen++] = 0x80 | (opcode & 0x0F);  /* FIN + opcode */
    
    if (len < 126) {
        header[hlen++] = 0x80 | (unsigned char)len;  /* MASK bit set */
    } else if (len < 65536) {
        header[hlen++] = 0x80 | 126;  /* MASK bit set */
        header[hlen++] = (len >> 8) & 0xFF;
        header[hlen++] = len & 0xFF;
    } else {
        header[hlen++] = 0x80 | 127;  /* MASK bit set */
        for (int i = 7; i >= 0; i--) {
            header[hlen++] = (len >> (i * 8)) & 0xFF;
        }
    }
    
    /* Generate masking key (required for client-to-server frames) */
    unsigned char mask[4];
    RAND_bytes(mask, 4);
    
    if (tls_write(conn, header, hlen) != (int)hlen) return 0;
    if (tls_write(conn, mask, 4) != 4) return 0;
    
    if (len > 0) {
        /* Apply masking to data */
        unsigned char *masked_data = malloc(len);
        if (!masked_data) return 0;
        const unsigned char *src = (const unsigned char *)data;
        for (size_t i = 0; i < len; i++) {
            masked_data[i] = src[i] ^ mask[i & 3];
        }
        int ret = tls_write(conn, masked_data, len);
        free(masked_data);
        if (ret != (int)len) return 0;
    }
    
    return 1;
}

/* Forward declaration */
int tls_read_full(tls_conn_t *conn, void *buf, size_t len, int timeout_s);

int ws_recv_frame(tls_conn_t *conn, int *opcode, buf_t *payload, int timeout_s) {
    unsigned char hdr[2];
    int ret = tls_read_full(conn, hdr, 2, timeout_s);
    if (ret == -2) return -2;   /* idle: nothing consumed, safe to retry */
    if (ret != 2) return -1;    /* partial header: stream is desynced, must close */

    int fin = hdr[0] & 0x80;
    *opcode = hdr[0] & 0x0F;
    int masked = hdr[1] & 0x80;
    uint64_t len = hdr[1] & 0x7F;

    if (*opcode != 0x1 && *opcode != 0x2 && *opcode != 0x8 &&
        *opcode != 0x9 && *opcode != 0xA) {
        log_warn("WS: unexpected opcode 0x%x (hdr0=0x%02x hdr1=0x%02x len=%llu)",
                 *opcode, hdr[0], hdr[1], (unsigned long long)len);
        return -1;  /* desynced stream: cannot recover */
    }

    if (len == 126) {
        unsigned char ext[2];
        ret = tls_read_full(conn, ext, 2, timeout_s);
        if (ret != 2) return -1;
        len = (ext[0] << 8) | ext[1];
    } else if (len == 127) {
        unsigned char ext[8];
        ret = tls_read_full(conn, ext, 8, timeout_s);
        if (ret != 8) return -1;
        len = 0;
        for (int i = 0; i < 8; i++) len = (len << 8) | ext[i];
    }

    unsigned char mask[4];
    log_debug("WS fd=%d hdr=%02x %02x op=0x%x len=%llu",
              conn->sock, hdr[0], hdr[1], *opcode, (unsigned long long)len);
    if (masked) {
        ret = tls_read_full(conn, mask, 4, timeout_s);
        if (ret != 4) return -1;
    }

    /* Free the caller-provided buffer before reallocating (buf_init does
     * not free the old pointer). */
    buf_free(payload);
    if (buf_init(payload, (size_t)len + 1) != 0) return -1;

    size_t remaining = len;
    char buf[4096];
    while (remaining > 0) {
        size_t chunk = remaining < sizeof(buf) ? remaining : sizeof(buf);
        /* No select timeout mid-payload: a timeout here would leave the frame
         * partially consumed and desync the parser. Rely on SO_RCVTIMEO, which
         * surfaces as a fatal SSL error. */
        int r = tls_read_full(conn, buf, chunk, 0);
        if (r <= 0) return -1;

        if (masked) {
            for (int i = 0; i < r; i++) {
                buf[i] ^= mask[(payload->len + i) % 4];
            }
        }

        buf_append(payload, buf, r);
        remaining -= r;
    }

    /* Auto-handle ping/pong like v1 */
    if (*opcode == 0x9) {  /* Ping */
        ws_send_frame(conn, 0xA, payload->data, payload->len);
        buf_free(payload);
        return ws_recv_frame(conn, opcode, payload, timeout_s);
    }
    if (*opcode == 0xA) {  /* Pong */
        buf_free(payload);
        return ws_recv_frame(conn, opcode, payload, timeout_s);
    }

    return (fin && *opcode != 0x8) ? 1 : 0;  /* 0x8 = close */
}

/* Read exactly len bytes with timeout handling */
int tls_read_full(tls_conn_t *conn, void *buf, size_t len, int timeout_s) {
    size_t total = 0;
    
    /* First drain any pending data from WS handshake */
    if (conn->ws_pending.len > 0) {
        size_t take = len > conn->ws_pending.len ? conn->ws_pending.len : len;
        memcpy((char*)buf, conn->ws_pending.data, take);
        total += take;
        
        /* Shift remaining data */
        if (take < conn->ws_pending.len) {
            memmove(conn->ws_pending.data, conn->ws_pending.data + take, conn->ws_pending.len - take);
            conn->ws_pending.len -= take;
        } else {
            conn->ws_pending.len = 0;
        }
        
        if (total >= len) return (int)total;
    }
    
    uint64_t start = time_ms();
    
    while (total < len) {
        /* Check if data is available on socket before SSL_read to avoid blocking
         * indefinitely when network is down (no TCP RST/FIN without keepalive). */
        if (timeout_s > 0) {
            uint64_t elapsed = time_ms() - start;
            uint64_t remaining_ms = (elapsed < (uint64_t)timeout_s * 1000)
                                    ? (uint64_t)timeout_s * 1000 - elapsed : 0;
            if (remaining_ms == 0) return total > 0 ? (int)total : -2;
            fd_set rfds;
            FD_ZERO(&rfds);
            FD_SET(conn->sock, &rfds);
            struct timeval tv;
            tv.tv_sec = remaining_ms / 1000;
            tv.tv_usec = (remaining_ms % 1000) * 1000;
            int sel = select(conn->sock + 1, &rfds, NULL, NULL, &tv);
            if (sel <= 0) return total > 0 ? (int)total : -2;
        }
        
        int r = tls_read(conn, (char*)buf + total, len - total);
        if (r > 0) {
            total += r;
            continue;
        }
        if (r == -1) return -1;  /* SSL error */
        
        /* r == 0 means SSL_ERROR_WANT_READ - check timeout */
        if (timeout_s > 0 && (time_ms() - start) >= (uint64_t)timeout_s * 1000) {
            return total > 0 ? (int)total : -2;  /* timeout (partial if mid-frame) */
        }
        /* Small sleep to avoid busy loop */
        usleep(1000);
    }
    return (int)total;
}
