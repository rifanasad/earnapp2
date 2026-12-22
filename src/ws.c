#define _GNU_SOURCE
#include "eapp.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <poll.h>
#include <errno.h>
#include <openssl/ssl.h>
#include <openssl/err.h>
#include <openssl/sha.h>
#include <openssl/evp.h>
#include <openssl/rand.h>

#define WS_MAX_MESSAGE   (4u * 1024u * 1024u)
#define WS_MAX_HANDSHAKE 16384u

int ws_handshake(tls_conn_t *conn, const char *host, const char *path,
                 const char *origin, const char *subprotocol) {
    if (!conn || !conn->ssl || !host || !host[0] || !path) return 0;

    unsigned char key_bytes[16];
    if (RAND_bytes(key_bytes, 16) != 1) return 0;

    /* Base64 encode the key (WebSocket requires base64-encoded 16-byte key). */
    char key[32] = {0};
    EVP_EncodeBlock((unsigned char *)key, key_bytes, 16);

    /* Compute expected Sec-WebSocket-Accept for validation. */
    const char *ws_guid = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11";
    unsigned char combined[64];
    size_t key_len = strlen(key);
    size_t guid_len = strlen(ws_guid);
    memcpy(combined, key, key_len);
    memcpy(combined + key_len, ws_guid, guid_len);

    unsigned char sha1_hash[SHA_DIGEST_LENGTH];
    SHA1(combined, key_len + guid_len, sha1_hash);

    char expected_accept[32] = {0};
    EVP_EncodeBlock((unsigned char *)expected_accept, sha1_hash, SHA_DIGEST_LENGTH);

    /* Origin/subprotocol are caller-supplied: the control channel uses
     * Origin https://client.earnapp.com + x-token, while the agent tunnel uses
     * a plain upgrade with neither header. */
    buf_t req;
    if (buf_init(&req, 512) != 0) return 0;
    int ok = (buf_append_str(&req, "GET ") == 0 &&
              buf_append_str(&req, path) == 0 &&
              buf_append_str(&req, " HTTP/1.1\r\nHost: ") == 0 &&
              buf_append_str(&req, host) == 0 &&
              buf_append_str(&req, "\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n"
                                    "Sec-WebSocket-Version: 13\r\nSec-WebSocket-Key: ") == 0 &&
              buf_append_str(&req, key) == 0);
    if (ok && subprotocol && subprotocol[0]) {
        ok = (buf_append_str(&req, "\r\nSec-WebSocket-Protocol: ") == 0 &&
              buf_append_str(&req, subprotocol) == 0);
    }
    if (ok && origin && origin[0]) {
        ok = (buf_append_str(&req, "\r\nOrigin: ") == 0 &&
              buf_append_str(&req, origin) == 0);
    }
    if (ok) {
        ok = (buf_append_str(&req, "\r\nUser-Agent: ") == 0 &&
              buf_append_str(&req, EAPP_UA) == 0 &&
              buf_append_str(&req, "\r\n\r\n") == 0);
    }
    if (!ok || tls_write(conn, req.data, req.len) != (int)req.len) {
        buf_free(&req);
        return 0;
    }
    buf_free(&req);

    buf_t resp_buf;
    if (buf_init(&resp_buf, 1024) != 0) return 0;
    int got = tls_read_until(conn, &resp_buf, "\r\n\r\n", WS_MAX_HANDSHAKE);
    if (got < 0) {
        log_debug("ws_handshake: reading response failed");
        buf_free(&resp_buf);
        return 0;
    }

    /* Save any bytes that arrived after the upgrade headers (first WS frames
     * can be coalesced into the same TLS record). */
    char *marker_pos = memmem(resp_buf.data, resp_buf.len, "\r\n\r\n", 4);
    size_t header_end = 0;
    if (marker_pos) {
        header_end = (size_t)(marker_pos - (char *)resp_buf.data) + 4;
        if (resp_buf.len > header_end) {
            if (buf_append(&conn->ws_pending, resp_buf.data + header_end,
                           resp_buf.len - header_end) != 0) {
                buf_free(&resp_buf);
                return 0;
            }
        }
    }

    /* Validate status line: HTTP/1.x 101 ... */
    char *line_end = memmem(resp_buf.data, resp_buf.len, "\r\n", 2);
    int status_101 = 0;
    if (line_end && strncmp(resp_buf.data, "HTTP/", 5) == 0) {
        char *sp = memchr(resp_buf.data, ' ', (size_t)(line_end - resp_buf.data));
        if (sp && line_end - sp > 4 && strncmp(sp + 1, "101", 3) == 0 &&
            (sp + 4 == line_end || sp[4] == ' ')) {
            status_101 = 1;
        }
    }
    if (!status_101) {
        log_debug("ws_handshake: upgrade rejected (status line not 101): %.120s",
                  resp_buf.data ? resp_buf.data : "");
        buf_free(&resp_buf);
        return 0;
    }

    /* Validate Sec-WebSocket-Accept (case-insensitive header name). */
    int accept_ok = 0;
    char *p = memchr(resp_buf.data, '\n', resp_buf.len);
    while (p && (size_t)(p + 1 - resp_buf.data) < resp_buf.len) {
        p++;
        if (p + 1 < resp_buf.data + resp_buf.len && p[0] == '\r' && p[1] == '\n') break;
        if (strncasecmp(p, "Sec-WebSocket-Accept:", 21) == 0) {
            char *v = p + 21;
            char *vend = memmem(p, (size_t)(resp_buf.data + resp_buf.len - p), "\r\n", 2);
            if (!vend) break;
            while (v < vend && (*v == ' ' || *v == '\t')) v++;
            while (vend > v && (vend[-1] == ' ' || vend[-1] == '\t')) vend--;
            if ((size_t)(vend - v) == strlen(expected_accept) &&
                memcmp(v, expected_accept, strlen(expected_accept)) == 0) {
                accept_ok = 1;
            }
            break;
        }
        p = memchr(p, '\n', (size_t)(resp_buf.data + resp_buf.len - p));
    }

    if (!accept_ok) {
        log_debug("ws_handshake: missing/invalid Sec-WebSocket-Accept");
        buf_free(&resp_buf);
        return 0;
    }

    buf_free(&resp_buf);
    return 1;
}

int ws_send_frame(tls_conn_t *conn, int opcode, const void *data, size_t len) {
    if (!conn || !conn->ssl) return 0;
    if (opcode != 0x1 && opcode != 0x2 && opcode != 0x8 &&
        opcode != 0x9 && opcode != 0xA) return 0;
    if (len > WS_MAX_MESSAGE || (!data && len > 0)) return 0;

    unsigned char header[14];
    size_t hlen = 0;
    header[hlen++] = (unsigned char)(0x80 | (opcode & 0x0F)); /* FIN + opcode */

    if (len < 126) {
        header[hlen++] = (unsigned char)(0x80 | len);  /* MASK bit set */
    } else if (len <= 0xFFFF) {
        header[hlen++] = 0x80 | 126;
        header[hlen++] = (unsigned char)((len >> 8) & 0xFF);
        header[hlen++] = (unsigned char)(len & 0xFF);
    } else {
        header[hlen++] = 0x80 | 127;
        uint64_t l = (uint64_t)len;
        for (int i = 7; i >= 0; i--)
            header[hlen++] = (unsigned char)((l >> (i * 8)) & 0xFF);
    }

    unsigned char mask[4];
    if (RAND_bytes(mask, 4) != 1) return 0;

    if (tls_write(conn, header, hlen) != (int)hlen) return 0;
    if (tls_write(conn, mask, 4) != 4) return 0;

    /* Mask and write in chunks: avoids allocating a frame-sized buffer. */
    unsigned char chunk[4096];
    size_t off = 0;
    const unsigned char *src = (const unsigned char *)data;
    while (off < len) {
        size_t n = len - off;
        if (n > sizeof(chunk)) n = sizeof(chunk);
        for (size_t i = 0; i < n; i++)
            chunk[i] = src[off + i] ^ mask[(off + i) & 3];
        if (tls_write(conn, chunk, n) != (int)n) return 0;
        off += n;
    }
    return 1;
}

/* Read exactly len payload bytes, unmasking if required, appending to out. */
static int ws_read_payload(tls_conn_t *conn, uint64_t len, int masked,
                           const unsigned char mask[4], buf_t *out,
                           int timeout_s) {
    size_t remaining = (size_t)len;
    size_t offset = 0;
    unsigned char chunk[4096];
    while (remaining > 0) {
        size_t n = remaining < sizeof(chunk) ? remaining : sizeof(chunk);
        int r = tls_read_full(conn, chunk, n, timeout_s > 0 ? timeout_s : 30);
        if (r != (int)n) return -1;
        if (masked) {
            for (size_t i = 0; i < n; i++)
                chunk[i] ^= mask[(offset + i) & 3];
        }
        if (buf_append(out, chunk, n) != 0) return -1;
        offset += n;
        remaining -= n;
    }
    return 0;
}

int ws_recv_frame(tls_conn_t *conn, int *opcode, buf_t *payload, int timeout_s) {
    if (!conn || !conn->ssl || !opcode || !payload) return -1;

    buf_t msg;
    memset(&msg, 0, sizeof(msg));
    int msg_opcode = 0;
    int result = -1;

    for (;;) {
        unsigned char hdr[2];
        int ret = tls_read_full(conn, hdr, 2, timeout_s);
        if (ret == -2) { result = -2; goto done; }
        if (ret != 2) { result = -1; goto done; }

        int fin = (hdr[0] & 0x80) != 0;
        int op = hdr[0] & 0x0F;
        int masked = (hdr[1] & 0x80) != 0;
        uint64_t len = hdr[1] & 0x7F;

        if ((hdr[0] & 0x70) != 0) {
            log_warn("WS: reserved bits set (0x%02x)", hdr[0]);
            result = -1;
            goto done;
        }
        if (op != 0x0 && op != 0x1 && op != 0x2 && op != 0x8 &&
            op != 0x9 && op != 0xA) {
            log_warn("WS: unexpected opcode 0x%x", op);
            result = -1;
            goto done;
        }

        if (len == 126) {
            unsigned char ext[2];
            if (tls_read_full(conn, ext, 2, timeout_s > 0 ? timeout_s : 30) != 2) {
                result = -1;
                goto done;
            }
            len = ((uint64_t)ext[0] << 8) | ext[1];
        } else if (len == 127) {
            unsigned char ext[8];
            if (tls_read_full(conn, ext, 8, timeout_s > 0 ? timeout_s : 30) != 8) {
                result = -1;
                goto done;
            }
            len = 0;
            for (int i = 0; i < 8; i++) len = (len << 8) | ext[i];
            if (len & (1ULL << 63)) { result = -1; goto done; }
        }

        int is_control = (op & 0x8) != 0;
        if (is_control) {
            if (!fin || len > 125) {
                log_warn("WS: invalid control frame fin=%d len=%llu", fin,
                         (unsigned long long)len);
                result = -1;
                goto done;
            }
        } else if (len > WS_MAX_MESSAGE) {
            log_warn("WS: frame too large (%llu bytes)", (unsigned long long)len);
            result = -1;
            goto done;
        }

        unsigned char mask[4] = {0};
        if (masked && tls_read_full(conn, mask, 4, timeout_s > 0 ? timeout_s : 30) != 4) {
            result = -1;
            goto done;
        }

        log_debug("WS fd=%d hdr=%02x %02x op=0x%x len=%llu masked=%d",
                  conn->sock, hdr[0], hdr[1], op, (unsigned long long)len, masked);

        if (is_control) {
            buf_t ctrl;
            memset(&ctrl, 0, sizeof(ctrl));
            if (len > 0 && ws_read_payload(conn, len, masked, mask, &ctrl,
                                           timeout_s > 0 ? timeout_s : 30) != 0) {
                buf_free(&ctrl);
                result = -1;
                goto done;
            }
            if (op == 0x9) { /* Ping: auto-pong, keep waiting for data frame */
                if (!ws_send_frame(conn, 0xA, ctrl.data, ctrl.len)) {
                    buf_free(&ctrl);
                    result = -1;
                    goto done;
                }
                buf_free(&ctrl);
                continue;
            }
            if (op == 0xA) { /* Pong: ignore */
                buf_free(&ctrl);
                continue;
            }
            /* Close frame: surface to caller as opcode 0x8 with payload. */
            buf_free(payload);
            *payload = ctrl;
            *opcode = 0x8;
            result = 0;
            goto done;
        }

        /* Data / continuation frame. */
        if (op == 0x0) {
            if (msg_opcode == 0) {
                log_warn("WS: continuation frame without initial frame");
                result = -1;
                goto done;
            }
        } else {
            if (msg_opcode != 0) {
                log_warn("WS: new data frame while fragmented message pending");
                result = -1;
                goto done;
            }
            msg_opcode = op;
        }

        if ((uint64_t)msg.len + len > WS_MAX_MESSAGE) {
            log_warn("WS: reassembled message too large");
            result = -1;
            goto done;
        }
        if (len > 0 && ws_read_payload(conn, len, masked, mask, &msg,
                                       timeout_s > 0 ? timeout_s : 30) != 0) {
            result = -1;
            goto done;
        }

        if (fin) {
            buf_free(payload);
            *payload = msg;
            memset(&msg, 0, sizeof(msg));
            *opcode = msg_opcode;
            result = 1;
            goto done;
        }
        /* fin == 0: wait for the next (continuation/control) frame. */
    }

done:
    buf_free(&msg);
    return result;
}

/* Read exactly len bytes with timeout handling.
 * Returns len on success, -2 when the timeout expires before any byte was
 * consumed (safe to retry), -1 on EOF/error/partial-timeout (stream desync). */
int tls_read_full(tls_conn_t *conn, void *buf, size_t len, int timeout_s) {
    if (!conn || !buf) return -1;
    if (len == 0) return 0;
    if (len > (size_t)INT32_MAX) return -1;

    size_t total = 0;

    /* First drain any bytes already buffered by the WS handshake. */
    if (conn->ws_pending.len > 0) {
        size_t take = len < conn->ws_pending.len ? len : conn->ws_pending.len;
        memcpy(buf, conn->ws_pending.data, take);
        total += take;
        if (take < conn->ws_pending.len) {
            memmove(conn->ws_pending.data, conn->ws_pending.data + take,
                    conn->ws_pending.len - take);
            conn->ws_pending.len -= take;
            conn->ws_pending.data[conn->ws_pending.len] = '\0';
        } else {
            conn->ws_pending.len = 0;
            if (conn->ws_pending.data) conn->ws_pending.data[0] = '\0';
        }
        if (total >= len) return (int)total;
    }

    uint64_t wait_sec = timeout_s > 0 ? (uint64_t)timeout_s : 30ULL;
    uint64_t deadline = time_ms() + wait_sec * 1000ULL;
    int pending_spins = 0;

    while (total < len) {
        if (daemon_shutting_down()) return -1;
        int r = tls_read(conn, (char *)buf + total, len - total);
        if (r > 0) {
            total += (size_t)r;
            pending_spins = 0;
            continue;
        }
        if (r < 0) return -1;

        /* r == 0: WANT_READ/WANT_WRITE. SSL_pending() can stay positive while
         * SSL_read makes no progress (e.g. WANT_WRITE), so only retry a few
         * times before waiting; the deadline always applies. */
        uint64_t now = time_ms();
        if (conn->ssl && SSL_pending(conn->ssl) > 0 && pending_spins < 4) {
            pending_spins++;
            if (now < deadline) continue;
        }
        pending_spins = 0;
        if (now >= deadline) return total > 0 ? -1 : -2;
        uint64_t remain = deadline - now;
        struct pollfd pfd = { .fd = conn->sock, .events = POLLIN };
        int pr = poll(&pfd, 1, remain > 250 ? 250 : (int)remain);
        if (pr == 0) continue;  /* slice or deadline: loop re-checks both */
        if (pr < 0 && errno != EINTR) return -1;
    }
    return (int)total;
}
