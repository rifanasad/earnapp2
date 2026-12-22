#ifndef MOCK_SERVER_H
#define MOCK_SERVER_H

#include <stddef.h>
#include <stdint.h>
#include <openssl/ssl.h>

/* Minimal one-shot local server used by the unit tests: binds 127.0.0.1:0,
 * accepts connections until stopped, optionally wraps them in TLS with the
 * bundled self-signed cert, and invokes the handler for each connection.
 * Handler runs on the server thread; the test drives the client side. */
typedef struct mock_server mock_server_t;
typedef void (*mock_handler_fn)(void *arg, int fd, SSL *ssl);

mock_server_t *mock_server_start(int use_tls, mock_handler_fn fn, void *arg,
                                 uint16_t *port_out);
void mock_server_stop(mock_server_t *srv);

/* Read until CRLFCRLF (or buffer full). Returns bytes read, -1 on error. */
int mock_read_http_request(int fd, SSL *ssl, char *buf, size_t buflen);
/* Write everything. Returns 0 on success, -1 on error/EOF. */
int mock_write_all(int fd, SSL *ssl, const void *data, size_t len);

#endif
