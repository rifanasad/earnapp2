# AGENTS.md

Pure C11 reimplementation of the EarnApp / Bright Data SDK peer daemon (`earnappd`): registers nodes and relays proxy traffic over an outbound WSS tunnel to `proxyjs.brdtnet.com`. Links only system libs (`-lssl -lcrypto -lpthread -ldl -lz`). No package manager, codegen, or CI.

## Build & verify

- `make` — builds `earnappd` (and `obj/*.o`). Flags: `-std=c11 -O2 -Wall -Wextra -Wno-unused-parameter -Iinclude`.
- `make test` — builds and runs two test binaries:
  - `tests/run_tests` (`tests/test_main.c` + `tests/mock_server.c`): unit/integration coverage for buffers, JSON, DNS parser, SOCKS5/HTTP CONNECT, HTTP framing/chunked/gzip, TLS `read_until` boundaries, WebSocket fragmentation/control-interleave/ping-pong, status, proxy pool/validation, registry/config decode.
  - `tests/run_tunnel_tests` (`tests/test_tunnel.c` + `tests/mock_server.c`): drives a real `tun_thread` against a mock TLS WebSocket edge and a loopback echo target; exercises `tun` open, mux binary echo, `tun_close`, DNS calls, bad requests, port-25 block, and `use_ack` (`win_size` announcement + `fin` on close). It links `obj/tunnel.o` without `worker.o` by stubbing `daemon_shutting_down`/`proxy_rotate_for_tunnel`, trusts the bundled self-signed `tests/test_cert.h` through `SSL_CERT_FILE`, and enables `tunnel_set_allow_loopback(1)`.
- No linter or formatter exists. Verification = warning-free build + `make test` + exercising the binary.
- `make install` writes to `/usr/local/bin/earnappd` (not writable on Termux — run `./earnappd` from the repo root instead).
- `obj/`, `tests/obj/`, `earnappd`, `tests/run_tests`, `tests/run_tunnel_tests` are build artifacts (rebuild after edits).

## Architecture & sources of truth

- `include/eapp.h` — single unified header for all types, protocol constants, and module APIs. Its comments document critical invariants (e.g. `tls_read` returns `0` for WANT_READ/WRITE and `-1` for EOF/fatal; `json_get_bool` reads native booleans only). Read it before touching protocol code.
- `RESEARCH.md` — protocol ground truth (reverse-engineered official SDK; Indonesian). Code comments cite its sections (`§2`, `§3`). Update it if protocol behavior changes. Its §3 table is the original gap-audit snapshot; §4 lists the current module layout.
- `src/worker.c` owns daemon policy: worker threads, per-worker exit assignment/rotation, proxy refill/probe, heartbeat loop, control-channel command loop (`tunnel_init`, `tunnel_redirect`, `consent`, etc.), reconnect backoff and stall watchdog. `src/tunnel.c` owns the agent data-plane tunnel: WS JSON/text IPC, TCP/UDP mux streams, opener/DNS threads, flow control (`use_ack`), timeline/reporting, and SSRF address checks. The route snapshot (`direct`/`proxy_host`/`proxy_port`/`proxy_type`) is copied under `worker_t.conn_lock`.
- Other modules: `src/common.c` buffers + async DNS cache/resolver + JSON parser; `src/util.c` logging/time (stderr, level fixed at `LOG_INFO` in `main.c`); `src/tls.c` verified TLS transport + HTTP/1.1 client (Content-Length/chunked framing, gzip cap); `src/ws.c` WebSocket handshake/framing; `src/net.c` TCP connect + SOCKS5/HTTP CONNECT; `src/config.c` sdk_config + cloud_config fetch/decode; `src/status.c` `status_get`/`status_send` payloads (`status_sample` caches /proc reads); `src/proxy.c` pool load/fetch/probe/filter/rank/ban; `src/registration.c` register/`is_linked`/`client_request` control HTTP with `client.earnapp.com`↔`www.earnapp.com` front preference and proxy route with direct fallback; `src/registry.c` `nodes.txt` I/O + atomic file helpers; `src/main.c` strict CLI entry + signal handling.
- Not present (despite old notes): `src/json.c` and `src/control.c`; JSON lives in `src/common.c`, control-plane HTTP in `src/registration.c`.

## Runtime behavior & gotchas

- CLI flags: `-n N`/`--new N` (1..100000) register N new nodes on top of existing, `-c CC`/`--country CC` allow-list one validated ISO country, `--direct`, `-h`/`--help`. Unknown flags and invalid values exit 2 with usage. With no flags, every active node in `nodes.txt` runs and workers are spread over all proxies in `proxies.txt` (no single-IP mode, no node-count limit).
- All state uses relative paths from the CWD (`nodes.txt`, `proxies.txt`, `proxies_banned.txt`, plus generated files like `new_node_urls.txt`). Always run from the repo root or the daemon won't find its data.
- `nodes.txt` and `proxies.txt` contain live node identities and proxy endpoints — don't commit or expose their contents.
- Startup link gate: `workers_run` calls `GET /is_linked?uuid=...&version=...&arch=...&appid=...` (`node_is_linked` in `registration.c`) per active node; `linked:false` nodes are skipped with a warning and their `earnapp.com/r/<uuid>` link URL. API failure = fail-open (node runs anyway). Unlinked nodes stay in `nodes.txt`, so linking them later works on the next start.
- Control-plane requests (`client_request`) remember whether `client.earnapp.com` or the `www.earnapp.com` Cloudflare front answered last (`g_client_prefer_front`) — `client.earnapp.com` is unreachable on some networks and trying it first costs a 10s timeout per request. `is_linked`, `get_bw_stats`, and `install_device` share that path; registration ignores proxy args (source of 429 bursts when many workers start at once) and has a rate gate honoring `Retry-After` with interruptible sleep.
- Proxy lines: strict `scheme://host:port` parsing; `socks4://`, credentialed URLs, and invalid hosts/ports are skipped on load (never silently speak SOCKS5/plaintext to them). Pool fetches and probes verify TLS (SNI + CA), cap gzip inflate at 16 MiB, and enforce `keep_max`. Banned proxies persist to `proxies_banned.txt` and are skipped on load. `-c` only narrows among non-blocked countries: the hardcoded `blocked_countries` still wins, so `-c ID` remains blocked.
- Running the daemon or `--new N` makes live network calls (EarnApp control API, proxy probes) and mutates `nodes.txt`; treat it as stateful, not a smoke test. Default mode requires a non-empty `proxies.txt` unless `--direct` is passed; missing prerequisites exit 1.
- `src/main.c` handles SIGINT/SIGTERM via `workers_request_shutdown()` (async-signal-safe flag) and ignores SIGPIPE; blocking loops/sleeps observe `daemon_shutting_down()` (tunnel poll slices 500 ms, worker sleeps in 100 ms chunks).
- Don't add a startup proxy probe to `main.c`: it was deliberately removed because the head of `proxies.txt` is stale; the maintainer thread validates/refills periodically (~2 min).
- `tunnel_set_allow_loopback(1)` exists for tests only; production tunnel connections reject loopback/RFC1918/reserved targets and port 25.
- Known drift in `eapp.h`: `tls_ctx_create`'s `pin_certs` argument is accepted but never enforced (matches `RESEARCH.md`'s noted cert-pinning gap); `EAPP_US_POOL_FILE`, `EAPP_BANNED_FILE`, `EAPP_CONSENT_FILE`, `EAPP_OLDCID_FILE`, and `EAPP_DEFAULT_NODES` are defined but unused.
