# AGENTS.md

Pure C11 reimplementation of the EarnApp / Bright Data SDK peer daemon (`earnappd`): registers nodes and relays proxy traffic over an outbound WSS tunnel to `proxyjs.brdtnet.com`. Links only system libs (`-lssl -lcrypto -lpthread -ldl -lz`). No package manager, tests, codegen, or CI.

## Build & verify

- `make` — builds `earnappd` (and `obj/*.o`). Flags: `-std=c11 -O2 -Wall -Wextra -Wno-unused-parameter -Iinclude`.
- No test suite, linter, formatter, or CI exists. Verification = build warning-free plus exercising the binary; don't invent test commands.
- `make install` writes to `/usr/local/bin/earnappd` (not writable on Termux — run `./earnappd` from the repo root instead).
- The OpenSSL 4.0 deprecation warning for `SSL_set1_host` in `src/tunnel.c` is pre-existing; don't treat it as a regression.
- `obj/` and `earnappd` are build artifacts (the binary is committed/present in-tree; rebuild after edits).

## Architecture & sources of truth

- `include/eapp.h` — single unified header for all types, protocol constants, and module APIs. Its comments document critical invariants (e.g. `tls_read` returns `0` for WANT_READ/WRITE and `-1` for EOF/fatal — a wrong mapping causes a 400% CPU busy loop; `json_get_bool` must read native booleans). Read it before touching protocol code.
- `RESEARCH.md` — protocol ground truth (reverse-engineered official SDK; Indonesian). Code comments cite its sections (`§2`, `§3`). Update it if protocol behavior changes.
- `RESEARCH.md` §4 is stale: `src/json.c` and `src/control.c` do not exist. JSON (`json_*`) lives in `src/common.c`; control plane (`register_node`, `client_request`, `is_ip_blocked`) lives in `src/registration.c`.
- `src/worker.c` owns all daemon policy: worker threads, per-worker exit assignment/rotation, proxy refill/probe, heartbeat loop, watchdog. `src/tunnel.c` is only the data-plane relay-job handler and calls APIs exported by `worker.c`. Put scheduling/policy changes in `worker.c`, not `tunnel.c`.
- Other modules: `src/common.c` buffers + DNS + JSON parser; `src/util.c` logging/time (stderr, level fixed at `LOG_INFO` in `main.c`); `src/tls.c` TLS transport; `src/ws.c` WebSocket framing; `src/net.c` SOCKS5/HTTP CONNECT; `src/config.c` sdk_config + cloud_config fetch (sdk_config path hardcoded to `sdk_config_webos.json` on purpose); `src/status.c` `status_get`/`status_send` payloads; `src/proxy.c` pool load/fetch/probe/filter/rank; `src/registry.c` `nodes.txt` I/O + file helpers; `src/main.c` CLI entry.

## Runtime behavior & gotchas

- CLI flags: `-n N`/`--new N` register N new nodes on top of existing, `-c CC`/`--country CC` allow-list one country, `--direct`, `-h`/`--help`. With no flags, every active node in `nodes.txt` runs and workers are spread over all proxies in `proxies.txt` (no single-IP mode, no node-count limit).
- All state uses relative paths from the CWD (`nodes.txt`, `proxies.txt`, plus generated files like `new_node_urls.txt`). Always run from the repo root or the daemon won't find its data.
- `nodes.txt` and `proxies.txt` contain live node identities and proxy endpoints — don't commit or expose their contents.
- Startup link gate: `workers_run` calls `GET /is_linked?uuid=...&version=...&arch=...&appid=...` (`node_is_linked` in `registration.c`) per active node; `linked:false` nodes are skipped with a warning and their `earnapp.com/r/<uuid>` link URL. API failure = fail-open (node runs anyway). Unlinked nodes stay in `nodes.txt`, so linking them later works on the next start.
- Control-plane requests (`client_request`) remember whether `client.earnapp.com` or the `www.earnapp.com` Cloudflare front answered last (`g_client_prefer_front`) — `client.earnapp.com` is unreachable on some networks and trying it first costs a 10s timeout per request. `is_linked`, `get_bw_stats`, and `install_device` all share that path; registration ignores the proxy args and goes direct (source of 429 bursts when many workers start at once).
- Running the daemon or `--new N` makes live network calls (EarnApp control API, proxy probes) and mutates `nodes.txt`; treat it as stateful, not a smoke test. Default mode requires a non-empty `proxies.txt` unless `--direct` is passed.
- `src/main.c` sets `SIGINT`/`SIGTERM` to `SIG_IGN`, so Ctrl-C does not stop the daemon; kill it with `kill -9`/`pkill`.
- Don't add a startup proxy probe to `main.c`: it was deliberately removed because the head of `proxies.txt` is stale; the maintainer thread validates/refills periodically (~2 min).
- Known drift in `eapp.h`: `tls_ctx_create`'s `pin_certs` argument is accepted but never enforced (matches `RESEARCH.md`'s noted cert-pinning gap); `EAPP_US_POOL_FILE`, `EAPP_BANNED_FILE`, `EAPP_CONSENT_FILE`, `EAPP_OLDCID_FILE`, and `EAPP_DEFAULT_NODES` are defined but unused.
