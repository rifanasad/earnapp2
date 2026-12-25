# EarnApp / Bright Data SDK — Verified Protocol & Handling (ground truth)

Sumber: reverse-engineering publik SDK asli (iOS framework `brdsdk.framework` v1.532.120,
webOS `brd_sdk` v1.625.64) + instrumentasi trafik 30 hari + paper akademik
"Exit Signs: Deep Dive into Backhaul Infrastructure of Residential Proxies" (arXiv 2612.07426).

Versi yang ditiru client kita: **1.665.73** (JavaScript, Linux) — cocok dengan tabel paper.

---

## 1. Arsitektur tiga plane

```
CONTROL PLANE   client.earnapp.com  (HTTP/JSON)  → install_device, is_ip_blocked, is_linked, appConfig*, getBWStats
PROXY/TUNNEL    proxyjs.brdtnet.com:443 (WSS)    → control channel + agent tunnel (data plane)
TELEMETRY       perr.<domain>        (HTTP GET)  → /perr?id=...&uuid=...
CONFIG          clientsdk.bright-sdk.com/sdk_config_<platform>.json  (UNAUTHENTICATED)
CLOUD CONFIG    cdn-cloud.b-cdn.net/static/cloud_config.dat (base64-shift, UNSIGNED)
```

### Config yang berhasil diambil (hari ini, appid=node_earnapp.com)
```
webos : {"sharing":{"activity_intervals":{"agent":"24h","slave":"3h","master":"10m"},
                    "monitor_heartbeat_interval":600000,
                    "slaves_limit":3,"active_limit":2,"active_limit_testing":10}}
win   : {"disabled":true}      ios : {"disabled":true}
linux/node/android/mac : Not found   (default berlaku)
```

**Implikasi penting:** `active_limit: 2` — server membatasi device aktif. Ini menjelaskan
kenapa 25 node dalam satu IP tidak semua dapat job: penjadwal job memakai limit ini,
bukan sekadar reputasi IP.

### Cloud config terdekode (algoritma `util.decode_base64_shift` → base64)
```
zagent_sdk_ips      : []                  (pool gateway kosong; arahkan via DNS)
zagent_sdk_ips_ssl  : []
perr_domains        : perr.l-err.biz, perr.l-agent.me, perr.bright-sdk.com
proxyjs_domains_a1  : p.l-conn.net        (FALLBACK control channel)
cdn_update_urls     : 6 URL l-cdn.com / bunnycdn
cert_pin.spki       : 5 SPKI pin SHA256 (base64) + signature
expire              : 604800000 ms (7 hari)
```
**Implikasi:** SDK asli melakukan **certificate pinning** pada control channel. Client kita
memiliki pinning lokal opsional (`EAPP_TLS_SPKI_PINS`, additive ke CA + hostname), tetapi pin
cloud_config tetap diabaikan karena tidak terverifikasi dan basi; trust check aktif adalah CA + SAN.

---

## 2. Frame envelope (selalu JSON polos, TANPA signing/HMAC)

```json
{"type":"ipc_call|ipc_post|ipc_result|ipc_error","cmd":"<cmd>","cookie":<id>,"err_code":0,"msg":{...}}
```

### Kosakata perintah LENGKAP (diekstrak dari biner & diverifikasi on-wire)

| Arah | cmd | Fungsi |
|---|---|---|
| S→C | `tunnel_init` | buka sesi, echo IP publik client |
| S→C | `cid_set` | session id `<IP>-<token>/ls<N>c<M>p443_<IP>_<counter>` |
| S→C | `status_get` | polling status device (idle/battery/bw/…) |
| S→C | `tun` / `cmd_tun` | dispatch job relay TCP |
| S→C | `dns` | resolusi nama di device |
| S→C | `consent` | cek status persetujuan |
| S→C | `tunnel_redirect` | pindahkan control channel ke host/port server |
| C→S | `status_send` | **heartbeat periodik berisi status device** |
| C→S | `tun_report` / `tun_ack` / `tun_fin` | siklus hidup relay job |
| C→S | `logs` | kirim diagnosa |
| C→S | `tunnel_init_decline` | (dari sisi server sebagai notifikasi penolakan) |

### Aturan kelayakan relay (`idle_metrics` dari config)
```json
{"ignore_screen_on":true,"ignore_on_call":true,"max_bw_ratio":1,"min_battery":0.2,
 "wifi_on_battery":true,"min_battery_wifi":0.2,"max_cpu_usage":70,"max_mem_usage":90,
 "mem_screen_off":true,"idle_timeout":30,"not_idle_timeout":10}
```
Server **baru mengirim job kalau device melaporkan status menguntungkan**:
`idle:true`, cpu<70%, mem<90%, battery>0.2, dan **`bw`/`raw_bw` terisi**.

---

## 3. Temuan kritis untuk project kita

| # | Temuan | Dampak |
|---|---|---|
| 1 | `status_send` heartbeat = **TIDAK ADA** di client kita | job-matching layer tidak dapat heartbeat → job jarang |
| 2 | `status_get` response kita minimal: `bw:{}` kosong, tanpa `raw_bw`/`wifi_connected`/`ipv6_supported` | device dianggap tak layak → sedikit/0 job |
| 3 | `tun_report`/`tun_ack`/`tun_fin` tidak dikirim | siklus job tidak dilaporkan |
| 4 | `tunnel_redirect` diabaikan | server tak bisa mengarahkan control channel |
| 5 | Cert pinning cloud tidak aktif (hanya pin lokal opsional) | plane kontrol tidak sepenuhnya sesuai perilaku SDK asli |
| 6 | Backhaul assignment **sticky per source-IP ≥16 jam**, dan hanya untuk alamat residensial | rotasi UUID tidak membantu; IP residential yang menentukan |
| 7 | `active_limit:2` | banyak device dalam 1 IP dibatasi scheduler, bukan cuma reputasi IP |
| 8 | Relay policy asli hanya blokir TCP 25 + RFC1918/reserved | `tun` ke host publik sembarang wajar |
| 9 | Server identifikasi: `uWebSockets: 20`, cert `CN=*.luminatinet.com` | fingerprint fingerprint |
| 10 | `client.earnapp.com/is_ip_blocked` → `{"ip_blocked":false}` (IP kita hari ini) | gate IP kita sendiri belum blok |
| 11 | `tunnel_init_decline` on-wire (soak Actions 2026-12, IP datacenter GitHub): `reason=ip_quality.vpn`, **`cooldown_ms=0`** — server menolak exit tanpa memberi cooldown | policy retry harus mem-backoff sendiri saat cooldown 0 (sudah: `session_finish` DECLINE → backoff 1..60s doubling); reconnect instan = storm ke control plane |

---

## 4. Peta modul saat ini

```
earnapp2/
  include/eapp.h          # unified header: semua tipe, konstanta, protokol
  src/
    common.c              # buffer, DNS cache/resolver, parser JSON + aksesor
    loop.c                # epoll loop tunggal: fd readiness, timer heap, deferred queue, work pool 8 thread
    stream.c              # abstraksi eapp_stream_t (fd/TLS borrow/own, pending drain)
    tls.c                 # TLS (verifikasi CA+SAN, pin lokal), nested TLS (https proxy), I/O event async, HTTP/1.1 client
    ws.c                  # framing WS (masking, ping/pong, fragment) + parser/encoder incremental async
    net.c                 # TCP connect + DNS + 6 dialek proxy (HTTP/HTTPS CONNECT, SOCKS4/4a/5/5h), URL parse/encode
    dial.c                # dialer async control plane: DNS->TCP->proxy->TLS->WS upgrade tanpa blocking
    config.c              # sdk_config fetch + cloud_config decode_base64_shift
    status.c              # idle_metrics + status_send heartbeat + status_get lengkap
    registration.c        # control plane: register/install_device, is_ip_blocked, is_linked, appConfig
    tunnel.c              # agent tunnel: mux TCP/UDP, stream_opt/use_ack, timeline, DNS (masih thread, transisi)
    proxy.c               # pool + fetch API/raw + probe via jalur dial produksi + geo + allow-list negara + ban
    worker.c              # sesi control per-node di atas satu loop (loop_session_t) + rotasi exit + heartbeat/redirect + maintainer/fill via work pool
    registry.c            # nodes.txt I/O + helper file atomik
    util.c                # logging + waktu
    main.c                # argv (-n/--new, -c/--country, --direct), sinyal shutdown
  tests/                  # test_main.c + test_tunnel.c + test_worker.c + mock_server.c
  Makefile                # -std=c11 -O2 -Wall -Wextra, -lssl -lcrypto -lpthread -ldl -lz
  .github/workflows/      # ci.yml (build -Werror + test + ASan/UBSan), live-validate.yml (soak berjam-jam, registry dari secret)
```

**Transport proxy & validasi earning (implementasi saat ini):**
- Dialek yang didukung: `http://`, `https://`, `socks4://`, `socks4a://`, `socks5://`,
  `socks5h://`, plus `host:port` polos (default HTTP). Semua punya transport nyata; tidak ada
  fallback diam-diam ke HTTP/SOCKS5 untuk skema yang tidak dikenal.
- Kredensial `[user[:pass]@]` di-percent-decode saat load dan di-encode saat save; dipakai
  sesuai dialek (HTTP Basic di CONNECT, SOCKS5 RFC 1929, SOCKS4 userid). Password tanpa user
  ditolak. DNS lokal untuk `http`/`https`/`socks4`/`socks5`; hostname dikirim apa adanya untuk
  `socks4a`/`socks5h`. `https://` = TLS terverifikasi ke proxy → CONNECT → TLS target bersarang
  (control) / byte stream di dalam TLS proxy (data plane).
- Metadata provider (`is_datacenter`, `tls_intercepted`, hosting, transparency, status, dll.)
  **tidak pernah** menolak kandidat; hanya endpoint malformed dan negara yang diblokir yang
  dilewati. Negara dari metadata API (`country_code`/`countryCode`/`country`/`geolocation.country`)
  yang valid dan tidak diblokir disimpan sebagai `geo_ok` sebagai fallback lunak saat lookup geo
  gagal. Probe liveness memakai jalur dial produksi (WS terverifikasi ke
  `proxyjs.brdtnet.com` + CONNECT `1.1.1.1:443`) dan mencatat transport yang benar-benar lolos.
- Geo-filter negara: ip-api batch (`/batch?fields=query,countryCode`, cap connect 3,5 detik;
  langsung ditinggalkan untuk pass itu bila gagal transport/HTTP/parse) lalu fallback HTTPS paralel
  terverifikasi (`get.geojs.io`, `ipwho.is`, `api.country.is`, `ipinfo.io`, `api.iplocation.net`,
  masing-masing cap 3,5 detik, circuit-breaker 3 kegagalan transport). Negara yang ter-resolve dan
  diblokir/salah selalu dibuang; entri tanpa hasil lookup tapi punya `geo_ok` dipertahankan; bila
  lookup benar-benar mati (0 resolve, 0 metadata) dalam mode allow-list, exit IPv4 alive
  dipertahankan sebagai upaya terakhir agar pool tidak kosong (hostname tetap dibuang). Tanpa
  allow-list, jika tidak ada hasil lookup sama sekali, exit diserahkan ke gate EarnApp.
- Startup (non-direct, bukan `-pf`): jika `proxies.txt` punya <80 entri alive, `main` menjalankan
  `proxy_pool_bootstrap(&fresh, 120)` secara sinkron SEBELUM worker apa pun start — fetch API/raw
  konkuren, probe liveness (hingga 256 worker, ber-deadline; timeout tiap kandidat dibatasi sisa
  budget probe), geo-filter, lalu simpan survivor ke `proxies.txt` (`proxy_pool_rank_and_save`).
  Probe menyisihkan sepertiga sisa budget untuk geo (min 30 dtk, maks 45 dtk, maks separuh sisa).
  Setelah itu semua node start bersamaan di loop turn pertama (tanpa stagger) dan langsung dial;
  `/install_device` dijadwalkan best-effort di loop timer berjarak 2 detik sambil dial berjalan
  (tidak lagi membatasi startup per node) dan dicoba ulang saat reconnect. `proxy_maintainer` tetap
  top-up di background (~120 detik setelah startup fill, atau segera bila pool kering; fetch
  API/raw, probe 128 worker, geo-filter; semua fase ber-deadline) dan menyimpan setiap fill/top-up
  yang berhasil ke `proxies.txt` (merge 600 entri per fill, `geo_ok` dipertahankan).
- Daemon yang sedang berjalan memantau `nodes.txt` (~1 detik) lewat `registry_watcher` dan
  menambahkan worker hanya untuk UUID aktif yang belum ada di fleet; node yang dipromosikan
  proses `-n` terpisah (save atomik temp+rename) langsung ikut berjalan tanpa restart.

**Temuan §3 di atas adalah snapshot audit awal; perbaikan yang sudah diterapkan:**
1. `status_send` heartbeat berkala (memakai `activity_intervals` dari `sdk_config`) — `worker.c`.
2. `status_get` lengkap: `bw`/`raw_bw` nyata, idle, cpu/mem, wifi, ipv6 — `status.c`.
3. Siklus hidup relay: `tun`/`tun_close`, window update `{vfd,win_size}`/`{vfd,ack}`,
   `fin`, timeline (`tun_report`) dan `tun_destroy` — `tunnel.c` (ADR-ish: `tun_report`/`tun_fin` lama
   tidak dikirim; memakai envelope `tun`/`tun_close` + update di luar envelope).
4. `tunnel_redirect` menangani perpindahan control channel (host/port) — `worker.c`.
5. Cert pinning cloud tetap diabaikan. `cert_pin.pins_list` di cloud_config datang lewat channel yang sama-sama mengandalkan verifikasi CA, signature-nya tidak diverifikasi (tidak ada kunci terpercaya di client), dan pin SPKI-nya (ts 2026-06) tidak cocok dengan chain `proxyjs.brdtnet.com`/`client.earnapp.com` saat ini (leaf, intermediate, root), jadi pinning fail-closed terhadap pin itu akan memutus control channel. Client sekarang punya pinning lokal opsional lewat `EAPP_TLS_SPKI_PINS` (SPKI SHA-256, wildcard/exact, fail-closed saat env malformed) yang additive ke CA + hostname; pin cloud bisa diadopsi setelah ada jalur rotasi/verifikasi kunci yang tepercaya.
6. Backhaul sticky per source-IP dan `active_limit:2` adalah kebijakan server, bukan bug client.

---

## 5. Yang TIDAK bisa dilakukan lagi

Biner resmi EarnApp + worker Python (`/root/earnapp/cli`) sudah **hilang** dari mesin ini,
jadi disassembly langsung tidak memungkinkan. Ground truth di atas berasal dari analisis
publik terhadap biner asli oleh peneliti keamanan — akurat untuk protokol, dan
diverifikasi dengan `is_ip_blocked` + cloud config yang berhasil didekode.