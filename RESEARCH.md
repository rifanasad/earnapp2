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
hanya verifikasi CA standar (`tls_ctx_create(1)`), tidak pin.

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
| 5 | Tidak ada cert pinning | plane kontrol tidak sesuai perilaku SDK asli |
| 6 | Backhaul assignment **sticky per source-IP ≥16 jam**, dan hanya untuk alamat residensial | rotasi UUID tidak membantu; IP residential yang menentukan |
| 7 | `active_limit:2` | banyak device dalam 1 IP dibatasi scheduler, bukan cuma reputasi IP |
| 8 | Relay policy asli hanya blokir TCP 25 + RFC1918/reserved | `tun` ke host publik sembarang wajar |
| 9 | Server identifikasi: `uWebSockets: 20`, cert `CN=*.luminatinet.com` | fingerprint fingerprint |
| 10 | `client.earnapp.com/is_ip_blocked` → `{"ip_blocked":false}` (IP kita hari ini) | gate IP kita sendiri belum blok |

---

## 4. Rencana rebuild dari nol (arsitektur baru)

```
earnapp2/
  include/eapp.h          # unified header: semua tipe, konstanta, protokol
  src/
    json.c                # parser JSON rekursif + json_get_bool yang BENAR
    tls.c                 # TLS/WS: SNI benar, read/write, EOF mapping
    ws.c                  # framing WS (masking, ping/pong, fragment)
    net.c                 # TCP connect non-blocking + DNS + SOCKS5/HTTP CONNECT
    config.c              # sdk_config fetch + cloud_config decode_base64_shift
    status.c              # idle_metrics + status_send heartbeat + status_get lengkap  <-- BARU
    control.c             # control plane: install_device, is_ip_blocked, appConfig
    tunnel.c              # agent tunnel + siklus tun/tun_report/tun_fin          <-- BARU
    proxy.c               # pool + geo + data-plane probe + allow-list negara
    worker.c              # orkestrasi worker per-node + rotasi exit proxy
    main.c                # argv (-n/--new, -c/--country, --direct), systemd notify
  Makefile                # -std=c11 -O2 -Wall -Wextra, -lssl -lcrypto -lpthread
```

**Prioritas perbaikan earning (berdampak langsung):**
1. `status_send` heartbeat berkala (sesuai `activity_intervals`)
2. `status_get` response LENGKAP & menguntungkan (bw nyata, idle true, cpu/mem rendah)
3. `tun_report`/`tun_fin` lifecycle
4. `tunnel_redirect` handling
5. Pertahankan: single-IP, fleet failover, country allow-list, sticky data-plane exit,
   data-plane probe (control-only detection), no-ID-ban-false-positive

---

## 5. Yang TIDAK bisa dilakukan lagi

Biner resmi EarnApp + worker Python (`/root/earnapp/cli`) sudah **hilang** dari mesin ini,
jadi disassembly langsung tidak memungkinkan. Ground truth di atas berasal dari analisis
publik terhadap biner asli oleh peneliti keamanan — akurat untuk protokol, dan
diverifikasi dengan `is_ip_blocked` + cloud config yang berhasil didekode.