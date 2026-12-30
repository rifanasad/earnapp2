# DCMP Wire Protocol — captured schema (2026-12-30)

Captured by running the official `distributed_compute_sdk.exe` (v1.9.72) natively on a
GitHub Actions `windows-latest` runner against a local mock WebSocket logger
(SDK -> `ws://localhost:8765`). Source repo: `rifanasad/dcmp-capture` (public).

## Transport
- WSS `wss://gate.dcmp.brightdata.com:443` (Cloudflare). Cleartext `ws://` is allowed for
  LOCAL hosts only (SDK warning: "Connecting over cleartext ws:// to non-local host").
- UA `dcmp-sdk/1`. Out-of-band auth headers `X-DCMP-Token` / `X-SDK-Token` (env, never logged).
- JSON messages (nlohmann/json). Envelope: `{id, payload, timestamp, type}`.

## REGISTER (client -> gate)  — note `type` is UPPERCASE `"REGISTER"`
```json
{
  "id": "<uuid-v4 per message>",
  "payload": {
    "capabilities": {
      "audio_waveform": true, "can_inference": true, "can_train": false,
      "data_fetch": true, "data_url": true, "genai_ready": false,
      "gpu_backend": "cpu",
      "gpu_bootstrap": {"at_ms": 0, "attempts": [], "code": "", "state": "waiting"},
      "gpu_compute": false, "gpu_runtime_version": "",
      "image_transform": true, "load_progress": true,
      "max_batch_size": 8, "max_model_size": 8587180032,
      "ort_generate": 0, "realtime": 1, "residency_hold": true,
      "rt_multi_input": true, "rt_raw": true,
      "supported_formats": ["onnx", "libtorch"], "tdt_ready": true
    },
    "hardware": {"cpu_cores": 4, "cpu_model": "<string>", "platform": "windows", "ram_gb": 15.99},
    "identity": {"key": "<32-byte base64url device key>", "uuid": "<device-uuid == --uuid>", "v": 1},
    "sdk_version": "1.9.72"
  },
  "timestamp": 0,
  "type": "REGISTER"
}
```

## Observed gate behavior (live run against the real gate)
- On a valid REGISTER the gate ASSIGNS a device id: `Registered with device ID: dev_<hex16>`.
- Residency config returned: `hold_s=600`, `evict_on_different_model=true`, `idle_s=3600`.
- SDK then downloads the genai runtime (`genai-cpu 0.15.2`: onnxruntime-genai.dll,
  onnxruntime.dll, onnxruntime_providers_shared.dll) from S3 and advertises `genai_ready`.
- R-973 resource guard: "the owner keeps at least 20% of the GPU and CPU".
- Capabilities on a CPU-only runner: `inference=yes`, `training=no` (simulation, no LibTorch), `maxBatch=8`.

## Root cause of the earlier gate silence
earnapp2 `dcmpd` sent `{"type":"register", ...flat...}` (lowercase, flat). The real schema is
`{"type":"REGISTER", "id":..., "payload":{capabilities,hardware,identity,sdk_version}, "timestamp":...}`
(UPPERCASE type, nested `payload`, `identity{key,uuid,v}`). Hence the gate ignored it.

## identity.key
32-byte base64url (43 chars) device key. Nature unconfirmed (random device key vs Ed25519/X25519
public key). For dcmpd: generate a stable per-device key (persist in data-dir); validate against
the live gate (REGISTER_REJECT vs device-id assignment). Treat as a credential in logs (redact).

## Still unknown (needs a fuller capture / live iteration)
- The gate's REGISTER response message structure (device-id / session_token framing).
- Task dispatch (`LOAD_MODEL`, genai, data_fetch, ...) + result (`RT_RESULT`) wire formats.
- Whether messages after REGISTER must be signed with the identity private key.