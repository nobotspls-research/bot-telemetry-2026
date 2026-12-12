# In-the-Wild Anti-Detect Bot & Hardware Side-Channel Telemetry (Dec 2026 Sample)

**Published by NoBotsPls Research**

A **150-event stratified preview (`preview_150.jsonl`)** — representing **0.5%** of a **30,847-event** anonymized, zero-PII production capture collected on a global mobile binary & system-engineering portal (**Dec 11–12, 2026 UTC**).

Each record pairs **L4/L7 edge handshake telemetry** (4-part TLS cipher/extension fingerprints, ClientHello length, strict TCP-only `clientTcpRtt`, 9-part HTTP/Fetch consistency, header-order hash) with **15 client-side runtime & hardware side-channel signals** (WebGL hardware acceleration, DevTools/CDP signals, FPU architecture signature, engine math fingerprint, CPU/cache timing, asset caching, and micro-kinematics). All telemetry probes were independently engineered, inspired by the hardware-timing & cross-layer consistency literature (e.g., Laor et al., NDSS '22; Vastel et al., USENIX Security '18).

![Physical-Layer Separation: Anti-Detect Fleet vs. Real Humans](figures/fig1_physical_cliff.png)

![Strict TCP-Only RTT and BoringSSL GREASE Clustering](figures/fig2_rtt_grease.png)

## Snapshot Highlights (Full 30,847-Event Non-CN Capture)

- **Residential Anti-Detect Headless Fleet (`4,810` total / `2,923` full-probe sessions across `1,007` residential ASNs & `103` countries)**:
  - **100%** bypasses `navigator.webdriver` and CDP checks while rotating through a uniform discrete GPU-spoofing pool (including flagship RTX 50-series / 40-series & RX 6000-series GPUs) with Post-Quantum TLS (`~1,976 B` ClientHello).
  - Cleanly separated across **4 orthogonal physical layers**: **100.0%** fail WebGL hardware acceleration checks (vs. **98.0% pass** on verified humans), **0.0%** negotiate `HTTP/3` (100% TCP `HTTP/2` proxy tunneling vs. **83.7% `HTTP/3`** on real humans), **88.5%** exhibit edge-vs-client geo-timezone drift (vs. **87.6% match** on humans), and **100%** show homogeneous x86/V8 engine signatures.
- **Zero-JS Rotating Proxy Sessions (`482` events across `203` ASNs & `46` countries)**:
  - Headless early-abort and high-impersonation L7 scrapers distinct from pure protocol clients.
  - Demonstrates **100% unique per-handshake TLS extension permutations** collapsing cleanly into **exact `16` RFC 8701 GREASE cipher-suite buckets** (preview includes 4 of 16 buckets).
- **Colocated Hosting & Protocol Scrapers (`11,891` colocated hosting + `12,940` protocol events)**:
  - Two stealth `HTTP/1.1` hosting ranges clock **`0.193 ms`** and **`0.084 ms`** mean TCP `clientTcpRtt` (`P50 = 0 ms / < 1 ms`, integer ms at IXP peering) — contrasted against **`42.38 ms`** mean TCP RTT for overseas real humans on `HTTP/2` and **`44.45 ms`** for residential-proxy headless bots.
  - **Protocol Hygiene**: Because UDP-based `HTTP/3 (QUIC)` has no TCP 3-way handshake, all `HTTP/3` rows export `network.tcp_rtt_ms: null` and are strictly excluded from RTT statistics.
- **Multi-Engine Real Human Baseline (`724` verified humans across `55` countries)**:
  - Spans **9 browser families** (Chrome Android/Desktop, Firefox/Gecko, Safari iOS/macOS, Opera, Edge, Yandex, SamsungBrowser), **5 OS families** (Android, Windows, iOS, Linux desktop, macOS), **66.7% ARM hardware**, and **~89% asset cache hits** — built for real-world false-positive calibration.

## Quick Verification

```bash
python3 verify_preview.py
```

### Sample Composition (`preview_150.jsonl` vs. Full Dec 2026 Snapshot)

| Label | `is_bot` | Preview (`0.5%`) | Full Snapshot | Traffic Class |
|---|---:|---:|---:|---|
| `bot_headless` | 1 | 45 | 4,810 | Residential-proxy anti-detect headless fleet (`1,007` ASNs, 100% WebGL HW fail, 0% `HTTP/3`) |
| `human` | 0 | 30 | 724 | Verified real browser sessions across 9 browser families & 5 OSes |
| `bot_rotating_proxy` | 1 | 25 | 482 | Zero-JS rotating proxy sessions (preview includes 4 of 16 GREASE buckets) |
| `bot_hosting` | 1 | 25 | 11,891 | Colocated `HTTP/1.1` hosting pools (`<0.2 ms` mean TCP RTT, `P50 = 0 ms`) |
| `bot_protocol` | 1 | 25 | 12,940 | Cloud and protocol-level scrapers across `1,770+` ASNs |
| **Total** | — | **150** | **30,847** | **100% Non-CN · 100% Zero-PII Public Schema** |

## Schema Overview (37-Feature JSONL)

- **Identity & Labels**: `timestamp` (UTC), `label`, `is_bot`, `confidence`, `ip_prefix_hash` (salted HMAC-SHA256 `/24` or `/48`), `session_id` (salted HMAC-SHA256).
- **`network` & `tls`**: `asn`, `country` (`CN` physically excluded), `colo`, `cf_tz`, `http_proto`, `accept_enc`, `header_names`, `tcp_rtt_ms` (`null` on `HTTP/3`), `keep_alive_status`, `ext_sha1`, `ciphers_sha1`, `version`, `cipher`, `client_hello_len`.
- **`http` & `http_consistency`**: `method`, `ua`, `sec_ch_ua`, `sec_fetch`, `accept_lang`, `route_class` (`list`, `detail`, `asset`, `endpoint`, `index`, `other`), `http_status`, `accept_profile`, `priority`, `uir`, `cookie_state`, `referer_type`, `header_order_hash`.
- **`client_js` & `runtime_probes`**: viewport/screen metrics, `webgl_plat`, `tz_diff_h`, `has_wd`, `act_count`, plus 15 hardware/runtime side-channel fields (`gpu_shader_ms`, `cpu_loop_ms`, `l1_chase_ratio`, `fpu_nan_sign`, `math_hash`, `cdp_signal`, `webgl_hw`, `lang_signal`, `timer_res_ms`, `touch_t`, `kinematics`, `asset_cache`, `nd_valid`, `net_drift`, `client_dt_ms`).
- **`session_features`, `cluster_features` & `meta`**: session request count, IAT mean/min, unique routes, cluster cardinality, and `elapsed_ms`.

## Privacy & Compliance

Raw IPs, cookies, tokens, and nonces are stripped prior to export; `100%` of `CN` records are physically excluded; origin branding and internal paths are normalized.

## Full Corpus Access & Research Inquiries

This repository hosts a 150-record stratified preview (`0.5%` sample) for schema verification and reproducibility checks.

For inquiries regarding the complete Dec 2026 production snapshot (`30,847` anonymized non-CN records across 37 L4/L7/runtime features) or academic evaluation access:
- **Contact:** `nobotspls@proton.me` *(or open a GitHub Issue for schema/technical questions)*
