# In-the-Wild Automated Browser & Hardware Side-Channel Telemetry (Dec 2026)

**NoBotsPls Research · Measurement Datasheet (`2026-12-11 12:58:02` – `2026-12-15 04:42:32 UTC`)**

A zero-PII, zero-epoch-drift production capture comprising **112,349 forensically audited core events** (`4,560` ASNs, `164` countries; `51,410` with client-side JS probes) and **405,513 companion perimeter scraper events** (`11,818` ASNs, `201` countries) — **517,862** schema-aligned records pairing L4/L7 edge handshakes with 16 client-side runtime and hardware probes.

- **Client-side hardware & multi-layer separation:** `bot_headless` (`108,091` events across `37,524` IP prefixes and `4,415` ASNs, top ASNs including consumer ISPs `AS7922`, `AS7552`, `AS701`, `AS7018`, `AS21928`) reports `navigator.webdriver = 0` and `cdp_signal = 0` on `100.0%` of probed events while rotating `83` distinct `webgl_renderer` strings (`4.91%` of sessions change renderer mid-session). Yet **`99.996%` (`48,442/48,444` non-pageview JS probes)** fail hardware-accelerated WebGL (`webgl_hw_accel = false`); combining 4 orthogonal telemetry layers (rendering, transport, display, and viewport geometry) separates the cohort at **`99.97%` recall (`48,431/48,444`) and `0.00%` human FPR (`0/944`)**.
- **Transport & TLS divergence (`0 ms` TCP RTT preserved):** `tcp_rtt_ms` is strictly `null` on `HTTP/3` and preserved as integer `0 ms` on TCP. `bot_noise` (`n = 405,353` TCP) exhibits `7.29%` (`29,535`) at `0 ms` (`P50 = 16 ms`), `95.52%` `HTTP/1.1` (`99.87%` carrying modern browser UAs), and `95.30%` sharing a single static `tls.ext_sha1` / `tls.ciphers_sha1`. By contrast, `bot_headless` (`n = 108,077` TCP) shows `0.16%` (`174`) at `0 ms` (`P50 = 27 ms`, `90.80%` `HTTP/2`); across `49,710` zero-JS `HTTP/2` handshakes it emits `49,708` unique `tls.ext_sha1` values (`99.996%`) while `49,709/49,710` (`99.998%`) fall into `16` `tls.ciphers_sha1` buckets ($\chi^2 = 19.83, p = 0.179$, consistent with uniform 16-value RFC 8701 GREASE sampling).
- **Multi-engine verified human control:** `4,186` forensically verified human events (`2,932` JS, `339` ASNs, `84` countries) across Chrome, Firefox/Gecko, Safari/WebKit, Brave, and Edge (`72.6%` `HTTP/3`), explicitly retaining real-world edge cases for false-positive calibration (including `12.65%` geo-timezone drift ≥1 h and software-rendering fallbacks).

![Five-Layer Orthogonal Signal Separation and Multi-Layer Separability](figures/fig3_physical_cliff_and_ablation.png)

![Strict TCP-Only RTT ECDF and Negotiated HTTP Protocol Distribution](figures/fig1_three_regime_transport.png)

### Corpus Composition & 5-Second Local Verification

| Label | `is_bot` | Preview (`150`) | Core Complete (`112,349`) | Full Dual-Tier (`517,862`) | Observed Characteristics |
|---|---:|---:|---:|---:|---|
| `bot_headless` | 1 | 60 (`60` JS) | 108,091 (`48,456` JS) | 108,091 | Headless fleet across `4,415` ASNs (`90.8%` `HTTP/2`, `84.9%` TZ drift) |
| `human` | 0 | 35 (`31` JS) | 4,186 (`2,932` JS) | 4,186 | Multi-engine verified humans (`339` ASNs, `72.6%` `HTTP/3`) |
| `bot_headless_other` | 1 | 25 (`10` JS) | 68 (`20` JS) | 68 | Non-main-fleet headless (`no_gl`, emulators; `54/68` on `AS13335`, `P50=0ms`) |
| `bot_crawler` | 1 | 3 (`1` JS) | 4 (`2` JS) | 4 | Automated non-interactive fetchers (`100%` `HTTP/2`) |
| `bot_noise` *(Extended)* | 1 | 27 (`0` JS) | — | 405,513 | Stateless perimeter scrapers (`11,818` ASNs, `95.5%` `HTTP/1.1`) |

```bash
python3 verify_preview.py
```

<details>
<summary><strong>Click to expand Schema Overview (43 public / 45 full fields, 61 CSV cols) &amp; Protocol / Anonymization Hygiene</strong></summary>

| Group | Fields (Zero Pipe-Concatenated Strings · Zero Epoch Drift) |
|---|---|
| **Identity & Labels** | `timestamp` (UTC), `label`, `is_bot`, `label_confidence`, `verification_method`, `ip_prefix_hash` (`/24` or `/48` HMAC-SHA256), `session_id` (HMAC-SHA256) |
| **Request Context** | `event_type`, `route_type`, `target_ref_type` (`page_path`/`gated_endpoint`/`correlation_token`), `target_ref_hash` (independent HMAC-SHA256) |
| **Network & HTTP** | `country` (`CN=0`), `asn`, `colo`, `cf_tz`, `http_proto`, `http_status`, `tcp_rtt_ms` (`0` preserved on TCP; `null` on `HTTP/3`), `keep_alive_status`, `accept_enc`, `header_names`, `ua`, `accept_lang` |
| **Split `tls` (5)** | `ext_sha1`, `ciphers_sha1`, `version`, `cipher`, `client_hello_len` |
| **Split `http_consistency` (9)** | `fetch_dest`, `fetch_mode`, `fetch_site`, `fetch_user`, `accept_profile`, `priority`, `uir`, `cookie_state`, `referer_type` |
| **Split `client_hints` (3)** | `brands`, `platform`, `mobile` |
| **Client Env (14)** | `has_js_telemetry`, `js_tz`, `js_languages`, `js_intl_locale`, `webgl_renderer`, `js_platform`, `scr_w`/`scr_h`, `inner_w`/`inner_h`, `outer_w`/`outer_h`, `tz_diff_hours`, `has_webdriver`, `act_count`, `duration_ms` |
| **`runtime_probes` (16)** | `gpu_shader_ms`, `cpu_loop_ms`, `l1_chase_ratio`, `fpu_nan_sign`, `math_hash`, `cdp_signal`, `webgl_hw_accel`, `lang_consistency`, `timer_res_ms`, `touch_support`, `kinematics`, `asset_cache_hit`, `nondet_valid`, `net_drift`, `client_dt_ms`, `header_order_hash` |
| **Full Snapshot Only (+2)** | `forensic_evidence_tags` (structured cross-layer taxonomy), `forensic_rationale` (human-verified physical attribution per record) |

**Protocol & Anonymization Hygiene:** Zero PII (raw IPs, cookies, URLs, tokens, and internal scoring weights stripped; IP prefixes, sessions, and target paths keyed with independent 32-byte HMAC-SHA256); `CN = 0` and ambiguous mixed-signal shared IPs excluded; `HTTP/3` `tcp_rtt_ms` strictly `null` while TCP `0 ms` is preserved; audited via **100-IP blind re-audit (`100/100`)** and **79-IP red-team audit (`0` direct human-vs-bot misclassifications)**.

</details>

<details>
<summary><strong>Click to expand TLS cipher-hash uniformity figure &amp; multi-layer separability table</strong></summary>

![Zero-JS H2 Cipher-Hash Uniformity and TLS ClientHello Length Spectrum](figures/fig2_tls_grease_and_monoculture.png)

| Telemetry Depth (`48,444` Bot / `944` Human Non-Pageview JS Probes) | Bot Recall (TPR) | Human FPR | Remaining Human FPs |
|---|---:|---:|---:|
| **1 Layer:** Rendering Capability | 99.996% | 2.01% | `19 / 944` |
| **2 Layers:** `+ Transport Protocol` | 99.98% | 0.85% | `8 / 944` |
| **3 Layers:** `+ Display Profile` | 99.98% | 0.11% | `1 / 944` |
| **4 Layers:** `+ Viewport Geometry` | **99.97%** | **0.00%** | **`0 / 944`** |
| **5 Layers:** `+ Interaction Kinematics` | **99.97%** | **0.00%** | **`0 / 944`** |

</details>

---

**Full Corpus & Research Inquiries:** `preview_150.jsonl` (`0.13%` of Core / `0.03%` of Dual-Tier) is provided strictly for schema validation. The full dual-tier corpus spans **12,700+ unique ASNs** globally (`4,500+` in Core), whereas the preview intentionally draws from only `16` ASNs. The complete **112K Core Benchmark** and **517K Full-Spectrum** snapshots (JSONL + 61-column CSV) additionally include per-record `forensic_evidence_tags` and `forensic_rationale`. For commercial R&D licensing, academic evaluation, or comparing notes on L4/browser telemetry signals, contact **`nobotspls [at] proton.me`** or open a GitHub Issue.
