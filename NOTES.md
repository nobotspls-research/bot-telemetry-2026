# What 5,184 Headless Browser Sessions Taught Me About Bot Detection

I'm not a security vendor—just a hobbyist running a small global site. Recently, the site started taking heavy automated traffic: over a single 34-hour window (`2026-12-11 04:08 UTC` to `2026-12-12 14:13 UTC`), it absorbed **176,494 raw edge events**, including thousands of full-browser sessions spread across more than a thousand ASNs.

The obvious fix was to turn up the dial on Cloudflare—the good news is that Turnstile and managed challenges still catch a lot of automated traffic. My hesitation was simpler: throwing interstitial challenges at visitors felt like a rough way to treat real humans, especially people on Linux, hardened Firefox, or VPNs. Before trying to build any lightweight filtering of my own, I wanted to actually understand what was hitting the site, so I started logging aligned edge and client telemetry first.

Stripping CN-region traffic for privacy and data-governance reasons left **153,766 sanitized non-CN events**. Roughly 94% of that sanitized event volume (`144,780` events) was ordinary hosting and protocol flood noise. What actually kept me digging through the logs was the remaining ~6% (`8,986` events):

- **7,071 headless events** across **1,291 distinct ASNs** and **113 countries**—including **5,184 full-probe events** (`5,095` unique sessions, **1,082 ASNs**, **104 countries**).
- **838 zero-JS early-abort rotating-proxy events** across **300 ASNs** and **58 countries**.
- **1,077 verified human events** across **64 countries** (**247** with full client hardware probes and **830** post-verification browsing hits), used as a same-environment control baseline.

The human baseline comes from sessions that cleared interactive verification or browsed normally across multiple pages (median 5 requests/session, mean 6.25; 71.7% with real pointer/touch kinematics, vs. median 1 request/session and 98.7% zero kinematics on the headless side)—completely independent of the WebGL, HTTP/3, and timezone signals measured below.

## Single requests looked clean

Looking at any single request from the 5,184 full-probe headless events in isolation, the operator did not cut corners on standard browser disguises:

- `navigator.webdriver` was `false` on **100%** of events.
- Our lightweight CDP runtime check triggered on **0%** of events.
- WebGL renderer strings rotated across **81 distinct consumer GPU profiles**, with **48.2%** claiming discrete NVIDIA RTX or AMD RX cards (including RTX 5060, RTX 4080 SUPER, and RTX 4070).
- Timezones rotated across a plausible global list (`Asia/Singapore`, `America/New_York`, `Asia/Hong_Kong`, `Asia/Jakarta`, `Asia/Seoul`, `Europe/Berlin`, etc.) rather than sitting on UTC.
- BoringSSL ClientHello lengths landed symmetrically across four exact 32-byte padding steps (`1912`, `1944`, `1976`, and `2008` bytes).

Scored one request at a time against classic automation flags or static GPU strings, this cohort blends straight into normal desktop traffic.

## One stack behind ten Chrome versions

The picture changed once I stopped scoring single requests and looked for **structural anomalies across cohorts** by joining Cloudflare edge telemetry (L4 RTT, TLS metadata, HTTP/2 header order) with client runtime probes on the same sessions.

On paper, the headless fleet claimed **ten different Chrome major versions** (`Chrome/145` through `154`, led by `Chrome/154` at 78.4%). Real visitors in the same 34-hour window were overwhelmingly on `Chrome/158–160`, plus Firefox and Safari.

Yet across all ten claimed Chrome versions—and across all **838 zero-JS early-abort rotating-proxy events** that never executed a line of JavaScript:

- **100%** emitted the exact same HTTP/2 header-order fingerprint (shared by only **7.2%** of real human events, `78/1,077`).
- **100%** landed on the exact same four symmetric 32-byte BoringSSL ClientHello lengths (`1912 / 1944 / 1976 / 2008` bytes).
- Across all 5,184 JS-executing events, **100%** failed hardware-backed WebGL rendering checks despite the 81 spoofed GPU strings, and **100%** produced the exact same x86 floating-point/math signature (`0%` ARM, vs. **69.6%** ARM across four distinct math signatures on probe-equipped humans).
- Despite exiting from **104 countries** (US, Vietnam, Indonesia, Brazil, Mexico, Bangladesh, Colombia, etc.), **100%** reported `1920x1080` screen geometry and `en-US` locale. While claiming 100% Windows desktops, **42.1%** had zero browser-chrome delta (`inner == outer`, vs. **6.1%** on the human baseline even with mobile browsers included).

That points to a single patched Chromium/BoringSSL runtime rotating User-Agent strings—four major versions behind upstream—rather than genuinely heterogeneous older browsers.

The **838** zero-JS shells had one more neat quirk. BoringSSL's TLS extension randomization produced **838/838 (100%) unique extension-order hashes**, completely breaking naive extension-order fingerprinting. Grouping by Cloudflare's `tlsCiphersSha1` hash instead collapsed all 838 requests into **exactly 16 buckets** (counts `35`–`79`, expected `52.4`)—consistent with the 16 RFC 8701 GREASE cipher values rotating inside an otherwise fixed BoringSSL stack.

## False positives on real visitors

This is the part I wish more anti-bot writeups showed. Every individual cross-layer signal separated the headless fleet cleanly *on average*, yet **every single one produced unacceptable false positives when used alone** against the real human baseline:

| Signal | Full-Probe Headless (`n=5,184`) | Real Human Baseline (`n=247` / `1,077`) | Who Gets Falsely Flagged Alone? |
| --- | ---: | ---: | --- |
| **Hardware-backed WebGL pass** | **0.0%** | **97.6%** (`241/247`) | **2.4% (`6/247`)** — predominantly **Linux desktop Chrome (`X11; Linux x86_64`)** and **Firefox 144** |
| **HTTP/3 (QUIC) negotiation** | **0.0%** | **83.0%** (`894/1,077`) | **17.0% (`183/1,077`)** — corporate/ISP UDP-443 blocks, Safari, and older Firefox |
| **IP-vs-browser timezone match** | **11.5%** (`88.5%` drift) | **87.0%** (`215/247`) | **13.0% (`32/247`)** — real VPN and expat users (e.g., NL IP + Moscow TZ, FI IP + Tehran TZ, US IP + HK/SG TZ) |
| **ARM FPU architecture** | **0.0%** | **69.6%** (`172/247`) | Desktop x86 users (`30.4%`) |

One transport detail worth noting: if you read Cloudflare's `clientTcpRtt` without nulling out HTTP/3 rows first, QUIC sessions pollute the metric. Comparing strict TCP sessions only splits the traffic into three distinct regimes:

1. **Near-edge HTTP/1.1 hosting ranges**: two high-volume ranges (`AS401560`, `n=10,627`; `AS214669`, `n=3,978`) reported **0.12 ms** and **0.06 ms** mean `clientTcpRtt` (`P50 = 0 ms`). Because Cloudflare quantizes `clientTcpRtt` to integer milliseconds, a `0 ms` median points to predominantly sub-millisecond reported RTT—very close network proximity to the edge, though RTT alone can't prove the exact peering topology.
2. **Proxied headless fleet**: **0% HTTP/3**, **27 ms median TCP RTT** (`42.5 ms` mean).
3. **Real humans**: **83.0% HTTP/3**, with the remaining 17% on TCP (`n=183`) showing a **5 ms median** (`62.3 ms` long-tail mean).

Banning visitors for lacking HTTP/3, failing hardware WebGL on Linux, or running a VPN causes real collateral damage. Combining five signals (`webdriver=false`, `cdp=0`, `webgl_hw=0`, no HTTP/3, and x86 FPU) isolates **5,184/5,184 (100%)** of the full-probe headless cohort while dropping human overlap to **3/247 (1.2%)**—all three on Linux `x86_64` Chrome. Requiring the cohort's specific x86 math signature drops that overlap to **0/247** in this capture (with the obvious caveat that it's tuned to one observed fleet on a 247-sample baseline, not a universal zero-FP rule).

## What still makes me uneasy

I have no way of knowing whether this wave was built by a traditional scraping shop or assisted by a coding agent—patched Chromium fleets have been around for years, and blaming random traffic on "AI" without proof is just noise.

Where AI *actually* entered the picture was on my own side of the table.

In theory, I could wire an LLM agent inline to my backend 24/7 to inspect live traffic and kill anomalies on the spot. In practice, that is operationally and economically dead on arrival: latency, token cost, and false-positive blast radius make inline AI policing unrealistic for a normal site.

Where AI genuinely changes the tempo is **offline pattern discovery on both sides**. This time, I got lucky: using AI-assisted analysis offline, I mined cross-layer anomalies across 153K edge events in hours instead of weeks, and if the operator was using AI at all, they hadn't closed these gaps yet. What makes me uneasy is the mirror image—the moment an operator feeds their failed requests to an agent, figures out which checks tripped their fleet, and ships patched headers or JS hooks in an afternoon, I'm the one stuck playing catch-up for a long stretch.

That makes modern bot defense less about clever one-off JavaScript traps and more about a straightforward race: **those who spot the anomalies first win the game**—until the remaining tells hit hardware and operational walls that code patches can't cheaply erase (real discrete GPUs at scale, stateful UDP/QUIC proxy relays, and rebasing patched browser binaries every few weeks).

## Sample data

I published a PII-stripped **150-row stratified sample** with salted-hashed IPs (from an earlier 30.8K snapshot using the same schema, covering all five cohorts plus `AS401560`/`AS214669` rows) alongside a zero-dependency verification script (`verify_preview.py`) in the [repository root](./) so anyone can inspect the co-occurring fields directly.

I'm sharing these notes mostly to compare approaches: if you deal with similar stealth headless traffic and have clean heuristics—or cross-layer rules that hold up well against Linux, Firefox, and VPN users without leaning on heavy interstitials—I'd love to hear what works for you in the comments (or via the email in the repository README).
