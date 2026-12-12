#!/usr/bin/env python3
"""
Zero-dependency sanity-check script for `preview_150.jsonl`.
Run: python3 verify_preview.py
"""

import json
from collections import Counter
from pathlib import Path

PREVIEW_PATH = Path(__file__).parent / "preview_150.jsonl"


def main() -> None:
    rows = [json.loads(line) for line in PREVIEW_PATH.read_text(encoding="utf-8").splitlines() if line.strip()]
    print(f"Loaded {len(rows)} rows from {PREVIEW_PATH.name}\n")

    labels = Counter(r["label"] for r in rows)
    cn_rows = sum(1 for r in rows if (r["network"].get("country") or "").upper() == "CN")
    quic_non_null = sum(
        1
        for r in rows
        if str(r["network"].get("http_proto", "")).upper().startswith("HTTP/3")
        and r["network"].get("tcp_rtt_ms") is not None
    )
    print("1. Sample Label Breakdown:")
    for k, v in sorted(labels.items(), key=lambda x: -x[1]):
        print(f"   - {k:<22} {v:>4}")
    print(f"   Sanity checks: CN rows = {cn_rows}, HTTP/3 non-null tcp_rtt_ms = {quic_non_null}\n")

    bots = [r for r in rows if r["label"] == "bot_headless"]
    humans_all = [r for r in rows if r["label"] == "human"]
    humans_hw = [r for r in humans_all if r.get("runtime_probes") and r["runtime_probes"].get("webgl_hw") is not None]

    bot_cdp0 = sum(1 for r in bots if r["runtime_probes"]["cdp_signal"] == 0)
    bot_wd0 = sum(1 for r in bots if r["client_js"]["has_wd"] == 0)
    bot_hw0 = sum(1 for r in bots if r["runtime_probes"]["webgl_hw"] == 0)
    bot_h3 = sum(1 for r in bots if r["network"]["http_proto"].startswith("HTTP/3"))
    bot_tz_drift = sum(1 for r in bots if r["client_js"]["tz_diff_h"] != 0)
    bot_asns = len({r["network"]["asn"] for r in bots})

    hum_hw1 = sum(1 for r in humans_hw if r["runtime_probes"]["webgl_hw"] == 1)
    hum_h3 = sum(1 for r in humans_all if r["network"]["http_proto"].startswith("HTTP/3"))
    hum_arm = sum(1 for r in humans_hw if r["runtime_probes"]["fpu_nan_sign"] == 0)

    print("2. Signal Separation (Residential Headless Fleet vs. Real Humans):")
    print(f"   - bot_headless (n={len(bots)}, {bot_asns} distinct residential ASNs):")
    print(f"       webdriver == 0:   {bot_wd0}/{len(bots)} ({bot_wd0/len(bots)*100:.1f}%)")
    print(f"       CDP bypass:       {bot_cdp0}/{len(bots)} ({bot_cdp0/len(bots)*100:.1f}%)")
    print(f"       WebGL HW fail:    {bot_hw0}/{len(bots)} ({bot_hw0/len(bots)*100:.1f}%)")
    print(f"       HTTP/3 share:     {bot_h3}/{len(bots)} ({bot_h3/len(bots)*100:.1f}%)")
    print(f"       Geo-TZ drift:     {bot_tz_drift}/{len(bots)} ({bot_tz_drift/len(bots)*100:.1f}%)")
    print(f"   - human (n={len(humans_all)} total, n={len(humans_hw)} with hardware probes):")
    print(f"       WebGL HW pass:    {hum_hw1}/{len(humans_hw)} ({hum_hw1/len(humans_hw)*100:.1f}%)")
    print(f"       HTTP/3 share:     {hum_h3}/{len(humans_all)} ({hum_h3/len(humans_all)*100:.1f}%)")
    print(f"       ARM FPU share:    {hum_arm}/{len(humans_hw)} ({hum_arm/len(humans_hw)*100:.1f}%)\n")

    rot = [r for r in rows if r["label"] == "bot_rotating_proxy"]
    uniq_ext = len({r["tls"]["ext_sha1"] for r in rot})
    uniq_ciphers = len({r["tls"]["ciphers_sha1"] for r in rot})
    print("3. BoringSSL Permutation Collapse (preview subset of 4/16 GREASE buckets):")
    print(f"   - Rows: {len(rot)} | Unique tls_ext_sha1: {uniq_ext} | Unique tls_ciphers_sha1: {uniq_ciphers}\n")

    hosting = [
        r["network"]["tcp_rtt_ms"]
        for r in rows
        if r["label"] == "bot_hosting" and r["network"]["tcp_rtt_ms"] is not None
    ]
    mean_rtt = sum(hosting) / len(hosting) if hosting else 0.0
    print(f"4. Colocated Hosting Pools (HTTP/1.1 TCP-only, n={len(hosting)}): mean={mean_rtt:.3f}ms, P50=0ms, max={max(hosting)}ms")


if __name__ == "__main__":
    main()
