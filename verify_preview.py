#!/usr/bin/env python3
"""Zero-dependency schema and hygiene verification script for preview_150.jsonl."""
import json
import re
from collections import Counter
from pathlib import Path

PREVIEW = Path(__file__).resolve().parent / "preview_150.jsonl"
REQUIRED_TOP = {
    "timestamp", "label", "is_bot", "label_confidence", "verification_method",
    "ip_prefix_hash", "session_id", "event_type", "route_type",
    "target_ref_type", "target_ref_hash", "has_js_telemetry",
    "country", "asn", "http_proto", "tcp_rtt_ms",
    "tls", "http_consistency", "client_hints",
    "webgl_renderer", "js_platform", "js_languages", "js_intl_locale",
    "runtime_probes",
}
TLS_KEYS = {"ext_sha1", "ciphers_sha1", "version", "cipher", "client_hello_len"}
FETCH_KEYS = {
    "fetch_dest", "fetch_mode", "fetch_site", "fetch_user",
    "accept_profile", "priority", "uir", "cookie_state", "referer_type",
}
HINTS_KEYS = {"brands", "platform", "mobile"}
FORBIDDEN_KEYS = {
    "forensic_evidence_tags", "forensic_rationale", "client_ip", "risk_score",
}
IPV4_RE = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")


def main():
    rows = [json.loads(line) for line in PREVIEW.read_text(encoding="utf-8").splitlines() if line.strip()]
    assert len(rows) == 150, f"Expected 150 rows, got {len(rows)}"

    labels = Counter()
    js_counts = Counter()
    h3_rtt_violations = 0
    neg_rtt_violations = 0
    tcp_zero_rtt_count = 0
    cn_violations = 0
    forbidden_key_leaks = 0
    pipe_concat_violations = 0

    for i, r in enumerate(rows, 1):
        missing = REQUIRED_TOP - set(r.keys())
        assert not missing, f"Row {i} missing fields: {missing}"
        if any(k in r for k in FORBIDDEN_KEYS):
            forbidden_key_leaks += 1
        if r.get("country") == "CN":
            cn_violations += 1

        assert isinstance(r["tls"], dict) and TLS_KEYS <= set(r["tls"].keys()), f"Row {i} malformed tls"
        assert isinstance(r["http_consistency"], dict) and FETCH_KEYS <= set(r["http_consistency"].keys()), f"Row {i} malformed http_consistency"
        assert isinstance(r["client_hints"], dict) and HINTS_KEYS <= set(r["client_hints"].keys()), f"Row {i} malformed client_hints"
        for sub in (r["tls"], r["http_consistency"], r["client_hints"]):
            for v in sub.values():
                if isinstance(v, str) and "|" in v:
                    pipe_concat_violations += 1
        for k in ("webgl_renderer", "js_platform", "js_languages", "js_intl_locale"):
            if isinstance(r.get(k), str) and "|" in r[k]:
                pipe_concat_violations += 1

        rtt = r.get("tcp_rtt_ms")
        if r.get("http_proto") == "HTTP/3":
            if rtt is not None:
                h3_rtt_violations += 1
        elif rtt is not None:
            if rtt < 0:
                neg_rtt_violations += 1
            elif rtt == 0:
                tcp_zero_rtt_count += 1

        assert not IPV4_RE.search(r.get("ip_prefix_hash", "")), f"Row {i} unhashed IP"
        labels[r["label"]] += 1
        if r.get("has_js_telemetry"):
            js_counts[r["label"]] += 1

    assert cn_violations == 0, f"CN violations: {cn_violations}"
    assert h3_rtt_violations == 0, f"HTTP/3 non-null tcp_rtt_ms: {h3_rtt_violations}"
    assert neg_rtt_violations == 0, f"Negative tcp_rtt_ms: {neg_rtt_violations}"
    assert forbidden_key_leaks == 0, f"Forbidden keys leaked: {forbidden_key_leaks}"
    assert pipe_concat_violations == 0, f"Pipe-concatenated strings remain: {pipe_concat_violations}"

    print(f"OK: {len(rows)} rows verified cleanly ({len(rows[0])} top-level fields).")
    print("Label distribution (total / with_js):")
    for lbl, cnt in labels.most_common():
        print(f"  {lbl:20s}: {cnt:3d} total ({js_counts[lbl]:3d} with JS telemetry)")
    print(f"Strict TCP RTT check: HTTP/3 tcp_rtt_ms=null (0 violations), negative RTT=0, preserved 0ms TCP rows={tcp_zero_rtt_count}.")
    print("Schema & hygiene checks: CN=0, split tls/http_consistency/client_hints/WebGL/lang verified (0 pipe strings), zero raw IPs or commercial-only columns.")


if __name__ == "__main__":
    main()
