#!/usr/bin/env python3
"""Summarize only fixed numeric/enum evidence from a disposable R86 fixture."""
import argparse
import collections
import json
import math
import re
from pathlib import Path

NEEDLES = {
    "holepunch_trigger": "triggering holepunching",
    "holepunch_throttled": "not holepunching",
    "traversal_failed": "failed to initiate NAT traversal",
    "candidate_failed": "failed to get nat candidate addresses",
    "candidate_check": "candidates to holepunch?",
    "missing_local_path": "some local addresses have no path",
    "connection_not_goodenough": "connections are not good enough",
    "qnt_init": "_events::qnt::init",
    "path_abandoned": "_events::path::abandoned",
    "path_open": "_events::path::open",
}
PASS_MARKER = "通过：bulk、failover、metered、redundancy、relay"

def bounded_decode(value):
    try:
        obj = json.loads(value)
    except (ValueError, TypeError):
        return []
    return obj[:64] if isinstance(obj, list) else []

def summarize(lines, record, code):
    out = {
        "scenario": "original_default_full_multipath",
        "status": "FAIL" if code else "UNVERIFIED",
        "exit": code,
        "kernel_udp": {},
        "traversal": {},
        "fixture_filter": {},
        "recovery_paths": {},
        "last_path_events": {},
        "metrics": {},
    }
    full_markers = 0
    for line in lines:
        line = line.strip()
        full_markers += line == PASS_MARKER
        if m := re.fullmatch(r"R86 kernel UDP (link[12]): (PASS|FAIL|NOT_CAPTURED)", line):
            out["kernel_udp"][m[1]] = m[2]
        elif m := re.fullmatch(r"R86 (laptop|home) bounded traversal trace: (.*)", line):
            raw = bounded_decode(m[2])
            out["traversal"][m[1]] = {
                "captured": True,
                "bounded_lines": len(raw),
                **{key: sum(needle in x for x in raw if isinstance(x, str))
                   for key, needle in NEEDLES.items()},
            }
        elif m := re.fullmatch(r"R86 (laptop|home) traversal trace NOT_CAPTURED", line):
            out["traversal"][m[1]] = {"captured": False}
        elif m := re.fullmatch(r"R86 (laptop|home) fixture filter exit=(-?\d+): (.*)", line):
            rows = bounded_decode(m[3])
            out["fixture_filter"][m[1]] = {
                "exit": int(m[2]), "bounded_rules": len(rows),
                "udp_drop_rules": sum("-p udp" in x and "-j DROP" in x for x in rows if isinstance(x, str)),
            }
        elif m := re.fullmatch(r"R86 recovery path snapshot: (.*)", line):
            raw = bounded_decode(m[1])
            out["recovery_paths"] = {
                "bounded_count": len(raw),
                "direct": sum(isinstance(x, dict) and x.get("kind") == "direct" for x in raw),
                "relay": sum(isinstance(x, dict) and x.get("kind") == "relay" for x in raw),
            }
        elif m := re.fullmatch(r"R86 (laptop|home) final path events: (.*)", line):
            raw = bounded_decode(m[2])
            out["last_path_events"][m[1]] = {
                k: sum(isinstance(x, dict) and x.get("kind") == k for x in raw)
                for k in ("path.opened", "path.closed", "path.selected")
            }
    for category, keys in (
        ("relay", ("cut_max_pause_s", "direct_back_s", "relay_mbit", "after_mbit", "after_relay_share")),
        ("bulk", ("mbit", "single_path_mbit", "ratio", "first_ratio")),
        ("metered", ("mbit", "metered_share")),
    ):
        source = record.get(category, {}) if isinstance(record, dict) else {}
        if isinstance(source, dict):
            out["metrics"][category] = {
                k: source[k] for k in keys if type(source.get(k)) in (int, float) and math.isfinite(source[k])
            }
    # A successful exact phase marker and real measurements are needed.
    if code == 0 and full_markers == 1 and all(
        k in out["metrics"]["relay"] for k in ("direct_back_s", "after_relay_share")
    ) and "ratio" in out["metrics"]["bulk"]:
        out["status"] = "PASS"
    return out

def self_test():
    secret = "never-print-secret"
    fake = [
        'R86 laptop bounded traversal trace: ' + json.dumps(["triggering holepunching " + secret, "_events::qnt::init"]),
        'R86 laptop fixture filter exit=0: ' + json.dumps(["-A INPUT -p udp -j DROP " + secret]),
        "R86 kernel UDP link1: PASS",
        "R86 kernel UDP link2: FAIL",
        'R86 recovery path snapshot: ' + json.dumps([{"kind":"relay","remote":secret}]),
        'R86 home final path events: ' + json.dumps([{"kind":"path.closed","remote":secret}]),
        secret,
    ]
    record = {"relay":{"direct_back_s":20.1,"after_relay_share":1.03},"bulk":{"ratio":1.0}, "secret":secret}
    result = summarize(fake, record, 1)
    assert result["status"] == "FAIL" and secret not in json.dumps(result)
    assert result["traversal"]["laptop"]["qnt_init"] == 1
    assert result["fixture_filter"]["laptop"]["udp_drop_rules"] == 1
    assert result["kernel_udp"] == {"link1":"PASS","link2":"FAIL"}
    assert summarize(fake, record, 0)["status"] == "UNVERIFIED"
    assert summarize([PASS_MARKER], record, 0)["status"] == "PASS"
    assert summarize([PASS_MARKER], {}, 0)["status"] == "UNVERIFIED"
    print("R86_SUMMARY_SELF_TEST_PASS")

def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--self-test", action="store_true")
    ap.add_argument("--capture", type=Path)
    ap.add_argument("--record", type=Path)
    ap.add_argument("--exit", type=int)
    args = ap.parse_args()
    if args.self_test:
        self_test()
        return
    # Cap the private input size, never echo any raw capture or parse errors.
    if args.capture.stat().st_size > 8 * 1024 * 1024:
        print("R86_CAPTURE_TOO_LARGE")
        raise SystemExit(1)
    lines = args.capture.read_text(encoding="utf-8", errors="replace").splitlines()
    try:
        record = json.loads(args.record.read_text()) if args.record.stat().st_size < 1024 * 1024 else {}
    except (OSError, ValueError):
        record = {}
    result = summarize(lines, record, args.exit)
    print(json.dumps(result, sort_keys=True, allow_nan=False))
    raise SystemExit(0 if result["status"] == "PASS" else 1)

if __name__ == "__main__":
    main()
