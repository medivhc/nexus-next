#!/usr/bin/env python3
"""Bound and validate the only uploadable registered HTTPS Product receipt."""
import argparse
import json
from pathlib import Path

JOBS = ("registered-good", "registered-leaf", "registered-corrupt", "registered-revoked",
        "registered-cancel", "registered-wrong-profile")
MARKERS = ("instrumentation", "network_confirmation", "source_confirmation",
           "ui_actual_download", "ui_dismiss_no_dispatch", "ui_persist_before_tls",
           "ui_recovery_exact_job", "ui_recovery_fresh_grant_no_tls",
           "ui_recovery_no_auto_dispatch")
BYTES = ("ui_recovery_reused_bytes", "ui_verified_bytes", "verified_bytes")
COUNTS = {
    "TLS_APP_BYTES_ALTERNATE_LEAF": 0, "TLS_APP_BYTES_GOOD": 4,
    "TLS_ATTEMPT_ALTERNATE_LEAF": 1, "TLS_ATTEMPT_GOOD": 4,
    "TLS_ATTEMPT_UNTRUSTED": 0, "TLS_ATTEMPT_WRONG_HOST": 0,
    "TLS_FIXTURE_GOOD_C": 1, "TLS_FIXTURE_GOOD_L": 1, "TLS_FIXTURE_GOOD_P": 1,
    "TLS_FIXTURE_GOOD_U": 1, "TLS_HANDSHAKE_ALTERNATE_LEAF": 1,
    "TLS_HANDSHAKE_GOOD": 4, "TLS_NO_APP_BYTES_ALTERNATE_LEAF": 1,
    "UI_PERSISTED_BEFORE_TLS": 1,
}
UI_FAILURE_STEPS = ("initial-form", "initial-confirmation", "first-dismiss", "reopen-confirmation",
                    "choose-wifi", "confirm-wifi", "ui-terminal", "ui-receipt",
                    "restart-recovery", "recovery-dismiss", "recovery-choose-wifi",
                    "recovery-confirm", "recovery-terminal")
STATUSES = ("PASS", "FAIL", "NOT_RUN")
MAX_RECEIPT_BYTES = 16384

def unique_pairs(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("duplicate key")
        result[key] = value
    return result

def validate(raw, expect_success):
    if len(raw) > MAX_RECEIPT_BYTES:
        raise ValueError("oversized receipt")
    doc = json.loads(raw, object_pairs_hook=unique_pairs)
    if not isinstance(doc, dict) or not set(doc) <= {"diagnostic_only", "status", "jobs", "facts"}:
        raise ValueError("unknown receipt field")
    if doc.get("diagnostic_only") is not True or doc.get("status") not in STATUSES:
        raise ValueError("invalid status")
    rows, facts = doc.get("jobs"), doc.get("facts", {})
    if not isinstance(rows, list) or not isinstance(facts, dict) or len(rows) != len(JOBS):
        raise ValueError("invalid inventory")
    for job, row in zip(JOBS, rows):
        if not isinstance(row, dict) or not set(row) <= {"job", "instrumentation", "disk", "bytes"}:
            raise ValueError("unknown row field")
        if row.get("job") != job or any(row.get(k) not in STATUSES for k in ("instrumentation", "disk")):
            raise ValueError("wrong inventory")
        if "bytes" in row and (type(row["bytes"]) is not int or row["bytes"] != (32768 if job == JOBS[0] else 0)):
            raise ValueError("invalid row size")
    if not set(facts) <= set(MARKERS) | set(BYTES) | {"fixture_counts", "failure_step", "ui_failure_step", "ui_wifi_options"}:
        raise ValueError("unknown fact")
    for k in MARKERS:
        if k in facts and facts[k] not in STATUSES:
            raise ValueError("invalid marker")
    for k in BYTES:
        if k in facts and (type(facts[k]) is not int or facts[k] not in (0, 32768)):
            raise ValueError("invalid byte count")
    if "failure_step" in facts and facts["failure_step"] not in (
        "setup", "live-owner", "wifi-admission", "source-confirmation", "network-confirmation", *JOBS):
        raise ValueError("unknown failure step")
    if "ui_failure_step" in facts and facts["ui_failure_step"] not in UI_FAILURE_STEPS:
        raise ValueError("unknown UI failure step")
    if "ui_wifi_options" in facts:
        counts = facts["ui_wifi_options"]
        if (not isinstance(counts, dict) or set(counts) != {"all", "nonmetered"}
                or any(type(v) is not int or not 0 <= v <= 64 for v in counts.values())
                or counts["nonmetered"] > counts["all"]):
            raise ValueError("invalid UI options count")
    if "fixture_counts" in facts:
        counts = facts["fixture_counts"]
        if not isinstance(counts, dict) or set(counts) != set(COUNTS):
            raise ValueError("wrong count inventory")
        if any(type(v) is not int or not 0 <= v <= 64 for v in counts.values()):
            raise ValueError("out-of-bound count")
    if expect_success or doc["status"] == "PASS":
        expected = {**dict.fromkeys(MARKERS, "PASS"), **dict.fromkeys(BYTES, 32768), "fixture_counts": COUNTS}
        if doc["status"] != "PASS" or facts != expected:
            raise ValueError("incomplete success facts")
        if rows != [{"job": j, "instrumentation": "PASS", "disk": "PASS",
                     "bytes": 32768 if j == JOBS[0] else 0} for j in JOBS]:
            raise ValueError("incomplete success inventory")
    if not expect_success and doc["status"] == "PASS":
        # A successful-looking receipt must not hide a failing shell/cleanup.
        doc["status"] = "FAIL"
    return doc

def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("receipt", type=Path)
    parser.add_argument("--expect-success", action="store_true")
    args = parser.parse_args()
    try:
        if args.receipt.is_symlink():
            raise ValueError("symlink receipt")
        with args.receipt.open("rb") as stream:
            raw = stream.read(MAX_RECEIPT_BYTES + 1)
        doc = validate(raw, args.expect_success)
        rc = 0
    except (OSError, ValueError, TypeError, RecursionError):
        # Never upload raw malformed text or exception detail.
        doc = {"diagnostic_only": True, "status": "FAIL",
               "jobs": [{"job": j, "instrumentation": "NOT_RUN", "disk": "NOT_RUN"} for j in JOBS],
               "facts": {}}
        rc = 1
        print("REGISTERED_PRODUCT_RECEIPT_INVALID")
    tmp = args.receipt.with_suffix(".safe.tmp")
    if tmp.is_symlink():
        tmp.unlink()
    tmp.write_text(json.dumps(doc, sort_keys=True), encoding="utf-8")
    tmp.replace(args.receipt)
    return rc

if __name__ == "__main__":
    raise SystemExit(main())
