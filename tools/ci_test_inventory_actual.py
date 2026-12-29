#!/usr/bin/env python3
"""One-off diagnostic only: verify actual metadata and run uncovered targets."""
from __future__ import annotations

import hashlib
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import time

ROOT = Path(__file__).resolve().parent.parent
OUT = ROOT / "target" / "ci-inventory-actual"
# Audited source counts at e1d3bfcf; mismatch is diagnostic failure, not an
# invitation to update the expected numbers until all cases are accounted for.
TARGETS = {
    "nexus-cli": {
        "drive_delete": (4, 0), "drive_file_ops": (4, 0),
        "drive_replicas": (11, 1), "local_forward": (2, 2),
        "speedtest": (4, 0), "status_revisions": (1, 1),
        "web_inbox": (6, 0), "web_push": (4, 0),
        "web_signed_approval": (2, 0), "web_upload": (8, 0),
    },
    "nexus-fabric-iroh": {"egress_dial": (1, 0), "egress_proxy": (3, 0)},
}
SUMMARY = re.compile(r"^test result: (ok|FAILED)\.\s+(\d+) passed; (\d+) failed; "
                     r"(\d+) ignored; (\d+) measured; (\d+) filtered out;", re.M)
RUNNING = re.compile(r"^running (\d+) tests?\s*$", re.M)


def sha(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def capture(*argv):
    return subprocess.check_output(argv, cwd=ROOT, text=True).strip()


def save(report):
    temporary = OUT / "receipt.tmp"
    temporary.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    temporary.replace(OUT / "receipt.json")


def run(label, argv):
    path = OUT / (label + ".log")
    start = time.monotonic()
    with path.open("wb") as output:
        proc = subprocess.run(argv, cwd=ROOT, stdout=output, stderr=subprocess.STDOUT)
    data = path.read_text(encoding="utf-8", errors="replace")
    print(f"{label}: exit={proc.returncode} elapsed={time.monotonic()-start:.3f}s", flush=True)
    if proc.returncode != 0:
        print(data[-12000:], flush=True)
    return {"command": argv, "exit": proc.returncode, "log_sha256": sha(path),
            "seconds": round(time.monotonic()-start, 3)}, data


def main():
    OUT.mkdir(parents=True, exist_ok=False)
    commit, tree = capture("git", "rev-parse", "HEAD"), capture("git", "rev-parse", "HEAD^{tree}")
    report = {"diagnostic_only": True, "reuse_authorized": False, "gate_credit": False,
              "commit": commit, "tree": tree, "cargo": capture("cargo", "-V"),
              "rustc": capture("rustc", "-vV"), "cargo_lock_sha256": sha(ROOT/"Cargo.lock"),
              "run_id": os.environ.get("GITHUB_RUN_ID"), "run_attempt": os.environ.get("GITHUB_RUN_ATTEMPT"),
              "profile": {"CARGO_PROFILE_DEV_DEBUG": os.environ.get("CARGO_PROFILE_DEV_DEBUG"),
                          "CARGO_INCREMENTAL": os.environ.get("CARGO_INCREMENTAL")},
              "targets": [], "complete": False}
    save(report)
    if os.environ.get("GITHUB_SHA") != commit:
        raise ValueError("checkout is not the exact event commit")
    if capture("git", "status", "--porcelain", "--untracked-files=no"):
        raise ValueError("tracked checkout is not clean")
    metadata = OUT / "metadata.json"
    with metadata.open("wb") as output, (OUT/"metadata.stderr").open("wb") as errors:
        proc = subprocess.run(["cargo", "metadata", "--locked", "--no-deps", "--format-version", "1"],
                              cwd=ROOT, stdout=output, stderr=errors)
    report["metadata"] = {"exit": proc.returncode, "sha256": sha(metadata)}
    save(report)
    if proc.returncode != 0:
        return 1
    unit, _ = run("validator-unit-tests", [sys.executable, "-m", "unittest", "discover",
                        "-s", "tools", "-p", "test_ci_test_inventory.py"])
    report["validator_unit_tests"] = unit
    decl, data = run("inventory", [sys.executable, "tools/ci_test_inventory.py",
                                   "--metadata-json", str(metadata)])
    report["declaration"] = {"scope": "target declarations only; no executed case or conditional proof",
                             **decl}
    save(report)
    if unit["exit"] or decl["exit"]:
        return 1
    inventory = json.loads(data)
    report["declaration"]["counts"] = {
        key: len(inventory[key]) for key in ("assigned", "audited_ignored", "separate_opt_in", "unassigned")
    }
    report["declaration"]["total"] = inventory["declared_integration_targets"]
    expected = {"assigned": 127, "audited_ignored": 1, "separate_opt_in": 1, "unassigned": 0}
    if report["declaration"]["counts"] != expected or report["declaration"]["total"] != 129:
        save(report)
        raise ValueError("actual Cargo metadata differs from audited source inventory")
    assigned = {(entry["package"], entry["target"]): set(entry["lanes"]) for entry in inventory["assigned"]}
    for package, targets in TARGETS.items():
        for target in targets:
            lane = "l3-core-c" if target.startswith("web_") else "l3-core-b"
            if lane not in assigned.get((package, target), set()):
                raise ValueError(f"missing declared lane for {package}:{target}")
    save(report)
    # Existing l3-core-b explicitly builds this helper. No CAP_NET_ADMIN,
    # external-rendezvous or Android environment is needed by these targets.
    helper, _ = run("helper", ["cargo", "build", "--locked", "--quiet", "-p", "nexus-cli", "--bin", "nexus"])
    report["helper"] = helper
    save(report)
    if helper["exit"] != 0 or not os.access(ROOT/"target/debug/nexus", os.X_OK):
        return 1
    for package, targets in TARGETS.items():
        for target, (passed, ignored) in targets.items():
            argv = ["cargo", "test", "--locked", "--quiet", "-p", package, "--test", target]
            if package == "nexus-fabric-iroh":
                argv += ["--", "--test-threads=1"]
            record, data = run(package + "-" + target, argv)
            matches = SUMMARY.findall(data)
            running = RUNNING.findall(data)
            actual = None
            if len(matches) == 1:
                status, *numbers = matches[0]
                actual = dict(zip(("passed", "failed", "ignored", "measured", "filtered_out"),
                                  map(int, numbers)))
                actual["status"] = status
            wanted = {"passed": passed, "failed": 0, "ignored": ignored, "measured": 0,
                      "filtered_out": 0, "status": "ok"}
            record.update(package=package, target=target, expected=wanted, actual=actual,
                          running=running, matched=record["exit"] == 0 and actual == wanted
                          and running == [str(passed + ignored)])
            report["targets"].append(record)
            save(report)
    report["total_passed"] = sum((r["actual"] or {}).get("passed", 0) for r in report["targets"])
    report["total_ignored"] = sum((r["actual"] or {}).get("ignored", 0) for r in report["targets"])
    report["complete"] = len(report["targets"]) == 12
    report["matched"] = (report["complete"] and all(r["matched"] for r in report["targets"])
                         and report["total_passed"] == 50 and report["total_ignored"] == 4)
    save(report)
    return 0 if report["matched"] else 1


if __name__ == "__main__":
    sys.exit(main())
