#!/usr/bin/env python3
"""Measure the bundled libtest target and prove that its simulated fixture list did not shrink."""
import json
from pathlib import Path
import re
import subprocess
import time

ROOT = Path(__file__).resolve().parent.parent
OUT = ROOT / "target/ci-case-cost"
OUT.mkdir(parents=True, exist_ok=True)
# Apply only to the CLI package in the shadow run; keep production and dependencies unchanged.
BASE = ["cargo", "--config", "profile.dev.package.nexus-cli.debug=1",
        "--config", "profile.dev.package.nexus-cli.opt-level=0",
        "test", "--locked", "-p", "nexus-cli", "--test", "l2_sim_shadow"]
EXPECTED = json.loads((ROOT / "tools/ci_l2_shadow_inventory.json").read_text())

def run(stage, suffix, capture=False):
    tick = time.monotonic()
    log = OUT / (stage + ".log")
    with log.open("w") as output:
        result = subprocess.run([*BASE, *suffix], cwd=ROOT, stdout=output,
                                stderr=subprocess.STDOUT, check=False)
    elapsed = time.monotonic() - tick
    print("CI_CASE_COST " + json.dumps({"step": stage, "elapsed_s": round(elapsed, 3),
                                        "status": result.returncode}), flush=True)
    contents = log.read_text(errors="replace")
    if result.returncode != 0:
        print(contents[-8000:], flush=True)
        raise SystemExit(result.returncode)
    if stage == "bundle_compile_link":
        dirty = []
        for line in contents.splitlines():
            if not line.startswith("{"):
                continue
            try:
                row = json.loads(line)
            except ValueError:
                continue
            if row.get("reason") == "compiler-artifact" and not row.get("fresh"):
                dirty.append([row["target"]["name"], row["target"]["kind"]])
        print("CI_CASE_COST_BUILD " + json.dumps(dirty), flush=True)
    if stage == "bundle_execution":
        for line in contents.splitlines():
            if "test result:" in line:
                print("CI_CASE_COST_TEST " + line.strip(), flush=True)
    if capture:
        return set(re.findall(r"(?m)^([\w:]+): test$", contents))

run("bundle_compile_link", ["--no-run", "--timings", "--message-format=json-render-diagnostics"])
listed = run("bundle_inventory", ["--", "sim", "--list", "--format", "terse"], capture=True)
ignored = run("bundle_ignored", ["--", "sim", "--list", "--format", "terse", "--ignored"], capture=True)
for label, actual in (("all", listed), ("ignored", ignored)):
    expected = set(EXPECTED[label])
    if actual != expected:
        raise AssertionError(f"{label}: added={sorted(actual - expected)}, missing={sorted(expected - actual)}")
print(f"CI_CASE_COST_COVERAGE {len(listed-ignored)} runnable, {len(ignored)} ignored", flush=True)
run("bundle_execution", ["--", "sim"])
