#!/usr/bin/env python3
"""Run all existing simulated CLI scenarios in one opt-in libtest target."""
import json
from pathlib import Path
import re
import subprocess
import time

ROOT = Path(__file__).resolve().parent.parent
OUT = ROOT / "target/ci-l2-fast"
OUT.mkdir(parents=True, exist_ok=True)
# Apply only in this lane; keep dependency and full-gate profiles unchanged.
BASE = ["cargo", "--config", "profile.dev.package.nexus-cli.debug=1",
        "--config", "profile.dev.package.nexus-cli.opt-level=0",
        "test", "--locked", "-p", "nexus-cli", "--features", "ci-l2-bundle", "--test", "ci_l2_sim"]
EXPECTED = json.loads((ROOT / "tools/ci_l2_inventory.json").read_text())
FULL_ONLY = {"fullnode", "drive_mount", "session_restart", "upgrade", "open"}


def check_suite_membership():
    """Do not silently miss a new target in the existing L2 lane."""
    original = [
        line for line in (ROOT / "tools/ci.sh").read_text().splitlines()
        if line.startswith('step "L2 仿真场景"')
    ]
    if len(original) != 1:
        raise AssertionError("could not locate the original L2 suite list")
    all_targets = set(re.findall(r"--test ([a-z0-9_]+)", original[0]))
    bundled = set(re.findall(
        r'(?m)^#\[path = "\.\./tests/([a-z0-9_]+)\.rs"\]

def run(stage, suffix, capture=False):
    tick = time.monotonic()
    log = OUT / (stage + ".log")
    with log.open("w") as output:
        result = subprocess.run([*BASE, *suffix], cwd=ROOT, stdout=output,
                                stderr=subprocess.STDOUT, check=False)
    elapsed = time.monotonic() - tick
    print("CI_L2_FAST " + json.dumps({"step": stage, "elapsed_s": round(elapsed, 3),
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
        print("CI_L2_FAST_BUILD " + json.dumps(dirty), flush=True)
    if stage == "bundle_execution":
        match = re.search(r"test result: ok\. (\d+) passed; 0 failed; (\d+) ignored;", contents)
        if not match or tuple(map(int, match.groups())) != (len(EXPECTED["all"]) - len(EXPECTED["ignored"]), len(EXPECTED["ignored"])):
            raise AssertionError(f"execution did not match the checked inventory:\n{contents[-4000:]}")
        print("CI_L2_FAST_TEST " + match.group(), flush=True)
    if capture:
        return set(re.findall(r"(?m)^([\w:]+): test$", contents))

check_suite_membership()
run("bundle_compile_link", ["--no-run", "--timings", "--message-format=json-render-diagnostics"])
listed = run("bundle_inventory", ["--", "sim", "--list", "--format", "terse"], capture=True)
ignored = run("bundle_ignored", ["--", "sim", "--list", "--format", "terse", "--ignored"], capture=True)
for label, actual in (("all", listed), ("ignored", ignored)):
    expected = set(EXPECTED[label])
    if actual != expected:
        raise AssertionError(f"{label}: added={sorted(actual - expected)}, missing={sorted(expected - actual)}")
print(f"CI_L2_FAST_COVERAGE {len(listed-ignored)} runnable, {len(ignored)} ignored", flush=True)
run("bundle_execution", ["--", "sim"])
,
        (ROOT / "crates/nexus-cli/ci/l2_sim.rs").read_text(),
    ))
    if all_targets != (bundled | FULL_ONLY) or bundled & FULL_ONLY:
        raise AssertionError(
            f"L2 targets changed: missing={sorted(all_targets - bundled - FULL_ONLY)}, "
            f"unexpected={sorted((bundled | FULL_ONLY) - all_targets)}"
        )
    for name in FULL_ONLY:
        path = ROOT / f"crates/nexus-cli/tests/{name}.rs"
        source = path.read_text()
        if not source.count("scenario!") or source.count("scenario!") != len(
            re.findall(r"\bsim:\s*\(\s*pending\b", source)
        ):
            raise AssertionError(f"{name}: now contains a runnable simulation; add to the bundle")


def run(stage, suffix, capture=False):
    tick = time.monotonic()
    log = OUT / (stage + ".log")
    with log.open("w") as output:
        result = subprocess.run([*BASE, *suffix], cwd=ROOT, stdout=output,
                                stderr=subprocess.STDOUT, check=False)
    elapsed = time.monotonic() - tick
    print("CI_L2_FAST " + json.dumps({"step": stage, "elapsed_s": round(elapsed, 3),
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
        print("CI_L2_FAST_BUILD " + json.dumps(dirty), flush=True)
    if stage == "bundle_execution":
        for line in contents.splitlines():
            if "test result:" in line:
                print("CI_L2_FAST_TEST " + line.strip(), flush=True)
    if capture:
        return set(re.findall(r"(?m)^([\w:]+): test$", contents))

run("bundle_compile_link", ["--no-run", "--timings", "--message-format=json-render-diagnostics"])
listed = run("bundle_inventory", ["--", "sim", "--list", "--format", "terse"], capture=True)
ignored = run("bundle_ignored", ["--", "sim", "--list", "--format", "terse", "--ignored"], capture=True)
for label, actual in (("all", listed), ("ignored", ignored)):
    expected = set(EXPECTED[label])
    if actual != expected:
        raise AssertionError(f"{label}: added={sorted(actual - expected)}, missing={sorted(expected - actual)}")
print(f"CI_L2_FAST_COVERAGE {len(listed-ignored)} runnable, {len(ignored)} ignored", flush=True)
run("bundle_execution", ["--", "sim"])
