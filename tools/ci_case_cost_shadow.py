#!/usr/bin/env python3
"""Exercise the original L2 suite and measure compile/link separately. Never a required check."""
import json
import os
from pathlib import Path
import re
import shlex
import subprocess
import time

ROOT = Path(__file__).resolve().parent.parent
os.chdir(ROOT)
OUT = ROOT / "target/ci-case-cost"
OUT.mkdir(parents=True, exist_ok=True)

def original_l2():
    prefix = 'step "L2 仿真场景"'
    lines = [line for line in (ROOT / "tools/ci.sh").read_text().splitlines() if line.startswith(prefix)]
    if len(lines) != 1:
        raise RuntimeError("Cannot recover exactly one original L2 suite")
    argv = shlex.split(lines[0])[2:]
    if argv[:3] != ["cargo", "test", "--quiet"] or argv[-2:] != ["--", "sim"]:
        raise RuntimeError("Unexpected original L2 invocation")
    middle = argv[3:-2]
    if not middle or len(middle) % 2 or any(x != "--test" for x in middle[::2]):
        raise RuntimeError("Unexpected L2 test target parameters")
    names = middle[1::2]
    if len(set(names)) != len(names) or any(not re.fullmatch(r"[a-z0-9_]+", x) for x in names):
        raise RuntimeError("Expected unique L2 test target identifiers")
    return names

def measure(name, argv):
    log = OUT / (name + ".log")
    start = time.monotonic()
    with log.open("w") as out:
        result = subprocess.run(argv, stdout=out, stderr=subprocess.STDOUT, check=False)
    elapsed = round(time.monotonic() - start, 3)
    summary = {"step": name, "elapsed_s": elapsed, "status": result.returncode}
    print("CI_CASE_COST " + json.dumps(summary), flush=True)
    if result.returncode:
        print(log.read_text(errors="replace")[-6000:], flush=True)
    return summary

names = original_l2()
sha = subprocess.check_output(["git", "rev-parse", "HEAD"], text=True).strip()
print("CI_CASE_COST_BASE " + json.dumps({"sha": sha, "targets": names}), flush=True)
rows = [
    measure("sanity", ["python3", "tools/check.py"]),
    measure("sanity_self_test", ["python3", "tools/check.py", "--self-test"]),
]
specs = [part for name in names for part in ("--test", name)]
rows.append(measure("compile_link", ["cargo", "test", "--locked", "--no-run", "--timings", *specs]))
if rows[-1]["status"] == 0:
    for name in names:
        rows.append(measure(name, ["cargo", "test", "--locked", "--test", name, "--", "sim"]))
(OUT / "summary.json").write_text(json.dumps({"sha": sha, "targets": names, "steps": rows}, indent=2) + "\n")
raise SystemExit(int(any(row["status"] for row in rows)))
