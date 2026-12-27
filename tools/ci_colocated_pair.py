#!/usr/bin/env python3
"""Diagnostic-only, two original CI groups on one runner vs independent runners.

Only output flags differ: --quiet is removed to observe named libtest events;
--message-format=json records Cargo compiler-artifact freshness. No test filter,
target, profile, feature, command ordering, or original real capability setup
is changed. The original ci.sh invokes all original steps through a substituted
measurement hook; original source on disk is not modified.
"""
import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import tempfile
import time

ROOT = Path(__file__).resolve().parent.parent
GROUPS = ("l2-sim-a", "l3-real-b")
HOOK = "source tools/ci_compile_evidence.sh"
REPLACEMENT = 'run_ci_command() { python3 -B tools/ci_colocated_pair.py command "$@"; }'
WORKER = "R261 真实本机 worker 回执"
REAL = "L3 真实场景 B"
ART = "compiler-artifact"
TEST_LINE = re.compile(r"^test (.+?) \.\.\. (ok|FAILED|ignored)(?:[, ].*)?$")
RUN_LINE = re.compile(r"^\s*Running tests/\S+ \(([^()]+)\)\s*$")
SUM_LINE = re.compile(r"^test result: ok\. (\d+) passed; 0 failed; (\d+) ignored;")

def require(ok, msg):
    if not ok:
        raise RuntimeError(msg)

def check(argv, cwd=ROOT):
    return subprocess.check_output(argv, cwd=cwd, text=True).strip()

def output_digest(p):
    return hashlib.sha256(p.read_bytes()).hexdigest()

def expected_steps(group):
    from ci_shards import SHARD_STEPS, coverage_errors
    require(group in GROUPS and not coverage_errors(), "unknown group or shard drift")
    return list(SHARD_STEPS[group])

def instrument_script(source):
    require(source.count(HOOK) == 1, "original hook drift")
    return source.replace(HOOK, REPLACEMENT)

def parse_events(lines):
    compiled = []
    runs = []
    markers = []
    current = None
    for line in lines:
        if line.startswith("{"):
            try:
                row = json.loads(line)
            except ValueError:
                row = {}
            if row.get("reason") == ART:
                require(type(row.get("fresh")) is bool, "invalid freshness")
                compiled.append(row)
            continue
        m = RUN_LINE.fullmatch(line)
        if m:
            current = dict(exe=str((ROOT / m[1]).resolve()), tests={}, summary=None)
            runs.append(current)
        elif (m := TEST_LINE.fullmatch(line)):
            require(current is not None and m[1] not in current["tests"], "ambiguous test output")
            current["tests"][m[1]] = m[2]
        elif (m := SUM_LINE.match(line)):
            require(current is not None and current["summary"] is None, "ambiguous summary")
            current["summary"] = [int(m[1]), int(m[2])]
        elif line.startswith("PASS: "):
            markers.append(line)
    return compiled, runs, markers

def expected_targets(argv):
    return [argv[i+1] for i, x in enumerate(argv[:-1]) if x == "--test"]

def list_names(exe, cwd, filters, ignored=False):
    cmd = [exe, *filters, "--list", "--format", "terse"]
    if ignored:
        cmd.append("--ignored")
    lines = check(cmd, cwd).splitlines()
    names = [x[:-6] for x in lines if x.endswith(": test")]
    require(len(names) == len(set(names)), "duplicate list item")
    return set(names)

def selected_inventory(argv, metadata=None):
    targets = expected_targets(argv)
    require(targets and len(targets) == len(set(targets)), "missing or duplicate selected targets")
    prefix = argv[:argv.index("--")] if "--" in argv else argv
    opts = prefix[2:]
    packages = []
    i = 0
    while i < len(opts):
        opt = opts[i]
        if opt in ("-p", "--package", "--test"):
            require(i + 1 < len(opts), "missing selection value")
            if opt != "--test":
                packages.append(opts[i+1])
            i += 2
        elif opt in ("--quiet", "--locked", "--no-run"):
            i += 1
        else:
            raise RuntimeError("unsupported package selection")
    if metadata is None:
        metadata = json.loads(check(["cargo","metadata","--locked","--no-deps","--format-version=1"]))
    members = set(metadata["workspace_members"])
    rows = [p for p in metadata["packages"] if p["id"] in members]
    if packages:
        require(len(packages)==len(set(packages)), "duplicate explicit package")
        rows = [p for p in rows if p["name"] in packages]
        require(sorted(p["name"] for p in rows)==sorted(packages), "unknown or ambiguous explicit package")
    else:
        defaults = set(metadata["workspace_default_members"])
        rows = [p for p in rows if p["id"] in defaults]
        require({p["id"] for p in rows}==defaults, "incomplete default membership")
    selected = {}
    for p in rows:
        for t in p["targets"]:
            if t["kind"]==["test"] and t["name"] in targets:
                require(not t.get("required-features"), "feature-dependent test selection unsupported")
                key = (p["id"],t["name"])
                require(key not in selected, "duplicate metadata target")
                selected[key] = (p["manifest_path"],t["src_path"])
    require({k[1] for k in selected}==set(targets), "missing target in selected packages")
    return selected

def validate_tests(compiled, runs, argv, inventory=list_names, metadata=None):
    expected_targets_by_package = selected_inventory(argv, metadata)
    selected = {}
    exe_paths = set()
    for e in compiled:
        t = e.get("target", {})
        if e.get("executable") and t.get("kind") == ["test"] and e.get("profile",{}).get("test"):
            key = (e.get("package_id"),t.get("name"))
            require(key not in selected and e["executable"] not in exe_paths, "duplicate Cargo executable identity")
            require(key in expected_targets_by_package and
                    (e.get("manifest_path"),t.get("src_path"))==expected_targets_by_package[key], "foreign Cargo target identity")
            selected[key] = e
            exe_paths.add(e["executable"])
    require(set(selected) == set(expected_targets_by_package), "Cargo target inventory mismatch")
    require(len(runs) == len(selected), "missing test executable execution")
    by_exe = {r["exe"]: r for r in runs}
    require(len(by_exe) == len(runs), "repeated executable")
    filters = argv[argv.index("--")+1:] if "--" in argv else []
    out = {}
    for (package,name), e in selected.items():
        p = Path(e["executable"])
        require(p.is_absolute() and p.resolve() == p and p.is_file() and p.is_relative_to(ROOT/"target"), "unsafe executable")
        cwd = Path(e["manifest_path"]).resolve().parent
        require(cwd.is_relative_to(ROOT), "foreign manifest")
        r = by_exe.pop(str(p), None)
        require(r is not None, "selected executable not run")
        names = inventory(str(p), cwd, filters)
        ignored = inventory(str(p), cwd, filters, True)
        require(ignored <= names, "inconsistent inventory")
        expected = {n: "ignored" if n in ignored else "ok" for n in names}
        require(r["tests"] == expected and r["summary"] == [len(names-ignored),len(ignored)], "fresh test receipt mismatch")
        out[json.dumps([package,name],separators=(",",":"))] = expected
    require(not by_exe, "unexpected executed target")
    return out

def command(name, argv):
    start = time.monotonic()
    is_cargo = argv[0] == "cargo"
    actual = list(argv)
    if is_cargo:
        require(argv[1] in ("build","test") and not any(x.startswith("--message-format") for x in argv), "unsupported command")
        actual.remove("--quiet")
        pos = actual.index("--") if "--" in actual else len(actual)
        actual.insert(pos, "--message-format=json")
    if name == REAL:
        require("cap_net_admin=ep" in check(["getcap","target/debug/nexus"]), "real helper capability missing")
    p = subprocess.run(actual, cwd=ROOT, text=True, stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
    lines = p.stdout.splitlines()
    # Keep original output on failure; normal successful measurement uses only
    # validated names and counts (not Cargo paths, arbitrary subprocess output).
    if p.returncode:
        print(p.stdout)
        raise RuntimeError("original command failed")
    compiled, runs, markers = parse_events(lines)
    row = dict(name=name, argv=argv, status=0, elapsed_s=round(time.monotonic()-start,3),
               cargo=is_cargo, fresh=sum(e["fresh"] for e in compiled), nonfresh=sum(not e["fresh"] for e in compiled))
    if is_cargo:
        require(compiled, "missing compiler artifacts")
        if argv[1] == "test" and "--no-run" not in argv:
            row["tests"] = validate_tests(compiled,runs,argv)
        else:
            require(not runs, "unexpected test run in build")
    else:
        require(name == WORKER and not runs and not compiled, "unexpected non-Cargo step")
        required = {
            "PASS: real local worker success, failed exit, renewed long task, lost heartbeat, no duplicate, restart",
            "PASS: metadata pages traverse oversized local/remote lists in order, remote pages isolate owners",
            "PASS: oversized legacy list rejected, remote ownership filter preserved, task status intact",
            "PASS: real remote owner replacement, same-key isolation, revoked queued job quarantined, new owner result",
            "PASS: default direct queue accepts 32 max-size inputs without opt-in",
            "PASS: explicit CLI quota threshold after restart, retained same-key retry, accepted max-size settlement, no eviction",
        }
        require(set(markers)==required and len(markers)==len(required), "worker actual receipts incomplete")
        row["worker_proofs"] = sorted(required)
    target = Path(os.environ["PAIR_COMMAND_LOG"])
    with target.open("a", encoding="utf-8") as f:
        f.write(json.dumps(row,ensure_ascii=False)+"\n")
    print("PAIR_STEP_PASS", name, row["fresh"],row["nonfresh"])

def validate_group(group, rows, timings):
    expected = expected_steps(group)
    require([r["name"] for r in rows] == expected and [r["name"] for r in timings] == expected, "shard step omission/reorder")
    for r,t in zip(rows,timings):
        require(r["status"]==t["status"]==0 and r["argv"]==t["command"], "command timing mismatch")
    require(sum(z=="ok" for r in rows for ts in r.get("tests",{}).values() for z in ts.values())>0,"no fresh Rust tests")
    return rows

def identity():
    return dict(head=check(["git","rev-parse","HEAD"]),tree=check(["git","rev-parse","HEAD^{tree}"]),
                rustc=check(["rustc","-vV"]),cargo=check(["cargo","-V"]), image=os.environ["ImageVersion"],
                imageos=os.environ["ImageOS"], arch=os.environ["RUNNER_ARCH"],
                profile={x: os.environ[x] for x in ["CARGO_INCREMENTAL","CARGO_PROFILE_DEV_DEBUG","CARGO_TERM_COLOR"]},
                lock=output_digest(ROOT/"Cargo.lock"),ci_sh=output_digest(ROOT/"tools/ci.sh"),
                registry_cache=os.environ.get("PAIR_REGISTRY_CACHE",""))

def run(group_names, dest):
    require(os.environ["GITHUB_REPOSITORY"]=="medivhc/nexus-next" and os.environ["GITHUB_EVENT_NAME"]=="push"
            and os.environ["GITHUB_REF"]=="refs/heads/diagnostic/ci-colocated-shard-pair"
            and os.environ["GITHUB_RUN_ATTEMPT"]=="1", "diagnostic context mismatch")
    require(check(["git","rev-parse","HEAD"])==os.environ["GITHUB_SHA"], "wrong checkout")
    require(not check(["git","status","--porcelain","--untracked-files=all"]) and not (ROOT/"target").exists(), "cold target required")
    require(not any(k in os.environ for k in ("RUSTC_WRAPPER","CARGO_TARGET_DIR","CARGO_BUILD_TARGET","RUSTFLAGS")), "unexpected build environment")
    require(os.getuid()!=0 and subprocess.run(["sudo","-n","true"]).returncode==0, "original real runner requires sudo")
    source=instrument_script((ROOT/"tools/ci.sh").read_text())
    report=dict(schema=1,identity=identity(),groups={},run_id=os.environ["GITHUB_RUN_ID"],attempt=1)
    wall=time.monotonic()
    for group in group_names:
        cmdlog=dest.parent/(group+"-commands.jsonl")
        timings=dest.parent/(group+"-timings.jsonl")
        log=dest.parent/(group+"-last.log")
        require(not any(x.exists() for x in (cmdlog,timings,log)), "previous receipts present")
        # The worker fixture nests remote-owner/replacement/data/ctl.sock.
        # RUNNER_TEMP/pair-measure/... crosses Linux sun_path (107 pathname bytes).
        # Use a private, unique, short directory and clean it after each group.
        with tempfile.TemporaryDirectory(prefix="nxp-", dir="/tmp") as scratch:
            env=dict(os.environ, TMPDIR=scratch, NEXUS_CI_GROUP=group,NEXUS_CI_PR_MODE="0",NEXUS_CI_LOG=str(log),
                     NEXUS_CI_TIMINGS=str(timings),PAIR_COMMAND_LOG=str(cmdlog))
            p=subprocess.run(["bash","-c",source,"tools/ci.sh"],cwd=ROOT,env=env)
            require(p.returncode==0, "ci.sh failed")
        rows=[json.loads(x) for x in cmdlog.read_text().splitlines()]
        times=[json.loads(x) for x in timings.read_text().splitlines()]
        report["groups"][group]=validate_group(group,rows,times)
    report["elapsed_s"]=round(time.monotonic()-wall,3)
    dest.write_text(json.dumps(report,sort_keys=True,ensure_ascii=False)+"\n")

def compare(sim,real,pair):
    require(sim["identity"]==real["identity"]==pair["identity"],"identity or registry cache differs")
    require(sim["run_id"]==real["run_id"]==pair["run_id"] and all(x["attempt"]==1 for x in (sim,real,pair)), "foreign receipts")
    require(set(sim["groups"])=={GROUPS[0]} and set(real["groups"])=={GROUPS[1]} and set(pair["groups"])==set(GROUPS),"group mismatch")
    for g, independent in zip(GROUPS,(sim,real)):
        old,new=independent["groups"][g],pair["groups"][g]
        require([r["name"] for r in old]==[r["name"] for r in new]==expected_steps(g),"missing step")
        for a,b in zip(old,new):
            for k in ("name","argv","status","cargo","tests","worker_proofs"):
                require(a.get(k)==b.get(k), "non-equivalent fresh execution")
    def stats(receipts):
        rows=[r for x in receipts for group in x["groups"].values() for r in group]
        return dict(cargo_calls=sum(r["cargo"] for r in rows),fresh=sum(r["fresh"] for r in rows),
                    nonfresh=sum(r["nonfresh"] for r in rows),elapsed_s=sum(x["elapsed_s"] for x in receipts),
                    fresh_tests=sum(z=="ok" for r in rows for ts in r.get("tests",{}).values() for z in ts.values()))
    return dict(status="PASS",traditional=stats((sim,real)),colocated=stats((pair,)))

def main():
    ap=argparse.ArgumentParser()
    sub=ap.add_subparsers(dest="mode",required=True)
    c=sub.add_parser("command");c.add_argument("name");c.add_argument("argv",nargs=argparse.REMAINDER)
    r=sub.add_parser("run");r.add_argument("arm",choices=("sim","real","pair"));r.add_argument("receipt",type=Path)
    v=sub.add_parser("compare");v.add_argument("receipts",nargs=3,type=Path)
    a=ap.parse_args()
    if a.mode=="command": command(a.name,a.argv)
    elif a.mode=="run": run({"sim":GROUPS[:1],"real":GROUPS[1:],"pair":GROUPS}[a.arm],a.receipt)
    else: print(json.dumps(compare(*(json.loads(p.read_text()) for p in a.receipts))))
if __name__=="__main__":
    main()
