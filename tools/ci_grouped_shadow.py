#!/usr/bin/env python3
"""Branch-only same-runner warm-cache shadow; never substitutes for CI."""
from __future__ import annotations

import argparse
from datetime import datetime
import json
import os
from pathlib import Path
import platform
import sys
import time

import ci_artifact_pilot as p

ROLES = ("traditional-sim", "traditional-real", "grouped")
MODES = ("sim", "real")


def identity(local=False):
    env = {k: os.environ.get(k) for k in p.ENV_KEYS}
    for key, value in p.REQUIRED_ENV.items():
        if env[key] != value:
            raise RuntimeError(f"unexpected profile environment {key}")
    for key in p.ENV_KEYS:
        if key not in p.REQUIRED_ENV and key != "RUSTC_WRAPPER" and env[key] not in (None, ""):
            raise RuntimeError(f"unexpected compiler environment {key}")
    if env["RUSTC_WRAPPER"] not in (None, "", "sccache"):
        raise RuntimeError("unexpected compiler wrapper")
    if any(k.startswith(("CARGO_PROFILE_", "CARGO_TARGET_")) and k not in p.ENV_KEYS for k in os.environ):
        raise RuntimeError("unrecorded cargo profile/target override")
    if not os.environ.get("ImageOS") or not os.environ.get("ImageVersion"):
        raise RuntimeError("hosted image identity required")
    if os.environ.get("SCCACHE_GHA_ENABLED") != (None if local else "true"):
        raise RuntimeError("unexpected compiler-cache backend configuration")
    if p.checked(["git", "status", "--porcelain", "--untracked-files=no"]):
        raise RuntimeError("tracked checkout dirty")
    # Normalize only equivalent unset/empty wrapper; never erase enabled wrapper.
    env["RUSTC_WRAPPER"] = env["RUSTC_WRAPPER"] or ""
    return {
        "checkout": p.checked(["git", "rev-parse", "HEAD"]),
        "tree": p.checked(["git", "rev-parse", "HEAD^{tree}"]),
        "root": str(p.ROOT), "lock_sha256": p.sha(p.ROOT/"Cargo.lock"),
        "rustc": p.checked(["rustc", "-vV"]), "cargo": p.checked(["cargo", "-V"]),
        "machine": platform.machine(), "libc": list(platform.libc_ver()),
        "runner_os": os.environ["ImageOS"], "runner_image": os.environ["ImageVersion"],
        "cargo_command": p.CARGO, "profile": "dev/default workspace, no feature override",
        "environment": env, "sccache_config": os.environ.get("SCCACHE_GHA_ENABLED"),
        "sccache_version": p.checked(["sccache", "--version"]) if env["RUSTC_WRAPPER"] else None,
    }


def cache_snapshot(enabled):
    if not enabled:
        return None
    try:
        result, _ = p.command(["sccache", "--show-stats", "--stats-format=json"])
        if result.returncode:
            return None
        return json.loads(result.stdout)
    except (ValueError, OSError):
        return None


def rust_count(snapshot, name):
    if not isinstance(snapshot, dict):
        return None
    stats = snapshot.get("stats")
    if not isinstance(stats, dict) or not isinstance(stats.get(name), dict):
        return None
    values = stats[name].get("counts")
    if not isinstance(values, dict):
        return None
    v = values.get("Rust", 0)
    return v if type(v) is int and v >= 0 else None


def cache_delta(start, end):
    deltas = []
    for name in ("cache_hits", "cache_misses"):
        a, b = rust_count(start, name), rust_count(end, name)
        if a is None or b is None or b < a:
            return None
        deltas.append(b-a)
    hit, miss = deltas
    return {"rust_hits": hit, "rust_misses": miss,
            "hit_rate": hit/(hit+miss) if hit+miss else None}


def assert_unchanged(m):
    if any(p.sha(p.ROOT/rel) != meta["sha256"] for rel, meta in m["files"].items()):
        raise RuntimeError("artifact changed during execution")


def execute(role, report, identity_fn=None):
    ident = (identity_fn or identity)()
    report["identity"] = ident
    report["cache_policy"] = {
        "registry_restore_hit": os.environ.get("SHADOW_REGISTRY_HIT", "unknown"),
        "target_restore_hit": os.environ.get("SHADOW_TARGET_HIT", "unknown"),
        "compiler_wrapper": ident["environment"]["RUSTC_WRAPPER"],
        "registry_target_restore_only": True,
    }
    enabled = bool(ident["environment"]["RUSTC_WRAPPER"])
    report["cache_before"] = cache_snapshot(enabled)
    try:
        if role == "grouped":
            items, _ = p.cargo_run(["--no-run"], report)
            m = p.manifest(items, ident)
            report["manifest"] = m
            errors = []
            for mode in MODES:
                try:
                    assert_unchanged(m)
                    if mode == "real":
                        p.setcap(m["helper"])
                    report["results"][mode], report["test_s"][mode] = p.run_direct(m["test"], mode)
                    assert_unchanged(m)
                    if mode == "real" and "cap_net_admin=ep" not in p.checked(["getcap", str(p.ROOT/m["helper"])]):
                        raise RuntimeError("real helper capability lost")
                except Exception as exc:
                    errors.append(f"{mode}: {exc}")
            if errors:
                raise RuntimeError("; ".join(errors))
        else:
            mode = role.removeprefix("traditional-")
            if mode == "real":
                items, _ = p.cargo_run(["--no-run"], report)
                test, helper = p.artifact_paths(items)
                prior = {rel: p.sha(p.ROOT/rel) for rel in (test, helper)}
                p.setcap(helper)
            items, output = p.cargo_run(["--", mode, "--format", "pretty"], report)
            m = p.manifest(items, ident)
            if mode == "real":
                if {rel: p.sha(p.ROOT/rel) for rel in (m["test"], m["helper"])} != prior:
                    raise RuntimeError("traditional real helper/test changed after prebuild")
                if "cap_net_admin=ep" not in p.checked(["getcap", str(p.ROOT/m["helper"])]):
                    raise RuntimeError("traditional helper capability lost")
            report["manifest"] = m
            report["results"][mode] = p.parse_results(output, mode)
    finally:
        report["cache_after"] = cache_snapshot(enabled)
        report["cache_delta"] = cache_delta(report["cache_before"], report["cache_after"])


def compare(reports):
    by = {r["role"]: r for r in reports}
    if len(reports) != 3 or set(by) != set(ROLES) or any(r.get("status") != "PASS" for r in reports):
        raise RuntimeError("missing or failed shadow evidence")
    shared = by["grouped"]
    if any(r["identity"] != shared["identity"] for r in reports):
        raise RuntimeError("different source/toolchain/profile/cache wrapper identity")
    if [len(by[x]["cargo"]) for x in ROLES] != [1, 2, 1]:
        raise RuntimeError("compile-once contract violated")
    if set(shared["results"]) != set(MODES):
        raise RuntimeError("grouped test inventory incomplete")
    for mode in MODES:
        legacy = by["traditional-"+mode]
        if set(legacy["results"]) != {mode} or legacy["results"][mode] != shared["results"][mode]:
            raise RuntimeError("baseline and grouped results differ")
        rows = shared["results"][mode]
        if sorted(x[0] for x in rows) != p.expected_names(mode) or any(x[1] != "ok" for x in rows):
            raise RuntimeError("missing, skipped or failed selected test")
        if legacy["manifest"]["runtime_libraries"] != shared["manifest"]["runtime_libraries"]:
            raise RuntimeError("runtime library hashes differ")
        if legacy["manifest"]["inventory"] != shared["manifest"]["inventory"]:
            raise RuntimeError("manifest inventory differs")
    cache = {r["role"]: {"policy": r["cache_policy"], "delta": r["cache_delta"]} for r in reports}
    def restore_comparable(key):
        hits = {r["cache_policy"].get(key) for r in reports}
        return len(hits) == 1 and next(iter(hits)) in ("true","false")
    rates = [r["cache_delta"].get("hit_rate") if isinstance(r["cache_delta"],dict) else None for r in reports]
    # Descriptive cache-comparability label only; no test or release gate depends on it.
    high_hits = all(isinstance(rate,(int,float)) and not isinstance(rate,bool) and 0.9 <= rate <= 1 for rate in rates)
    return {
        "status": "PASS", "checkout": shared["identity"]["checkout"],
        "traditional_cargo_invocations": 3, "grouped_cargo_invocations": 1,
        "traditional_worker_s": sum(by["traditional-"+mode]["wall_s"] for mode in MODES),
        "traditional_critical_s": max(by["traditional-"+mode]["wall_s"] for mode in MODES),
        "grouped_worker_s": shared["wall_s"], "grouped_critical_s": shared["wall_s"],
        "registry_restore_comparable": restore_comparable("registry_restore_hit"),
        "target_restore_comparable": restore_comparable("target_restore_hit"),
        "compiler_high_hit_comparable": high_hits and max(rates)-min(rates) <= 0.05,
        "cache": cache, "reports": reports,
    }


def job_metrics(jobs):
    """Exact same-run actual job durations, ignoring billed-minute rounding."""
    expected = {f"shadow ({role})" for role in ROLES} | {"compare"}
    names = [j["name"] for j in jobs]
    if len(names) != len(set(names)) or set(names) != expected:
        raise ValueError("actual shadow job inventory mismatch")
    def ts(value):
        if not isinstance(value,str):
            raise ValueError("missing timestamp")
        t = datetime.fromisoformat(value.replace("Z","+00:00"))
        if t.tzinfo is None:
            raise ValueError("timestamp lacks timezone")
        return t
    result, intervals = {}, {}
    for job in jobs:
        name = job["name"]
        if job.get("status") != "completed":
            raise ValueError("job incomplete")
        start, end = ts(job.get("started_at")), ts(job.get("completed_at"))
        if end < start:
            raise ValueError("negative job duration")
        wanted = ({"Download shadow receipts","Compare fresh execution and cache evidence","Upload shadow comparison"}
                  if name=="compare" else {"Restore production registry cache","Restore production target cache",
                  "Install production compiler cache","Probe compiler cache before starting build",
                  "Execute exact shadow arm","Upload shadow receipt"})
        durations = {}
        for step in job.get("steps",[]):
            label=step.get("name")
            if label not in wanted:
                continue
            if label in durations:
                raise ValueError("duplicate step")
            a,b=ts(step.get("started_at")),ts(step.get("completed_at"))
            # Hosted step timestamps have second resolution; require containment.
            if not start <= a <= b <= end:
                raise ValueError("step timestamps outside job")
            durations[label]={"seconds":(b-a).total_seconds(),"conclusion":step.get("conclusion")}
        if job.get("conclusion")=="success" and set(durations)!=wanted:
            raise ValueError("missing successful job step timings")
        # Compiler cache install has explicit continue-on-error, so measure it,
        # but do not demand success; actual wrapper/cache observations decide.
        if job.get("conclusion")=="success" and any(
            value["conclusion"]!="success" for label,value in durations.items()
            if label!="Install production compiler cache"):
            raise ValueError("required step did not succeed")
        result[name]={"id":job["id"],"conclusion":job.get("conclusion"),
                      "wall_s":(end-start).total_seconds(),"steps":durations}
        intervals[name]=(start,end)
    def group(names):
        worker = sum(result[n]["wall_s"] for n in names)
        return {"worker_s":worker,"runner_minutes":worker/60,
                "observed_elapsed_s":(max(intervals[n][1] for n in names)-min(intervals[n][0] for n in names)).total_seconds()}
    return {"jobs":result,"traditional":group(["shadow (traditional-sim)","shadow (traditional-real)"]),
            "grouped":group(["shadow (grouped)"]),"compare_wall_s":result["compare"]["wall_s"],
            "all_jobs_success":all(r["conclusion"]=="success" for r in result.values())}


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("role", choices=(*ROLES,"compare","job-metrics"))
    ap.add_argument("--report",type=Path,required=True)
    ap.add_argument("--reports",type=Path,nargs="*")
    ap.add_argument("--jobs-json",type=Path)
    args=ap.parse_args()
    if args.role=="job-metrics":
        if args.jobs_json is None: ap.error("actual GitHub jobs JSON required")
        data=json.loads(args.jobs_json.read_text())
        result=job_metrics(data["jobs"] if isinstance(data,dict) else data)
        args.report.write_text(json.dumps(result,indent=2)+"\n")
        print(json.dumps(result,indent=2))
        return
    if args.role=="compare":
        result=compare([json.loads(x.read_text()) for x in args.reports or []])
        args.report.write_text(json.dumps(result,indent=2)+"\n")
        print(json.dumps({k:v for k,v in result.items() if k!="reports"},indent=2))
        return
    report={"role":args.role,"status":"FAIL","cargo":[],"results":{},"test_s":{}}
    start=time.monotonic()
    try:
        execute(args.role,report)
        report["status"]="PASS"
    except Exception as exc:
        report["error"]=str(exc)
        raise
    finally:
        report["wall_s"]=round(time.monotonic()-start,3)
        args.report.parent.mkdir(parents=True,exist_ok=True)
        args.report.write_text(json.dumps(report,indent=2)+"\n")


if __name__=="__main__":
    main()
