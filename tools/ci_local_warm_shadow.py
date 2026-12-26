#!/usr/bin/env python3
"""Controlled same-runner local compiler-cache shadow; no production gate changes."""
from __future__ import annotations

import argparse
import hashlib
import json
import os
from pathlib import Path
import shutil
import tempfile
import time

import ci_artifact_pilot as p
import ci_grouped_shadow as g

# Fixed in advance, not chosen after seeing results. All roles are sequential.
ORDER = ("traditional-sim", "grouped", "traditional-real")


def reset_target(root):
    target = root / "target"
    if root.resolve() != root or target.is_symlink():
        raise RuntimeError("unsafe target root")
    if p.checked(["git", "ls-files", "--", "target"], root):
        raise RuntimeError("target contains tracked files")
    if target.exists():
        if not target.is_dir() or not shutil.rmtree.avoids_symlink_attacks:
            raise RuntimeError("unsafe target deletion")
        shutil.rmtree(target)
    if target.exists() or target.is_symlink():
        raise RuntimeError("target not cleared")


def fingerprint(directory):
    digest = hashlib.sha256()
    count = size = 0
    for path in sorted(directory.rglob("*")):
        if path.is_symlink():
            raise RuntimeError("unexpected cache symlink")
        if path.is_dir():
            continue
        if not path.is_file():
            raise RuntimeError("unexpected cache special file")
        n = path.stat().st_size
        row = [path.relative_to(directory).as_posix(), n, p.sha(path)]
        digest.update(json.dumps(row, separators=(",", ":")).encode() + b"\n")
        count += 1
        size += n
    if not count:
        raise RuntimeError("empty compiler cache snapshot")
    return {"sha256": digest.hexdigest(), "files": count, "bytes": size}


def configure_local(cache, config):
    # A clean explicit config plus only local sccache env keys; no remote
    # backend or remote reads/writes even if action injected GHA credentials.
    for name in list(os.environ):
        if name.startswith("SCCACHE_") or name.startswith("AWS_"):
            del os.environ[name]
    config.write_text("")
    os.environ.update(SCCACHE_CONF=str(config), SCCACHE_DIR=str(cache),
                      SCCACHE_CACHE_SIZE="8G", SCCACHE_SERVER_PORT="42337",
                      RUSTC_WRAPPER="sccache")
    os.environ["SHADOW_REGISTRY_HIT"] = "seeded-local-same-runner"
    os.environ["SHADOW_TARGET_HIT"] = "false"


def assert_local(cache):
    output = p.checked(["sccache", "--show-stats"])
    location = [line for line in output.splitlines() if line.startswith("Cache location")]
    if len(location) != 1 or location[0].split("Local disk:",1)[-1].strip().strip('"') != str(cache):
        raise RuntimeError("compiler cache backend is not verified local disk")
    return location[0]


def zero_stats():
    p.checked(["sccache", "--zero-stats"])
    stats = g.cache_snapshot(True)
    if not isinstance(stats, dict) or any(g.rust_count(stats, k) != 0 for k in ("cache_hits", "cache_misses")):
        raise RuntimeError("compiler stats did not reset")
    return stats


def compare(reports):
    result = g.compare(reports)
    rows = [r["cache_delta"] for r in reports]
    rates = [r.get("hit_rate") if isinstance(r, dict) else None for r in rows]
    denominators = [r["rust_hits"]+r["rust_misses"] if isinstance(r, dict) else 0 for r in rows]
    first = [r["cargo"][0] for r in reports]
    nonfresh = [r["not_fresh"] for r in first]
    fresh = [r["fresh"] for r in first]
    real = next(r for r in reports if r["role"]=="traditional-real")["cargo"][1]
    parity = (all(type(x) in (float,int) and .95 <= x <= 1 for x in rates)
              and max(rates)-min(rates) <= .02
              and len(set(denominators))==1 and denominators[0]>0
              and len(set(nonfresh))==1 and nonfresh[0]>0 and fresh==[0,0,0]
              and real["fresh"]==nonfresh[0] and real["not_fresh"]==0)
    result["local_warm_comparable"] = parity
    result["measurement_order"] = list(ORDER)
    result["rust_cache_denominators"] = denominators
    result["first_cargo_nonfresh"] = nonfresh
    result["baseline_estimated_critical_s"] = result.pop("traditional_critical_s")
    result["sequential_measurement_not_parallel"] = True
    result["binary_hashes_by_role"] = {r["role"]: {n: v["sha256"] for n,v in r["manifest"]["files"].items()} for r in reports}
    if not parity:
        result["performance_conclusion"] = "inconclusive: local warm parity not established"
    else:
        result["performance_conclusion"] = "paired local warm timing only, not production parallel/queue"
    return result


def run(report):
    if os.environ.get("GITHUB_ACTIONS") != "true" or Path(os.environ.get("GITHUB_WORKSPACE","")).resolve() != p.ROOT:
        raise RuntimeError("requires isolated hosted checkout")
    if not os.environ.get("RUNNER_TEMP") or not os.environ.get("ImageOS"):
        raise RuntimeError("requires fresh hosted runner")
    if (p.ROOT/"target").exists() or (p.ROOT/"target").is_symlink():
        raise RuntimeError("initial target must be absent")
    with tempfile.TemporaryDirectory(prefix="nexus-warm-shadow-",dir=os.environ["RUNNER_TEMP"]) as tmp:
        base=Path(tmp).resolve()
        active=base/"active"
        seed=base/"seed"
        config=base/"sccache.toml"
        active.mkdir()
        configure_local(active,config)
        ident=g.identity(local=True)
        if "sccache" != ident["environment"]["RUSTC_WRAPPER"]:
            raise RuntimeError("required local wrapper missing")
        # Dedicated port on a fresh isolated runner; require server start,
        # never silently reuse a remote-backed server/fallback.
        def start():
            p.checked(["sccache","--start-server"])
            return assert_local(active)
        def stop():
            p.checked(["sccache","--stop-server"])
        seed_started=time.monotonic()
        seed_location=start()
        try:
            before=zero_stats()
            seed_report={"cargo":[],"local_cache_location":seed_location}
            items,_=p.cargo_run(["--no-run"],seed_report)
            seed_report["manifest"]=p.manifest(items,ident)
            seed_report["cache_after"]=g.cache_snapshot(True)
            seed_report["cache_delta"]=g.cache_delta(before,seed_report["cache_after"])
        finally:
            stop()
        seed_report["wall_s"]=round(time.monotonic()-seed_started,3)
        active.rename(seed)
        snapshot=fingerprint(seed)
        seed_report["snapshot"]=snapshot
        report["seed"]=seed_report
        report["identity"]=ident
        report["roles"]=[]
        for role in ORDER:
            prep=time.monotonic()
            reset_target(p.ROOT)
            if active.exists():
                shutil.rmtree(active)
            shutil.copytree(seed,active)
            if fingerprint(active)!=snapshot or fingerprint(seed)!=snapshot:
                raise RuntimeError("local cache clone differs from immutable seed")
            location=start()
            try:
                zero_stats()
                start_measure=time.monotonic()
                arm={"role":role,"cargo":[],"results":{},"test_s":{},"status":"FAIL",
                     "local_cache_location":location,"seed_fingerprint":snapshot,
                     "prep_s":round(start_measure-prep,3)}
                report["roles"].append(arm)
                g.execute(role,arm,identity_fn=lambda:g.identity(local=True))
                arm["wall_s"]=round(time.monotonic()-start_measure,3)
                arm["status"]="PASS"
                assert_local(active)
            finally:
                stop()
            if fingerprint(seed)!=snapshot:
                raise RuntimeError("immutable seed changed")
        report["comparison"]=compare(report["roles"])
        report["status"]="PASS"
        print(json.dumps({**{k:v for k,v in report["comparison"].items() if k!="reports"},
                          "seed_wall_s":seed_report["wall_s"],"seed_snapshot":snapshot,
                          "prep_seconds_by_role":{r["role"]:r["prep_s"] for r in report["roles"]}},indent=2))


def main():
    ap=argparse.ArgumentParser()
    ap.add_argument("--report",type=Path,required=True)
    args=ap.parse_args()
    report={"status":"FAIL"}
    try:
        run(report)
    finally:
        args.report.write_text(json.dumps(report,indent=2)+"\n")


if __name__=="__main__":
    main()
