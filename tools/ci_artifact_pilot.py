#!/usr/bin/env python3
"""One-off hosted compile-once/run-many evidence pilot; never caches a PASS."""
from __future__ import annotations

import argparse
from datetime import datetime
import hashlib
import io
import json
import os
from pathlib import Path
import platform
import re
import shutil
import stat
import subprocess
import sys
import tarfile
import time

TARGET = "drive_sync"
NAMES = (
    "commits_are_replicated_to_the_storage_device",
    "other_devices_read_on_demand",
    "diverged_heads_are_reported_and_merged",
    "agents_need_grants_for_workspaces",
    "merging_diverged_heads_keeps_empty_directories",
    "workspace_discovery_is_read_only_and_distinguishes_unknown",
    "agents_on_one_device_keep_their_changes_apart",
    "two_agents_changing_one_file_get_a_conflict_not_a_lost_update",
)
CARGO = ["cargo", "test", "--locked", "--test", TARGET, "--message-format=json"]
ENV_KEYS = ("CARGO_PROFILE_DEV_DEBUG", "CARGO_INCREMENTAL", "CARGO_TERM_COLOR",
            "CARGO_BUILD_TARGET", "CARGO_TARGET_DIR", "RUSTFLAGS", "CARGO_ENCODED_RUSTFLAGS",
            "RUSTC_WRAPPER", "RUSTC_WORKSPACE_WRAPPER", "NEXUS_SIM_SEEDS", "NEXUS_SIM_SEED",
            "RUST_TEST_THREADS", "RUST_TEST_NOCAPTURE")
REQUIRED_ENV = {"CARGO_PROFILE_DEV_DEBUG": "0", "CARGO_INCREMENTAL": "0", "CARGO_TERM_COLOR": "never"}
ROOT = Path.cwd().resolve()
PACKAGE = ROOT / "crates/nexus-cli"
MAX_MANIFEST = 1024 * 1024

def sha(path):
    with open(path, "rb") as f:
        return hashlib.file_digest(f, "sha256").hexdigest()

def command(argv, cwd=ROOT):
    started = time.monotonic()
    p = subprocess.run(argv, cwd=cwd, text=True, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    return p, round(time.monotonic() - started, 3)

def checked(argv, cwd=ROOT):
    p, _ = command(argv, cwd)
    if p.returncode:
        raise RuntimeError(f"command failed: {argv[0]} ({p.returncode}): {p.stderr[-2000:]}")
    return p.stdout.strip()

def identity():
    env = {key: os.environ.get(key) for key in ENV_KEYS}
    for key,value in REQUIRED_ENV.items():
        if env[key] != value:
            raise RuntimeError(f"unexpected profile environment {key}")
    for key in ENV_KEYS:
        if key not in REQUIRED_ENV and env[key] not in (None, ""):
            raise RuntimeError(f"pilot requires default {key}")
    if any(key.startswith(("CARGO_PROFILE_", "CARGO_TARGET_")) and key not in ENV_KEYS for key in os.environ):
        raise RuntimeError("unrecorded cargo profile/target override")
    if not os.environ.get("ImageOS") or not os.environ.get("ImageVersion"):
        raise RuntimeError("hosted runner image identity required")
    if checked(["git", "status", "--porcelain", "--untracked-files=no"]):
        raise RuntimeError("tracked checkout dirty")
    return {"checkout": checked(["git", "rev-parse", "HEAD"]), "tree": checked(["git", "rev-parse", "HEAD^{tree}"]),
            "root": str(ROOT), "lock_sha256": sha(ROOT/"Cargo.lock"),
            "rustc": checked(["rustc", "-vV"]), "cargo": checked(["cargo", "-V"]),
            "machine": platform.machine(), "libc": list(platform.libc_ver()),
            "runner_os": os.environ.get("ImageOS"), "runner_image": os.environ.get("ImageVersion"),
            "cargo_command": CARGO, "profile": "dev/default workspace, no feature override",
            "environment": env}

def expected_names(which):
    if which not in ("sim", "real"):
        raise ValueError("invalid filter")
    return sorted(f"{name}::{which}" for name in NAMES)

def parse_inventory(stdout, which):
    found = sorted(line[:-6] for line in stdout.splitlines() if line.endswith(": test"))
    if found != expected_names(which):
        raise RuntimeError(f"wrong {which} test inventory: {found!r}")
    return found

def parse_results(stdout, which):
    pairs = re.findall(r"^test (\S+) \.\.\. (ok|FAILED|ignored)(?: .*)?$", stdout, re.M)
    found = sorted(name for name, _ in pairs)
    if found != expected_names(which) or any(status != "ok" for _,status in pairs):
        raise RuntimeError(f"incomplete/failed {which} test results: {pairs!r}")
    return sorted(pairs)

def cargo_run(flags, report):
    argv = CARGO + flags
    p, sec = command(argv)
    items = []
    harness = []
    for line in p.stdout.splitlines():
        try:
            ev = json.loads(line)
        except ValueError:
            harness.append(line)
            continue
        if isinstance(ev, dict) and ev.get("reason") == "compiler-artifact":
            items.append(ev)
    report["cargo"].append({"argv": argv, "wall_s": sec, "returncode": p.returncode,
                            "artifacts": len(items), "fresh": sum(x.get("fresh") is True for x in items),
                            "not_fresh": sum(x.get("fresh") is False for x in items)})
    print(f"cargo wall={sec}s fresh={report['cargo'][-1]['fresh']} nonfresh={report['cargo'][-1]['not_fresh']} exit={p.returncode}")
    if p.stderr:
        print(p.stderr[-5000:])
    output = "\n".join(harness)
    if output:
        print(output[-12000:])
    if p.returncode != 0:
        raise RuntimeError("cargo command failed; no PASS recorded")
    return items, output

def validate_artifact_paths(test, helper):
    """Accept only the two known Cargo compiler-artifact layouts.

    Cargo 1.101 placed this integration executable in the package build
    directory. Require its directory and binary hashes to match; never infer
    an alternate path or search the target tree for executables.
    """
    if not isinstance(test, str) or not isinstance(helper, str):
        raise RuntimeError("invalid artifact path type")
    deps = re.fullmatch(r"target/debug/deps/drive_sync-[0-9a-f]{16}", test)
    build = re.fullmatch(
        r"target/debug/build/nexus-cli/([0-9a-f]{16})/out/drive_sync-\1", test)
    if not (deps or build) or helper != "target/debug/nexus":
        raise RuntimeError(f"invalid artifact path: {test}, {helper}")


def artifact_paths(items):
    def find(name, kind):
        hits = [Path(e["executable"]) for e in items if e.get("executable")
                and e.get("target", {}).get("name") == name and kind in e["target"]["kind"]]
        hits = list(dict.fromkeys(hits))
        if len(hits) != 1:
            raise RuntimeError(f"expected one Cargo executable {name}/{kind}, got {hits}")
        p = hits[0]
        if not p.is_absolute() or p.resolve() != p or not p.is_file():
            raise RuntimeError("unsafe/non-file Cargo executable")
        rel = p.relative_to(ROOT).as_posix()
        return rel
    test = find(TARGET, "test")
    helper = find("nexus", "bin")
    validate_artifact_paths(test, helper)
    return test, helper

def selected_compile_evidence(items, m):
    """Normalized exact Cargo-selected executable metadata for the two binaries."""
    out={}
    for rel in (m["test"], m["helper"]):
        hits=[e for e in items if e.get("executable")==str(ROOT/rel)]
        if len(hits)!=1:
            raise RuntimeError("ambiguous Cargo selected executable")
        row=hits[0]
        # Include compiler profile, feature set and package identity; no
        # inference that the original wider production shard has the same set.
        out[rel]={"package_id":row["package_id"],"target":row["target"],
                  "features":sorted(row["features"]),"profile":row["profile"]}
    return out

def runtime_libraries(paths):
    libs = {}
    for rel in paths:
        p, _ = command(["ldd", str(ROOT/rel)])
        output = p.stdout+p.stderr
        if p.returncode and "not a dynamic executable" not in output:
            raise RuntimeError(f"ldd failed: {rel}")
        if "not found" in output:
            raise RuntimeError(f"missing runtime library: {rel}")
        for line in output.splitlines():
            m = re.search(r"(?:=>\s+|^\s*)(/\S+)\s+\(", line)
            if m:
                path = Path(m.group(1)).resolve()
                libs[str(path)] = sha(path)
    return libs

def inventory(test, which):
    return parse_inventory(checked([str(ROOT/test), which, "--list", "--format", "terse"], PACKAGE), which)

def manifest(items, ident):
    test, helper = artifact_paths(items)
    paths = [test, helper]
    return {"schema": 1, "identity": ident, "test": test, "helper": helper,
            "files": {rel: {"sha256": sha(ROOT/rel), "size": (ROOT/rel).stat().st_size}
                      for rel in paths},
            "runtime_libraries": runtime_libraries(paths),
            "inventory": {mode: inventory(test, mode) for mode in ("sim","real")}}

def setcap(helper):
    checked(["sudo", "-n", "setcap", "cap_net_admin+ep", str(ROOT/helper)])
    if "cap_net_admin=ep" not in checked(["getcap", str(ROOT/helper)]):
        raise RuntimeError("helper capability not installed")

def pack(bundle, m):
    bundle.parent.mkdir(parents=True, exist_ok=True)
    before=time.monotonic()
    data=json.dumps(m, sort_keys=True).encode()
    with tarfile.open(bundle, "w:gz", compresslevel=1) as tar:
        info=tarfile.TarInfo("manifest.json");info.size=len(data)
        tar.addfile(info, io.BytesIO(data))
        for rel in m["files"]:
            tar.add(ROOT/rel, arcname=rel, recursive=False)
    return round(time.monotonic()-before,3)

def unpack(bundle, ident):
    started=time.monotonic()
    if not 0 < bundle.stat().st_size <= 2 * 1024**3:
        raise RuntimeError("invalid bundle size")
    with tarfile.open(bundle, "r:gz") as tar:
        members=[]
        for member in tar:
            members.append(member)
            if len(members)>3:
                raise RuntimeError("oversized artifact inventory")
        names=[m.name for m in members]
        if len(names)!=len(set(names)) or "manifest.json" not in names or any(not m.isfile() for m in members):
            raise RuntimeError("invalid archive members")
        meta=tar.getmember("manifest.json")
        if meta.size>MAX_MANIFEST:
            raise RuntimeError("oversized manifest")
        m=json.loads(tar.extractfile(meta).read())
        if m.get("schema")!=1 or m.get("identity")!=ident:
            raise RuntimeError("artifact input identity mismatch (no cache fallback)")
        test,helper=m["test"],m["helper"]
        validate_artifact_paths(test, helper)
        if set(names)!={"manifest.json",test,helper} or set(m["files"])!={test,helper}:
            raise RuntimeError("unexpected artifact inventory")
        if m["inventory"]!={mode: expected_names(mode) for mode in ("sim","real")}:
            raise RuntimeError("unexpected test inventory")
        for rel in (test,helper):
            item=tar.getmember(rel); expected=m["files"][rel]
            if item.size!=expected["size"] or not 0<item.size<=1024**3:
                raise RuntimeError("invalid member size")
            dest=ROOT/rel
            if dest.parent.resolve()!=dest.parent or dest.exists() or dest.is_symlink():
                raise RuntimeError("consumer target not fresh or path unsafe")
            dest.parent.mkdir(parents=True, exist_ok=True)
            if dest.parent.resolve()!=dest.parent or dest.exists() or dest.is_symlink():
                raise RuntimeError("consumer target not fresh or path unsafe")
            with tar.extractfile(item) as src, open(dest,"xb") as out:
                shutil.copyfileobj(src,out)
            if sha(dest)!=expected["sha256"]:
                raise RuntimeError("artifact hash mismatch")
            dest.chmod(0o755)
    if runtime_libraries([test,helper])!=m["runtime_libraries"]:
        raise RuntimeError("runtime library identity mismatch")
    for mode in ("sim","real"):
        if inventory(test,mode)!=m["inventory"][mode]:
            raise RuntimeError("relocated test inventory mismatch")
    return m,round(time.monotonic()-started,3)

def run_direct(test,which):
    p,sec=command([str(ROOT/test),which,"--format","pretty"],PACKAGE)
    print(p.stdout[-12000:]);print(p.stderr[-4000:])
    if p.returncode:
        raise RuntimeError(f"test execution failed {p.returncode}")
    return parse_results(p.stdout,which),sec

def execute(kind, which, bundle, report):
    ident=identity();report["identity"]=ident
    report["cache_policy"]={"compiler_cache":"disabled","registry_restore_only":True,
                            "registry_cache_hit":os.environ.get("PILOT_REGISTRY_CACHE_HIT","not_applicable")}
    if kind=="traditional":
        if which=="real":
            items,_=cargo_run(["--no-run"],report)
            test,helper=artifact_paths(items)
            prior={rel:sha(ROOT/rel) for rel in (test,helper)}
            setcap(helper)
        items,out=cargo_run(["--",which,"--format","pretty"],report)
        m=manifest(items,ident)
        if which=="real":
            if {rel:sha(ROOT/rel) for rel in (m["test"],m["helper"])}!=prior:
                raise RuntimeError("traditional prebuilt helper/test changed")
            if "cap_net_admin=ep" not in checked(["getcap",str(ROOT/m["helper"])]):
                raise RuntimeError("traditional helper capability lost")
        report["manifest"]=m
        report["selected_compile_evidence"]=selected_compile_evidence(items,m)
        report["results"]=parse_results(out,which)
    elif kind=="producer":
        items,_=cargo_run(["--no-run"],report)
        m=manifest(items,ident);report["manifest"]=m
        report["selected_compile_evidence"]=selected_compile_evidence(items,m)
        report["pack_s"]=pack(bundle,m)
        report["bundle_sha256"]=sha(bundle);report["bundle_bytes"]=bundle.stat().st_size
    else:
        before=time.monotonic()
        report["bundle_sha256"]=sha(bundle);report["bundle_bytes"]=bundle.stat().st_size
        m,sec=unpack(bundle,ident);report["unpack_s"]=sec
        report["manifest"]=m
        if which=="real":setcap(m["helper"])
        report["results"],report["test_s"]=run_direct(m["test"],which)
        if any(sha(ROOT/rel)!=f["sha256"] for rel,f in m["files"].items()):
            raise RuntimeError("artifact changed during execution")
        report["consumer_wall_s"]=round(time.monotonic()-before,3)

def compare(reports):
    by={(r["kind"],r.get("filter")):r for r in reports}
    keys={("traditional","sim"),("traditional","real"),("producer",None),("consumer","sim"),("consumer","real")}
    if len(reports)!=5 or set(by)!=keys or any(r.get("status")!="PASS" for r in reports):
        raise RuntimeError("missing or failed pilot evidence")
    prod=by[("producer",None)]
    if len(prod["cargo"])!=1 or len(by[("traditional","sim")]["cargo"])!=1 or len(by[("traditional","real")]["cargo"])!=2 or any(by[("consumer",mode)]["cargo"] for mode in ("sim","real")):
        raise RuntimeError("compile-once contract violated")
    if any(r["identity"]!=prod["identity"] for r in reports):
        raise RuntimeError("comparison input identity differs")
    for mode in ("sim","real"):
        a,b=by[("traditional",mode)],by[("consumer",mode)]
        if a["results"]!=b["results"] or sorted(x[0] for x in b["results"])!=expected_names(mode) or any(x[1]!="ok" for x in b["results"]):
            raise RuntimeError("test execution evidence differs")
        if a["manifest"]["runtime_libraries"]!=prod["manifest"]["runtime_libraries"]:
            raise RuntimeError("traditional and shared runtime libraries differ")
        if b["manifest"]!=prod["manifest"] or b["bundle_sha256"]!=prod["bundle_sha256"]:
            raise RuntimeError("consumer artifact evidence differs from producer")
    build_reports=[prod]+[by[("traditional",mode)] for mode in ("sim","real")]
    registry_hits={r["kind"]+":"+str(r.get("filter")):r.get("cache_policy",{}).get("registry_cache_hit","unknown") for r in build_reports}
    cache_comparable=len(set(registry_hits.values()))==1 and next(iter(registry_hits.values())) in ("true","false")
    return {"status":"PASS","checkout":prod["identity"]["checkout"],
            "registry_restore_hits":registry_hits,"registry_cache_comparable":cache_comparable,
            "inventory":prod["manifest"]["inventory"],
            "traditional_build_invocations":sum(len(by[("traditional",m)]["cargo"]) for m in ("sim","real")),
            "shared_build_invocations":len(prod["cargo"]),
            "traditional_worker_s":round(sum(by[("traditional",m)]["wall_s"] for m in ("sim","real")),3),
            "shared_worker_s":round(prod["wall_s"]+sum(by[("consumer",m)]["wall_s"] for m in ("sim","real")),3),
            "traditional_critical_s":max(by[("traditional",m)]["wall_s"] for m in ("sim","real")),
            "shared_critical_s":round(prod["wall_s"]+max(by[("consumer",m)]["wall_s"] for m in ("sim","real")),3),
            "bundle_bytes":prod["bundle_bytes"],"bundle_sha256":prod["bundle_sha256"],
            "reports":reports}

def job_metrics(jobs):
    """Post-run actual GitHub job/step times; not estimates from script wall time."""
    def timestamp(value):
        if not isinstance(value,str):
            raise ValueError("missing job/step timestamp")
        t=datetime.fromisoformat(value.replace("Z","+00:00"))
        if t.tzinfo is None:
            raise ValueError("timezone missing")
        return t
    expected={"traditional (sim)","traditional (real)","producer","consumer (sim)","consumer (real)","compare"}
    names=[j["name"] for j in jobs]
    if len(names)!=len(set(names)) or set(names)!=expected:
        raise ValueError("actual job inventory incomplete")
    result={}
    intervals={}
    for job in jobs:
        if job.get("status")!="completed":
            raise ValueError("job not completed")
        start,end=timestamp(job.get("started_at")),timestamp(job.get("completed_at"))
        wall=(end-start).total_seconds()
        if wall<0:
            raise ValueError("negative job wall duration")
        transfers={}
        for step in job.get("steps",[]):
            name=step.get("name","")
            if name.startswith(("Upload pilot ","Download pilot ")):
                if name in transfers:
                    raise ValueError("duplicate artifact transfer step")
                transfers[name]=(timestamp(step.get("completed_at"))-timestamp(step.get("started_at"))).total_seconds()
                if transfers[name]<0:
                    raise ValueError("negative artifact transfer duration")
        if job.get("conclusion")=="success":
            needed={"producer":{"Upload pilot bundle","Upload pilot producer receipt"},
                    "traditional (sim)":{"Upload pilot traditional receipt"},
                    "traditional (real)":{"Upload pilot traditional receipt"},
                    "consumer (sim)":{"Download pilot producer bundle","Upload pilot consumer receipt"},
                    "consumer (real)":{"Download pilot producer bundle","Upload pilot consumer receipt"},
                    "compare":{"Download pilot receipts","Upload pilot comparison"}}
            if set(transfers)!=needed[job["name"]]:
                raise ValueError("missing successful job's artifact transfer timings")
        result[job["name"]]={"job_id":job["id"],"conclusion":job.get("conclusion"),"wall_s":wall,
                             "runner_minutes":wall/60,"artifact_transfer_steps_s":transfers}
        intervals[job["name"]]=(start,end)
    traditional=("traditional (sim)","traditional (real)")
    shared=("producer","consumer (sim)","consumer (real)")
    def measured(group):
        return {"worker_s":sum(result[n]["wall_s"] for n in group),
                "runner_minutes":sum(result[n]["runner_minutes"] for n in group),
                "observed_elapsed_s":(max(intervals[n][1] for n in group)-min(intervals[n][0] for n in group)).total_seconds()}
    return {"jobs":result,"traditional":measured(traditional),"shared":measured(shared),
            "compare_wall_s":result["compare"]["wall_s"],
            "all_jobs_success":all(x["conclusion"]=="success" for x in result.values())}


def main():
    ap=argparse.ArgumentParser()
    ap.add_argument("kind",choices=("traditional","producer","consumer","compare","job-metrics"))
    ap.add_argument("--filter",choices=("sim","real"))
    ap.add_argument("--bundle",type=Path)
    ap.add_argument("--report",type=Path,required=True)
    ap.add_argument("--reports",type=Path,nargs="*")
    ap.add_argument("--jobs-json",type=Path)
    args=ap.parse_args()
    if args.kind=="job-metrics":
        if args.jobs_json is None: ap.error("actual GitHub jobs JSON required")
        data=json.loads(args.jobs_json.read_text())
        result=job_metrics(data["jobs"] if isinstance(data,dict) else data)
        args.report.write_text(json.dumps(result,indent=2)+"\n")
        print(json.dumps(result,indent=2))
        return
    if args.kind=="compare":
        result=compare([json.loads(p.read_text()) for p in args.reports or []])
        args.report.write_text(json.dumps(result,indent=2)+"\n")
        print(json.dumps({k:v for k,v in result.items() if k!="reports"},indent=2))
        return
    if (args.kind=="producer")!=(args.filter is None):
        ap.error("producer takes no filter; consumers/traditional require filter")
    if args.kind!="traditional" and args.bundle is None:
        ap.error("bundle required")
    report={"kind":args.kind,"filter":args.filter,"cargo":[],"status":"FAIL"}
    started=time.monotonic()
    try:
        execute(args.kind,args.filter,args.bundle,report)
        report["status"]="PASS"
    except Exception as exc:
        report["error"]=str(exc)
        raise
    finally:
        report["wall_s"]=round(time.monotonic()-started,3)
        args.report.parent.mkdir(parents=True,exist_ok=True)
        args.report.write_text(json.dumps(report,indent=2)+"\n")

if __name__=="__main__":
    main()
