#!/usr/bin/env python3
"""Actual Cargo protocol microfixture, not a project build or speed benchmark."""
from __future__ import annotations
import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
import tempfile

WRAPPER=Path(__file__).resolve().with_name("ci_cargo_evidence.py")
CASES={
    "build": (["cargo","build","--locked","--quiet","-p","telemetry-fixture","--bin","fixture-bin"],0,0,None),
    "pass": (["cargo","test","--locked","--quiet","--test","fixture","--","sim"],0,0,"sim_pass"),
    "fail": (["cargo","test","--locked","--quiet","--test","fixture","--","real"],101,101,"real_fail"),
    "no_run": (["cargo","test","--locked","--quiet","--no-run","--test","fixture"],0,0,None),
    "compile_fail": (["cargo","test","--locked","--quiet","--test","fixture","--features","broken"],101,101,None),
    "unsupported": (["cargo","test","--locked","--quiet","--test","fixture","--","--ignored"],0,2,"ignored_only"),
    "dirty": (["cargo","test","--locked","--quiet","--test","fixture","--","sim"],0,0,"sim_pass"),
}
MANIFEST="""[package]
name = "telemetry-fixture"
version = "0.1.0"
edition = "2021"
[features]
broken = []
[[bin]]
name = "fixture-bin"
path = "src/main.rs"
"""
LIB="""#[cfg(feature = "broken")]
compile_error!("FIXTURE_COMPILE_FAIL_MARKER");
pub fn fixture() -> u32 { 42 }
"""
BIN="""fn main() { println!("FIXTURE_BINARY_OK {}", telemetry_fixture::fixture()); }
"""
TESTS="""fn record(name: &str) {
    std::fs::write("target/fixture-executed", name).unwrap();
}
#[test]
fn sim_pass() { record("sim_pass"); assert_eq!(telemetry_fixture::fixture(), 42); }
#[test]
fn real_fail() { record("real_fail"); panic!("FIXTURE_TEST_FAIL_MARKER"); }
#[test]
#[ignore]
fn ignored_only() { record("ignored_only"); }
"""


def require(ok,label):
    if not ok:
        raise RuntimeError(label)


def command(argv,root,env):
    return subprocess.run(argv,cwd=root,env=env,capture_output=True,timeout=60)


def checked(argv,root,env,label):
    p=command(argv,root,env)
    require(p.returncode==0,label)
    return p.stdout


def clean_environment():
    env=os.environ.copy()
    for key in list(env):
        if key.startswith(("CARGO_PROFILE_","CARGO_TARGET_","SCCACHE_")) or key in (
            "RUSTFLAGS","CARGO_ENCODED_RUSTFLAGS","RUSTC_WRAPPER","RUSTC_WORKSPACE_WRAPPER",
            "CARGO_TARGET_DIR","CARGO_BUILD_TARGET","RUST_TEST_THREADS","RUST_TEST_NOCAPTURE"):
            env.pop(key)
    env.update(CARGO_NET_OFFLINE="true", CARGO_TERM_COLOR="never",
               CARGO_INCREMENTAL="0", CARGO_PROFILE_DEV_DEBUG="0")
    return env


def initialize(root,env):
    (root/"src").mkdir()
    (root/"tests").mkdir()
    (root/"Cargo.toml").write_text(MANIFEST)
    (root/"src/lib.rs").write_text(LIB)
    (root/"src/main.rs").write_text(BIN)
    (root/"tests/fixture.rs").write_text(TESTS)
    (root/".gitignore").write_text("/target/\n")
    checked(["cargo","generate-lockfile","--offline"],root,env,"lock_generation")
    checked(["git","init","-q"],root,env,"git_init")
    checked(["git","add","--","Cargo.toml","Cargo.lock","src","tests",".gitignore"],root,env,"git_add")
    checked(["git","-c","user.name=Fixture","-c","user.email=fixture@example.invalid",
             "-c","commit.gpgsign=false","commit","-qm","dependency-free fixture"],root,env,"git_commit")


def toolchain(root,env):
    result={}
    for name in ("cargo","rustc"):
        raw=checked([name,"--version"],root,env,name+"_version")
        line=raw.decode("ascii",errors="strict").strip()
        require(re.fullmatch(r"(?:cargo|rustc) [0-9][0-9A-Za-z.+-]* \([0-9a-f]+ [0-9-]+\)",line) is not None,
                name+"_version_format")
        result[name]=line
    return result


def observed(p,root):
    path=root/"target/fixture-executed"
    marker=path.read_text() if path.exists() else None
    output=p.stdout+p.stderr
    summaries=re.findall(rb"test result: (?:ok|FAILED)\. (\d+) passed; (\d+) failed; (\d+) ignored; (\d+) measured; (\d+) filtered out",output)
    return {"exit":p.returncode,"marker":marker,
            "test_summary":[list(map(int,s)) for s in summaries],
            "test_fail_diagnostic":b"FIXTURE_TEST_FAIL_MARKER" in output,
            "compile_fail_diagnostic":b"FIXTURE_COMPILE_FAIL_MARKER" in output,
            "raw_protocol_stdout":b'"reason":"compiler-artifact"' in p.stdout or b'"reason":"build-finished"' in p.stdout,
            "unsupported_diagnostic":b"Unsupported diagnostic command" in output}


def validate_case(name,plain,wrapped,receipt):
    _,baseline_rc,wrapper_rc,marker=CASES[name]
    require(plain["exit"]==baseline_rc and wrapped["exit"]==wrapper_rc,name+"_exit")
    require(plain["marker"]==marker,name+"_plain_marker")
    require(not wrapped["raw_protocol_stdout"],name+"_raw_protocol")
    if name=="unsupported":
        require(wrapped["marker"] is None and receipt is None and wrapped["unsupported_diagnostic"],name+"_not_invoked")
        return
    require(wrapped["marker"]==marker,name+"_wrapped_marker")
    require(plain["test_summary"]==wrapped["test_summary"],name+"_summary_parity")
    require(plain["test_fail_diagnostic"]==wrapped["test_fail_diagnostic"]==(name=="fail"),
            name+"_test_diagnostic")
    require(plain["compile_fail_diagnostic"]==wrapped["compile_fail_diagnostic"]==(name=="compile_fail"),
            name+"_compile_diagnostic")
    require(isinstance(receipt,dict) and receipt.get("command_exit")==wrapper_rc and
            receipt.get("diagnostic_only") is True and receipt.get("reuse_authorized") is False and
            receipt.get("hosted_safe_output") is True,name+"_receipt")
    require(receipt.get("source_identity_unchanged") is True,name+"_identity")
    clean=name!="dirty"
    require(receipt["identity"]["source_clean"] is clean and receipt["source_clean_after"] is clean,name+"_clean")
    require(receipt.get("complete_observation") is (name not in ("dirty","compile_fail")),name+"_complete")
    if name=="compile_fail":
        require(receipt.get("build_finished") is False and not plain["test_summary"],name+"_no_execution")
        return
    if name=="dirty":
        require({"source_dirty_before","source_dirty_after"}<=set(receipt["errors"]),name+"_dirty_detected")
    require(receipt.get("build_finished") is True and receipt["artifact_count"]>0 and
            receipt["artifact_count"]==receipt["fresh_count"]+receipt["nonfresh_count"] and
            receipt["nonfresh_count"]>0,name+"_census")
    target_name,kind=("fixture-bin","bin") if name=="build" else ("fixture","test")
    hits=[r for r in receipt["artifacts"] if r["target"]["name"]==target_name and
          r["target"]["kind"]==[kind] and r["executable"] is not None]
    require(len(hits)==1 and hits[0]["executable"]["size"]>0 and
            re.fullmatch(r"[0-9a-f]{64}",hits[0]["executable"]["sha256"]) is not None,name+"_artifact")
    if name=="build":
        require(plain.get("binary_run_exit")==wrapped.get("binary_run_exit")==0 and
                plain.get("binary_output_exact") is True and wrapped.get("binary_output_exact") is True and
                wrapped.get("cargo_output_equal") is True,name+"_binary_output")
        require(not plain["test_summary"],name+"_no_execution")
    elif name in ("pass","dirty"):
        require(plain["test_summary"]==[[1,0,0,0,2]],name+"_selected_case")
    elif name=="fail":
        require(plain["test_summary"]==[[0,1,0,0,2]],name+"_selected_case")
    else:
        require(not plain["test_summary"],name+"_no_execution")


def sha_file(path):
    with path.open("rb") as f:
        return hashlib.file_digest(f,"sha256").hexdigest()


def verify_executables(receipt,root):
    """Recompute every emitted executable hash, size and path-hash from actual files."""
    base=root/"target"
    require(base.resolve()==base and not base.is_symlink(),"unsafe_fixture_target")
    paths={}
    for path in base.rglob("*"):
        if path.is_symlink() or not path.is_file() or path.resolve()!=path:
            continue
        rel=path.relative_to(base).as_posix()
        k=hashlib.sha256(rel.encode()).hexdigest()
        require(k not in paths,"fixture_path_hash_collision")
        paths[k]=path
    count=0
    for r in receipt["artifacts"]:
        value=r["executable"]
        if value is None:
            continue
        path=paths.get(value["target_path_sha256"])
        require(path is not None,"reported_executable_path_not_found")
        require(sha_file(path)==value["sha256"] and path.stat().st_size==value["size"],
                "reported_executable_digest_or_size_mismatch")
        count+=1
    return count


def observe_binary(observation,root,env):
    path=root/"target/debug/fixture-bin"
    require(path.is_file() and not path.is_symlink() and path.resolve()==path,"fixture_binary_missing")
    result=command([str(path)],root,env)
    observation.update(binary_run_exit=result.returncode,
                       binary_output_exact=result.stdout==b"FIXTURE_BINARY_OK 42\n" and not result.stderr,
                       binary_sha256=sha_file(path),binary_size=path.stat().st_size)


def reset_target(root):
    # Only the dedicated temporary fixture target, never project files.
    target=root/"target"
    require(target.resolve()==target and not target.is_symlink(),"unsafe_fixture_target")
    if target.exists():
        shutil.rmtree(target)
    target.mkdir()


def run(report):
    env=clean_environment()
    with tempfile.TemporaryDirectory(prefix="cargo-evidence-fixture-",dir=os.environ.get("RUNNER_TEMP")) as tmp:
        root=Path(tmp).resolve()
        initialize(root,env)
        report["toolchain"]=toolchain(root,env)
        for case in report["cases"]:
            name=case["case"]
            argv,_,_,_=CASES[name]
            case["status"]="RUNNING"
            if name=="dirty":
                (root/"private_fixture_untracked.txt").write_text("fixture")
            reset_target(root)
            p=command(argv,root,env)
            plain=observed(p,root)
            if name=="build":
                observe_binary(plain,root,env)
            case["plain"]=plain
            reset_target(root)
            sidecar=root/"target"/f"evidence-{name}.json"
            w=command([sys.executable,str(WRAPPER),"--hosted-safe-output","--report",str(sidecar),"--"]+argv,root,env)
            wrapped=observed(w,root)
            if name=="build":
                observe_binary(wrapped,root,env)
                wrapped["cargo_output_equal"]=(p.stdout,p.stderr)==(w.stdout,w.stderr)
                require(plain["binary_sha256"]==wrapped["binary_sha256"] and
                        plain["binary_size"]==wrapped["binary_size"],"build_binary_digest_parity")
            case["wrapped"]=wrapped
            receipt=json.loads(sidecar.read_text()) if sidecar.is_file() else None
            if receipt is not None:
                # Check data, never expose raw Cargo streams or fixture paths.
                encoded=json.dumps(receipt)
                require(str(root) not in encoded and "private_fixture_untracked.txt" not in encoded,
                        name+"_privacy")
            count=verify_executables(receipt,root) if receipt is not None else 0
            if receipt is not None and name!="compile_fail":
                require(count>0,name+"_no_verified_executables")
            if name=="build":
                exact=[r["executable"] for r in receipt["artifacts"] if r["target"]["kind"]==["bin"] and r["target"]["name"]=="fixture-bin"]
                require(len(exact)==1 and exact[0]["sha256"]==wrapped["binary_sha256"] and
                        exact[0]["size"]==wrapped["binary_size"],"build_reported_binary_digest")
            case["verified_executable_count"]=count
            case["receipt"]=receipt
            validate_case(name,plain,wrapped,receipt)
            case["status"]="PASS"
        report["status"]="PASS"


def main():
    parser=argparse.ArgumentParser()
    parser.add_argument("--report",type=Path,required=True)
    args=parser.parse_args()
    report={"status":"FAIL","cases":[{"case":name,"status":"NOT_RUN"} for name in CASES]}
    try:
        run(report)
    except (OSError,ValueError,subprocess.SubprocessError,RuntimeError,KeyError,TypeError) as exc:
        # Only sanitized fixture assertion labels; raw output/path exceptions
        # are intentionally not emitted.
        label=str(exc) if isinstance(exc,RuntimeError) and re.fullmatch(r"[a-z_]+",str(exc)) else type(exc).__name__
        report["failure"]=label
        for case in report["cases"]:
            if case["status"]=="RUNNING":
                case["status"]="FAIL"
                case["failure"]=label
    finally:
        args.report.write_text(json.dumps(report,sort_keys=True)+"\n")
        print(json.dumps({"status":report["status"],"failure":report.get("failure"),
                          "toolchain":report.get("toolchain"),
                          "cases":[{"case":r["case"],"status":r["status"],"plain_exit":r.get("plain",{}).get("exit"),
                                    "wrapped_exit":r.get("wrapped",{}).get("exit"),"verified_executable_count":r.get("verified_executable_count")}
                                   for r in report["cases"]]}))
    return 0 if report["status"]=="PASS" else 1


if __name__=="__main__":
    sys.exit(main())
