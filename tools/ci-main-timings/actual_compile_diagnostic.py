"""One exact, cold, dedicated Nexus-main compile observation; never a gate."""
from __future__ import annotations

import argparse
import contextlib
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import selectors
import signal
import subprocess
import sys
import time

import cargo_timings_owned_dir as owned
import runtime_schema_diagnostic as runtime

BASE = "3a99ee7a7710df5d2051d1d71c261c0bfdc14bfe"
TREE = "08feb3575f3f95588cf275339bb3797d20e4e7f6"
COLLECTOR_BLOB = "768333af9329542f6ae58b093bda445e17ef16e9"
BIN_SHA = {
    "cargo": "94932ba64f36893d35c9045b92e0e2412dd99f2d088af9398e5e44bbb347278b",
    "rustc": "f7e796f38a878f4be6f05a8cea03f77e5eee535c0a0746589d6f93d1a534526b",
}
HELPER = ["cargo","build","--quiet","-p","nexus-cli","--bin","nexus"]
TESTS = ["cargo","test","--no-run","--quiet"]
MAX_LINE = 2 * 1024 * 1024
TOTAL_SECONDS = 105 * 60

class Hold(ValueError):
    pass

def need(ok, code):
    if not ok:
        raise Hold(code)

def hash_json(value):
    return hashlib.sha256(json.dumps(value,separators=(",",":"),sort_keys=True).encode()).hexdigest()

def flags():
    return dict(diagnostic_only=True, gate_credit=False, reuse_authorized=False,
                target_cache_allowed=False)

def normalize_rc(rc):
    return rc if rc >= 0 else 128-rc

def load_collector(root):
    path = root / "tools/ci_cargo_evidence.py"
    raw = path.read_bytes()
    blob = hashlib.sha1(b"blob "+str(len(raw)).encode()+b"\0"+raw).hexdigest()
    need(blob == COLLECTOR_BLOB, "collector_blob_mismatch")
    spec = importlib.util.spec_from_file_location("pinned_ci_capture",path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module

def clean_identity(c,root,argv):
    ident = c.identity(root,argv)
    need(ident["checkout"]==BASE and ident["tree"]==TREE and ident["source_clean"],
         "source_identity_mismatch")
    return ident

def safe_projection(capture, rc):
    raw = capture.report(rc)
    # No package labels, target paths, rows, stderr, rendered output, or raw metadata.
    # Digest only the existing normalized capture rows, not arbitrary diagnostics.
    return {k:raw[k] for k in ("complete_observation","build_finished","artifact_count",
                               "fresh_count","nonfresh_count","artifact_capture_s",
                               "command_exit")} | {
        "normalized_inventory_sha256":hash_json(raw["artifacts"]),
        "error_count":len(raw["errors"]),
    }

def close_owned_fds(session):
    if session is not None and not session.closed:
        os.close(session.fd)
        os.close(session.target_fd)
        session.closed=True

def bounded_frames(proc, capture, deadline):
    """Drain stdout; oversized frames never retained or forwarded."""
    fd=proc.stdout.fileno()
    os.set_blocking(fd,False)
    pending=bytearray()
    dropping=False
    with selectors.DefaultSelector() as sel:
        sel.register(fd,selectors.EVENT_READ)
        while True:
            remain=deadline-time.monotonic()
            if remain<=0:
                raise subprocess.TimeoutExpired(proc.args,0)
            if not sel.select(min(remain,1.0)):
                continue
            try:
                chunk=os.read(fd,65536)
            except BlockingIOError:
                continue
            if not chunk:
                if pending and not dropping:
                    try:
                        capture.consume(bytes(pending))
                    except Exception:
                        capture.errors.add("observer_error")
                break
            # Each piece is <=64 KiB. Bound accumulation even if a line never ends.
            parts=chunk.split(b"\n")
            for i,piece in enumerate(parts):
                ended=i<len(parts)-1
                if not dropping:
                    if len(pending)+len(piece)>MAX_LINE:
                        capture.errors.add("frame_too_large")
                        pending.clear()
                        dropping=True
                    else:
                        pending.extend(piece)
                if ended:
                    if not dropping:
                        try:
                            capture.consume(bytes(pending))
                        except Exception:
                            capture.errors.add("observer_error")
                    dropping=False
                    pending.clear()
    return proc.wait(timeout=max(0.001,deadline-time.monotonic()))

def run_arm(c,root,paths,env,rt,argv,deadline,timing):
    need(argv==(TESTS if timing else HELPER),"command_scope")
    ident=clean_identity(c,root,argv)
    exact=c.instrument(argv)
    if timing:
        exact=exact+["--timings"]
    launch=[str(paths["cargo"]),*exact[1:]]
    capture=c.Capture(root,hosted_safe_output=True)
    session=owned.reserve(root) if timing else None
    p=None
    rc=None
    quiescent=False
    result={**flags(),"original_identity":ident,"instrumented_command_sha256":hash_json(exact),
            "timing_flag":timing,"terminal":False}
    start=time.monotonic()
    try:
        with open(os.devnull,"w") as sink,contextlib.redirect_stderr(sink):
            p=subprocess.Popen(launch,cwd=root,env=env,stdout=subprocess.PIPE,
                               stderr=subprocess.DEVNULL,start_new_session=True)
            try:
                rc=bounded_frames(p,capture,deadline)
            except subprocess.TimeoutExpired:
                # Only kill while our exact process is still alive. Never kill a stale
                # group identifier after the leader exited. No retry or second build.
                if p.poll() is None:
                    try:os.killpg(p.pid,signal.SIGKILL)
                    except ProcessLookupError:pass
                    try:p.wait(timeout=10)
                    except subprocess.TimeoutExpired:pass
                result["incomplete_reason"]="command_timeout"
            finally:
                p.stdout.close()
        quiescent=p.poll() is not None and runtime.group_absent(p.pid)
        result["terminal"]=rc is not None and quiescent
        result["command_wall_s"]=round(time.monotonic()-start,3)
        result["original_command_exit"]=rc
        if rc is not None:
            try:result["protocol"]=safe_projection(capture,rc)
            except Exception:result["protocol"]={"complete_observation":False,"error_count":1}
        try:
            after=clean_identity(c,root,argv)
            result["source_identity_unchanged"]=after==ident
        except Exception:
            result["source_identity_unchanged"]=False
        if session is not None:
            if result["terminal"]:
                adapter=type("RuntimeAdapter",(),{"project":staticmethod(
                    lambda raw,**kw:runtime.validated_projection(raw,runtime=rt,**kw))})
                try:
                    timing_result=session.collect(adapter,rt["cargo"]["version"],
                                                  result["command_wall_s"],rc)
                    timing_result["target_cache_allowed"]=False
                    timing_result["cleanup_verified"]=bool(timing_result.get("cleanup_verified")
                                                          and owned.absence_guard(root))
                    timing_result["runtime_raw_schema_observed"]=bool(timing_result.get("complete") and timing_result["cleanup_verified"])
                    result["timing"]=timing_result
                except Exception:
                    result["timing"]={"complete":False,"cleanup_verified":False}
            elif quiescent:
                result["timing"]={"complete":False,"cleanup_verified":session.cleanup()
                                  and owned.absence_guard(root)}
            else:
                close_owned_fds(session)
                result["timing"]={"complete":False,"cleanup_verified":False}
        result["complete"]=bool(result["terminal"] and rc==0 and
                         result.get("protocol",{}).get("complete_observation") and
                         result["source_identity_unchanged"] and
                         (not timing or (result.get("timing",{}).get("complete")
                          and result["timing"].get("cleanup_verified")
                          and result["timing"].get("unit_count",0)>0)))
        return result, (normalize_rc(rc) if rc is not None else 124)
    except BaseException:
        if p is not None and p.poll() is None:
            try:os.killpg(p.pid,signal.SIGKILL);p.wait(timeout=10)
            except (OSError,subprocess.TimeoutExpired):pass
        if session is not None and not session.closed:
            if p is None or (p.poll() is not None and runtime.group_absent(p.pid)):
                session.cleanup()
            else:
                close_owned_fds(session)
        # Once terminal, diagnostic exceptions cannot mask the actual command result.
        if rc is not None:
            result.update(complete=False,original_command_exit=rc,
                          incomplete_reason="observer_error")
            return result,normalize_rc(rc)
        raise

def orchestrate(a):
    out={**flags(),"complete":False,"expected_checkout":BASE,"expected_tree":TREE,
         "target_cold":False,"runtime_schema_probe_run":52466450165}
    rc=2
    try:
        need(a.owner_dispatch_confirmed,"not_owner_dispatched")
        root=a.trusted_checkout
        need(root.is_absolute() and root.resolve(strict=True)==root,"checkout_alias")
        home=Path(os.environ["HOME"]).resolve(strict=True)
        cargo_home=Path(os.environ.get("CARGO_HOME",str(home/".cargo"))).resolve(strict=True)
        # No inherited build-directory/rustc wrappers/config overrides. Environment is
        # allowlisted below; anything not explicitly present is not sent to children.
        forbidden=("CARGO_TARGET_DIR","CARGO_BUILD_TARGET_DIR","CARGO_BUILD_BUILD_DIR","CARGO_BUILD_DIR",
                   "RUSTC_WRAPPER","RUSTC_WORKSPACE_WRAPPER","RUSTFLAGS","CARGO_ENCODED_RUSTFLAGS")
        need(not any(os.environ.get(k) for k in forbidden),"unexpected_build_override")
        env={"PATH":os.environ["PATH"],"HOME":str(home),"CARGO_HOME":str(cargo_home),
             "RUSTUP_HOME":str(a.toolchains.parent),"LANG":"C.UTF-8","LC_ALL":"C.UTF-8",
             "CARGO_PROFILE_DEV_DEBUG":"0","CARGO_INCREMENTAL":"0","GIT_TERMINAL_PROMPT":"0",
             "PYTHONDONTWRITEBYTECODE":"1"}
        need(owned.no_config(root,cargo_home),"unexpected_config")
        need(not os.path.lexists(root/"target"),"noncold_target")
        runtime.trusted_checkout(root,BASE,env)
        runtime.file_identity(a.rustup)
        paths=runtime.runtime_binary_pair(a.rustup,a.toolchains,cwd=root,env=env)
        ids={k:runtime.file_identity(v) for k,v in paths.items()}
        need({k:v[-1] for k,v in ids.items()}==BIN_SHA,"runtime_binary_pin")
        rt=runtime.verify_metadata(runtime.cmd([str(paths["cargo"]),"-Vv"],cwd=root,env=env),
                                   runtime.cmd([str(paths["rustc"]),"-vV"],cwd=root,env=env))
        need(rt["cargo"]["version"]=="1.101.0" and rt["cargo"]["date"]=="2026-12-16"
             and rt["rustc"]["date"]=="2026-12-22","runtime_version_pin")
        rt["binary_sha256"]=BIN_SHA
        out["runtime"]=rt
        env["PATH"]=str(paths["cargo"].parent)+os.pathsep+env["PATH"]
        env["RUSTC"]=str(paths["rustc"])
        os.environ.clear();os.environ.update(env)
        c=load_collector(root)
        clean_identity(c,root,HELPER)
        out["target_cold"]=True
        deadline=time.monotonic()+TOTAL_SECONDS
        out["helper"],rc=run_arm(c,root,paths,env,rt,HELPER,deadline,False)
        if rc!=0:return out,rc
        need(out["helper"].get("terminal"),"helper_process_uncertain")
        need(owned.absence_guard(root),"timing_path_not_absent")
        need(all(runtime.file_identity(paths[k])==v for k,v in ids.items()),"runtime_binary_changed")
        out["tests"],rc=run_arm(c,root,paths,env,rt,TESTS,deadline,True)
        try:
            out["runtime_unchanged"]=all(runtime.file_identity(paths[k])==v for k,v in ids.items())
            out["complete"]=bool(out["runtime_unchanged"] and out["helper"].get("complete")
                                 and out["tests"].get("complete"))
        except Exception:
            out["runtime_unchanged"]=False
        return out,rc
    except (Hold,runtime.Hold,owned.Hold) as e:
        # Fixed guard reason only, no arbitrary exception text from compiler.
        out["incomplete_reason"]=str(e) if str(e).isascii() and str(e).replace("_","").isalpha() else "guard_rejected"
    except Exception:
        out["incomplete_reason"]="diagnostic_error"
    return out, rc if rc else 2

def main():
    p=argparse.ArgumentParser()
    p.add_argument("--trusted-checkout",required=True,type=Path)
    p.add_argument("--rustup",required=True,type=Path)
    p.add_argument("--toolchains",required=True,type=Path)
    p.add_argument("--owner-dispatch-confirmed",action="store_true")
    a=p.parse_args()
    os.umask(0o077)
    out,rc=orchestrate(a)
    print(json.dumps(out,sort_keys=True,allow_nan=False))
    return rc

if __name__=="__main__":
    raise SystemExit(main())
