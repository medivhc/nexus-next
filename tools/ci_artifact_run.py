"""Narrow Linux runner for the authenticated same-run drive_sync pilot artifact.

No cache authority, fallback, or public API. An isolated trusted job must establish
control-plane provenance, clean input identity, and runtime library expectations.
"""
import json
import os
from pathlib import Path
import re
import subprocess
import time

from ci_artifact_stage import (DIR_FLAGS, checked_file, inode, open_verified_pair,
                               private_root, rename_noreplace, sync_dirs)
from ci_artifact_pilot import expected_names, parse_inventory, parse_results, sha

def safe_checkout(root, path):
    private_root(root)
    path = Path(path)
    if not path.is_absolute() or path.resolve(strict=True) != path:
        raise ValueError("absolute canonical checkout required")
    probe = os.open(path, DIR_FLAGS)
    try:
        if inode(probe) != inode(root):
            raise ValueError("checkout pathname identity differs")
    finally:
        os.close(probe)
    package = path / "crates/nexus-cli"
    if package.resolve(strict=True) != package or not package.is_dir():
        raise ValueError("unexpected package path")
    return path, package

def run_fd(fd, args, cwd, *, timeout):
    # Exact verified ELF descriptor, not a path looked up after the check.
    start = time.monotonic()
    result = subprocess.run([f"/proc/self/fd/{fd}", *args], pass_fds=(fd,),
                            cwd=cwd, capture_output=True, text=True, timeout=timeout)
    if result.returncode:
        raise RuntimeError(f"verified process failed ({result.returncode})")
    return result.stdout, round(time.monotonic() - start, 3)

def verify_runtime(fd_pair, expected_libraries):
    # Reject runtime loader overrides. ldd is used only after archive integrity,
    # successful same-run provenance, and exact file-descriptor checks; never on
    # untrusted arbitrary files. No fallback once this stage begins.
    if any(v and (k.startswith("LD_") or k == "GLIBC_TUNABLES") for k,v in os.environ.items()):
        raise ValueError("loader override unsupported")
    if type(expected_libraries) is not dict:
        raise ValueError("missing trusted library map")
    for name, want in expected_libraries.items():
        p = Path(name)
        if not p.is_absolute() or p.resolve(strict=True) != p or not p.is_file() or sha(p) != want:
            raise ValueError("runtime library changed")
    found = {}
    for fd in fd_pair:
        # A trusted producer emits these executables. The ldd pass itself is
        # treated as starting the candidate: no retry or fallback-to-PASS.
        p = subprocess.run(["/usr/bin/ldd", f"/proc/self/fd/{fd}"],
                           pass_fds=(fd,), capture_output=True, text=True, timeout=20)
        out = p.stdout + p.stderr
        if p.returncode:
            if p.returncode == 1 and out.strip() == "not a dynamic executable":
                continue
            raise RuntimeError("runtime library discovery failed")
        for line in out.splitlines():
            if re.fullmatch(r"\s*linux-vdso\.so\.1\s+\(0x[0-9a-f]+\)\s*", line):
                continue
            m = re.fullmatch(r"\s*(?:\S+\s+=>\s+)?(/\S+)\s+\(0x[0-9a-f]+\)\s*", line)
            if not m:
                raise RuntimeError("unknown runtime library output")
            path = Path(m.group(1)).resolve(strict=True)
            found[str(path)] = sha(path)
    if found != expected_libraries:
        raise ValueError("runtime library resolution differs")

def open_target(checkout_fd, manifest):
    a = None
    try:
        a = checked_file(checkout_fd, manifest["test"], manifest["files"][manifest["test"]])
        b = checked_file(checkout_fd, manifest["helper"], manifest["files"][manifest["helper"]])
        return a, b
    except BaseException:
        if a is not None:
            os.close(a)
        raise

def recheck(checkout_fd, path, manifest, reference, which):
    safe_checkout(checkout_fd, path)
    pair = open_target(checkout_fd, manifest)
    try:
        if tuple(map(inode,pair)) != tuple(map(inode,reference)):
            raise ValueError("artifact inode changed")
        if which == "real":
            helper = str(path / manifest["helper"])
            cap = subprocess.run(["/usr/sbin/getcap", helper], check=True, capture_output=True, text=True, timeout=20).stdout.strip()
            if cap != helper + " cap_net_admin=ep":
                raise RuntimeError("real helper capability missing or broader than expected")
    finally:
        for fd in pair: os.close(fd)

def run_verified(stage_fd, prepared, checkout_fd, checkout_path, expected, observed,
                 which, expected_libraries, *, installed_real_capability=None):
    """Actual fresh execution, exactly six expected tests, on an isolated job.

    Private trusted UID/namespace and all ancestor path bindings are contractual.
    Reject preexisting target, atomically move entire target tree into exact
    compiled Cargo checkout. On any error leave failed job state; never fallback.
    installed_real_capability is a trusted runner callback only (not task input);
    real mode requires it and the same fresh helper inode before/after it.
    """
    if which not in ("sim", "real") or (which == "real" and installed_real_capability is None):
        raise ValueError("unsupported lane or missing real capability installer")
    path, package = safe_checkout(checkout_fd, checkout_path)
    original = open_verified_pair(stage_fd, prepared, expected, observed)
    current = None
    ready_fd = None
    try:
        m = json.loads(prepared.manifest_json)
        if m["identity"].get("root") != str(path) or m["inventory"] != {x: expected_names(x) for x in ("sim", "real")} or m["runtime_libraries"] != expected_libraries:
            raise ValueError("wrong Cargo checkout, inventory or libraries")
        # Open stage directory and compare inode before publishing. Both roots
        # are private and on same filesystem; atomic no-replace is mandatory.
        ready_fd = os.open(prepared.ready, DIR_FLAGS, dir_fd=stage_fd)
        if inode(ready_fd) != prepared.stage_identity:
            raise ValueError("stage directory identity differs")
        sync_dirs(ready_fd)
        rename_noreplace(ready_fd, "target", "target", dest_root=checkout_fd)
        os.fsync(ready_fd)
        os.fsync(checkout_fd)
        current = open_target(checkout_fd, m)
        if tuple(map(inode,current)) != tuple(map(inode,original)):
            raise ValueError("published objects differ from verified stage")
        # Real lane capability installation uses trusted fixed helper path and
        # is not inferred from archive metadata. Must preserve inode and bytes.
        if which == "real":
            installed_real_capability(path / m["helper"])
            recheck(checkout_fd, path, m, current, which)
        # Last revalidation before any candidate subprocess (including ldd).
        after_cap = open_target(checkout_fd, m)
        try:
            if tuple(map(inode,after_cap)) != tuple(map(inode,current)):
                raise ValueError("helper object changed")
            verify_runtime(after_cap, expected_libraries)
            for mode in ("sim", "real"):
                recheck(checkout_fd, path, m, after_cap, which)
                out, _ = run_fd(after_cap[0], [mode, "--list", "--format", "terse"], package, timeout=30)
                if parse_inventory(out, mode) != m["inventory"][mode]:
                    raise RuntimeError("inventory differs")
            recheck(checkout_fd, path, m, after_cap, which)
            out, elapsed = run_fd(after_cap[0], [which, "--format", "pretty"], package, timeout=600)
            results = parse_results(out, which)
            final = open_target(checkout_fd, m)
            try:
                if tuple(map(inode,final)) != tuple(map(inode,after_cap)):
                    raise ValueError("artifact changed during execution")
            finally:
                for fd in final: os.close(fd)
            return {"status": "PASS", "results": results, "test_s": elapsed,
                    "provenance": expected, "manifest": m, "cargo": []}
        finally:
            for fd in after_cap: os.close(fd)
    finally:
        if ready_fd is not None: os.close(ready_fd)
        if current is not None:
            for fd in current: os.close(fd)
        for fd in original: os.close(fd)
