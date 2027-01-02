#!/usr/bin/env python3
"""Opt-in source-only product-gate adapter around the reviewed private wrapper.

Do not run on a production/host machine. This adapter has not itself been run
end-to-end yet; see drive_bound_product_gates.md for predecessor evidence.
"""
import argparse
import hashlib
import json
import os
from pathlib import Path
import pwd
import grp
import re
import shutil
import signal
import stat
import subprocess
import sys
import tempfile
import time


STOP_SIGNAL = None
CLEAN_PATH = "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"

def choose_uid():
    used = set()
    for process in Path("/proc").iterdir():
        if not process.name.isdecimal():
            continue
        try:
            for line in (process / "status").read_text().splitlines():
                if line.startswith(("Uid:", "Gid:", "Groups:")):
                    used.update(map(int, line.split()[1:]))
        except (FileNotFoundError, ProcessLookupError):
            pass
    for uid in range(30000, 31000):
        if uid in used:
            continue
        try:
            pwd.getpwuid(uid)
            continue
        except KeyError:
            pass
        try:
            grp.getgrgid(uid)
            continue
        except KeyError:
            return uid
    raise RuntimeError("no unused disposable guest UID/GID in bounded range")


def sha(path):
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def namespace_snapshot():
    return {kind: os.readlink("/proc/self/ns/" + kind) for kind in ("mnt", "pid", "net")}


def run_readonly(*args):
    return subprocess.check_output(args, text=True, stderr=subprocess.STDOUT, timeout=10,
                                   env={"PATH": CLEAN_PATH, "LC_ALL": "C"}).strip()


def pid_depth(pid):
    rows = [line.split()[1:] for line in (Path("/proc") / str(pid) / "status").read_text().splitlines()
            if line.startswith("NSpid:")]
    if len(rows) != 1 or not rows[0] or any(not x.isdecimal() or int(x) <= 0 for x in rows[0]):
        raise RuntimeError("private PID namespace depth unavailable")
    return len(rows[0])


def proc_identity(pid):
    """Read metadata only; retain identity of known private zombies too."""
    path = Path("/proc") / str(pid)
    try:
        one = (path / "stat").read_text().rsplit(")",1)[1].split()
        denied = False
        depth = None
        try:
            target = os.readlink(path / "ns" / "pid")
        except (FileNotFoundError, ProcessLookupError):
            target = None
        except PermissionError:
            # The non-dumpable ordinary account can deny a guest root's
            # ptrace-may-access check even with a readable /proc status.
            # Keep exact identity and namespace depth, never pretend a
            # denied link was read or a process was absent.
            target = None
            denied = True
            depth = pid_depth(pid)
        two = (path / "stat").read_text().rsplit(")",1)[1].split()
        if one[19] != two[19]:
            raise RuntimeError("PID reused while observing exact private process")
        return {"pid":pid, "starttime":int(two[19]), "state":two[0], "pid_ns":target,
                "pid_ns_denied":denied, "pid_depth":depth}
    except (FileNotFoundError, ProcessLookupError):
        return None


def remember(row, known):
    pid = row["pid"]
    if pid in known and known[pid] != row["starttime"]:
        raise RuntimeError("private process PID identity changed")
    known[pid] = row["starttime"]


def observe_descendants(root, seen, parent, known, parent_depth):
    pending = [root]
    visited = set()
    while pending:
        pid = pending.pop()
        if pid in visited:
            continue
        visited.add(pid)
        try:
            row = proc_identity(pid)
            if row is None:
                continue
            if row["pid_ns"] is not None and row["pid_ns"] != parent["pid"]:
                seen.add(row["pid_ns"])
                remember(row, known)
            elif row["pid_ns_denied"]:
                # This PID was reached by walking the exact wrapper's
                # descendants, not by searching arbitrary guest processes.
                # A deeper NSpid vector is independent evidence it is private.
                # Keep its starttime until reaped; inability to prove depth
                # is still a hard failure. At least one actual namespace link
                # must also be observed by the unchanged final cleanup gate.
                if row["pid_depth"] <= parent_depth:
                    raise RuntimeError("denied descendant namespace depth not private")
                remember(row, known)
            pending.extend(int(x) for x in Path(f"/proc/{pid}/task/{pid}/children").read_text().split())
        except (FileNotFoundError, ProcessLookupError):
            pass


def remaining_members(seen, known):
    found = []
    for process in Path("/proc").iterdir():
        if not process.name.isdecimal():
            continue
        pid = int(process.name)
        try:
            target = os.readlink(process / "ns" / "pid")
        except (FileNotFoundError, ProcessLookupError, PermissionError):
            target = None
        if target not in seen and pid not in known:
            continue
        row = proc_identity(pid)
        if row is None:
            continue
        if row["pid_ns"] in seen:
            remember(row, known)
            found.append(row)
        elif known.get(pid) == row["starttime"]:
            # Known identity with removed ns link still counts, including Z.
            found.append(row)
    return sorted(found, key=lambda r:r["pid"])


def interrupted(signum, _frame):
    # Defer raising until the direct Popen child is recorded; repeated
    # interrupts must not break cleanup after a stop has begun.
    global STOP_SIGNAL
    STOP_SIGNAL = signum

def check_interrupted():
    if STOP_SIGNAL is not None:
        raise SystemExit(128 + STOP_SIGNAL)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--isolated-disposable-vm", action="store_true", required=True)
    parser.add_argument("gate", choices=("nonroot", "inflight"))
    parser.add_argument("cli", type=Path)
    parser.add_argument("expected_sha256")
    args = parser.parse_args()
    if sys.platform != "linux" or os.geteuid() != 0:
        parser.error("root inside an explicitly isolated disposable Linux VM required")
    if sys.flags.optimize or not re.fullmatch(r"[0-9a-f]{64}", args.expected_sha256):
        parser.error("assertions enabled and exact lowercase SHA-256 required")
    cli = args.cli.resolve(strict=True)
    if not cli.is_file() or not os.access(cli, os.X_OK) or sha(cli) != args.expected_sha256:
        parser.error("candidate CLI is not executable or its hash differs")
    if not shutil.which("setpriv",path=CLEAN_PATH):
        parser.error("util-linux setpriv is required; do not grant capabilities")
    uid = choose_uid()
    os.umask(0o077)
    signal.signal(signal.SIGTERM, interrupted)
    signal.signal(signal.SIGINT, interrupted)
    signal.signal(signal.SIGHUP, interrupted)
    here = Path(__file__).resolve().parent
    fixture = {
        "nonroot": "drive_bound_nonroot_gate.py",
        "inflight": "drive_bound_inflight_gate.py",
    }[args.gate]
    scratch = Path(tempfile.mkdtemp(prefix="nexus-bound-product-gate.", dir="/tmp"))
    cleanup_proven = True
    try:
        for name in ("drive_bound_diagnostic.sh", "drive_bound_namespace_stop.py",
                     "drive_delivery_two_nodes.py", "drive_http_bound_paths.py"):
            shutil.copyfile(here / name, scratch / name)
        # Use the exact reviewed wrapper's owner entry, without changing it
        # or the ordinary owner/ABBA fixtures in the repository.
        shutil.copyfile(here / fixture, scratch / "drive_bound_owner_acceptance.py")
        config = scratch / "bound-product-gate.json"
        with config.open("x") as stream:
            json.dump({"uid": uid, "gid": uid, "expected_cli_sha256": args.expected_sha256}, stream)
        config.chmod(0o600)
        print(json.dumps({"selected_unused_uid_gid": uid, "expected_cli_sha256": args.expected_sha256,
                          "gate": args.gate}), flush=True)
        parent = namespace_snapshot()
        parent_depth = pid_depth(os.getpid())
        parent_run = run_readonly("findmnt", "-n", "-o", "SOURCE,FSTYPE,TARGET", "-T", "/run")
        initial_netns = run_readonly("ip", "netns", "list")
        scratch_patterns = ("nexus-bound-diag.*", "nexus-bound-nonroot.*", "nexus-bound-inflight.*")
        scratch_before = {str(p) for pattern in scratch_patterns for p in Path("/tmp").glob(pattern)}
        seen, known = set(), {}
        check_interrupted()
        cleanup_proven = False
        child = subprocess.Popen(["/bin/bash", str(scratch / "drive_bound_diagnostic.sh"),
                                  "--isolated-disposable-vm", "owner", str(cli)],
                                 env={"PATH": CLEAN_PATH, "HOME": str(scratch), "LC_ALL": "C",
                                      "PYTHONNOUSERSITE": "1", "PYTHONDONTWRITEBYTECODE": "1"})
        observations_ok = True
        try:
            deadline = time.monotonic() + 360
            while child.poll() is None:
                check_interrupted()
                try:observe_descendants(child.pid, seen, parent, known, parent_depth)
                except BaseException:
                    observations_ok = False
                    raise
                if time.monotonic() >= deadline:
                    raise RuntimeError("product gate deadline")
                time.sleep(0.1)
            code = child.returncode
        finally:
            forced = False
            if child.poll() is None:
                # Exact direct wrapper only; its reviewed PID1 stop/reap
                # handles private descendants. Do not signal a host group.
                child.terminate()
                try:
                    child.wait(timeout=70)
                except subprocess.TimeoutExpired:
                    forced = True
                    child.kill()
                    child.wait(timeout=10)
                    print("Wrapper termination unverified; discard disposable VM", file=sys.stderr)
            end = time.monotonic() + 10
            while remaining_members(seen, known) and time.monotonic() < end:
                time.sleep(0.1)
            remaining = remaining_members(seen, known)
            if (forced or not observations_ok or not seen or remaining or namespace_snapshot() != parent
                    or run_readonly("findmnt", "-n", "-o", "SOURCE,FSTYPE,TARGET", "-T", "/run") != parent_run
                    or run_readonly("ip", "netns", "list") != initial_netns
                    or {str(p) for pattern in scratch_patterns for p in Path("/tmp").glob(pattern)} != scratch_before):
                raise RuntimeError("private PID or parent/scratch cleanup unverified; discard disposable VM")
            cleanup_proven = True
            print(json.dumps({"private_pid_namespaces_seen": len(seen),
                              "remaining_private_descendants": remaining,
                              "parent_namespaces_run_initial_netns_unchanged": True,
                              "wrapper_scratch_cleanup": True}), flush=True)
        check_interrupted()
        if code:
            print("Product gate did not pass; inspect logs and discard disposable VM if cleanup uncertain",
                  file=sys.stderr)
            return code
    finally:
        if cleanup_proven:
            meta=scratch.lstat()
            if (scratch.parent!=Path("/tmp") or not scratch.name.startswith("nexus-bound-product-gate.")
                    or scratch.resolve()!=scratch or meta.st_uid!=0 or not stat.S_ISDIR(meta.st_mode)
                    or stat.S_IMODE(meta.st_mode)!=0o700):
                raise RuntimeError("refusing unexpected adapter scratch cleanup")
            shutil.rmtree(scratch)
        else:
            print(f"Cleanup unverified; retain owned adapter scratch until disposable VM deletion: {scratch}",file=sys.stderr)
    return 0


if __name__ == "__main__":
    sys.exit(main())
