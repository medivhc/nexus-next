#!/usr/bin/env python3
"""Test-only bounded stop of exact private PID1; no host/group signal.
Run by drive_bound_diagnostic.sh inside its already authorized disposable VM.
The trusted local root coordinates the nonce marker; this is not a hostile
same-UID security boundary. A failed/unknown proof never grants cleanup PASS.
"""
import json
import os
from pathlib import Path
import re
import signal
import stat
import sys
import time

KINDS = ("mnt", "pid", "net")
NS_RE = {kind: re.compile(rf"{kind}:\[[1-9][0-9]*\]\Z") for kind in KINDS}


def identity(pid):
    """Capture only process metadata needed to identify owned descendants."""
    path = Path("/proc") / str(pid)
    try:
        first = (path / "stat").read_text().rsplit(")", 1)[1].split()
        status = {}
        for line in (path / "status").read_text().splitlines():
            key, sep, val = line.partition(":")
            if sep and key in ("PPid", "NSpid", "State"):
                status[key] = val.strip()
        ns = {}
        for kind in KINDS:
            try:
                ns[kind] = os.readlink(path / "ns" / kind)
            except (FileNotFoundError, ProcessLookupError):
                ns[kind] = None
        last = (path / "stat").read_text().rsplit(")", 1)[1].split()
        if first[19] != last[19] or int(last[1]) != int(status["PPid"]):
            raise ValueError("process identity changed during observation")
        return {"pid": pid, "starttime": int(last[19]), "ppid": int(last[1]),
                "state": last[0], "nspid": [int(x) for x in status["NSpid"].split()],
                "ns": ns}
    except (FileNotFoundError, ProcessLookupError):
        return None


def marker(path, nonce, parent_ns):
    parent = path.parent
    info = parent.lstat()
    if (parent.parent != Path("/tmp") or not parent.name.startswith("nexus-bound-diag.")
            or parent.resolve(strict=True) != parent or info.st_uid != 0
            or not stat.S_ISDIR(info.st_mode) or stat.S_IMODE(info.st_mode) != 0o700):
        raise ValueError("untrusted owner scratch")
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    try:
        info = os.fstat(fd)
        if (not stat.S_ISREG(info.st_mode) or info.st_uid != 0
                or stat.S_IMODE(info.st_mode) != 0o600 or info.st_nlink != 1
                or not 0 < info.st_size <= 512):
            raise ValueError("invalid private PID marker file")
        lines = os.read(fd, 513).decode("ascii", "strict").splitlines()
    finally:
        os.close(fd)
    if len(lines) != 4 or lines[0] != nonce:
        raise ValueError("wrong exact private PID marker")
    ns = dict(zip(KINDS, lines[1:]))
    if any(not NS_RE[k].fullmatch(ns[k]) or ns[k] == parent_ns[k] for k in KINDS):
        raise ValueError("not three distinct private namespace identities")
    return ns


def pid_members(ns, known):
    """Never confuse PID reuse or a known zombie's vanished proc ns link."""
    rows = []
    for path in Path("/proc").iterdir():
        if not path.name.isdecimal():
            continue
        pid = int(path.name)
        try:
            actual_ns = os.readlink(path / "ns" / "pid")
        except (FileNotFoundError, ProcessLookupError, PermissionError):
            actual_ns = None
        if actual_ns != ns and pid not in known:
            continue
        row = identity(pid)
        if row is None:
            continue
        if row["ns"]["pid"] == ns:
            if pid in known and known[pid] != row["starttime"]:
                raise ValueError("private PID reuse before cleanup")
            known[pid] = row["starttime"]
            rows.append(row)
        elif known.get(pid) == row["starttime"]:
            if row["ns"]["pid"] is not None:
                raise ValueError("owned process identity escaped PID namespace")
            rows.append(row)
    return sorted(rows, key=lambda r: r["pid"])


def same_process(row, expected):
    return row is not None and all(row[k] == expected[k] for k in ("pid", "starttime", "ppid", "nspid", "ns"))


def kill_exact(expected, check=identity):
    """Pin target kernel process with pidfd and repeat identity before signal."""
    fd = os.pidfd_open(expected["pid"], 0)
    try:
        if not same_process(check(expected["pid"]), expected):
            raise ValueError("PID identity changed before pidfd signal")
        signal.pidfd_send_signal(fd, signal.SIGKILL)
    finally:
        os.close(fd)


def log(obj):
    print(json.dumps(obj, sort_keys=True), flush=True)


def stop_private(launcher_pid, wrapper_pid, marker_path, nonce, parent_ns):
    if os.getppid() != wrapper_pid:
        raise ValueError("not exact diagnostic wrapper child")
    launcher = identity(launcher_pid)
    if launcher is None or launcher["ppid"] != wrapper_pid or launcher["ns"]["pid"] != parent_ns["pid"]:
        raise ValueError("unshare launcher does not belong to wrapper")
    ns = marker(marker_path, nonce, parent_ns)
    known = {}
    before = pid_members(ns["pid"], known)
    leaders = [row for row in before if row["ppid"] == launcher_pid and row["ns"] == ns
               and row["nspid"] and row["nspid"][-1] == 1 and row["state"] not in ("Z", "X")]
    log({"phase": "before_pid1_stop", "direct_unshare": launcher, "owned": before})
    if len(leaders) != 1:
        # Already-exited private namespace and completed launcher are safe only
        # if there are no remaining members; never signal an ambiguous PID.
        if not before and launcher["state"] in ("Z", "X"):
            log({"phase": "already_quiesced", "owned": []})
            return
        raise ValueError("not exactly one live direct private PID1")
    if not same_process(identity(launcher_pid), launcher):
        raise ValueError("unshare launcher changed before private PID1 stop")
    kill_exact(leaders[0])
    deadline = time.monotonic() + 10
    previous = None
    while True:
        residual = pid_members(ns["pid"], known)
        current = identity(launcher_pid)
        if current is not None and not same_process(current, launcher):
            raise ValueError("direct unshare identity changed while waiting")
        state = None if current is None else current["state"]
        sample = {"phase": "after_pid1_stop", "owned": residual, "direct_unshare_state": state}
        if sample != previous:
            log(sample)
            previous = sample
        # Direct unshare remains a child of the calling shell. It must be
        # completed (and shell then waitpid it); private PID1 must be REAPED.
        if not residual and state in (None, "Z", "X"):
            log({"private_pid1_lifecycle": "QUIESCED", "remaining": [], "shell_wait_required": True})
            return
        if time.monotonic() >= deadline:
            raise RuntimeError("private PID1 lifecycle not proven; live or unreaped private member may remain")
        time.sleep(0.05)


def main():
    if len(sys.argv) != 8:
        raise ValueError("expected launcher PID, wrapper PID, marker, nonce and namespace IDs")
    launcher, wrapper = map(int, sys.argv[1:3])
    if launcher <= 1 or wrapper <= 1 or launcher == wrapper:
        raise ValueError("unsafe process identity")
    parent = dict(zip(KINDS, sys.argv[5:8]))
    if any(not NS_RE[k].fullmatch(parent[k]) for k in KINDS):
        raise ValueError("bad parent namespace identity")
    stop_private(launcher, wrapper, Path(sys.argv[3]), sys.argv[4], parent)


if __name__ == "__main__":
    main()
