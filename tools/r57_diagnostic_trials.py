#!/usr/bin/env python3
"""Branch-only R57 diagnostic inventory. Never emits raw fixture/daemon output."""
import argparse
from datetime import datetime, timezone
import json
import os
from pathlib import Path
import re
import signal
import subprocess
import tempfile
import time

BASE = "fea6364ab1a7eca8fad702091403a4b6009eaf6b"
LIMIT = 180
PLANNED = [(link, run) for link in ("link1", "link2") for run in range(1, 4)]


def number(value):
    return value if type(value) in (int, float) and 0 <= value <= 1e18 else None


def numeric(obj, keys, flags=()):
    if not isinstance(obj, dict):
        return {}
    out = {key: value for key in keys if (value := number(obj.get(key))) is not None}
    out.update({key: obj[key] for key in flags if type(obj.get(key)) is bool})
    return out


def clean_metrics(record):
    if not isinstance(record, dict):
        return {}
    out = numeric(record, ("rtt_ms", "rtt2_ms", "rate1_mbit", "rate2_mbit"))
    rows = record.get("failover")
    if isinstance(rows, list):
        out["failover"] = []
        for row in rows[:2]:
            clean = numeric(row, ("max_pause_s",), ("alive",))
            if isinstance(row, dict) and row.get("cut") in ("link1", "link2"):
                clean["cut"] = row["cut"]
            out["failover"].append(clean)
    return out


def relative_time(line, start_us, end_us):
    if type(start_us) is not int or type(end_us) is not int:
        return None
    try:
        stamp = datetime.fromisoformat(line.split()[0].replace("Z", "+00:00"))
        if stamp.tzinfo is None:
            return None
        delta = stamp - datetime(1970, 1, 1, tzinfo=timezone.utc)
        stamp_us = (delta.days * 86400 + delta.seconds) * 1_000_000 + delta.microseconds
    except (IndexError, ValueError, OverflowError):
        return None
    if not start_us <= stamp_us <= end_us:
        return None
    return round((stamp_us-start_us)/1000, 3)


def sanitize_trace(trace, timing):
    """The fixture has already filtered exact exec ID and UTC window.
    Drop all driver spans/IDs/addresses; retain only fixed numeric/boolean fields.
    """
    if not isinstance(trace, dict):
        return {"status": "NOT_CAPTURED", "events": []}
    out = {"status": "NOT_CAPTURED", "events": [],
           "unparsed_matching": number(trace.get("unparsed_matching")) or 0}
    paths = {}
    def alias(value):
        # Only local bounded ordinal labels; never emit an original ID.
        if not re.fullmatch(r"\d{1,20}", value or ""):
            return None
        if value not in paths:
            paths[value] = len(paths) + 1
        return paths[value]
    for part, cap in (("first", 48), ("last", 16)):
        rows = trace.get(part)
        if not isinstance(rows, list):
            continue
        for line in rows[:cap]:
            if not isinstance(line, str) or len(line) > 1200:
                continue
            match = re.search(r"\bnexus_r57: R57_PTO (decision|path)\b(.*)$", line)
            if not match:
                continue
            kind, fields = match.groups()
            rel = relative_time(line, timing.get("measured_start_utc_us"), timing.get("measured_end_utc_us"))
            if rel is None:
                continue
            event = {"kind": kind, "since_cut_ms": rel}
            for key in ("path_id", "failed_path"):
                val = re.search(r"(?:^|\s)" + key + r"=(\d{1,20})(?=\s|$)", fields)
                if val and (path := alias(val[1])) is not None:
                    event[key] = path
            for key in ("pto_count", "in_flight", "rx_bytes", "tx_bytes"):
                val = re.search(r"(?:^|\s)" + key + r"=(\d{1,20})(?=\s|$)", fields)
                if val and (n := number(int(val[1]))) is not None:
                    event[key] = n
            oldest = re.search(r"(?:^|\s)oldest_ms=Some\((\d{1,20})\)(?=\s|$)", fields)
            if oldest and (n := number(int(oldest[1]))) is not None:
                event["oldest_ms"] = n
            for key in ("healthy_alternate", "validated", "available", "cid", "abandoned"):
                val = re.search(r"(?:^|\s)" + key + r"=(true|false)(?=\s|$)", fields)
                if val:
                    event[key] = val[1] == "true"
            if kind == "decision" and "healthy_alternate" in event:
                # This trace precedes the branch calling nexus_fail_over.
                # It proves intent, not an observed retransmitted packet.
                event["reinjection_requested"] = event["healthy_alternate"]
            out["events"].append(event)
    if trace.get("status") == "CAPTURED" and out["events"]:
        out["status"] = "CAPTURED"
    return out


def sanitize_exec(value):
    if not isinstance(value, dict):
        return {"status": "NOT_CAPTURED", "snapshots": []}
    snapshots = value.get("snapshots")
    clean = []
    if isinstance(snapshots, list):
        for snap in snapshots[:8]:
            if not isinstance(snap, dict) or not isinstance(snap.get("paths"), list):
                continue
            clean.append([numeric(path, ("rtt_us", "rx_bytes", "tx_bytes"), ("selected",))
                          for path in snap["paths"][:16]])
    return {"status": "CAPTURED" if value.get("status") == "CAPTURED" and clean else "NOT_CAPTURED",
            "snapshots": clean}


def parse_output(text):
    """Allowlist structured diagnostic lines; discard raw path/event snapshots."""
    rounds = {}
    for line in text.splitlines():
        match = re.fullmatch(r"R57 round ([12]) (failover timing|(laptop|home) (?:exec connection|bounded PTO trace)): (.*)", line)
        if not match:
            continue
        round_no, kind, endpoint, raw = match.groups()
        try:
            obj = json.loads(raw)
        except (ValueError, RecursionError):
            continue
        if not isinstance(obj, dict):
            continue
        data = rounds.setdefault(int(round_no), {})
        if kind == "failover timing":
            data["timing"] = obj
        else:
            data.setdefault(endpoint, {})["exec" if kind.endswith("exec connection") else "pto"] = obj
    out = []
    for round_no, data in sorted(rounds.items()):
        timing = data.get("timing", {})
        clean = numeric(timing, ("cut_setup_s", "measured_s", "max_pause_s"), ("alive",))
        if timing.get("cut") in ("link1", "link2"):
            clean["cut"] = timing["cut"]
        clean["pre_cut_link_bytes_1s"] = numeric(timing.get("pre_cut_link_bytes_1s"), ("link1", "link2"))
        endpoints = {}
        for endpoint in ("laptop", "home"):
            source = data.get(endpoint, {})
            endpoints[endpoint] = {"exec": sanitize_exec(source.get("exec")),
                                   "pto": sanitize_trace(source.get("pto"), timing)}
        out.append({"round": round_no, "timing": clean, "endpoints": endpoints})
    return out


def outcome(link, run, exit_code, record, output, state="completed", clean=True):
    metrics = clean_metrics(record)
    rows = metrics.get("failover", [])
    other = "link2" if link == "link1" else "link1"
    valid = (metrics.get("rtt_ms") == 20 and metrics.get("rtt2_ms") == 20
             and metrics.get("rate1_mbit") == 0 and metrics.get("rate2_mbit") == 0
             and len(rows) == 2 and [r.get("cut") for r in rows] == [link, other]
             and all(r.get("alive") is True and "max_pause_s" in r for r in rows))
    passed = valid and all(r["max_pause_s"] <= 1.0 for r in rows)
    status = ("PASS" if state == "completed" and exit_code == 0 and passed and clean
              else "FAIL" if state == "completed" else "TIMEOUT" if state == "timeout" else "ERROR")
    return {"first_cut": link, "trial": run, "status": status, "exit_code": exit_code,
            "record_valid": valid, "cleanup_ok": clean, "metrics": metrics,
            "failure_diagnostics": parse_output(output)}


def namespace_names():
    result = subprocess.run(["ip", "netns", "list"], capture_output=True, text=True, timeout=10, check=False)
    if result.returncode != 0:
        raise RuntimeError("netns unavailable")
    return {line.split()[0] for line in result.stdout.splitlines() if line.split()}


def cleanup_timeout(pid, before):
    # Only namespaces this exact fixture process would create, and never
    # ones that were present before the trial. The hosted runner is disposable.
    try:
        current = namespace_names()
        for name in (f"nxma{pid%10000}", f"nxmb{pid%10000}"):
            if name not in current or name in before:
                continue
            pids = subprocess.run(["ip", "netns", "pids", name], capture_output=True,
                                  text=True, timeout=10, check=False).stdout.split()
            for child in pids:
                if child.isascii() and child.isdigit():
                    try:
                        os.kill(int(child), signal.SIGKILL)
                    except ProcessLookupError:
                        pass
            subprocess.run(["ip", "netns", "del", name], capture_output=True, timeout=10, check=False)
        return namespace_names() == before
    except (OSError, RuntimeError, subprocess.TimeoutExpired):
        return False


def run_trial(binary, relay, link, run):
    with tempfile.TemporaryDirectory(prefix="nexus-r57-private-") as directory:
        root = Path(directory)
        record = root / "metrics.json"
        output = root / "stdout"
        args = ["python3", "tools/multipath_check.py", "--bin", str(binary), "--relay-bin", str(relay),
                "--require", "--delay-ms", "20", "--only", "failover", "--r57-diagnostic",
                "--r57-first-cut", link, "--rate1", "0", "--rate2", "0", "--max-pause", "1",
                "--record", str(record)]
        state, exit_code, clean = "completed", None, True
        before = namespace_names()
        if before:
            raise RuntimeError("runner is not an empty netns fixture")
        try:
            with output.open("wb") as raw:
                proc = subprocess.Popen(args, stdout=raw, stderr=subprocess.STDOUT,
                                        start_new_session=True, env={**os.environ, "TMPDIR": directory})
                try:
                    exit_code = proc.wait(timeout=LIMIT)
                except subprocess.TimeoutExpired:
                    state = "timeout"
                    try:
                        os.killpg(proc.pid, signal.SIGKILL)
                    except ProcessLookupError:
                        pass
                    exit_code = proc.wait(timeout=10)
                    clean = cleanup_timeout(proc.pid, before)
        except (OSError, subprocess.TimeoutExpired):
            state = "error"
            clean = False
        try:
            doc = json.loads(record.read_text()) if record.stat().st_size <= 1024*1024 else None
        except (OSError, ValueError, RecursionError):
            doc = None
        try:
            text = output.read_text(errors="replace") if output.stat().st_size <= 2*1024*1024 else ""
        except OSError:
            text = ""
        try:
            clean = clean and namespace_names() == before
        except (OSError, RuntimeError, subprocess.TimeoutExpired):
            clean = False
        return outcome(link, run, exit_code, doc, text, state, clean)


def inventory(run_one, checkpoint, preflight=namespace_names):
    result = [{"first_cut": link, "trial": run, "status": "NOT_RUN"} for link, run in PLANNED]
    checkpoint(result)
    for i, (link, run) in enumerate(PLANNED):
        try:
            if preflight():
                break
        except (OSError, RuntimeError, subprocess.TimeoutExpired):
            break
        try:
            current = run_one(link, run)
        except (OSError, RuntimeError, subprocess.TimeoutExpired):
            current = outcome(link, run, None, None, "", "error", False)
        result[i] = current
        checkpoint(result)
        if not current.get("cleanup_ok"):
            break
    return result


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--bin", required=True, type=Path)
    parser.add_argument("--relay-bin", required=True, type=Path)
    parser.add_argument("--report", required=True, type=Path)
    args = parser.parse_args()
    if os.geteuid() != 0:
        raise SystemExit("requires isolated root netns runner")
    args.report.parent.mkdir(parents=True, exist_ok=True)
    def checkpoint(rows):
        report = {"production_base": BASE, "diagnostic_only": True, "delay_ms": 20,
                  "rate1_mbit": 0, "rate2_mbit": 0, "strict_max_pause_s": 1.0,
                  "trials": rows}
        tmp = args.report.with_suffix(".tmp")
        tmp.write_text(json.dumps(report, ensure_ascii=False, indent=2))
        tmp.chmod(0o644)
        tmp.replace(args.report)
    results = inventory(lambda link, run: run_trial(args.bin.resolve(), args.relay_bin.resolve(), link, run), checkpoint)
    print(json.dumps({"trials": [{"first_cut": row["first_cut"], "trial": row["trial"], "status": row["status"]}
                                for row in results]}, ensure_ascii=False))
    return 0 if all(row["status"] == "PASS" for row in results) else 1


if __name__ == "__main__":
    raise SystemExit(main())
