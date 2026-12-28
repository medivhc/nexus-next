#!/usr/bin/env python3
"""Diagnostic-only Cargo HTML timings; no compile or PASS reuse."""
import argparse
import collections
import hashlib
import json
import math
from pathlib import Path
import re
import sys
import time

HEAD = "62f1e9d79a62b9baf6c6ca7f6ec7ef68f0a68bfd"
TREE = "0a37d402376dd7e1376503d152110bc753e49c6c"
LOCK = "a67df28eb25d03ccdd044ecbd4ba46209c2f37f97027e9a80f8198b8bb645f97"
CARGO = "b7ae4f16e567f3f11cf5298c6ea0d6ba00e4a0b3389bc5956e9a5fc216c0c050"
RUSTC = "ad38677067541b083a39b29c9d081f64252a4e0820a43f8881caced0b5838bc7"
COMMANDS = {
    "helper": ["cargo", "build", "--quiet", "-p", "nexus-cli", "--bin", "nexus"],
    "tests": ["cargo", "test", "--no-run", "--quiet"],
}
EXPECTED = {
    "helper": (515, "ea6f099fdcc12aecbf3e831ac15747cf91793ac5663a3eeae431e2a2ec14bbd7"),
    "tests": (735, "9d813c8228bbc9551935234f2706db1047a9ca1149c6dcbe22c9ea8c57b4b039"),
}
MAX_BYTES = 32 * 1024 * 1024
MAX_UNITS = 20000
TOKEN = re.compile(r"[A-Za-z0-9_][A-Za-z0-9_.+-]{0,127}\Z")


def need(ok, msg):
    if not ok:
        raise ValueError(msg)


def digest(data):
    return hashlib.sha256(data).hexdigest()


def unique(pairs):
    result = {}
    for k, v in pairs:
        need(k not in result, "duplicate JSON key")
        result[k] = v
    return result


def bad_constant(_):
    raise ValueError("nonfinite JSON")


def value(s):
    return json.loads(s, object_pairs_hook=unique, parse_constant=bad_constant)


def array_assignment(html, name):
    # Cargo documents HTML as human-only, not a stable machine protocol.
    # No JavaScript evaluation; fail closed on drift.
    marker = re.compile(r"(?m)^\s*const " + name + r" = ")
    matches = list(marker.finditer(html))
    need(len(matches) == 1, "missing/ambiguous timing array")
    tail = html[matches[0].end():]
    data, end = json.JSONDecoder(object_pairs_hook=unique, parse_constant=bad_constant).raw_decode(tail)
    need(type(data) is list and len(data) <= MAX_UNITS and tail[end:].startswith(";"), "bad timing array")
    return data


def token(s):
    return type(s) is str and TOKEN.fullmatch(s) is not None and ".." not in s


def seconds(s):
    need(type(s) in (int, float) and math.isfinite(s) and 0 <= s <= 14400, "bad timing number")
    return float(s)


def inv_digest(rows):
    keys = []
    for r in rows:
        row = {k: r[k] for k in ("package_key", "package_label", "target", "profile", "features")}
        row["executable"] = r["executable"] is not None
        keys.append(json.dumps(row, sort_keys=True, separators=(",", ":")))
    return digest(("\n".join(sorted(keys)) + "\n").encode())


def checked_report(report, name):
    need(name in COMMANDS, "unknown command")
    need(all(report.get(k) is True for k in ("diagnostic_only", "build_finished", "complete_observation",
                                            "source_clean_after", "source_identity_unchanged",
                                            "hosted_safe_output")), "incomplete original evidence")
    need(report.get("reuse_authorized") is False and type(report.get("command_exit")) is int
         and report["command_exit"] == 0 and report.get("errors") == [], "untrusted report")
    i = report["identity"]
    need(i["checkout"] == HEAD and i["tree"] == TREE and i["lock_sha256"] == LOCK
         and i["cargo_version_sha256"] == CARGO and i["rustc_version_sha256"] == RUSTC
         and i["source_clean"] is True, "baseline identity mismatch")
    command_sha = digest(json.dumps(COMMANDS[name], separators=(",", ":")).encode())
    need(i["command_sha256"] == command_sha, "wrong original command")
    rows = report["artifacts"]
    n, expected = EXPECTED[name]
    need(type(rows) is list and len(rows) == n == report["artifact_count"]
         and inv_digest(rows) == expected, "historical inventory differs")
    return rows


def timing_summary(html, rows, wall):
    need(len(html.encode()) <= MAX_BYTES, "timing report too big")
    data = array_assignment(html, "UNIT_DATA")
    need(data, "empty timing observations")
    allowed = collections.defaultdict(set)
    for row in rows:
        allowed[row["package_label"]].add(row["target"]["name"])
    fields = ("i", "name", "version", "mode", "target", "start", "duration", "rmeta_time",
              "unlocked_units", "unlocked_rmeta_units")
    units = []
    for index, item in enumerate(data):
        need(type(item) is dict and set(item) == set(fields), "unsupported Cargo timing unit shape")
        need(type(item["i"]) is int and item["i"] == index, "wrong unit index")
        name, version, mode, raw = (item[k] for k in ("name", "version", "mode", "target"))
        need(name in allowed and token(name) and token(version) and token(mode), "unknown package/label")
        need(type(raw) is str and len(raw) <= 512, "bad target label")
        # Match only source-derived names. Never copy raw target text. Hash if ambiguous.
        quoted = re.findall(r'[\x60"]([A-Za-z0-9_.+-]+)[\x60"]', raw)
        matches = sorted(set(quoted) & allowed[name])
        label = matches[0] if len(matches) == 1 else None
        start, duration = seconds(item["start"]), seconds(item["duration"])
        rmeta = None if item["rmeta_time"] is None else seconds(item["rmeta_time"])
        need(rmeta is None or rmeta <= duration + 0.011, "bad rmeta timing")
        need(start + duration <= wall + 2.0, "timing exceeds command")
        edges = []
        for key, release in (("unlocked_units", duration), ("unlocked_rmeta_units", rmeta)):
            indices = item[key]
            need(type(indices) is list and len(indices) <= len(data) and all(
                type(x) is int and 0 <= x < len(data) and x != index for x in indices)
                and len(set(indices)) == len(indices), "bad unlocked unit")
            need(not indices or release is not None, "missing unlock release")
            edges.extend((j, release) for j in indices)
        units.append({"i": index, "package": name, "version": version, "mode": mode, "target": label,
                      "target_label_sha256": digest(raw.encode()), "start_s": start, "duration_s": duration,
                      "rmeta_s": rmeta, "edges": edges})
    # Report observed unlock-chain lower bound, not full Cargo DAG. Edge release
    # may be metadata-time rather than finish-time. Rounded starts tolerate 20ms.
    incoming = [0] * len(units)
    for u in units:
        for j, release in u["edges"]:
            need(units[j]["start_s"] >= u["start_s"] + release - 0.021, "unlock chronology mismatch")
            incoming[j] += 1
    queue = collections.deque(i for i, n in enumerate(incoming) if n == 0)
    best = [0.0]*len(units)
    previous = [None]*len(units)
    visited = 0
    while queue:
        i = queue.popleft()
        visited += 1
        for j, release in units[i]["edges"]:
            if best[i] + release > best[j]:
                best[j] = best[i] + release
                previous[j] = i
            incoming[j] -= 1
            if incoming[j] == 0:
                queue.append(j)
    need(visited == len(units), "unlock graph cycle")
    end = max(range(len(units)), key=lambda i: best[i]+units[i]["duration_s"])
    bound = best[end] + units[end]["duration_s"]
    chain = []
    while end is not None:
        chain.append(end)
        end = previous[end]
    package = collections.defaultdict(lambda: [0, 0.0])
    for u in units:
        package[u["package"]][0] += 1
        package[u["package"]][1] += u["duration_s"]
    # Cargo's concurrency records are more informative than derived CPU labels;
    # count actual active/waiting/inactive units, not CPU utilisation.
    concurrency = array_assignment(html, "CONCURRENCY_DATA")
    peak = {"active": 0, "waiting": 0, "inactive": 0}
    last = -1
    for row in concurrency:
        need(type(row) is dict and set(row) == {"t", *peak}, "unsupported concurrency row")
        t = seconds(row["t"])
        need(last <= t <= wall + 2.0, "concurrency time mismatch")
        last = t
        for k in peak:
            need(type(row[k]) is int and 0 <= row[k] <= MAX_UNITS, "bad concurrency")
            peak[k] = max(peak[k], row[k])
    need(concurrency, "empty concurrency trace")
    return {"unit_count": len(units), "peak_units": peak,
            "unit_duration_sum_s": round(sum(u["duration_s"] for u in units), 3),
            "last_unit_end_s": round(max(u["start_s"]+u["duration_s"] for u in units), 3),
            "observed_unlock_chain_lower_bound_s": round(bound, 3),
            "observed_unlock_chain": list(reversed(chain)), "dependency_closure_proven": False,
            "package_unit_duration_sum": {k: [v[0], round(v[1], 3)] for k, v in sorted(package.items())},
            "units": units}


def run(name, dest):
    import ci_cargo_evidence as evidence
    root = Path.cwd().resolve()
    timing = root/"target/cargo-timings/cargo-timing.html"
    need(not timing.exists() and not timing.is_symlink(), "stale Cargo timings file")
    original = evidence.instrument
    # Observe one original invocation only. The receipt's command identity is
    # original; observation flags are explicitly recorded separately.
    actual = original(COMMANDS[name]) + ["--timings"]
    evidence.instrument = lambda args: actual if args == COMMANDS[name] else original(args)
    sidecar = dest.with_suffix(".cargo.json")
    rc = evidence.run(COMMANDS[name], sidecar, hosted_safe_output=True)
    evidence.instrument = original
    need(rc == 0, "original build failed")
    report = value(sidecar.read_text())
    rows = checked_report(report, name)
    need(timing.is_file() and not timing.is_symlink() and timing.stat().st_size <= MAX_BYTES,
         "missing fresh timing HTML")
    raw = timing.read_bytes()
    start = time.monotonic()
    summary = timing_summary(raw.decode(), rows, seconds(report["instrumented_command_wall_s"]))
    summary.update(schema=1, diagnostic_only=True, reuse_authorized=False,
                   original_inventory_match=True, original_inventory_count=len(rows),
                   actual_argv=actual, source_identity=report["identity"],
                   raw_html_sha256=digest(raw), command_wall_s=report["instrumented_command_wall_s"],
                   artifact_capture_s=report["artifact_capture_s"],
                   normalization_s=round(time.monotonic()-start, 3),
                   exe_count=sum(bool(row["executable"]) for row in rows))
    with dest.open("x") as out:
        json.dump(summary, out, sort_keys=True)
    # Remove only the current alias, not the timestamped Cargo copy, so the
    # next command cannot mistake the previous alias for a new observation.
    timing.unlink()
    print("CARGO_TIMING_DIAGNOSTIC_PASS", name, summary["unit_count"], summary["command_wall_s"])


if __name__ == "__main__":
    p = argparse.ArgumentParser()
    p.add_argument("name", choices=tuple(COMMANDS))
    p.add_argument("dest", type=Path)
    a = p.parse_args()
    try:
        run(a.name, a.dest)
    except (ValueError, OSError, KeyError, TypeError, RecursionError):
        print("CARGO_TIMING_DIAGNOSTIC_UNAVAILABLE", a.name, file=sys.stderr)
        sys.exit(1)
