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
    # Exact rust-lang/rust 1.101.0 gitlink Cargo 6b5fa479... exports
    # features, sparse indices, unblocked_* and optional section timings.
    fields = {"i", "name", "version", "mode", "target", "features", "start",
              "duration", "unblocked_units", "unblocked_rmeta_units", "sections"}
    units = {}
    for item in data:
        need(type(item) is dict and set(item) in (fields, fields | {"peak_memory"}),
             "unsupported Cargo timing unit shape")
        index = item["i"]
        need(type(index) is int and 0 <= index < MAX_UNITS * 16 and index not in units, "wrong unit index")
        name, version, mode, raw = (item[k] for k in ("name", "version", "mode", "target"))
        need(name in allowed and token(name) and token(version) and token(mode), "unknown package/label")
        need(type(raw) is str and len(raw) <= 512, "bad target label")
        # Match only source-derived names. Never copy raw target text.
        quoted = re.findall(r'[\x60"]([A-Za-z0-9_.+-]+)[\x60"]', raw)
        matches = sorted(set(quoted) & allowed[name])
        label = matches[0] if len(matches) == 1 else None
        features = item["features"]
        need(type(features) is list and len(features) <= 256 and all(
            type(f) is str and 0 < len(f) <= 200 for f in features), "bad features")
        start, duration = seconds(item["start"]), seconds(item["duration"])
        need(start + duration <= wall + 2.0, "timing exceeds command")
        peak_mem = item.get("peak_memory")
        need(peak_mem is None or type(peak_mem) is int and 0 <= peak_mem < 2**64, "bad peak memory")
        sections = item["sections"]
        normalized_sections = []
        frontend = None
        # Cargo report::compute_concurrency uses frontend end for metadata
        # unblocks; if absent it uses the unit duration. Stable --timings
        # generally lacks distinct link sections; never claim they were measured.
        if sections is not None:
            need(type(sections) is list and 0 < len(sections) <= 128, "bad sections")
            for row in sections:
                need(type(row) is list and len(row) == 2 and type(row[0]) is str
                     and len(row[0]) <= 128 and type(row[1]) is dict
                     and set(row[1]) == {"start","end"}, "bad section shape")
                section_name = row[0] if row[0] in ("frontend","codegen","link","other") else None
                begin, end = seconds(row[1]["start"]), seconds(row[1]["end"])
                need(begin <= end + 0.011 and end <= duration + 0.021, "bad section timing")
                if section_name == "frontend":
                    need(frontend is None, "ambiguous frontend")
                    frontend = end
                normalized_sections.append({"section":section_name,
                    "section_name_sha256":digest(row[0].encode()),"start_s":begin,"end_s":end})
        edges = []
        for key, release in (("unblocked_units", duration),
                             ("unblocked_rmeta_units", duration if frontend is None else frontend)):
            indices = item[key]
            need(type(indices) is list and len(indices) <= len(data) and all(
                type(x) is int and 0 <= x < MAX_UNITS * 16 and x != index for x in indices)
                and len(set(indices)) == len(indices), "bad unblocked unit")
            edges.extend((j, release) for j in indices)
        units[index] = {"i": index, "package": name, "version": version, "mode": mode, "target": label,
                        "target_label_sha256": digest(raw.encode()), "start_s": start, "duration_s": duration,
                        "features_sha256": digest(json.dumps(sorted(features),separators=(",",":")).encode()),
                        "frontend_s":frontend,"sections":normalized_sections,"peak_memory_bytes":peak_mem,"edges":edges}
    # Cargo drops fresh/nonstarted units from HTML but preserves indices.
    # Report observed unlock-chain lower bound, not full Cargo DAG.
    incoming = {i: 0 for i in units}
    for u in units.values():
        for j, release in u["edges"]:
            need(j in units, "unblocked unit missing")
            need(units[j]["start_s"] >= u["start_s"] + release - 0.031, "unlock chronology mismatch")
            incoming[j] += 1
    queue = collections.deque(i for i, n in incoming.items() if n == 0)
    best = dict.fromkeys(units, 0.0)
    previous = dict.fromkeys(units)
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
    end = max(units, key=lambda i: best[i]+units[i]["duration_s"])
    bound = best[end] + units[end]["duration_s"]
    chain = []
    while end is not None:
        chain.append(end)
        end = previous[end]
    package = collections.defaultdict(lambda: [0, 0.0])
    for u in units.values():
        package[u["package"]][0] += 1
        package[u["package"]][1] += u["duration_s"]
    units = list(units.values())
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


def run(name, dest, state):
    import ci_cargo_evidence as evidence
    root = Path.cwd().resolve()
    timing = root/"target/cargo-timings/cargo-timing.html"
    need(not timing.exists() and not timing.is_symlink(), "stale Cargo timings file")
    state["phase"] = "cargo_observation"
    original = evidence.instrument
    # Observe one original invocation only. The receipt's command identity is
    # original; observation flags are explicitly recorded separately.
    actual = original(COMMANDS[name]) + ["--timings"]
    evidence.instrument = lambda args: actual if args == COMMANDS[name] else original(args)
    sidecar = dest.with_suffix(".cargo.json")
    try:
        rc = evidence.run(COMMANDS[name], sidecar, hosted_safe_output=True)
    finally:
        evidence.instrument = original
    state["cargo_exit"] = rc
    need(rc == 0, "original build failed")
    state["phase"] = "cargo_receipt"
    report = value(sidecar.read_text())
    rows = checked_report(report, name)
    state["phase"] = "timing_file"
    need(timing.is_file() and not timing.is_symlink() and timing.stat().st_size <= MAX_BYTES,
         "missing fresh timing HTML")
    raw = timing.read_bytes()
    start = time.monotonic()
    state["phase"] = "timing_parser"
    summary = timing_summary(raw.decode(), rows, seconds(report["instrumented_command_wall_s"]))
    summary.update(schema=1, diagnostic_only=True, reuse_authorized=False,
                   original_inventory_match=True, original_inventory_count=len(rows),
                   actual_argv=actual, source_identity=report["identity"],
                   raw_html_sha256=digest(raw), command_wall_s=report["instrumented_command_wall_s"],
                   artifact_capture_s=report["artifact_capture_s"],
                   normalization_s=round(time.monotonic()-start, 3),
                   exe_count=sum(bool(row["executable"]) for row in rows))
    state["phase"] = "write_receipt"
    with dest.open("x") as out:
        json.dump(summary, out, sort_keys=True)
    # Remove only the current alias, not the timestamped Cargo copy, so the
    # next command cannot mistake the previous alias for a new observation.
    timing.unlink()
    print("CARGO_TIMING_DIAGNOSTIC_PASS", name, summary["unit_count"], summary["command_wall_s"])


# Only these static validator categories may appear in the failure receipt.
SAFE_REASONS = ["ambiguous frontend","bad concurrency","bad features","bad peak memory","bad section shape","bad section timing","bad sections","bad target label","bad timing array","bad timing number","bad unblocked unit","baseline identity mismatch","duplicate JSON key","empty concurrency trace","empty timing observations","historical inventory differs","incomplete original evidence","missing fresh timing HTML","missing/ambiguous timing array","nonfinite JSON","original build failed","stale Cargo timings file","timing exceeds command","timing report too big","unblocked unit missing","unknown command","unknown package/label","unlock chronology mismatch","unlock graph cycle","unsupported Cargo timing unit shape","unsupported concurrency row","untrusted report","wrong original command","wrong unit index"]

def failure(name, dest, state, exc):
    reason = str(exc) if type(exc) is ValueError and str(exc) in SAFE_REASONS else type(exc).__name__
    # Never print arbitrary exception strings, raw environment, paths, HTML or
    # compiler frames. Only bounded normalized receipt facts are recoverable.
    info = dict(schema=2, diagnostic_only=True, reuse_authorized=False, status="UNAVAILABLE",
                command=name, phase=state.get("phase","setup"), reason=reason)
    if type(state.get("cargo_exit")) is int:
        info["cargo_exit"] = state["cargo_exit"]
    p = dest.with_suffix(".cargo.json")
    timing = Path.cwd()/"target/cargo-timings/cargo-timing.html"
    try:
        if p.is_file() and not p.is_symlink() and p.stat().st_size <= MAX_BYTES:
            raw = p.read_bytes()
            r = value(raw.decode())
            info["cargo_receipt_sha256"] = digest(raw)
            if type(r) is dict:
                for k in ("complete_observation","build_finished","source_identity_unchanged","source_clean_after"):
                    if type(r.get(k)) is bool:
                        info[k] = r[k]
                for k in ("artifact_count","fresh_count","nonfresh_count"):
                    if type(r.get(k)) is int and 0 <= r[k] <= MAX_UNITS:
                        info[k]=r[k]
                rows = r.get("artifacts")
                if type(rows) is list and len(rows) <= MAX_UNITS:
                    info["observed_inventory_count"] = len(rows)
                    info["observed_inventory_sha256"] = inv_digest(rows)
                allowed_errors={"malformed_protocol_frame","invalid_protocol","invalid_build_finished",
                    "invalid_artifact","artifact_limit","invalid_compiler_message","missing_build_finished",
                    "empty_inventory","source_dirty_before","input_identity_unavailable",
                    "source_dirty_after","source_identity_changed_or_unavailable","post_source_identity_unavailable"}
                errors=r.get("errors")
                if type(errors) is list and all(type(e) is str for e in errors):
                    info["collector_error_categories"] = sorted(set(errors) & allowed_errors)
                    info["unknown_collector_error_count"] = len(set(errors)-allowed_errors)
    except (ValueError, KeyError, TypeError, OSError, RecursionError):
        info["cargo_receipt_unreadable"] = True
    try:
        if timing.is_file() and not timing.is_symlink() and timing.stat().st_size <= MAX_BYTES:
            raw = timing.read_bytes()
            info["timing_html_bytes"] = len(raw)
            info["timing_html_sha256"] = digest(raw)
            units = array_assignment(raw.decode(), "UNIT_DATA")
            info["timing_unit_count"] = len(units)
            allowed_fields={"i","name","version","mode","target","features","start","duration",
                "unblocked_units","unblocked_rmeta_units","sections","peak_memory",
                "rmeta_time","unlocked_units","unlocked_rmeta_units"}
            if units and type(units[0]) is dict:
                info["first_unit_known_fields"] = sorted(set(units[0]) & allowed_fields)
                info["first_unit_unknown_field_count"] = len(set(units[0])-allowed_fields)
    except (ValueError, KeyError, TypeError, OSError, RecursionError):
        info["timing_report_unreadable"] = True
    try:
        with dest.with_suffix(".failure.json").open("x") as out:
            json.dump(info,out,sort_keys=True)
    except OSError:
        pass
    print("CARGO_TIMING_DIAGNOSTIC_UNAVAILABLE",json.dumps(info,sort_keys=True),file=sys.stderr)


if __name__ == "__main__":
    p = argparse.ArgumentParser()
    p.add_argument("name", choices=tuple(COMMANDS))
    p.add_argument("dest", type=Path)
    a = p.parse_args()
    state = {}
    try:
        run(a.name, a.dest, state)
    except (ValueError, OSError, KeyError, TypeError, RecursionError, RuntimeError) as exc:
        failure(a.name, a.dest, state, exc)
        sys.exit(1)
