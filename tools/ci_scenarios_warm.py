#!/usr/bin/env python3
"""Owner-only scenarios warm diagnostic: keep both original complete CI shards.

Cargo stays the authority for build freshness. This does not reuse old PASS
results, change formal matrix/gate, force executable reuse, or save a cache.
"""
import hashlib
import json
import math
import os
from pathlib import Path
import re
import shlex
import selectors
import shutil
import signal
import stat
import subprocess
import sys
import tempfile
import time

BASE = "8ef80f70aa88e695084603ca2c3e349f5404fec0"
BASE_TREE = "e08bbf1d74ba98754eee28cd720b961ab862195a"
BRANCH = "refs/heads/test/ci-scenarios-warm-20261229"
PATHS = [".github/workflows/ci-scenarios-warm.yml", "tools/ci_scenarios_warm.py"]
PINS = {
    ".github/workflows/ci.yml": "34e210a6849a6a009ff8b7db3c03ba3d664d118f",
    "tools/ci.sh": "3455d896eec3eb8ebd2e85c1262ab7700eb4c453",
    "tools/ci_shards.py": "96a7b350b4247bf670784bac97a4c0675331646b",
    "tools/ci_compile_evidence.sh": "bdc8b18ac51f12828aa630eb2de00ed0947f1de1",
    "crates/nexus-cli/tests/scenarios.rs": "2ffa46cef175f6dbbafe66d1cfb7460ef2818e61",
}
SIM = "scenarios agent anchor proxy fullnode drive_sync drive_prefetch recover mcp session_restart open vault web_service network_runtime n6_http_rewrite web_approval exit_policy".split()
REAL = "scenarios agent web services exit drive drive_mount join_short root_rotate versions upgrade web_drive share web_hardware n3_dns_diag approval web_desktop adaptive_path".split()
NAMES = """node_reports_itself node_identity_is_stable bad_usage_is_a_clear_error init_creates_a_network approved_device_joins only_the_latest_join_code_works only_the_admin_can_approve node_sees_peer_status offline_device_shows_as_offline revoked_device_loses_access missed_roster_update_catches_up time_passes_without_waiting exec_returns_output_and_exit_code exec_streams_stdin exec_passes_arbitrary_bytes_and_large_output exec_honours_cwd_and_env exec_timeout_is_reported exec_output_limit_is_reported exec_errors_are_clear exec_on_the_local_node exec_stops_when_the_caller_leaves concurrent_approvals_keep_both_devices""".split()
STEPS = {
    "l2-sim-a": ["L2 仿真场景 A", "L2 运行时网络（出口 UDP、DNS）"],
    "l3-real-a": ["准备 l3-real-a 完整节点二进制", "L3 真实场景 A"],
}
HEX = r"[a-f0-9]{64}"
EXE_RE = r"scenarios-[a-f0-9]{16}"
MAX = 512 * 1024 * 1024
OUT_LIMIT = 16 * 1024 * 1024


def need(ok, msg):
    if not ok:
        raise ValueError(msg)


def digest(path):
    need(path.is_absolute() and path.resolve(strict=True) == path, "noncanonical file")
    st = path.lstat()
    need(stat.S_ISREG(st.st_mode) and 0 < st.st_size <= MAX, "unsafe file")
    with path.open("rb") as f:
        return hashlib.file_digest(f, "sha256").hexdigest()


def checked_dir(path):
    need(path.is_absolute() and path.resolve(strict=True) == path
         and stat.S_ISDIR(path.lstat().st_mode), "noncanonical directory")


def get_json(path):
    need(path.is_file() and not path.is_symlink() and path.stat().st_size < 1024 * 1024, "invalid receipt path")
    return json.loads(path.read_text())


def write_json(path, data, *, replace=False):
    checked_dir(path.parent)
    need(not path.is_symlink() and (replace or not path.exists()), "stale receipt")
    raw = json.dumps(data, sort_keys=True, separators=(",", ":"), allow_nan=False) + "\n"
    need(len(raw.encode()) < 1024 * 1024, "oversize report")
    tmp = path.with_suffix(".tmp")
    with tmp.open("x") as f:
        f.write(raw)
    os.replace(tmp, path)


def flags(names):
    return [f for n in names for f in ("--test", n)]


def phase_for(args):
    if args == ["test", "--quiet", *flags(SIM), "--", "sim"]:
        return "sim"
    if args == ["test", "--no-run", "--quiet", *flags(REAL)]:
        return "real-prep"
    if args == ["test", "--quiet", *flags(REAL), "--", "real"]:
        return "real"
    # Unknown overlap-bearing command must never silently bypass instrumentation.
    need(not ("--test" in args and "scenarios" in args), "overlap command drift")
    return None


def expects(lane):
    ignored = {"sim": {"exec_stops_when_the_caller_leaves"},
               "real": {"missed_roster_update_catches_up", "time_passes_without_waiting"}}[lane]
    d = {n + "::" + lane: "ignored" if n in ignored else "ok" for n in NAMES}
    if lane == "sim":
        d["sim_is_deterministic_per_seed_and_varies_across_seeds"] = "ok"
    return d


def list_rows(log):
    names, summary = [], []
    for line in log.splitlines():
        if line.endswith(": test"):
            names.append(line[:-6])
        elif line:
            m = re.fullmatch(r"(\d+) tests?, (\d+) benchmarks?", line)
            need(m is not None, "unexpected inventory output")
            summary.append((int(m[1]), int(m[2])))
    need(summary == [(len(names), 0)] and len(names) == len(set(names)), "inventory counts")
    return set(names)


def actual_rows(log, lane):
    matches = [m.groups() for line in log.splitlines()
               if (m := re.fullmatch(r"test ([A-Za-z0-9_:]+) \.\.\. (ok|ignored)(?:, [^\r\n]*)?", line))]
    want = expects(lane)
    need(len(matches) == len(want) and dict(matches) == want, "actual names/status drift")
    summaries = re.findall(r"(?m)^test result: ok\. (\d+) passed; 0 failed; (\d+) ignored; (\d+) measured; (\d+) filtered out;", log)
    all_tests = len(expects("sim")) + len(expects("real"))
    p, i = sum(v == "ok" for v in want.values()), sum(v == "ignored" for v in want.values())
    need(summaries == [(str(p), str(i), "0", str(all_tests - len(want)))], "actual summary drift")
    return {"count": len(matches), "passed": p, "ignored": i,
            "inventory_sha256": hashlib.sha256(json.dumps(sorted(matches), separators=(",", ":")).encode()).hexdigest()}


def binary_path(path, root, role):
    target = root / "target"
    rel = path.relative_to(target).parts
    helper = target / "debug/nexus"
    if role == "nexus" and path == helper:
        pass
    elif role == "scenarios" and len(rel) == 3 and rel[:2] == ("debug", "deps"):
        need(re.fullmatch(EXE_RE, rel[-1]), "unexpected scenarios name")
    else:
        need(len(rel) == 6 and rel[:3] == ("debug", "build", "nexus-cli")
             and re.fullmatch("[a-f0-9]{16}", rel[3]) and rel[4] == "out"
             and (rel[-1] == "nexus" if role == "nexus" else re.fullmatch(EXE_RE, rel[-1])),
             "unexpected Cargo executable path")
    need(path.stat().st_mode & 0o111, "non-executable artifact")
    sha = digest(path)
    return {"path": str(path), "sha256": sha, "size": path.stat().st_size}


def artifact_row(row, root):
    if row.get("reason") != "compiler-artifact" or not row.get("executable"):
        return None
    target = row.get("target", {})
    n = target.get("name")
    if n not in ("nexus", "scenarios"):
        return None
    manifest = root / "crates/nexus-cli/Cargo.toml"
    need(row.get("manifest_path") == str(manifest)
         and row.get("package_id") in (f"path+{manifest.parent.as_uri()}#0.6.13",
                                       f"path+{manifest.parent.as_uri()}#nexus-cli@0.6.13")
         and row.get("features") == []
         and target.get("kind") == ["test" if n == "scenarios" else "bin"]
         and target.get("crate_types") == ["bin"]
         and target.get("src_path") == str(manifest.parent / ("tests/scenarios.rs" if n == "scenarios" else "src/main.rs"))
         and row.get("profile", {}).get("test") is (n == "scenarios")
         and type(row.get("fresh")) is bool
         and isinstance(row.get("filenames"), list)
         and row["filenames"].count(row["executable"]) == 1,
         "unexpected scenarios/helper artifact identity")
    b = binary_path(Path(row["executable"]), root, n)
    return n, {**b, "profile": row["profile"], "features": row["features"], "fresh": row["fresh"]}


def embedded_helper(test, helper):
    needle = os.fsencode(helper)
    tail = b""
    with test.open("rb") as f:
        while piece := f.read(65536):
            data = tail + piece
            if needle in data:
                return True
            tail = data[-len(needle):]
    return False


def cap(helper):
    out = subprocess.run(["/usr/sbin/getcap", str(helper)], check=True, capture_output=True, text=True, timeout=10)
    need(not out.stderr and out.stdout.strip() in ("", str(helper) + " cap_net_admin=ep"), "unknown helper capability")
    return bool(out.stdout.strip())


def bounded_capture(args, *, env=None, cwd=None, timeout=60):
    start = time.monotonic()
    data = bytearray()
    proc = subprocess.Popen(args, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, env=env, cwd=cwd)
    try:
        with selectors.DefaultSelector() as sel:
            os.set_blocking(proc.stdout.fileno(), False)
            sel.register(proc.stdout, selectors.EVENT_READ)
            while sel.get_map():
                left = timeout - (time.monotonic() - start)
                need(left > 0 and sel.select(left), "capture timeout")
                part = os.read(proc.stdout.fileno(), min(65536, OUT_LIMIT - len(data) + 1))
                if not part:
                    sel.unregister(proc.stdout)
                    break
                need(len(data) + len(part) <= OUT_LIMIT, "oversized capture")
                data.extend(part)
        left = timeout - (time.monotonic() - start)
        need(left > 0, "capture timeout")
        return proc.wait(timeout=left), data.decode("utf-8", errors="strict")
    finally:
        if proc.poll() is None:
            proc.kill()
            proc.wait(timeout=5)
        proc.stdout.close()


def capture(args, *, env=None, cwd=None, timeout=60):
    rc, log = bounded_capture(args, env=env, cwd=cwd, timeout=timeout)
    if rc:
        print(log[-16000:], file=sys.stderr)
    need(rc == 0, "nonzero child exit")
    return log


def provenance(root):
    env = os.environ
    need(env.get("GITHUB_ACTIONS") == "true" and env.get("RUNNER_ENVIRONMENT") == "github-hosted"
         and env.get("GITHUB_EVENT_NAME") == "push" and env.get("GITHUB_REPOSITORY") == "medivhc/nexus-next"
         and env.get("GITHUB_ACTOR") == env.get("GITHUB_TRIGGERING_ACTOR") == "medivhc"
         and env.get("GITHUB_RUN_ATTEMPT") == "1" and env.get("GITHUB_REF") == BRANCH
         and env.get("GITHUB_WORKFLOW_REF") == "medivhc/nexus-next/.github/workflows/ci-scenarios-warm.yml@" + BRANCH,
         "not exact owner diagnostic")
    sha = env["GITHUB_SHA"]
    need(re.fullmatch(r"[a-f0-9]{40}", sha) and re.fullmatch(r"[0-9]{1,20}", env["GITHUB_RUN_ID"]), "bad run identity")
    def git(*a):
        return capture(["git", *a], cwd=root, timeout=20).strip()
    need(git("rev-list", "--parents", "-n1", "HEAD") == sha + " " + BASE
         and git("rev-parse", "HEAD^1^{tree}") == BASE_TREE
         and git("diff-tree", "--no-commit-id", "--name-only", "-r", "HEAD").splitlines() == PATHS
         and git("diff-tree", "--no-commit-id", "--diff-filter=A", "--name-only", "-r", "HEAD").splitlines() == PATHS
         and not git("status", "--porcelain", "--untracked-files=all"), "source drift")
    for p, pin in PINS.items():
        need(git("rev-parse", "HEAD:" + p) == pin, "baseline blob changed")
    need(env.get("CARGO_PROFILE_DEV_DEBUG") == "0" and env.get("CARGO_INCREMENTAL") == "0"
         and not any(env.get(k) for k in ("CARGO_TARGET_DIR", "CARGO_BUILD_TARGET", "CARGO_BUILD_BUILD_DIR",
                                         "CARGO_TARGET_X86_64_UNKNOWN_LINUX_GNU_RUNNER", "NEXUS_CI_L2_A_GROUPED"))
         and not any(env.get(k) for k in ("RUSTFLAGS", "CARGO_ENCODED_RUSTFLAGS", "RUST_TEST_THREADS")),
         "unexpected execution override")
    return {"owner": sha, "tree": git("rev-parse", "HEAD^{tree}"),
            "source": BASE, "source_tree": BASE_TREE, "cargo_lock_sha256": digest(root / "Cargo.lock"),
            "run": env["GITHUB_RUN_ID"]}


def runner(args):
    root = Path(os.environ["NX_WARM_ROOT"])
    private = Path(os.environ["NX_WARM_PRIVATE"])
    lane = os.environ["NX_WARM_PHASE"]
    need(lane in ("sim", "real") and args, "unexpected runner context")
    exe = Path(args[0]).resolve(strict=True)
    # Cargo invokes the native runner for every selected executable. All other
    # original targets retain exactly their original argv and cwd.
    if not re.fullmatch(EXE_RE, exe.name):
        os.execv(str(exe), args)
    need(Path.cwd().resolve() == root / "crates/nexus-cli"
         and args[1:] in ([lane], [lane, "--quiet"], ["--quiet", lane]), "unknown scenarios runner args/cwd")
    before = binary_path(exe, root, "scenarios")
    helper = root / "target/debug/nexus"
    helper_before = binary_path(helper, root, "nexus")
    need(embedded_helper(exe, helper) and cap(helper) == (lane == "real"), "helper/capability mismatch")
    phase_dir = private / ("phase-" + lane)
    phase_dir.mkdir(mode=0o700)
    runenv = dict(os.environ, TMPDIR=str(phase_dir))
    # Do not recursively run Cargo; invoke the original binary and same filter.
    # The only libtest argv difference is output verbosity for named evidence.
    full = set(expects("sim")) | set(expects("real"))
    need(list_rows(capture([str(exe), "--list"], env=runenv)) == full, "full inventory drift")
    need(list_rows(capture([str(exe), "--list", lane], env=runenv)) == set(expects(lane)), "selected inventory drift")
    need(list_rows(capture([str(exe), "--list", "--ignored", lane], env=runenv))
         == {n for n, v in expects(lane).items() if v == "ignored"}, "ignored inventory drift")
    start = time.monotonic()
    log = capture([str(exe), "--format", "pretty", lane], env=runenv, timeout=300)
    wall = time.monotonic() - start
    result = actual_rows(log, lane)
    need(binary_path(exe, root, "scenarios") == before and binary_path(helper, root, "nexus") == helper_before
         and cap(helper) == (lane == "real"), "runner artifact/capability changed")
    print(log, end="", flush=True)
    write_json(private / (lane + "-run.json"),
               {"lane": lane, "rc": 0, "argv": args[1:], "cwd": str(Path.cwd()), "wall_s": wall,
                "artifact": before, "helper": helper_before, "capability_verified": lane == "real", **result})


def cargo(args):
    real = os.environ["NX_WARM_CARGO"]
    phase = phase_for(args)
    if phase is None:
        os.execv(real, [real, *args])
    root = Path(os.environ["NX_WARM_ROOT"])
    private = Path(os.environ["NX_WARM_PRIVATE"])
    need(not (private / (phase + "-build.json")).exists(), "duplicate overlap command")
    split = args.index("--") if "--" in args else len(args)
    cmd = [real, *args[:split], "--message-format=json", *args[split:]]
    env = dict(os.environ)
    if phase in ("sim", "real"):
        env.update(NX_WARM_PHASE=phase, CARGO_TARGET_X86_64_UNKNOWN_LINUX_GNU_RUNNER=str(private / "runner"))
    start = time.monotonic()
    found, finished = {}, []
    build_s = None
    # The original command's exit status remains authoritative, never retry it.
    with subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, env=env) as proc:
        while line := proc.stdout.readline(2 * 1024 * 1024):
            need(len(line) < 2 * 1024 * 1024, "oversized cargo line")
            if line.startswith(b"{"):
                row = json.loads(line)
                if isinstance(row, dict):
                    if row.get("reason") == "build-finished":
                        finished.append(row.get("success"))
                        build_s = time.monotonic() - start
                    item = artifact_row(row, root)
                    if item:
                        n, spec = item
                        need(n not in found, "duplicate selected artifact")
                        found[n] = spec
                # Keep JSON details out of the ordinary CI log. This is
                # recording only; Cargo's true exit status still gates us.
            else:
                sys.stdout.buffer.write(line)
                sys.stdout.flush()
        rc = proc.wait()
    need(rc == 0 and finished == [True] and build_s is not None and set(found) == {"scenarios", "nexus"}, "cargo build/execution failed or incomplete")
    helper = binary_path(root / "target/debug/nexus", root, "nexus")
    need(helper["sha256"] == found["nexus"]["sha256"]
         and embedded_helper(Path(found["scenarios"]["path"]), Path(helper["path"])),
         "helper uplift mismatch")
    # Hash selected files again after Cargo has returned (including tests).
    for name, spec in found.items():
        need(digest(Path(spec["path"])) == spec["sha256"], "selected artifact changed after cargo")
    write_json(private / (phase + "-build.json"),
               {"phase": phase, "rc": rc, "wall_s": time.monotonic() - start, "build_s": build_s, "argv": args, "selected": found,
                "helper_uplift": helper})
    if phase in ("sim", "real"):
        run = get_json(private / (phase + "-run.json"))
        need(run["artifact"] == {k: found["scenarios"][k] for k in ("path", "sha256", "size")}
             and run["helper"] == helper and run["rc"] == 0, "Cargo-runner identity mismatch")


def summarize(builds, runs):
    need(set(builds) == {"sim", "real-prep", "real"} and set(runs) == {"sim", "real"}, "missing actual phases")
    for lane in ("sim", "real"):
        row, want = runs[lane], expects(lane)
        expected_hash = hashlib.sha256(json.dumps(sorted(want.items()), separators=(",", ":")).encode()).hexdigest()
        need(row["lane"] == lane and row["rc"] == 0 and row["count"] == len(want)
             and row["passed"] == sum(v == "ok" for v in want.values())
             and row["ignored"] == sum(v == "ignored" for v in want.values())
             and row["inventory_sha256"] == expected_hash
             and row["capability_verified"] is (lane == "real")
             and row["artifact"] == {k: builds[lane]["selected"]["scenarios"][k] for k in ("path", "sha256", "size")}
             and row["helper"] == builds[lane]["helper_uplift"], "invalid actual phase")
    s, p, r = [builds[x]["selected"]["scenarios"] for x in ("sim", "real-prep", "real")]
    hs = [builds[x]["helper_uplift"]["sha256"] for x in ("sim", "real-prep", "real")]
    same = all({k: v for k, v in b.items() if k != "fresh"} ==
               {k: v for k, v in s.items() if k != "fresh"} for b in (p, r))
    return {"same_scenarios_artifact": same, "same_helper_bytes": len(set(hs)) == 1,
            "scenario_fresh": {k: builds[k]["selected"]["scenarios"]["fresh"] for k in builds},
            "compile_once_observed": bool(same and len(set(hs)) == 1 and s["fresh"] is False
                                          and p["fresh"] is True and r["fresh"] is True)}


def checked_timings(path, group):
    rows = [json.loads(line) for line in path.read_text().splitlines()]
    need([r["name"] for r in rows] == STEPS[group] and all(r["status"] == 0 and
         type(r["seconds"]) in (int, float) and math.isfinite(r["seconds"]) and r["seconds"] >= 0 for r in rows),
         "original shard steps missing/failed")
    return rows


def group_run(root, env, private, group, timeout):
    t = time.monotonic()
    e = dict(env, NEXUS_CI_GROUP=group, NEXUS_CI_PR_MODE="0",
             NEXUS_CI_LOG=str(private / (group + ".log")),
             NEXUS_CI_TIMINGS=str(private / (group + ".jsonl")))
    proc = subprocess.Popen(["bash", "tools/ci.sh"], cwd=root, env=e, start_new_session=True)
    try:
        rc = proc.wait(timeout=timeout)
        need(rc == 0, "original whole shard failed")
    finally:
        # Do not leave processes in the diagnostic's private process group.
        try:
            os.killpg(proc.pid, signal.SIGKILL)
        except ProcessLookupError:
            pass
        if proc.poll() is None:
            proc.wait(timeout=5)
    return {"wall_s": time.monotonic() - t, "steps": checked_timings(Path(e["NEXUS_CI_TIMINGS"]), group)}


def cleanup_cap(root, private):
    helper = root / "target/debug/nexus"
    if not helper.exists():
        return True
    binary_path(helper, root, "nexus")
    if not cap(helper):
        return True
    # Existing ci.sh grants this capability. Remove only a helper whose
    # bytes were authenticated by this exact diagnostic, never another file.
    h = digest(helper)
    supported = set()
    for phase in ("sim", "real-prep", "real"):
        row = private / (phase + "-build.json")
        if row.exists():
            supported.add(get_json(row)["helper_uplift"]["sha256"])
    need(h in supported, "unverified helper capability target")
    subprocess.run(["sudo", "-n", "/usr/sbin/setcap", "-r", str(helper)], check=True, timeout=10)
    need(not cap(helper) and digest(helper) == h, "capability cleanup failed")
    return True


def failure_probe(root, private):
    source, binary = private / "probe.rs", private / "probe"
    source.write_text('#[test]\nfn deliberate_failure(){assert_eq!(1,2,"synthetic diagnostic");}\n')
    capture(["rustc", "--test", str(source), "-o", str(binary)], cwd=root)
    rc, log = bounded_capture([str(binary), "--format", "pretty"], cwd=root, timeout=10)
    need(rc != 0 and "test deliberate_failure ... FAILED" in log
         and "test result: FAILED. 0 passed; 1 failed;" in log, "actual failure probe not detected")
    return True


def main():
    if len(sys.argv) > 1:
        if sys.argv[1] == "cargo":
            cargo(sys.argv[2:])
        elif sys.argv[1] == "runner":
            runner(sys.argv[2:])
        else:
            raise ValueError("unknown mode")
        return 0
    root = Path.cwd().resolve()
    ident = provenance(root)
    rt = Path(os.environ["RUNNER_TEMP"])
    checked_dir(rt)
    report = rt / "scenarios-warm-receipt.json"
    need(not report.exists(), "stale receipt")
    real = shutil.which("cargo")
    need(real and Path(real).is_absolute(), "cargo missing")
    result = {"schema": 1, "identity": ident, "diagnostic_only": True, "gate_credit": False,
              "reuse_authorized": False, "complete": False, "groups": {},
              "compiler": {"cargo": capture([real, "-Vv"]).strip(), "rustc": capture(["rustc", "-Vv"]).strip(),
                           "wrapper_enabled": bool(os.environ.get("RUSTC_WRAPPER")),
                           "target_present_before": (root / "target/debug").exists()}}
    start = time.monotonic()
    write_json(report, result)
    succeeded = False
    try:
        with tempfile.TemporaryDirectory(prefix="nxw-", dir="/tmp") as tmp:
            private = Path(tmp)
            env = dict(os.environ, NX_WARM_ROOT=str(root), NX_WARM_PRIVATE=tmp, NX_WARM_CARGO=real,
                       PATH=tmp + ":" + os.environ["PATH"])
            for mode in ("cargo", "runner"):
                path = private / mode
                path.write_text("#!/bin/sh\nexec " + shlex.quote(sys.executable) + " -B "
                                + shlex.quote(str(Path(__file__).resolve())) + " " + mode + ' "$@"\n')
                path.chmod(0o700)
            # Job starts with formal cache config; first complete original
            # shard populates target, second independently runs original real
            # shard. No modification to tools/ci.sh or formal matrix.
            try:
                result["failure_probe"] = failure_probe(root, private)
                write_json(report, result, replace=True)
                measure_start = time.monotonic()
                for group in STEPS:
                    left = 75 * 60 - (time.monotonic() - start)
                    need(left > 0, "overall deadline")
                    result["groups"][group] = group_run(root, env, private, group, left)
                    write_json(report, result, replace=True)
                builds = {p: get_json(private / (p + "-build.json")) for p in ("sim", "real-prep", "real")}
                runs = {p: get_json(private / (p + "-run.json")) for p in ("sim", "real")}
                result.update(builds=builds, runs=runs, measured_group_s=time.monotonic()-measure_start,
                              **summarize(builds, runs))
                succeeded = True
            finally:
                result["helper_cleanup_verified"] = cleanup_cap(root, private)
        result["private_cleanup_verified"] = not Path(tmp).exists()
        need(result["private_cleanup_verified"] and provenance(root) == ident, "cleanup/source verification failed")
        result["complete"] = succeeded
    except (ValueError, OSError, subprocess.SubprocessError, RuntimeError) as ex:
        print("warm diagnostic failed closed: " + type(ex).__name__, file=sys.stderr)
        result["complete"] = False
    result["wall_s"] = time.monotonic() - start
    write_json(report, result, replace=True)
    return 0 if result["complete"] else 2


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except (ValueError, OSError, subprocess.SubprocessError, RuntimeError) as ex:
        print("warm diagnostic failed closed: " + type(ex).__name__, file=sys.stderr)
        raise SystemExit(2)

