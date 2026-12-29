#!/usr/bin/env python3
"""Owner-only, diagnostic-only paired ABBA. Never a required-gate producer."""
import hashlib
import json
import math
import os
from pathlib import Path
import re
import selectors
import signal
import stat
import subprocess
import tempfile
import time

REPO = "medivhc/nexus-next"
REF = "refs/heads/test/408-linux-paired-abba-20261229"
WF = ".github/workflows/owner-408-linux-paired-abba.yml"
SCRIPT = "tools/owner_408_linux_paired_abba.py"
BASE = "3ee42ae0062b4022a68a370281e80ae10a2cc73a"
BASE_TREE = "4085c2af7605da61796b2b6a259ab4391ff01c27"
CAND = "115ade4f4bacc65465d785d001faaa6ffd52daa7"
CAND_TREE = "7cee3fa2216f0266e3acb9081ac1bcdfa1096890"
FIXTURE = "cb99b8154033735c341695cb89358978aa8c3675"
RUSTC_SHA256 = "f7e796f38a878f4be6f05a8cea03f77e5eee535c0a0746589d6f93d1a534526b"
CARGO_SHA256 = "94932ba64f36893d35c9045b92e0e2412dd99f2d088af9398e5e44bbb347278b"
ORDER = ["A", "B", "B", "A"]
METRIC_LIMIT = 65536
BUILD_BUDGET_S = 3900
SCRIPT_BUDGET_S = 7200
ARM_WATCHDOG_S = 760
HEX40 = re.compile(r"^[0-9a-f]{40}$")
# Exact safe label patterns from tools/product_v1_acceptance.py L139+.
LABELS = (
    (r"直连路径只经过 ", "R56_DIRECT_PATHS"),
    (r"有一条链路上没有流量：", "R56_NO_TRAFFIC"),
    (r"link[12] 恢复 15 秒后还没有重新用上", "R57_RESTORE"),
    (r"断开 link[12] 后命令结束了：", "R57_EXEC_EXIT"),
    (r"断开 link[12] 后输出停了 ", "R57_PAUSE"),
    (r"终端会话没有输出：", "R58_TERMINAL_NO_OUTPUT"),
    (r"冗余测量前两条直连链路没有都恢复：", "R58_RESTORE"),
    (r"终端输出没有两条链路都走：", "R58_REDUNDANCY"),
    (r"一条链路丢包时终端输出最长间隔 ", "R58_LOSS_GAP"),
    (r"直连都好时没有开着的中继路径", "R86_RELAY_MISSING"),
    (r"直连都断开后命令结束了：", "R86_EXEC_EXIT"),
    (r"直连都断开后输出停了 ", "R86_PAUSE"),
    (r"直连都断开后 nexus path 没有列出中继路径：", "R86_RELAY_PATH"),
    (r"直连都断开时取文件，中继路径只收了 ", "R86_RELAY_BYTES"),
    (r"UDP 恢复 20 秒后直连路径只经过 ", "R86_RESTORE"),
    (r"直连恢复后批量流量仍有 ", "R86_RELAY_SHARE"),
    (r"直连恢复的过程中命令结束了", "R86_RESTORE_EXEC_EXIT"),
)
# Do not upload arbitrary fixture stdout/stderr or full paths list.
def owner_guard(env):
    expected = {"GITHUB_REPOSITORY": REPO, "GITHUB_EVENT_NAME": "push",
                "GITHUB_REF": REF, "GITHUB_ACTOR": "medivhc",
                "GITHUB_TRIGGERING_ACTOR": "medivhc", "RUNNER_ENVIRONMENT": "github-hosted",
                "GITHUB_WORKFLOW_REF": REPO + "/" + WF + "@" + REF,
                "RUNNER_OS": "Linux", "RUNNER_ARCH": "X64"}
    if any(env.get(k) != v for k, v in expected.items()):
        raise ValueError("owner/event/host guard mismatch")
    if not HEX40.fullmatch(env.get("GITHUB_SHA", "")):
        raise ValueError("invalid owner source commit")
def commit_delta_ok(parent_line, changed, sha):
    return parent_line.split() == [sha, BASE] and set(changed.splitlines()) == {WF, SCRIPT}
def out(cmd, cwd=None, env=None):
    return subprocess.check_output(cmd, cwd=cwd, env=env, text=True, stderr=subprocess.DEVNULL).strip()
def git(cwd, *args):
    return out(["git", "-C", str(cwd), *args])
def source_ok(actual_commit, actual_tree, fixture, dirty, expected_commit, expected_tree):
    return (actual_commit, actual_tree, fixture, dirty) == (expected_commit, expected_tree, FIXTURE, "")
def require_source(path, commit, tree):
    if not source_ok(git(path, "rev-parse", "HEAD"), git(path, "rev-parse", "HEAD^{tree}"),
                     git(path, "rev-parse", "HEAD:tools/multipath_check.py"),
                     git(path, "status", "--porcelain", "--untracked-files=all"), commit, tree):
        raise ValueError("source commit/tree/fixture/clean pin mismatch")
    if git(path, "hash-object", "tools/multipath_check.py") != FIXTURE:
        raise ValueError("working fixture differs from pinned blob")
def sha256(path):
    with path.open("rb") as f:
        return hashlib.file_digest(f, "sha256").hexdigest()
def secure_json(path):
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    with os.fdopen(fd, "rb") as f:
        st = os.fstat(f.fileno())
        if not stat.S_ISREG(st.st_mode) or st.st_size > METRIC_LIMIT or st.st_nlink != 1:
            raise ValueError("bad report file")
        raw = f.read(METRIC_LIMIT + 1)
        if len(raw) != st.st_size or len(raw) > METRIC_LIMIT:
            raise ValueError("bad report length")
    return decode_record(raw)
def decode_record(raw):
    def unique_pairs(pairs):
        result = {}
        for k, v in pairs:
            if k in result:
                raise ValueError("duplicate JSON key")
            result[k] = v
        return result
    def bad_constant(_):
        raise ValueError("non-finite JSON value")
    return json.loads(raw, object_pairs_hook=unique_pairs, parse_constant=bad_constant)
def num(v):
    if type(v) not in (int, float) or not 0 <= v <= 1e18 or not math.isfinite(v):
        raise ValueError("invalid numeric metric")
    return v
def yesno(v):
    if type(v) is not bool:
        raise ValueError("invalid boolean metric")
    return v
def fields(d, keys):
    if type(d) is not dict:
        raise ValueError("invalid metric object")
    return {k: num(d[k]) for k in keys}
def metric_projection(d):
    # Exact fixture emits these values; retain allowlisted scalar fields even
    # when rc!=0. Missing phase fields -> incomplete diagnostic, never pass.
    if type(d) is not dict:
        raise ValueError("invalid report")
    m = fields(d, ("rtt_ms", "rtt2_ms", "rate1_mbit", "rate2_mbit"))
    if (m["rtt_ms"], m["rtt2_ms"], m["rate1_mbit"], m["rate2_mbit"]) != (20, 20, 0, 0):
        raise ValueError("wrong fixture geometry")
    rows = d.get("failover")
    if type(rows) is not list or len(rows) != 2:
        raise ValueError("missing failover rounds")
    m["failover"] = []
    for r in rows:
        if type(r) is not dict or r.get("cut") not in ("link1", "link2"):
            raise ValueError("bad cut")
        m["failover"].append({"cut": r["cut"], **fields(r, ("max_pause_s",)), "alive": yesno(r["alive"])})
    if {r["cut"] for r in m["failover"]} != {"link1", "link2"}:
        raise ValueError("duplicate cut")
    red = d["redundancy"]
    m["redundancy"] = {"bytes": fields(red["bytes"], ("link1", "link2")),
                       "term": fields(red["term"], ("p99_gap_ms", "max_gap_ms")),
                       "exec": fields(red["exec"], ("p99_gap_ms", "max_gap_ms"))}
    rel = d["relay"]
    m["relay"] = {**fields(rel, ("cut_max_pause_s", "relay_mbit", "direct_back_s", "after_mbit", "after_relay_share")),
                  "alive": yesno(rel["alive"])}
    return m
def partial_projection(d):
    """Retain observed trusted scalar fields even when a later phase is absent."""
    if type(d) is not dict:
        return {}
    allowed = {
        "rtt_ms": None, "rtt2_ms": None, "rate1_mbit": None, "rate2_mbit": None,
        "redundancy": {"bytes": {"link1": None, "link2": None},
                       "term": {"p99_gap_ms": None, "max_gap_ms": None},
                       "exec": {"p99_gap_ms": None, "max_gap_ms": None}},
        "relay": {"cut_max_pause_s": None, "relay_mbit": None, "direct_back_s": None,
                  "after_mbit": None, "after_relay_share": None, "alive": "bool"}}
    def visit(obj, spec):
        result = {}
        if type(obj) is not dict:
            return result
        for k, subspec in spec.items():
            if k not in obj:
                continue
            try:
                if type(subspec) is dict:
                    result[k] = visit(obj[k], subspec)
                elif subspec == "bool":
                    result[k] = yesno(obj[k])
                else:
                    result[k] = num(obj[k])
            except (ValueError, TypeError, OverflowError):
                continue
        return result
    m = visit(d, allowed)
    if type(d.get("failover")) is list:
        m["failover"] = []
        for row in d["failover"][:2]:
            r = visit(row, {"max_pause_s": None, "alive": "bool"})
            if type(row) is dict and row.get("cut") in ("link1", "link2"):
                r["cut"] = row["cut"]
            m["failover"].append(r)
    return m
def failure_labels(data):
    labels = []
    for line in data.splitlines():
        if not line.startswith("失败："):
            continue
        label = next((name for pattern, name in LABELS if re.match(pattern, line[len("失败："):])),
                     "MULTIPATH_OTHER")
        if label not in labels:
            labels.append(label)
    return labels
def pass_consistent(metrics, labels):
    # Original fixture rc still authoritative. Detect contradictory receipt;
    # thresholds unchanged, rounded values only secondary integrity check.
    r = metrics["relay"]
    by_link = metrics["redundancy"]["bytes"].values()
    return (not labels and all(f["alive"] and f["max_pause_s"] <= 1 for f in metrics["failover"])
            and min(by_link) > 0 and min(by_link) / max(by_link) >= 0.5
            and metrics["redundancy"]["term"]["max_gap_ms"] <= 200
            and r["alive"] and r["cut_max_pause_s"] <= 3.0
            and r["after_relay_share"] <= 0.1)
def classify(rows):
    if len(rows) != 4 or [r.get("arm") for r in rows] != ORDER:
        return 2
    if any(r.get("complete") is not True or r.get("cleanup_verified") is not True or type(r.get("rc")) is not int
           or r.get("rc") not in (0, 1) or r.get("identity_unchanged") is not True for r in rows):
        return 2
    return int(any(r["rc"] != 0 for r in rows))
def ns_names():
    raw = out(["sudo", "-n", "/usr/sbin/ip", "netns", "list"])
    return {x.split()[0] for x in raw.splitlines() if x.strip()}
def no_fixture_ns(names):
    return not any(n == "nxprobe" or n.startswith(("nxma", "nxmb")) for n in names)
def budget_timeout(deadline, now, per_command):
    remaining = deadline - now
    if remaining <= 0:
        raise ValueError("diagnostic budget exhausted")
    return min(remaining, per_command)
def log_result(cmd, cwd=None, env=None, timeout=ARM_WATCHDOG_S):
    start = time.monotonic()
    cap = 1048576
    first = bytearray()
    total = 0
    drain_complete = False
    try:
        proc = subprocess.Popen(cmd, cwd=cwd, env=env, stdout=subprocess.PIPE,
                                stderr=subprocess.STDOUT, start_new_session=True)
    except OSError:
        return {"rc": 125, "wall_s": round(time.monotonic()-start, 3),
                "known_failure_labels": [], "capture_bytes": 0,
                "capture_truncated_for_parse": False, "capture_complete": False}
    deadline = start + timeout
    fd = proc.stdout.fileno()
    os.set_blocking(fd, False)
    eof = False
    with selectors.DefaultSelector() as sel:
        sel.register(fd, selectors.EVENT_READ)
        while time.monotonic() < deadline:
            if eof and proc.poll() is not None:
                drain_complete = True
                break
            wait = min(0.25, max(0, deadline-time.monotonic()))
            if eof:
                time.sleep(wait)
                continue
            for _, _events in sel.select(wait):
                try:
                    data = os.read(fd, 65536)
                except BlockingIOError:
                    continue
                if not data:
                    eof = True
                    sel.unregister(fd)
                else:
                    total += len(data)
                    if len(first) < cap:
                        first.extend(data[:cap-len(first)])
    if drain_complete:
        rc = proc.wait()
    else:
        # Only our own freshly started process group. Hosted runner discarded
        # after failure; never kill unrelated processes or namespaces.
        try:
            os.killpg(proc.pid, signal.SIGKILL)
        except (ProcessLookupError, PermissionError):
            pass
        try:
            proc.wait(timeout=5)
        except subprocess.TimeoutExpired:
            pass
        rc = 124
    proc.stdout.close()
    # No raw output on disk or artifact. Prefix capped, remainder drained.
    labels = failure_labels(first.decode("utf-8", errors="replace"))
    return {"rc": rc, "wall_s": round(time.monotonic()-start, 3),
            "known_failure_labels": labels, "capture_bytes": total,
            "capture_truncated_for_parse": total > cap, "capture_complete": drain_complete}
def write_receipt(path, state):
    tmp = path.with_suffix(".new")
    with tmp.open("x", encoding="utf-8") as f:
        json.dump(state, f, ensure_ascii=True, allow_nan=False, separators=(",", ":"))
        f.write("\n")
        f.flush()
        os.fsync(f.fileno())
    os.replace(tmp, path)
def main():
    started = time.monotonic()
    owner_guard(os.environ)
    w = Path(os.environ["GITHUB_WORKSPACE"]).resolve()
    temp = Path(os.environ["RUNNER_TEMP"]).resolve()
    diag = w / "diag"
    csha = os.environ["GITHUB_SHA"]
    if git(diag, "rev-parse", "HEAD") != csha or not commit_delta_ok(
        git(diag, "rev-list", "--parents", "-n", "1", "HEAD"),
        git(diag, "diff-tree", "--no-commit-id", "--name-only", "-r", "HEAD"), csha
    ) or git(diag, "status", "--porcelain", "--untracked-files=all"):
        raise ValueError("owner diagnostic commit must be one clean child of the pinned base and change only two diagnostic files")
    result_path = temp / "owner-408-abba-receipt.json"
    if result_path.exists() or result_path.is_symlink():
        raise ValueError("nonfresh receipt path")
    scratch = Path(tempfile.mkdtemp(prefix="owner-408-abba-", dir=temp))
    receipt = {"schema": 1, "diagnostic_only": True, "gate_credit": False,
               "complete": False, "expected_order": ORDER, "base": BASE, "base_tree": BASE_TREE,
               "candidate": CAND, "candidate_tree": CAND_TREE, "fixture_blob": FIXTURE,
               "owner_commit": csha, "owner_tree": git(diag, "rev-parse", "HEAD^{tree}"),
               "script_sha256": sha256(diag / SCRIPT), "workflow_sha256": sha256(diag / WF),
               "fixture_args": ["--require", "--delay-ms", "20", "--only", "failover,redundancy,relay"],
               "defaults": {"max_gap_s": 0.2, "max_pause_s": 1.0, "max_relay_pause_s": 3.0,
                            "loss": 0.3, "hold_s": 5.0, "relay_mb": 4.0},
               "native_outer_timeout_s": 720, "formal_wrapper_timeout_s": 1800,
               "arm_watchdog_s": ARM_WATCHDOG_S, "build_budget_s": BUILD_BUDGET_S,
               "script_budget_s": SCRIPT_BUDGET_S,
               "cleanup_scope": "fixture_temp_dir_and_namespace_readback; ephemeral runner for any residual process",
               "stage": "source_preflight", "builds": [], "arms": [], "outcome": "infrastructure_incomplete"}
    write_receipt(result_path, receipt)
    try:
        src = {"A": (w / "source-a", BASE, BASE_TREE), "B": (w / "source-b", CAND, CAND_TREE)}
        for path, commit, tree in src.values():
            require_source(path, commit, tree)
        if not no_fixture_ns(ns_names()):
            raise ValueError("preexisting fixture namespaces")
        receipt["stage"] = "runtime_pin"
        rustc = Path(out(["rustup", "which", "--toolchain", "1.101.0", "rustc"]))
        cargo = Path(out(["rustup", "which", "--toolchain", "1.101.0", "cargo"]))
        if sha256(rustc) != RUSTC_SHA256 or sha256(cargo) != CARGO_SHA256:
            raise ValueError("runtime binary pin mismatch")
        receipt["runtime"] = {"kernel": os.uname().release, "arch": os.uname().machine,
                              "cpu_count": os.cpu_count(), "rustc_sha256": RUSTC_SHA256,
                              "cargo_sha256": CARGO_SHA256,
                              "runner_image_os": os.environ.get("ImageOS", "")[:32],
                              "runner_image_version": os.environ.get("ImageVersion", "")[:32]}
        registry = scratch / "cargo-home"
        registry.mkdir(mode=0o700)
        env = {k: os.environ[k] for k in ("PATH", "HOME", "RUSTUP_HOME") if k in os.environ}
        env.update(CARGO_HOME=str(registry), RUSTC=str(rustc), CARGO_INCREMENTAL="0",
                   CARGO_BUILD_RUSTC_WRAPPER="", CARGO_BUILD_RUSTC_WORKSPACE_WRAPPER="",
                   RUSTC_WRAPPER="", RUSTC_WORKSPACE_WRAPPER="")
        binaries = {}
        for arm in ("A", "B"):
            receipt["stage"] = "build_" + arm
            path, commit, tree = src[arm]
            target = scratch / ("target-" + arm)
            env["CARGO_TARGET_DIR"] = str(target)
            b = {"arm": arm, "target_cold": True,
                 "registry": "fresh_at_A_start" if arm == "A" else "shared_after_A",
                 "commands": []}
            receipt["builds"].append(b)
            for args in (["-p", "nexus-cli", "--bin", "nexus"],
                         ["-p", "nexus-fabric-iroh", "--example", "local_relay"]):
                # Exact formal build arguments, distinct targets, no artifact cache.
                r = log_result([str(cargo), "build", "--locked", "--release", *args],
                               cwd=path, env=env, timeout=budget_timeout(started+BUILD_BUDGET_S, time.monotonic(), 2100))
                b["commands"].append(r)
                write_receipt(result_path, receipt)
                if r["rc"] != 0:
                    raise ValueError("build failed")
            require_source(path, commit, tree)
            n = target / "release/nexus"
            relay = target / "release/examples/local_relay"
            b["binary_sha256"] = {"nexus": sha256(n), "local_relay": sha256(relay)}
            b["lock_sha256"] = sha256(path / "Cargo.lock")
            binaries[arm] = (n, relay, b["binary_sha256"])
        # Both builds complete before timing; never benchmark alongside compile.
        write_receipt(result_path, receipt)
        fixture = src["A"][0] / "tools/multipath_check.py"
        for index, arm in enumerate(ORDER):
            receipt["stage"] = "arm_" + str(index+1)
            if started + SCRIPT_BUDGET_S - time.monotonic() < ARM_WATCHDOG_S:
                raise ValueError("insufficient budget for full arm watchdog")
            path, commit, tree = src[arm]
            require_source(path, commit, tree)
            if git(src["A"][0], "hash-object", "tools/multipath_check.py") != FIXTURE:
                raise ValueError("fixture changed")
            n, relay, hashes = binaries[arm]
            if (sha256(n), sha256(relay)) != (hashes["nexus"], hashes["local_relay"]):
                raise ValueError("binary changed")
            arm_dir = scratch / ("arm-" + str(index+1))
            arm_dir.mkdir(mode=0o700)
            record = arm_dir / "metrics.json"
            before = ns_names()
            if not no_fixture_ns(before):
                raise ValueError("preexisting fixture namespaces before arm")
            # Same untouched source fixture and formal --require --delay-ms 20
            # --only failover,redundancy,relay. --relay-bin/--record only locate
            # the exact relay executable and collect existing JSON respectively.
            cmd = ["sudo", "-n", "/usr/bin/timeout", "--signal=INT", "--kill-after=20s", "720s",
                   "/usr/bin/env", "-i", "PATH=/usr/sbin:/usr/bin:/sbin:/bin",
                   "HOME=" + str(arm_dir), "TMPDIR=" + str(arm_dir),
                   "/usr/bin/python3", str(fixture), "--bin", str(n), "--relay-bin", str(relay),
                   "--require", "--delay-ms", "20", "--only", "failover,redundancy,relay",
                   "--record", str(record)]
            r = {"arm": arm, "index": index + 1, **log_result(cmd, cwd=path),
                 "complete": False, "cleanup_verified": False, "identity_unchanged": False}
            receipt["arms"].append(r)
            if r["rc"] == 1 and not r["known_failure_labels"]:
                r["known_failure_labels"] = ["MULTIPATH_NO_SAFE_DETAIL"]
            try:
                after = ns_names()
                # No unknown namespace destructive cleanup. Stop on any residue;
                # the dedicated hosted runner is discarded at end of workflow.
                fresh = all(p.name == "metrics.json" for p in arm_dir.iterdir())
                r["cleanup_verified"] = before == after and no_fixture_ns(after) and fresh
                r["namespace_counts"] = {"before": len(before), "after": len(after)}
                for p, c, t in src.values():
                    require_source(p, c, t)
                r["identity_unchanged"] = (sha256(n), sha256(relay)) == (hashes["nexus"], hashes["local_relay"])
                raw_metrics = secure_json(record)
                r["metrics"] = partial_projection(raw_metrics)
                metrics = metric_projection(raw_metrics)
                r["metrics"] = metrics
                if r["rc"] == 0 and not pass_consistent(metrics, r["known_failure_labels"]):
                    raise ValueError("pass inconsistent with recorded thresholds")
                r["complete"] = r["rc"] in (0, 1) and r["capture_complete"] and not r["capture_truncated_for_parse"]
            except (OSError, ValueError, TypeError, KeyError, OverflowError):
                r["complete"] = False
            write_receipt(result_path, receipt)
            if not r["cleanup_verified"] or not r["identity_unchanged"]:
                break
        rc = classify(receipt["arms"])
        receipt["wall_s_from_script_start"] = round(time.monotonic() - started, 3)
        receipt["stage"] = "terminal"
        receipt["complete"] = rc != 2
        receipt["outcome"] = ("all_four_pass" if rc == 0 else "measured_failure" if rc == 1 else "infrastructure_incomplete")
        write_receipt(result_path, receipt)
        return rc
    except (OSError, ValueError, subprocess.SubprocessError, TypeError, KeyError, OverflowError):
        # No traceback, path, raw stdout or secret-bearing data in artifact.
        receipt["wall_s_from_script_start"] = round(time.monotonic() - started, 3)
        write_receipt(result_path, receipt)
        return 2
if __name__ == "__main__":
    raise SystemExit(main())
