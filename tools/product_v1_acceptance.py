#!/usr/bin/env python3
"""Run selected Product V1 checks using the existing fixtures and record the evidence."""

import argparse
import json
import os
from pathlib import Path
import platform
import re
import shutil
import subprocess
import sys
import tempfile
import time


ROOT = Path(__file__).resolve().parent.parent
PYTHON = sys.executable
CASES = (
    "sanity", "core", "cli-network", "netns", "redroid", "aosp", "browser", "platform",
)
ENVIRONMENTS = {
    "sanity": "local",
    "core": "local",
    "cli-network": "local",
    "netns": "netns",
    "redroid": "redroid",
    "aosp": "AOSP",
    "browser": "browser",
    "platform": "runner",
}


def fixture(name, *args):
    return [PYTHON, f"tools/{name}.py", *args]


def commands(case, args):
    if case == "sanity":
        return [fixture("check"), fixture("check", "--self-test")]
    if case == "core":
        return [["cargo", "test", "--locked", "-p", "nexus-net-core", "-p", "nexus-wire", "-p", "nexus-web-core"]]
    if case == "cli-network":
        return [["cargo", "test", "--locked", "-p", "nexus-cli",
                 "--test", "adaptive_path", "--test", "exit_policy", "--test", "network_runtime"]]
    binary = str(args.bin)
    if case == "netns":
        root = [] if os.geteuid() == 0 else ["sudo", "-n"]
        return [root + fixture("adaptive_netem", "--bin", binary, "--product-v1"),
                root + fixture("multipath_check", "--bin", binary, "--require", "--delay-ms", "20",
                               "--only", "failover,redundancy,relay")]
    if case == "redroid":
        device = ["--serial", args.serial, "--home-bin", binary]
        return [fixture("android_join_e2e", *device),
                fixture("android_n1_n2_e2e", *device),
                fixture("android_multipath", *device, "--container", args.container),
                fixture("android_approval_e2e", *device)]
    if case == "aosp":
        return [fixture("android_proxy_e2e", "--serial", args.serial, "--sdk", str(args.sdk), "--product-v1")]
    if case == "browser":
        return [["node", "tools/web-e2e/run.mjs", "--nexus", binary,
                 "--dist", "web/dist", "--chrome", str(args.chrome)]]
    return [fixture("platform_check", "--bin", binary)]


def probe(command):
    return subprocess.run(command, cwd=ROOT, capture_output=True, text=True, timeout=15, check=False)


def prerequisites(case, args, planned):
    missing = sorted({step[0] for step in planned if not shutil.which(step[0])})
    if missing:
        return f"缺少程序：{', '.join(missing)}"
    if case in {"netns", "redroid", "browser", "platform"} and not args.bin.is_file():
        return f"缺少构建产物：{args.bin}"
    if case == "netns":
        root = [] if os.geteuid() == 0 else ["sudo", "-n"]
        if probe(root + ["ip", "netns", "list"]).returncode:
            return "ip netns 不可执行"
        # A private network namespace disappears when this process exits.
        check = root + ["unshare", "-n", "sh", "-ec",
                        "ip link add v1-probe type veth peer name v1-peer; "
                        "tc qdisc add dev v1-probe root netem delay 1ms"]
        if probe(check).returncode:
            return "内核或执行权限无法建立 veth 和 netem 测试拓扑"
    if case in {"redroid", "aosp"}:
        if not (ROOT / "target/android/nexus-debug.apk").is_file():
            return "缺少 target/android/nexus-debug.apk"
        if not shutil.which("adb"):
            return "缺少 adb"
        if not args.serial:
            return "需要 --serial 指定专用测试设备"
        device = ["adb", "-s", args.serial, "shell", "getprop"]
        product = probe(device + ["ro.product.name"])
        is_redroid = product.stdout.strip().lower().startswith("redroid")
        emulated = None if case == "redroid" else probe(device + ["ro.boot.qemu"])
        matches = is_redroid if case == "redroid" else (
            not is_redroid and emulated.returncode == 0 and emulated.stdout.strip() == "1"
        )
        if product.returncode or not matches:
            return f"ADB 目标不可用或与 {case} 环境不匹配"
        if case == "redroid" and not args.container:
            return "需要 --container 指定专用 redroid 容器以执行双链路用例"
    if case == "browser" and (not args.chrome or not (ROOT / "web/dist/index.html").is_file()):
        return "需要 --chrome 和已构建的 web/dist"
    return None


def safe_evidence(output):
    # Existing fixtures may include join codes, authorization outcomes with
    # request data, or rendered HTML in failure details. Publish known summary
    # shapes only, and drop values from assertion-detail suffixes.
    lines = []
    for line in output.splitlines():
        value = line.strip()
        if re.fullmatch(r"test (?:[\w:]+) \.\.\. (?:ok|FAILED|ignored)", value):
            lines.append(value)
        elif re.fullmatch(r"test result: [\w.; ]+", value):
            lines.append(value)
        elif value.startswith(("检查通过：", "自检通过：")) and re.fullmatch(r"[\w /、：（）]+", value):
            lines.append(value)
        elif re.fullmatch(r"── 通过：切换时刻 \[[\d., ]+\] 秒，vps 出口放行 \d+ 次，慢的时候平均 [\d.]+ 秒/次", value):
            lines.append(value)
        elif re.fullmatch(r"\d+(?:\.\d+)?s +实际路径 (?:direct|via:vps) +原因：[^\r\n]{1,120}", value):
            lines.append(value.partition("原因：")[0].rstrip())
        elif value in {
            "两边都快时应当一直直连", "直连变慢后应当切到 via:vps", "直连恢复后应当切回 direct",
        }:
            lines.append(value)
        elif value.startswith(("通过  ", "失败  ", "跳过  ")):
            label = value.split("：", 1)[0]
            if re.fullmatch(r"(?:通过|失败|跳过) {2}[\w ()（）/、，。· +.-]{1,90}", label):
                lines.append(label)
    return lines


# Only fixed labels are derived from the fixture's failure output. Never
# publish stderr details, addresses, or daemon logs.
MULTIPATH_FAILURES = (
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


def multipath_failure_labels(output):
    labels = []
    for line in output.splitlines():
        if not line.startswith("失败："):
            continue
        label = next((name for pattern, name in MULTIPATH_FAILURES
                      if re.match(pattern, line[len("失败："):])), "MULTIPATH_OTHER")
        if label not in labels:
            labels.append(label)
    return labels


def numeric_record(record):
    """Return only fixed-schema numbers/booleans, never arbitrary values or keys."""
    def select(obj, fields, flags=()):
        if not isinstance(obj, dict):
            return {}
        out = {}
        for key in fields:
            value = obj.get(key)
            if type(value) in (int, float) and 0 <= value <= 1e18:
                out[key] = value
        for key in flags:
            if type(obj.get(key)) is bool:
                out[key] = obj[key]
        return out

    if not isinstance(record, dict):
        return {}
    out = select(record, ("rtt_ms", "rtt2_ms"))
    rounds = record.get("failover")
    if isinstance(rounds, list):
        out["failover"] = [select(item, ("max_pause_s",), ("alive",)) for item in rounds[:2]]
        for item, clean in zip(rounds, out["failover"]):
            if isinstance(item, dict) and item.get("cut") in ("link1", "link2"):
                clean["cut"] = item["cut"]
    red = record.get("redundancy")
    if isinstance(red, dict):
        out["redundancy"] = {"bytes": select(red.get("bytes"), ("link1", "link2")),
                             **{key: select(red.get(key), ("p99_gap_ms", "max_gap_ms"))
                                for key in ("term", "exec")}}
    rel = record.get("relay")
    if isinstance(rel, dict):
        out["relay"] = select(rel, ("cut_max_pause_s", "relay_mbit", "direct_back_s",
                                    "after_mbit", "after_relay_share"), ("alive",))
    return out


def has_metrics(value):
    """Empty containers are not evidence; zero and False metrics are evidence."""
    if isinstance(value, dict):
        return any(has_metrics(item) for item in value.values())
    if isinstance(value, list):
        return any(has_metrics(item) for item in value)
    return type(value) in (int, float, bool) or value in ("link1", "link2")


def run_multipath_step(argv, timeout):
    # The underlying fixture runs via sudo. A fresh private directory ensures
    # no stale record can be read and lets the runner unlink a root-owned file.
    with tempfile.TemporaryDirectory(prefix="nexus-multipath-evidence-") as directory:
        record = Path(directory) / "metrics.json"
        result = run_step([*argv, "--record", str(record)], timeout, multipath=True)
        result["argv"] = argv  # stable command identity; don't expose temp paths
        try:
            if record.stat().st_size > 1024 * 1024:
                raise ValueError("record too large")
            metrics = numeric_record(json.loads(record.read_text(encoding="utf-8")))
            status = "available" if has_metrics(metrics) else "empty"
        except FileNotFoundError:
            metrics, status = {}, "missing"
        except (OSError, ValueError, RecursionError):
            metrics, status = {}, "invalid"
        result["metrics"] = metrics
        result["record_status"] = status
        result["record_available"] = status == "available"
        if result["exit_code"] != 0 and not result["failure_labels"]:
            result["failure_labels"] = ["MULTIPATH_NO_SAFE_DETAIL"]
        return result


def run_step(argv, timeout, multipath=False):
    start = time.monotonic()
    result = {"argv": argv}
    if multipath:
        result["failure_labels"] = []
    try:
        process = subprocess.run(argv, cwd=ROOT, capture_output=True, text=True,
                                 errors="replace", timeout=timeout, check=False)
        output = process.stdout + "\n" + process.stderr
        result.update(exit_code=process.returncode, evidence=safe_evidence(output))
        if multipath:
            result["failure_labels"] = multipath_failure_labels(output)
    except (OSError, subprocess.TimeoutExpired) as exc:
        result.update(exit_code=None, error=type(exc).__name__, evidence=[])
    result["duration_ms"] = round((time.monotonic() - start) * 1000)
    return result


def check_case(case, args):
    result = {"case": case, "environment": ENVIRONMENTS[case], "status": "NOT_RUN", "steps": []}
    if case == "netns" and platform.system() != "Linux":
        result["reason"] = "需要 Linux"
        return result
    planned = commands(case, args)
    try:
        missing = prerequisites(case, args, planned)
    except (OSError, subprocess.TimeoutExpired) as exc:
        missing = f"检查运行条件时遇到 {type(exc).__name__}"
    if missing:
        result["reason"] = missing
        print(f"{case}: NOT_RUN ({missing})", flush=True)
        return result
    for argv in planned:
        is_multipath = "tools/multipath_check.py" in argv
        step = (run_multipath_step(argv, args.timeout) if is_multipath
                else run_step(argv, args.timeout))
        result["steps"].append(step)
        for line in step["evidence"]:
            print(f"{case}: {line}", flush=True)
        if is_multipath:
            print(f"{case}: multipath evidence " + json.dumps({
                "exit_code": step["exit_code"], "failure_labels": step["failure_labels"],
                "record_available": step["record_available"], "record_status": step["record_status"],
                "metrics": step["metrics"],
            }, ensure_ascii=False), flush=True)
        if step["exit_code"] != 0:
            result["failed_step"] = Path(next((arg for arg in argv if arg.startswith("tools/")), argv[0])).name
            result["status"] = "FAIL"
            break
    else:
        result["status"] = "PASS"
    print(f"{case}: {result['status']} ({result['environment']})", flush=True)
    return result


def save_report(path, report):
    path.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.NamedTemporaryFile(mode="w", encoding="utf-8", dir=path.parent, delete=False) as handle:
        json.dump(report, handle, ensure_ascii=False, indent=2)
        handle.write("\n")
    Path(handle.name).replace(path)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--case", choices=CASES, action="append", required=True)
    parser.add_argument("--report", type=Path, required=True)
    parser.add_argument("--bin", type=Path, default=ROOT / "target/release/nexus")
    parser.add_argument("--serial", help="专用 AOSP 或 redroid 测试设备，设备上的测试应用会重装")
    parser.add_argument("--container", help="专用 redroid 容器名")
    parser.add_argument("--sdk", type=Path, default=os.environ.get("ANDROID_HOME", Path.home() / "android-sdk"))
    parser.add_argument("--chrome", default=shutil.which("google-chrome") or shutil.which("chromium"))
    parser.add_argument("--timeout", type=int, default=1800, help="每条命令的超时秒数")
    args = parser.parse_args()
    if args.timeout <= 0:
        parser.error("--timeout 必须为正数")
    args.bin = args.bin.resolve()
    report = {
        "schema": 1,
        "checkout_commit": probe(["git", "rev-parse", "HEAD"]).stdout.strip(),
        "checkout_dirty": bool(probe(["git", "status", "--porcelain"]).stdout.strip()),
        "host": {"os": platform.system(), "kernel": platform.release(), "arch": platform.machine(),
                 "python": platform.python_version()},
        "cases": [],
    }
    report["cases"] = [
        {"case": case, "environment": ENVIRONMENTS[case], "status": "NOT_RUN",
         "reason": "待运行" if case in args.case else "未选择", "steps": []}
        for case in CASES
    ]
    save_report(args.report, report)
    for index, case in enumerate(CASES):
        if case in args.case:
            report["cases"][index] = check_case(case, args)
            save_report(args.report, report)
    return int(any(case["case"] in args.case and case["status"] != "PASS" for case in report["cases"]))


if __name__ == "__main__":
    sys.exit(main())
