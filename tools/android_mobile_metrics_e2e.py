#!/usr/bin/env python3
"""Android AOSP 移动端 RSS 与息屏后台唤醒指标采集器（R409 / R410）。

# covers: R409 F409-1, F409-2
# covers: R410 F410-1

在真实 AOSP API 34 模拟器（或真机）上：
1. 以指定移动端电源档位（默认 `ultra_save_leaf`）启动 `NexusVpnService`；
2. 切回桌面、模拟拔电并息屏，等待预热完成后进入静默观测窗口（默认 120s）；
3. 采集三路独立唤醒遥测（`dumpsys alarm`、logcat 事件与 `/proc/<pid>/task/*/status`
   线程上下文切换增量）与双路内存遥测（`/proc/<pid>/status` + `dumpsys meminfo`）；
4. 输出与 `tools/bench_vs_easytier_mihomo.py --evaluate` 完全兼容的 JSON 测量包。

前置条件缺失时（无 `adb`、无 APK、设备未在线）诚实输出 `BLOCKED(...)`，绝不伪造通过数据。
"""

from __future__ import annotations

import argparse
import json
import math
import pathlib
import re
import shutil
import subprocess
import sys
import time
from typing import Any

ROOT = pathlib.Path(__file__).resolve().parent.parent
DEFAULT_APK = ROOT / "target/android/nexus-debug.apk"
DEFAULT_OUT = ROOT / "target/mesh-v2-android-metrics.json"
DEFAULT_PACKAGE = "link.bewith.nexus"
POLLER_THREAD_NAMES = ("nexus-approvals", "nexus-policy")
RSS_SOURCE_CHOICES = ("rss_anon", "native_plus_so_pss", "total_pss", "vm_rss")


def _kib_to_mib(kib: int) -> float:
    return round(float(kib) / 1024.0, 2)


def parse_proc_status_memory(text: str) -> dict[str, Any]:
    """解析 Linux/Android `/proc/<pid>/status` 中的内存字段（KiB 与 MiB）。"""
    fields = {
        "VmRSS": "vm_rss",
        "RssAnon": "rss_anon",
        "RssFile": "rss_file",
        "RssShmem": "rss_shmem",
    }
    out: dict[str, Any] = {}
    for line in text.splitlines():
        if ":" not in line:
            continue
        key, rest = line.split(":", 1)
        key = key.strip()
        if key not in fields:
            continue
        tokens = rest.strip().split()
        if not tokens:
            continue
        try:
            kib = int(tokens[0])
        except ValueError:
            continue
        prefix = fields[key]
        out[f"{prefix}_kib"] = kib
        out[f"{prefix}_mib"] = _kib_to_mib(kib)
    if "vm_rss_kib" not in out and "rss_anon_kib" not in out:
        raise ValueError("proc status missing VmRSS and RssAnon fields")
    return out


def parse_dumpsys_meminfo(text: str) -> dict[str, Any]:
    """解析 Android 14 (API 34) `dumpsys meminfo <package>` 表格与 TOTAL 汇总行。"""
    if not text or not text.strip():
        raise ValueError("dumpsys meminfo output is empty")

    row_patterns = {
        "native_heap": re.compile(r"^\s*Native Heap\s+(\d+)\s+(\d+)\s+(\d+)\s+(\d+)\s+(\d+)"),
        "dalvik_heap": re.compile(r"^\s*Dalvik Heap\s+(\d+)\s+(\d+)\s+(\d+)\s+(\d+)\s+(\d+)"),
        "so_mmap": re.compile(r"^\s*\.so mmap\s+(\d+)\s+(\d+)\s+(\d+)\s+(\d+)\s+(\d+)"),
        "unknown": re.compile(r"^\s*Unknown\s+(\d+)\s+(\d+)\s+(\d+)\s+(\d+)\s+(\d+)"),
        "total_row": re.compile(r"^\s*TOTAL\s+(\d+)\s+(\d+)\s+(\d+)\s+(\d+)\s+(\d+)"),
    }
    summary_re = re.compile(
        r"TOTAL PSS:\s*(\d+)\s+TOTAL RSS:\s*(\d+)(?:\s+TOTAL SWAP PSS:\s*(\d+))?"
    )

    out: dict[str, Any] = {}
    for line in text.splitlines():
        for name, pat in row_patterns.items():
            m = pat.match(line)
            if not m:
                continue
            pss_kib, priv_dirty_kib, priv_clean_kib, _swap_pss_kib, rss_kib = (
                int(m.group(i)) for i in range(1, 6)
            )
            if name == "total_row":
                out["total_pss_mib"] = _kib_to_mib(pss_kib)
                out["total_private_dirty_mib"] = _kib_to_mib(priv_dirty_kib)
                out["total_private_clean_mib"] = _kib_to_mib(priv_clean_kib)
                out["total_rss_mib"] = _kib_to_mib(rss_kib)
            else:
                out[f"{name}_pss_mib"] = _kib_to_mib(pss_kib)
                out[f"{name}_private_dirty_mib"] = _kib_to_mib(priv_dirty_kib)
                out[f"{name}_rss_mib"] = _kib_to_mib(rss_kib)
        sm = summary_re.search(line)
        if sm:
            out["total_pss_mib"] = _kib_to_mib(int(sm.group(1)))
            out["total_rss_mib"] = _kib_to_mib(int(sm.group(2)))
            if sm.group(3) is not None:
                out["total_swap_pss_mib"] = _kib_to_mib(int(sm.group(3)))

    if "total_pss_mib" not in out and "native_heap_pss_mib" not in out:
        raise ValueError("dumpsys meminfo output missing TOTAL PSS and Native Heap rows")
    return out


def parse_dumpsys_alarm_wakeups(text: str, package: str = DEFAULT_PACKAGE) -> int:
    """解析 `dumpsys alarm` 中 `Alarm Stats` 段对应包名的累计唤醒次数。"""
    if not text:
        return 0
    in_stats = False
    pkg_escaped = re.escape(package)
    pkg_header_re = re.compile(rf"^\s*[a-z0-9_]+:{pkg_escaped}\b")
    wakeups_re = re.compile(r"(\d+)\s+wakeups?\b")
    total = 0
    matched_pkg = False
    for line in text.splitlines():
        stripped = line.strip()
        if "Alarm Stats:" in line:
            in_stats = True
            matched_pkg = False
            continue
        if not in_stats:
            continue
        if pkg_header_re.match(line):
            matched_pkg = True
            m = wakeups_re.search(line)
            if m:
                total += int(m.group(1))
            continue
        if matched_pkg:
            # 下一个包头出现时结束当前包统计
            if re.match(r"^\s*[a-z0-9_]+:[a-zA-Z0-9_.]+\s", line):
                matched_pkg = False
                continue
            # 某些版本把 wakeups 写在包头下一行（不含具体 *walarm* 条目，避免重复计数）
            if not stripped.startswith("*") and "running," in stripped:
                m = wakeups_re.search(stripped)
                if m:
                    total += int(m.group(1))
    return total


def parse_thread_ctxt_switches(task_status_map: dict[str, str]) -> dict[str, dict[str, Any]]:
    """解析 `/proc/<pid>/task/<tid>/status` 集合，提取每个 TID 的线程名与上下文切换计数。"""
    threads: dict[str, dict[str, Any]] = {}
    for tid, content in task_status_map.items():
        name = ""
        vol = 0
        nonvol = 0
        for line in content.splitlines():
            if line.startswith("Name:"):
                name = line.split(":", 1)[1].strip()
            elif line.startswith("voluntary_ctxt_switches:"):
                try:
                    vol = int(line.split(":", 1)[1].strip())
                except ValueError:
                    vol = 0
            elif line.startswith("nonvoluntary_ctxt_switches:"):
                try:
                    nonvol = int(line.split(":", 1)[1].strip())
                except ValueError:
                    nonvol = 0
        if name:
            threads[str(tid)] = {
                "name": name,
                "voluntary": vol,
                "nonvoluntary": nonvol,
            }
    return threads


def compute_thread_switch_deltas(
    before: dict[str, dict[str, Any]],
    after: dict[str, dict[str, Any]],
    poller_names: tuple[str, ...] = POLLER_THREAD_NAMES,
) -> dict[str, Any]:
    """计算静默窗口内的线程自愿上下文切换增量，单独隔离历史轮询线程。"""
    poller_deltas: dict[str, int] = {name: 0 for name in poller_names}
    per_thread: dict[str, int] = {}
    total_delta = 0

    for tid, end_info in after.items():
        name = str(end_info["name"])
        end_vol = int(end_info["voluntary"])
        start_info = before.get(tid)
        if start_info is not None and start_info.get("name") == name:
            delta = max(0, end_vol - int(start_info["voluntary"]))
        else:
            delta = max(0, end_vol)
        total_delta += delta
        per_thread[f"{name}({tid})"] = delta
        if name in poller_deltas:
            poller_deltas[name] += delta

    poller_total = sum(poller_deltas.values())
    return {
        "poller_thread_ctxt_switches": poller_deltas,
        "poller_thread_wakeups": poller_total,
        "all_thread_ctxt_switches_total": total_delta,
        "per_thread_deltas": per_thread,
    }


def parse_idle_logcat_wake_events(logcat_text: str) -> dict[str, Any]:
    """解析静默观测窗口内的 logcat，统计轮询/状态刷新/重启/推送事件并提取核心预算遥测。"""
    counts = {
        "vpn_status_polls": 0,
        "approval_polls": 0,
        "policy_polls": 0,
        "runtime_restarts": 0,
        "push_wakes": 0,
        "other_diag_events": 0,
    }
    latest_budget_event: dict[str, Any] | None = None
    latest_policy_event: dict[str, Any] | None = None

    diag_json_re = re.compile(r"NexusDiag(?:\(\s*\d+\))?\s*:\s*(\{.*\})\s*$")
    for line in logcat_text.splitlines():
        m = diag_json_re.search(line)
        if m:
            try:
                ev = json.loads(m.group(1))
            except json.JSONDecodeError:
                continue
            kind = str(ev.get("kind", ""))
            if kind == "mobile.memory_budget":
                latest_budget_event = ev
            elif kind == "power.policy_applied":
                latest_policy_event = ev
            elif kind == "vpn.state":
                counts["vpn_status_polls"] += 1
            elif kind == "runtime.restart":
                counts["runtime_restarts"] += 1
            elif kind == "approval.poll":
                counts["approval_polls"] += 1
            elif kind == "policy.poll":
                counts["policy_polls"] += 1
            elif kind == "push.wake":
                counts["push_wakes"] += 1
            elif kind in ("power.poll", "service.trim_memory", "service.low_memory"):
                counts["other_diag_events"] += 1
            continue

        if "NexusApproval" in line and ("审批单" in line or "poll" in line.lower()):
            counts["approval_polls"] += 1
        elif "NexusPolicy" in line and ("策略提示" in line or "poll" in line.lower()):
            counts["policy_polls"] += 1
        elif re.search(r"\bnexus(?:\(\s*\d+\))?\s*:", line):
            if "重启核心运行时" in line:
                counts["runtime_restarts"] += 1
            elif "通知：" in line or "状态查询失败" in line:
                counts["vpn_status_polls"] += 1

    return {
        "logcat_counts": counts,
        "core_budget_event": latest_budget_event,
        "power_policy_event": latest_policy_event,
    }


def select_rss_mib(
    proc_status: dict[str, Any],
    dumpsys_meminfo: dict[str, Any],
    rss_source: str,
) -> tuple[float, str]:
    """根据 `--rss-source` 选择上报给 `mobile_rss_mib` 的真实指标，并明确记录来源。"""
    if rss_source == "rss_anon":
        if "rss_anon_mib" in proc_status:
            return float(proc_status["rss_anon_mib"]), "rss_anon"
        if "native_heap_pss_mib" in dumpsys_meminfo:
            fallback = float(dumpsys_meminfo["native_heap_pss_mib"]) + float(
                dumpsys_meminfo.get("unknown_pss_mib", 0.0)
            )
            return round(fallback, 2), "native_plus_unknown_pss_fallback"
        raise ValueError("neither RssAnon nor dumpsys Native Heap PSS is available")
    if rss_source == "native_plus_so_pss":
        if "native_heap_pss_mib" not in dumpsys_meminfo:
            raise ValueError("dumpsys meminfo missing native_heap_pss_mib")
        val = float(dumpsys_meminfo["native_heap_pss_mib"]) + float(
            dumpsys_meminfo.get("so_mmap_pss_mib", 0.0)
        )
        return round(val, 2), "native_plus_so_pss"
    if rss_source == "total_pss":
        if "total_pss_mib" not in dumpsys_meminfo:
            raise ValueError("dumpsys meminfo missing total_pss_mib")
        return float(dumpsys_meminfo["total_pss_mib"]), "total_pss"
    if rss_source == "vm_rss":
        if "vm_rss_mib" in proc_status:
            return float(proc_status["vm_rss_mib"]), "vm_rss"
        if "total_rss_mib" in dumpsys_meminfo:
            return float(dumpsys_meminfo["total_rss_mib"]), "vm_rss"
        raise ValueError("VmRSS is unavailable")
    raise ValueError(f"unsupported rss_source: {rss_source!r}")


def build_metrics_bundle(
    *,
    commit: str,
    env: str,
    serial: str,
    package: str,
    pid: int,
    android_release: str,
    sdk_int: int,
    power_mode_requested: str,
    warmup_seconds: float,
    idle_seconds: float,
    rss_source: str,
    proc_status: dict[str, Any],
    dumpsys_meminfo: dict[str, Any],
    alarm_wakeups_start: int,
    alarm_wakeups_end: int,
    logcat_summary: dict[str, Any],
    thread_deltas: dict[str, Any],
) -> dict[str, Any]:
    """构造与 `tools/bench_vs_easytier_mihomo.py --evaluate` 兼容的测量包。"""
    if idle_seconds <= 0 or not math.isfinite(idle_seconds):
        raise ValueError(f"idle_seconds must be positive finite, got {idle_seconds!r}")

    rss_value, resolved_source = select_rss_mib(proc_status, dumpsys_meminfo, rss_source)
    alarm_delta = max(0, int(alarm_wakeups_end) - int(alarm_wakeups_start))
    counts = logcat_summary["logcat_counts"]
    poller_logcat = int(counts["approval_polls"]) + int(counts["policy_polls"])
    poller_threads = int(thread_deltas["poller_thread_wakeups"])
    # 避免同一轮询事件在 logcat 与线程上下文切换中重复计数，同时防止静默不打日志的轮询逃逸审计。
    poller_effective = max(poller_threads, poller_logcat)
    app_timer_wake_events = (
        int(counts["vpn_status_polls"])
        + int(counts["runtime_restarts"])
        + int(counts["push_wakes"])
    )
    observed_wakeups = alarm_delta + app_timer_wake_events + poller_effective
    wakeups_per_min = round(observed_wakeups * (60.0 / float(idle_seconds)), 4)

    rss_metric: dict[str, Any] = {
        "value": rss_value,
        "env": env,
        "rss_source": resolved_source,
    }
    for src_key, dst_key in (
        ("vm_rss_mib", "vm_rss_mib"),
        ("rss_anon_mib", "rss_anon_mib"),
        ("rss_file_mib", "rss_file_mib"),
    ):
        if src_key in proc_status:
            rss_metric[dst_key] = proc_status[src_key]
    for src_key, dst_key in (
        ("native_heap_pss_mib", "native_heap_pss_mib"),
        ("total_pss_mib", "total_pss_mib"),
    ):
        if src_key in dumpsys_meminfo:
            rss_metric[dst_key] = dumpsys_meminfo[src_key]

    return {
        "commit": commit,
        "env": env,
        "details": {
            "serial": serial,
            "package": package,
            "pid": pid,
            "android_release": android_release,
            "sdk_int": sdk_int,
            "power_mode_requested": power_mode_requested,
            "idle_seconds": idle_seconds,
            "warmup_seconds": warmup_seconds,
            "rss_source": resolved_source,
            "memory": {
                "proc_status": proc_status,
                "dumpsys_meminfo": dumpsys_meminfo,
                "core_budget_event": logcat_summary.get("core_budget_event"),
            },
            "wakeups": {
                "alarm_wakeups_start": alarm_wakeups_start,
                "alarm_wakeups_end": alarm_wakeups_end,
                "alarm_wakeups_delta": alarm_delta,
                "logcat_counts": counts,
                "poller_thread_ctxt_switches": thread_deltas["poller_thread_ctxt_switches"],
                "all_thread_ctxt_switches_total": thread_deltas["all_thread_ctxt_switches_total"],
                "observed_wakeups": observed_wakeups,
                "idle_seconds": idle_seconds,
                "power_policy_event": logcat_summary.get("power_policy_event"),
            },
        },
        "metrics": {
            "mobile_rss_mib": rss_metric,
            "mobile_idle_wakeups_per_min": {
                "value": wakeups_per_min,
                "env": env,
                "observed_wakeups": observed_wakeups,
                "idle_seconds": idle_seconds,
                "alarm_wakeups_delta": alarm_delta,
                "app_timer_wake_events": app_timer_wake_events,
                "poller_thread_wakeups": poller_threads,
            },
        },
    }


def _git_head() -> str:
    try:
        res = subprocess.run(
            ["git", "rev-parse", "HEAD"],
            cwd=str(ROOT),
            capture_output=True,
            text=True,
            check=True,
            timeout=10,
        )
        return res.stdout.strip() or "unknown"
    except Exception:
        return "unknown"


def _adb_run(adb: str, serial: str, args: list[str], *, timeout: float = 30.0, check: bool = True) -> subprocess.CompletedProcess[str]:
    cmd = [adb, "-s", serial, *args]
    return subprocess.run(
        cmd,
        capture_output=True,
        text=True,
        timeout=timeout,
        check=check,
    )


def _adb_shell(adb: str, serial: str, shell_cmd: str, *, timeout: float = 30.0, check: bool = True) -> str:
    res = _adb_run(adb, serial, ["shell", shell_cmd], timeout=timeout, check=check)
    return res.stdout


def _read_task_status_map(adb: str, serial: str, pid: int) -> dict[str, str]:
    script = (
        f"for f in /proc/{pid}/task/*/status; do "
        'if [ -r "$f" ]; then '
        'tid=${f%/status}; tid=${tid##*/}; '
        'echo "===TID:$tid==="; '
        'cat "$f"; '
        "fi; done"
    )
    out = _adb_shell(adb, serial, script, check=False)
    result: dict[str, str] = {}
    current_tid: str | None = None
    buf: list[str] = []
    for line in out.splitlines():
        if line.startswith("===TID:") and line.endswith("==="):
            if current_tid is not None:
                result[current_tid] = "\n".join(buf)
            current_tid = line[len("===TID:") : -len("===")]
            buf = []
        elif current_tid is not None:
            buf.append(line)
    if current_tid is not None:
        result[current_tid] = "\n".join(buf)
    return result


def preflight_check(
    *,
    adb: str,
    serial: str,
    apk: pathlib.Path,
    skip_install: bool,
) -> str | None:
    """检查运行前提；缺失时返回 `BLOCKED(...)` 原因，正常返回 `None`。"""
    adb_resolved = shutil.which(adb) if not pathlib.Path(adb).is_file() else adb
    if not adb_resolved:
        return f"BLOCKED(adb-missing:{adb})"
    if not skip_install and (not apk.is_file() or apk.stat().st_size == 0):
        return f"BLOCKED(apk-missing:{apk})"
    try:
        res = subprocess.run(
            [adb_resolved, "-s", serial, "get-state"],
            capture_output=True,
            text=True,
            timeout=10,
            check=False,
        )
    except OSError as exc:
        return f"BLOCKED(adb-exec-error:{exc})"
    except subprocess.TimeoutExpired:
        return f"BLOCKED(adb-timeout:{serial})"
    if res.returncode != 0 or res.stdout.strip() != "device":
        return f"BLOCKED(adb-device:{serial})"
    return None


def _wait_for_pid(adb: str, serial: str, package: str, timeout_s: float = 30.0) -> int:
    deadline = time.monotonic() + timeout_s
    while time.monotonic() < deadline:
        out = _adb_shell(adb, serial, f"pidof {package}", check=False).strip()
        if out:
            first = out.split()[0]
            if first.isdigit():
                return int(first)
        time.sleep(1.0)
    raise RuntimeError(f"timed out waiting for {package} PID on {serial}")


def _wait_for_vpn_service(adb: str, serial: str, package: str, timeout_s: float = 30.0) -> None:
    deadline = time.monotonic() + timeout_s
    while time.monotonic() < deadline:
        out = _adb_shell(adb, serial, f"dumpsys activity services {package}", check=False)
        if "NexusVpnService" in out:
            return
        time.sleep(1.0)
    raise RuntimeError(f"timed out waiting for NexusVpnService on {serial}")


def run_collection(args: argparse.Namespace) -> int:
    blocked = preflight_check(
        adb=args.adb,
        serial=args.serial,
        apk=args.apk,
        skip_install=args.skip_install,
    )
    if blocked is not None:
        print(blocked, file=sys.stderr)
        return 1 if args.require else 0

    adb = shutil.which(args.adb) or args.adb
    serial = args.serial
    pkg = args.package

    # AOSP userdebug 模拟器上 adb root 允许直接读取 /proc/<pid>/status 与 task 线程统计
    _adb_run(adb, serial, ["root"], timeout=20, check=False)
    time.sleep(1.0)
    _adb_run(adb, serial, ["wait-for-device"], timeout=30, check=True)

    if not args.skip_install:
        _adb_run(adb, serial, ["install", "-r", "-g", str(args.apk)], timeout=120, check=True)

    android_release = _adb_shell(adb, serial, "getprop ro.build.version.release", check=False).strip() or "unknown"
    sdk_raw = _adb_shell(adb, serial, "getprop ro.build.version.sdk", check=False).strip()
    sdk_int = int(sdk_raw) if sdk_raw.isdigit() else 0

    _adb_shell(adb, serial, f"appops set {pkg} ACTIVATE_VPN allow", check=False)
    _adb_shell(adb, serial, f"pm grant {pkg} android.permission.POST_NOTIFICATIONS", check=False)

    try:
        # 1. 以目标电源档位启动 VPN（关闭中继/发现以测量纯客户端空载基准）
        start_cmd = (
            f"am start -W -f 0x10008000 -n {pkg}/.Automation "
            f"--es name phone --es relay disabled --ez discovery false "
            f"--es rendezvous disabled --es power_mode {args.power_mode}"
        )
        _adb_shell(adb, serial, start_cmd, timeout=45, check=True)
        pid = _wait_for_pid(adb, serial, pkg, timeout_s=30.0)
        _wait_for_vpn_service(adb, serial, pkg, timeout_s=30.0)

        # 2. 退回桌面、模拟拔电（80% 电量）并息屏，进入真实后台静默态
        _adb_shell(adb, serial, "input keyevent KEYCODE_HOME", check=False)
        _adb_shell(adb, serial, "dumpsys battery unplug", check=False)
        _adb_shell(adb, serial, "dumpsys battery set level 80", check=False)
        _adb_shell(adb, serial, "input keyevent KEYCODE_SLEEP", check=False)

        if args.warmup_seconds > 0:
            time.sleep(args.warmup_seconds)

        # 3. 确认进程未崩溃并抓取 t0 基线
        pid = _wait_for_pid(adb, serial, pkg, timeout_s=10.0)
        _adb_run(adb, serial, ["logcat", "-c"], timeout=15, check=False)
        alarm_start = parse_dumpsys_alarm_wakeups(
            _adb_shell(adb, serial, "dumpsys alarm", timeout=30, check=False),
            package=pkg,
        )
        threads_before = parse_thread_ctxt_switches(_read_task_status_map(adb, serial, pid))

        # 4. 静默观测窗口
        t0 = time.monotonic()
        time.sleep(args.idle_seconds)
        actual_idle = max(1.0, time.monotonic() - t0)

        # 5. 抓取 t1 遥测（内存 + 唤醒）
        proc_status_raw = _adb_shell(adb, serial, f"cat /proc/{pid}/status", timeout=20, check=True)
        meminfo_raw = _adb_shell(adb, serial, f"dumpsys meminfo {pkg}", timeout=30, check=True)
        alarm_end = parse_dumpsys_alarm_wakeups(
            _adb_shell(adb, serial, "dumpsys alarm", timeout=30, check=False),
            package=pkg,
        )
        threads_after = parse_thread_ctxt_switches(_read_task_status_map(adb, serial, pid))
        logcat_raw = _adb_run(
            adb,
            serial,
            ["logcat", "-d", "-v", "time", "NexusDiag:V", "nexus:V", "NexusApproval:V", "NexusPolicy:V", "*:S"],
            timeout=30,
            check=False,
        ).stdout

        if args.logcat_out is not None:
            args.logcat_out.parent.mkdir(parents=True, exist_ok=True)
            args.logcat_out.write_text(logcat_raw, encoding="utf-8")

        bundle = build_metrics_bundle(
            commit=_git_head(),
            env=args.env,
            serial=serial,
            package=pkg,
            pid=pid,
            android_release=android_release,
            sdk_int=sdk_int,
            power_mode_requested=args.power_mode,
            warmup_seconds=args.warmup_seconds,
            idle_seconds=round(actual_idle, 2),
            rss_source=args.rss_source,
            proc_status=parse_proc_status_memory(proc_status_raw),
            dumpsys_meminfo=parse_dumpsys_meminfo(meminfo_raw),
            alarm_wakeups_start=alarm_start,
            alarm_wakeups_end=alarm_end,
            logcat_summary=parse_idle_logcat_wake_events(logcat_raw),
            thread_deltas=compute_thread_switch_deltas(threads_before, threads_after),
        )
        args.out.parent.mkdir(parents=True, exist_ok=True)
        args.out.write_text(json.dumps(bundle, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
        print(json.dumps(bundle["metrics"], indent=2, ensure_ascii=False))
        return 0
    finally:
        _adb_shell(adb, serial, "dumpsys battery reset", check=False)
        _adb_shell(adb, serial, "input keyevent KEYCODE_WAKEUP", check=False)
        _adb_shell(adb, serial, f"am start -W -f 0x10008000 -n {pkg}/.Automation --es action stop", check=False)


def parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    p = argparse.ArgumentParser(
        description="Measure Android AOSP RSS (R410) and idle wakeups/min (R409) into KPI bundle JSON."
    )
    p.add_argument("--serial", default="emulator-5554", help="ADB device serial (default: emulator-5554)")
    p.add_argument("--adb", default=shutil.which("adb") or "adb", help="Path to adb binary")
    p.add_argument("--apk", type=pathlib.Path, default=DEFAULT_APK, help="Path to nexus-debug.apk")
    p.add_argument("--package", default=DEFAULT_PACKAGE, help="Target Android package name")
    p.add_argument("--skip-install", action="store_true", help="Skip adb install step")
    p.add_argument("--power-mode", default="ultra_save_leaf", help="Requested mobile power mode")
    p.add_argument("--warmup-seconds", type=float, default=15.0, help="Warmup wait before idle window")
    p.add_argument("--idle-seconds", type=float, default=120.0, help="Screen-off idle observation window (s)")
    p.add_argument("--rss-source", choices=RSS_SOURCE_CHOICES, default="rss_anon", help="Primary RSS metric source")
    p.add_argument("--env", choices=("aosp", "real-device"), default="aosp", help="KPI evaluation environment")
    p.add_argument("--out", type=pathlib.Path, default=DEFAULT_OUT, help="Output KPI bundle JSON path")
    p.add_argument("--logcat-out", type=pathlib.Path, default=None, help="Optional path to save idle logcat")
    p.add_argument(
        "--require",
        action="store_true",
        help="Exit 1 when adb/apk/emulator prerequisites are missing (default: exit 0 with BLOCKED)",
    )
    return p.parse_args(argv)


def main(argv: list[str] | None = None) -> int:
    args = parse_args(argv)
    return run_collection(args)


if __name__ == "__main__":
    raise SystemExit(main())
