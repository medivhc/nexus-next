#!/usr/bin/env python3
"""Nexus Mesh v2 跨方案对比基准与 KPI 门禁工具（R400）。

对比对象：EasyTier（组网/穿透/弱网）、Clash/Mihomo（规则/代理/内存）、
以及手机端功耗与 4 核 Linux 服务端多核数据面扩展红线。

用法：
  tools/bench_vs_easytier_mihomo.py --validate-gates
  tools/bench_vs_easytier_mihomo.py --probe-env [--json]
  tools/bench_vs_easytier_mihomo.py --evaluate <measurements.json> [--json] [--markdown <out.md>] [--require-required | --require-all]
  tools/bench_vs_easytier_mihomo.py --run-mesh-netns [--loss 0,0.05,0.10,0.15] [--out <measurements.json>] [--require]
  tools/bench_vs_easytier_mihomo.py --self-test

诚实原则：
  - 缺测量值 -> NOT_RUN（绝不伪装 PASS）。
  - 测量环境不满足门禁 allowed_envs（例如 sim 跑 real-device/real-vps 项）-> BLOCKED(env:<env><min_env>)。
  - 门禁分为 required（2 vCPU VPS + AOSP/netns 发布必过）与 optional（4 核 VPS 扩展与真机物理掉电参考，不阻塞 --require-required）。
  - 环境缺少 easytier-core / mihomo / root / tun 时，--run-* 如实报告 BLOCKED 并跳过（除非 --require）。
"""
# covers: R400 F400-1, F400-2, F400-3, F400-4, F400-5
from __future__ import annotations

import argparse
import json
import math
import os
import pathlib
import platform
import re
import shutil
import subprocess
import sys
import tempfile
from typing import Any

ROOT = pathlib.Path(__file__).resolve().parent.parent
DEFAULT_GATES = ROOT / "docs/measurements/mesh-v2-gates.json"

VALID_PILLARS = {"mesh", "proxy", "mobile", "server"}
VALID_TIERS = {"required", "optional"}
VALID_MODES = {"absolute", "ratio", "ratio_sum", "delta"}
VALID_OPS = {"<=", ">=", "=="}
VALID_ENVS = {"sim", "host", "netns", "aosp", "real-vps", "baremetal", "real-device"}


def _finite(value: Any, *, allow_zero: bool = True, allow_negative: bool = False) -> bool:
    if type(value) not in (int, float):
        return False
    if not math.isfinite(value):
        return False
    if not allow_negative and value < 0:
        return False
    if not allow_zero and value == 0:
        return False
    return True


def validate_gates(data: dict[str, Any]) -> None:
    if not isinstance(data, dict) or type(data.get("schema")) is not int or data["schema"] != 1:
        raise ValueError("gates 配置 schema 必须为整数 1")
    gates = data.get("gates")
    if not isinstance(gates, list) or not gates:
        raise ValueError("gates 配置必须包含非空 gates 数组")

    seen: set[str] = set()
    seen_pillars: set[str] = set()
    for gate in gates:
        if not isinstance(gate, dict):
            raise ValueError(f"gate 条目必须为对象: {gate!r}")
        gid = gate.get("id")
        if not isinstance(gid, str) or not gid:
            raise ValueError(f"gate 缺少合法 id: {gate!r}")
        if gid in seen:
            raise ValueError(f"gate id 重复: {gid}")
        seen.add(gid)

        tier = gate.get("tier", "required")
        if tier not in VALID_TIERS:
            raise ValueError(f"gate {gid} 的 tier 非法: {tier!r}")

        pillar = gate.get("pillar")
        if pillar not in VALID_PILLARS:
            raise ValueError(f"gate {gid} 的 pillar 非法: {pillar!r}")
        seen_pillars.add(pillar)

        req = gate.get("requirement")
        if not isinstance(req, str) or not re.fullmatch(r"R\d{2,3}", req):
            raise ValueError(f"gate {gid} 的 requirement 非法: {req!r}")

        mode = gate.get("mode")
        if mode not in VALID_MODES:
            raise ValueError(f"gate {gid} 的 mode 非法: {mode!r}")

        op = gate.get("op")
        if op not in VALID_OPS:
            raise ValueError(f"gate {gid} 的 op 非法: {op!r}")

        threshold = gate.get("threshold")
        allow_neg = mode == "delta"
        if not _finite(threshold, allow_zero=True, allow_negative=allow_neg):
            raise ValueError(f"gate {gid} 的 threshold 非法: {threshold!r}")

        min_env = gate.get("min_env")
        allowed_envs = gate.get("allowed_envs")
        if min_env not in VALID_ENVS:
            raise ValueError(f"gate {gid} 的 min_env 非法: {min_env!r}")
        if (
            not isinstance(allowed_envs, list)
            or not allowed_envs
            or any(e not in VALID_ENVS for e in allowed_envs)
            or min_env not in allowed_envs
        ):
            raise ValueError(f"gate {gid} 的 allowed_envs 必须为合法环境列表且包含 min_env({min_env})")

        req_zero = gate.get("require_zero_fields")
        if req_zero is not None and (
            not isinstance(req_zero, list) or not all(isinstance(k, str) and k for k in req_zero)
        ):
            raise ValueError(f"gate {gid} 的 require_zero_fields 必须为非空字符串列表")

    missing_pillars = sorted(VALID_PILLARS - seen_pillars)
    if missing_pillars:
        raise ValueError(f"gates 配置缺少支柱覆盖: {', '.join(missing_pillars)}")


def load_gates(path: pathlib.Path = DEFAULT_GATES) -> dict[str, Any]:
    data = json.loads(path.read_text(encoding="utf-8"))
    validate_gates(data)
    return data


def _compute_value(gate: dict[str, Any], entry: dict[str, Any]) -> tuple[float, dict[str, Any]]:
    mode = gate["mode"]
    details: dict[str, Any] = {}

    if "value" in entry:
        val = entry["value"]
        if not _finite(val, allow_zero=True, allow_negative=(mode == "delta")):
            raise ValueError(f"{gate['id']}: value 必须为有限数值，得到 {val!r}")
        return float(val), details

    if mode == "absolute":
        raise ValueError(f"{gate['id']}: absolute 模式需要提供 value")

    if mode == "ratio":
        nexus = entry.get("nexus")
        baseline = entry.get("baseline")
        if not _finite(nexus, allow_zero=True) or not _finite(baseline, allow_zero=False):
            raise ValueError(f"{gate['id']}: ratio 模式需要合法的 nexus(>=0) 与 baseline(>0)")
        computed = float(nexus) / float(baseline)
        details["nexus"] = float(nexus)
        details["baseline"] = float(baseline)
        return computed, details

    if mode == "ratio_sum":
        nexus = entry.get("nexus")
        parts = entry.get("baseline_parts")
        if not _finite(nexus, allow_zero=True):
            raise ValueError(f"{gate['id']}: ratio_sum 模式需要合法的 nexus(>=0)")
        if not isinstance(parts, list) or not parts or not all(_finite(p, allow_zero=False) for p in parts):
            raise ValueError(f"{gate['id']}: ratio_sum 模式需要非空正数列表 baseline_parts")
        denom = float(sum(float(p) for p in parts))
        computed = float(nexus) / denom
        details["nexus"] = float(nexus)
        details["baseline_sum"] = denom
        details["baseline_parts"] = [float(p) for p in parts]
        return computed, details

    if mode == "delta":
        nexus = entry.get("nexus")
        baseline = entry.get("baseline")
        if not _finite(nexus, allow_zero=True) or not _finite(baseline, allow_zero=True):
            raise ValueError(f"{gate['id']}: delta 模式需要合法的 nexus 与 baseline")
        computed = float(nexus) - float(baseline)
        details["nexus"] = float(nexus)
        details["baseline"] = float(baseline)
        return computed, details

    raise ValueError(f"未知模式: {mode}")


def _compare(actual: float, op: str, threshold: float) -> bool:
    if op == "<=":
        return actual <= threshold
    if op == ">=":
        return actual >= threshold
    if op == "==":
        return math.isclose(actual, threshold, rel_tol=0.0, abs_tol=1e-9)
    raise ValueError(f"未知比较符: {op}")


def evaluate_measurements(
    gates_cfg: dict[str, Any],
    bundle: dict[str, Any],
) -> dict[str, Any]:
    validate_gates(gates_cfg)
    if not isinstance(bundle, dict):
        raise ValueError("测量包顶层必须为 JSON 对象")
    default_env = bundle.get("env")
    if default_env is not None and default_env not in VALID_ENVS:
        raise ValueError(f"测量包顶层 env 非法: {default_env!r}")

    raw_metrics = bundle.get("metrics", {})
    if not isinstance(raw_metrics, dict):
        raise ValueError("测量包 metrics 必须为对象")

    known_ids = {g["id"] for g in gates_cfg["gates"]}
    unknown = sorted(set(raw_metrics.keys()) - known_ids)
    if unknown:
        raise ValueError(f"测量包包含未定义门禁 id: {', '.join(unknown)}")

    results: list[dict[str, Any]] = []
    counts = {"PASS": 0, "FAIL": 0, "NOT_RUN": 0, "BLOCKED": 0}
    tier_counts = {
        "required": {"PASS": 0, "FAIL": 0, "NOT_RUN": 0, "BLOCKED": 0},
        "optional": {"PASS": 0, "FAIL": 0, "NOT_RUN": 0, "BLOCKED": 0},
    }

    for gate in gates_cfg["gates"]:
        gid = gate["id"]
        tier = gate.get("tier", "required")
        entry = raw_metrics.get(gid)
        if entry is None:
            counts["NOT_RUN"] += 1
            tier_counts[tier]["NOT_RUN"] += 1
            results.append({
                "id": gid,
                "tier": tier,
                "pillar": gate["pillar"],
                "requirement": gate["requirement"],
                "status": "NOT_RUN",
                "verdict": "NOT_RUN",
                "reason": "missing measurement",
                "threshold": f"{gate['op']} {gate['threshold']} {gate['unit']}",
                "min_env": gate["min_env"],
            })
            continue

        if not isinstance(entry, dict):
            raise ValueError(f"{gid}: 测量项必须为对象")

        env = entry.get("env", default_env)
        if env not in VALID_ENVS:
            raise ValueError(f"{gid}: 缺少或非法 env: {env!r}")

        actual, details = _compute_value(gate, entry)

        if env not in gate["allowed_envs"]:
            counts["BLOCKED"] += 1
            tier_counts[tier]["BLOCKED"] += 1
            verdict = f"BLOCKED(env:{env}<{gate['min_env']})"
            results.append({
                "id": gid,
                "tier": tier,
                "pillar": gate["pillar"],
                "requirement": gate["requirement"],
                "status": "BLOCKED",
                "verdict": verdict,
                "env": env,
                "min_env": gate["min_env"],
                "actual": round(actual, 4),
                "threshold": f"{gate['op']} {gate['threshold']} {gate['unit']}",
                "reason": f"environment {env!r} does not satisfy required {gate['min_env']!r}",
                **details,
            })
            continue

        missing_zero_fields = [f for f in gate.get("require_zero_fields", []) if f not in entry]
        if missing_zero_fields:
            counts["NOT_RUN"] += 1
            tier_counts[tier]["NOT_RUN"] += 1
            results.append({
                "id": gid,
                "tier": tier,
                "pillar": gate["pillar"],
                "requirement": gate["requirement"],
                "status": "NOT_RUN",
                "verdict": "NOT_RUN",
                "env": env,
                "min_env": gate["min_env"],
                "actual": round(actual, 4),
                "threshold": f"{gate['op']} {gate['threshold']} {gate['unit']}",
                "reason": f"missing required zero fields: {', '.join(missing_zero_fields)}",
                **details,
            })
            continue

        ok = _compare(actual, gate["op"], float(gate["threshold"]))
        extra_failures: list[str] = []
        for field in gate.get("require_zero_fields", []):
            v = entry[field]
            if not _finite(v, allow_zero=True) or float(v) != 0.0:
                ok = False
                extra_failures.append(f"{field}={v} (must be 0)")

        status = "PASS" if ok else "FAIL"
        counts[status] += 1
        tier_counts[tier][status] += 1
        rec: dict[str, Any] = {
            "id": gid,
            "tier": tier,
            "pillar": gate["pillar"],
            "requirement": gate["requirement"],
            "status": status,
            "verdict": f"{status}({env})",
            "env": env,
            "min_env": gate["min_env"],
            "actual": round(actual, 4),
            "threshold": f"{gate['op']} {gate['threshold']} {gate['unit']}",
            **details,
        }
        if extra_failures:
            rec["reason"] = "; ".join(extra_failures)
        results.append(rec)

    return {
        "schema": 1,
        "commit": bundle.get("commit"),
        "summary": counts,
        "required_summary": tier_counts["required"],
        "optional_summary": tier_counts["optional"],
        "results": results,
    }


def render_markdown(report: dict[str, Any]) -> str:
    s = report["summary"]
    rs = report.get("required_summary", s)
    os_sum = report.get("optional_summary", {"PASS": 0, "FAIL": 0, "NOT_RUN": 0, "BLOCKED": 0})
    lines = [
        "# Nexus Mesh v2 KPI 对比门禁报告",
        "",
        f"- Commit: `{report.get('commit') or 'unknown'}`",
        f"- 总计: `PASS={s['PASS']}`, `FAIL={s['FAIL']}`, `BLOCKED={s['BLOCKED']}`, `NOT_RUN={s['NOT_RUN']}`",
        f"- 必过门禁 (`required`): `PASS={rs['PASS']}`, `FAIL={rs['FAIL']}`, `BLOCKED={rs['BLOCKED']}`, `NOT_RUN={rs['NOT_RUN']}`",
        f"- 可选扩展 (`optional`): `PASS={os_sum['PASS']}`, `FAIL={os_sum['FAIL']}`, `BLOCKED={os_sum['BLOCKED']}`, `NOT_RUN={os_sum['NOT_RUN']}`",
        "",
        "| 层级 | 支柱 | 门禁 ID | 需求 | 实测值 | 红线 | 最低环境 | 判定 |",
        "| --- | --- | --- | --- | --- | --- | --- | --- |",
    ]
    for r in report["results"]:
        actual_str = "-" if "actual" not in r else str(r["actual"])
        tier = r.get("tier", "required")
        lines.append(
            f"| `{tier}` | {r['pillar']} | `{r['id']}` | {r['requirement']} | {actual_str} | `{r['threshold']}` | `{r['min_env']}` | **{r['verdict']}** |"
        )
    lines.append("")
    return "\n".join(lines)


def _kernel_version_tuple() -> tuple[int, int] | None:
    rel = platform.release()
    m = re.match(r"(\d+)\.(\d+)", rel)
    if not m:
        return None
    return int(m.group(1)), int(m.group(2))


def _detect_hw_aes() -> bool:
    cpuinfo = pathlib.Path("/proc/cpuinfo")
    if not cpuinfo.is_file():
        return False
    text = cpuinfo.read_text(encoding="utf-8", errors="ignore").lower()
    return bool(re.search(r"\b(aes|pmull)\b", text))


def _detect_ram_mib() -> int | None:
    meminfo = pathlib.Path("/proc/meminfo")
    if not meminfo.is_file():
        return None
    for line in meminfo.read_text(encoding="utf-8", errors="ignore").splitlines():
        if line.startswith("MemTotal:"):
            parts = line.split()
            if len(parts) >= 2 and parts[1].isdigit():
                return int(parts[1]) // 1024
    return None


def probe_env(root: pathlib.Path = ROOT) -> dict[str, Any]:
    nexus_bin = (
        shutil.which("nexus")
        or (str(root / "target/release/nexus") if (root / "target/release/nexus").is_file() else None)
        or (str(root / "target/debug/nexus") if (root / "target/debug/nexus").is_file() else None)
    )
    bins = {
        "nexus": nexus_bin,
        "easytier-core": shutil.which("easytier-core"),
        "mihomo": shutil.which("mihomo") or shutil.which("clash-meta"),
        "clash-rs": shutil.which("clash-rs"),
        "iperf3": shutil.which("iperf3"),
        "ip": shutil.which("ip"),
        "tc": shutil.which("tc"),
        "iptables": shutil.which("iptables"),
    }
    is_root = hasattr(os, "geteuid") and os.geteuid() == 0
    has_tun = pathlib.Path("/dev/net/tun").exists()
    kver = _kernel_version_tuple()
    io_uring_kernel_ok = bool(kver and kver >= (5, 10))

    mesh_missing = []
    if not is_root:
        mesh_missing.append("root/CAP_NET_ADMIN")
    if not has_tun:
        mesh_missing.append("/dev/net/tun")
    for k in ("ip", "tc", "iptables", "nexus", "easytier-core"):
        if not bins[k]:
            mesh_missing.append(k)

    proxy_missing = [k for k in ("nexus", "mihomo", "easytier-core") if not bins[k]]
    cpus = os.cpu_count() or 1
    ram_mib = _detect_ram_mib()

    server_2c_missing = [k for k in ("nexus", "iperf3") if not bins[k]]
    if cpus < 2:
        server_2c_missing.append(f"cpu_cores>=2 (found {cpus})")

    server_4c_missing = [k for k in ("nexus", "iperf3") if not bins[k]]
    if cpus < 4:
        server_4c_missing.append(f"cpu_cores>=4 (found {cpus})")

    return {
        "os": platform.system(),
        "arch": platform.machine(),
        "kernel": platform.release(),
        "cpu_cores": cpus,
        "ram_mib": ram_mib,
        "hw_aes_crypto": _detect_hw_aes(),
        "io_uring_kernel_ok": io_uring_kernel_ok,
        "is_root": is_root,
        "has_tun": has_tun,
        "binaries": bins,
        "readiness": {
            "mesh_netns_vs_easytier": "READY" if not mesh_missing else f"BLOCKED({', '.join(mesh_missing)})",
            "proxy_rss_vs_mihomo_easytier": "READY" if not proxy_missing else f"BLOCKED({', '.join(proxy_missing)})",
            "server_2core_scale": "READY" if not server_2c_missing else f"BLOCKED({', '.join(server_2c_missing)})",
            "server_4core_scale_optional": "READY" if not server_4c_missing else f"OPTIONAL/BLOCKED({', '.join(server_4c_missing)})",
            "mobile_real_device_battery_optional": "OPTIONAL(requires physical Android device via ADB; not a release blocker)",
        },
    }


def run_mesh_netns(losses: list[float], out_path: pathlib.Path | None, require: bool) -> int:
    env_info = probe_env(ROOT)
    status = env_info["readiness"]["mesh_netns_vs_easytier"]
    if status != "READY":
        msg = f"mesh_netns_vs_easytier: {status} (未满足前置条件，记 NOT_RUN/BLOCKED)"
        print(msg, file=sys.stderr)
        return 1 if require else 0

    with tempfile.TemporaryDirectory(prefix="nexus-mesh-v2-bench-") as tmp:
        jsonl_path = pathlib.Path(tmp) / "relay.jsonl"
        loss_arg = ",".join(str(x) for x in losses)
        cmd = [
            sys.executable,
            str(ROOT / "tools/relay_bench.py"),
            "--modes",
            "easytier,nexus-auto",
            "--loss",
            loss_arg,
            "--record",
            str(jsonl_path),
            "--require",
        ]
        proc = subprocess.run(cmd, cwd=ROOT)
        if proc.returncode != 0:
            return proc.returncode

        rows = [json.loads(line) for line in jsonl_path.read_text(encoding="utf-8").splitlines() if line.strip()]
        by_key = {(r["mode"], float(r["loss"])): r for r in rows}
        target_losses = [l for l in losses if l >= 0.05]
        tp_ratios = []
        p99_ratios = []
        for l in target_losses:
            et = by_key.get(("easytier", l))
            nx = by_key.get(("nexus-auto", l))
            if et and nx and et.get("bulk_mbit", 0) > 0 and et.get("echo_p99_ms", 0) > 0:
                tp_ratios.append(nx["bulk_mbit"] / et["bulk_mbit"])
                p99_ratios.append(nx["echo_p99_ms"] / et["echo_p99_ms"])

        bundle: dict[str, Any] = {"env": "netns", "metrics": {}}
        if tp_ratios:
            bundle["metrics"]["mesh_loss_throughput_ratio"] = {"value": min(tp_ratios), "env": "netns"}
        if p99_ratios:
            bundle["metrics"]["mesh_loss_p99_ratio"] = {"value": max(p99_ratios), "env": "netns"}

        if out_path:
            out_path.write_text(json.dumps(bundle, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
        report = evaluate_measurements(load_gates(DEFAULT_GATES), bundle)
        print(json.dumps(report, ensure_ascii=False, indent=2))
        return 1 if report["summary"]["FAIL"] > 0 else 0


def self_test() -> list[str]:
    failures: list[str] = []
    gates = load_gates(DEFAULT_GATES)

    # 1. 非法门禁配置（重复 id）必须被拦截
    bad_dup = json.loads(json.dumps(gates))
    bad_dup["gates"].append(dict(bad_dup["gates"][0]))
    try:
        validate_gates(bad_dup)
        failures.append("重复 gate id 未被拦截")
    except ValueError:
        pass

    # 2. 缺实测值必须报 NOT_RUN，不能伪装 PASS
    empty_report = evaluate_measurements(gates, {"env": "netns", "metrics": {}})
    if empty_report["summary"]["NOT_RUN"] != len(gates["gates"]) or empty_report["summary"]["PASS"] != 0:
        failures.append(f"空测量包应全部 NOT_RUN，得到: {empty_report['summary']}")

    # 3. sim 环境跑 real-device / real-vps 项必须被 BLOCKED 拦住（即使数值达标）
    sim_cheat = {
        "env": "sim",
        "metrics": {
            "mobile_idle_drain_pct_per_hour": {"value": 0.1},
            "server_2core_gbps": {"value": 4.2},
            "server_4core_gbps": {"value": 9.5},
        },
    }
    cheat_report = evaluate_measurements(gates, sim_cheat)
    by_id = {r["id"]: r for r in cheat_report["results"]}
    if by_id["mobile_idle_drain_pct_per_hour"]["status"] != "BLOCKED":
        failures.append("sim 冒充 real-device 待机耗电未被 BLOCKED 拦截")
    if by_id["server_2core_gbps"]["status"] != "BLOCKED":
        failures.append("sim 冒充 real-vps 2 核吞吐未被 BLOCKED 拦截")
    if by_id["server_4core_gbps"]["status"] != "BLOCKED":
        failures.append("sim 冒充 real-vps 4 核吞吐未被 BLOCKED 拦截")

    # 4. 越界指标与断流必须 FAIL
    bad_perf = {
        "metrics": {
            "mesh_loss_throughput_ratio": {"nexus": 30.0, "baseline": 30.0, "env": "netns"},  # 1.0 < 1.2 -> FAIL
            "mesh_migration_recovery_ms": {"value": 120.0, "tcp_drops": 1, "env": "netns"},  # tcp_drops=1 -> FAIL
            "proxy_rss_ratio_vs_combined": {"nexus": 45.0, "baseline_parts": [40.0, 20.0], "env": "host"},  # 0.75 > 0.6 -> FAIL
        }
    }
    bad_report = evaluate_measurements(gates, bad_perf)
    if bad_report["summary"]["FAIL"] != 3:
        failures.append(f"越界/断流负向用例应 3 项 FAIL，得到: {bad_report['summary']}")

    # 5. 仅测完 13 项 required（2 vCPU VPS + AOSP/netns，4 项 optional 为 NOT_RUN）时，required_summary 应全部 PASS
    required_only_bundle = {
        "commit": "selftest-required",
        "metrics": {
            "mesh_loss_throughput_ratio": {"nexus": 42.0, "baseline": 30.0, "env": "netns"},
            "mesh_loss_p99_ratio": {"nexus": 72.0, "baseline": 100.0, "env": "netns"},
            "mesh_nat_punch_rate_delta": {"nexus": 92.0, "baseline": 85.0, "env": "netns"},
            "mesh_migration_recovery_ms": {"value": 180.0, "tcp_drops": 0, "env": "netns"},
            "mesh_ospf_convergence_ms": {"value": 420.0, "env": "sim"},
            "proxy_rule_match_us": {"value": 8.5, "env": "host"},
            "proxy_rss_ratio_vs_combined": {"nexus": 22.0, "baseline_parts": [38.0, 24.0], "env": "host"},
            "mobile_rss_mib": {"value": 19.5, "env": "aosp"},
            "mobile_idle_wakeups_per_min": {"value": 0.4, "env": "aosp"},
            "mobile_idle_tls_handshakes_per_hour": {"value": 0.0, "env": "netns"},
            "server_2core_gbps": {"value": 3.1, "env": "real-vps"},
            "server_2core_scaling_ratio": {"nexus": 3.2, "baseline": 1.7, "env": "host"},
            "server_hotpath_heap_allocs_per_pkt": {"value": 0.0, "env": "host"},
        },
    }
    req_report = evaluate_measurements(gates, required_only_bundle)
    rs = req_report["required_summary"]
    os_sum = req_report["optional_summary"]
    if rs["FAIL"] != 0 or rs["NOT_RUN"] != 0 or rs["BLOCKED"] != 0 or os_sum["NOT_RUN"] != 4:
        failures.append(f"required 全过 + optional 未跑场景统计异常: req={rs}, opt={os_sum}")

    # 6. 全达标正向样例（required + optional）必须全部 PASS
    good_bundle = {
        "commit": "selftest",
        "metrics": {
            **required_only_bundle["metrics"],
            "mobile_idle_drain_pct_per_hour": {"value": 0.35, "env": "real-device"},
            "mobile_active_drain_ratio": {"nexus": 4.2, "baseline": 7.0, "env": "real-device"},
            "server_4core_gbps": {"value": 6.4, "env": "real-vps"},
            "server_4core_scaling_ratio": {"nexus": 6.4, "baseline": 1.7, "env": "host"},
        },
    }
    good_report = evaluate_measurements(gates, good_bundle)
    if good_report["summary"]["PASS"] != len(gates["gates"]) or good_report["summary"]["FAIL"] != 0:
        failures.append(f"全达标正向用例应全部 PASS，得到: {good_report['summary']}")

    return failures


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Nexus Mesh v2 对比基准与 KPI 门禁工具 (R400)")
    parser.add_argument("--gates", type=pathlib.Path, default=DEFAULT_GATES, help="门禁 JSON 路径")
    parser.add_argument("--validate-gates", action="store_true", help="仅校验门禁配置文件合法性")
    parser.add_argument("--probe-env", action="store_true", help="探测当前环境基准执行能力")
    parser.add_argument("--evaluate", type=pathlib.Path, help="对指定实测 JSON 测量包执行 KPI 门禁判定")
    parser.add_argument("--markdown", type=pathlib.Path, help="与 --evaluate 同用，输出 Markdown 报告")
    parser.add_argument(
        "--require-required",
        action="store_true",
        help="要求全部 required 门禁（2 vCPU VPS + AOSP/netns）PASS 且无任意 FAIL；允许 optional 为 NOT_RUN",
    )
    parser.add_argument("--require-all", action="store_true", help="任何 NOT_RUN/BLOCKED/FAIL（含 optional）均返回非零")
    parser.add_argument("--run-mesh-netns", action="store_true", help="在 Linux netns 运行 EasyTier 对比基线")
    parser.add_argument("--loss", default="0,0.05,0.10,0.15", help="丢包率列表（逗号分隔）")
    parser.add_argument("--out", type=pathlib.Path, help="保存采样测量包路径")
    parser.add_argument("--require", action="store_true", help="前置条件不足时返回非零")
    parser.add_argument("--json", action="store_true", help="以 JSON 输出")
    parser.add_argument("--self-test", action="store_true", help="运行工具正负向自检")
    args = parser.parse_args(argv)

    if args.self_test:
        errs = self_test()
        if errs:
            for e in errs:
                print(f"自检失败: {e}", file=sys.stderr)
            return 1
        print("自检通过：配置校验、缺数 NOT_RUN、环境防冒充 BLOCKED、required/optional 分层与全达标 PASS 均有效")
        return 0

    if args.validate_gates:
        cfg = load_gates(args.gates)
        req_n = sum(1 for g in cfg["gates"] if g.get("tier", "required") == "required")
        opt_n = len(cfg["gates"]) - req_n
        print(f"门禁配置校验通过：{len(cfg['gates'])} 项 KPI（required={req_n}, optional={opt_n}，覆盖 4 大支柱）")
        return 0

    if args.probe_env:
        info = probe_env(ROOT)
        print(json.dumps(info, ensure_ascii=False, indent=2))
        return 0

    if args.evaluate:
        cfg = load_gates(args.gates)
        bundle = json.loads(args.evaluate.read_text(encoding="utf-8"))
        report = evaluate_measurements(cfg, bundle)
        if args.markdown:
            args.markdown.write_text(render_markdown(report), encoding="utf-8")
        if args.json:
            print(json.dumps(report, ensure_ascii=False, indent=2))
        else:
            print(render_markdown(report))
        s = report["summary"]
        rs = report["required_summary"]
        if s["FAIL"] > 0:
            return 1
        if args.require_required and (rs["NOT_RUN"] > 0 or rs["BLOCKED"] > 0):
            return 1
        if args.require_all and (s["NOT_RUN"] > 0 or s["BLOCKED"] > 0):
            return 1
        return 0

    if args.run_mesh_netns:
        losses = [float(x) for x in args.loss.split(",") if x.strip()]
        return run_mesh_netns(losses, args.out, args.require)

    parser.print_help()
    return 0


if __name__ == "__main__":
    sys.exit(main())
