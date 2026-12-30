#!/usr/bin/env python3
"""Nexus Mesh v2 服务端 2-vCPU VPS（EPYC 7K83 / 1.9 GiB RAM）数据面基准与门禁验收脚本（R411 / R412）。

诚实环境原则：
  - 本机 / CI 运行一律标注 `host` 或 `netns`，绝不伪造 `real-vps`；
  - 请求 `--env real-vps` / `baremetal` 必须显式传入 `--confirm-real-vps`，且在 CI（`CI=true` / `GITHUB_ACTIONS=true`）下强制拒绝；
  - 同时兼容 `origin/main` 15-gate 与 PR #412 17-gate `docs/measurements/mesh-v2-gates.json`：
    `all_metrics` 始终保留全部实测服务端指标，`metrics` 自动按 `--gates` 定义过滤以无缝兼容 `tools/bench_vs_easytier_mihomo.py --evaluate`。
"""
# covers: R411 F411-1, F411-2
# covers: R412 F412-1, F412-2
from __future__ import annotations

import argparse
import json
import os
import pathlib
import platform
import re
import shutil
import socket
import subprocess
import sys
from collections.abc import Mapping
from typing import Any

ROOT = pathlib.Path(__file__).resolve().parent.parent
if str(ROOT / "tools") not in sys.path:
    sys.path.insert(0, str(ROOT / "tools"))

import bench_vs_easytier_mihomo as gate_eval  # noqa: E402

DEFAULT_GATES = ROOT / "docs/measurements/mesh-v2-gates.json"
DEFAULT_OUTPUT = ROOT / "target/mesh-v2-dataplane-measurements.json"
SOL_UDP = 17
UDP_SEGMENT = 103
UDP_GRO = 104
VALID_SERVER_ENVS = ("host", "netns", "real-vps", "baremetal")


def _read_cpuinfo() -> tuple[str, bool]:
    cpuinfo = pathlib.Path("/proc/cpuinfo")
    if not cpuinfo.is_file():
        return platform.processor() or "unknown", False
    text = cpuinfo.read_text(encoding="utf-8", errors="ignore")
    model = "unknown"
    for line in text.splitlines():
        if line.lower().startswith("model name") and ":" in line:
            model = line.split(":", 1)[1].strip()
            break
    hw_aes = bool(re.search(r"\b(aes|pmull)\b", text.lower()))
    return model, hw_aes


def _read_meminfo_mib() -> tuple[float, float]:
    meminfo = pathlib.Path("/proc/meminfo")
    if not meminfo.is_file():
        return 0.0, 0.0
    total_kib = 0.0
    avail_kib = 0.0
    for line in meminfo.read_text(encoding="utf-8", errors="ignore").splitlines():
        if line.startswith("MemTotal:"):
            parts = line.split()
            if len(parts) >= 2:
                total_kib = float(parts[1])
        elif line.startswith("MemAvailable:"):
            parts = line.split()
            if len(parts) >= 2:
                avail_kib = float(parts[1])
    return round(total_kib / 1024.0, 1), round(avail_kib / 1024.0, 1)


def _probe_udp_offload_opts() -> tuple[bool, bool]:
    if platform.system() != "Linux":
        return False, False
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        gso_ok = False
        gro_ok = False
        try:
            sock.getsockopt(SOL_UDP, UDP_SEGMENT)
            gso_ok = True
        except OSError:
            gso_ok = False
        try:
            sock.getsockopt(SOL_UDP, UDP_GRO)
            gro_ok = True
        except OSError:
            gro_ok = False
        return gso_ok, gro_ok
    finally:
        sock.close()


def _probe_command_ok(cmd: list[str]) -> bool:
    if not shutil.which(cmd[0]):
        return False
    try:
        res = subprocess.run(
            cmd,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            timeout=5,
            check=False,
        )
        return res.returncode == 0
    except (OSError, subprocess.TimeoutExpired):
        return False


def _git_head_sha(root: pathlib.Path = ROOT) -> str | None:
    try:
        res = subprocess.run(
            ["git", "rev-parse", "HEAD"],
            cwd=str(root),
            capture_output=True,
            text=True,
            timeout=5,
            check=False,
        )
        if res.returncode == 0:
            sha = res.stdout.strip()
            return sha or None
    except (OSError, subprocess.TimeoutExpired):
        pass
    return None


def probe_system_env() -> dict[str, Any]:
    cpu_model, hw_aes = _read_cpuinfo()
    mem_total_mib, mem_avail_mib = _read_meminfo_mib()
    udp_gso_supported, udp_gro_supported = _probe_udp_offload_opts()
    is_root = hasattr(os, "geteuid") and os.geteuid() == 0
    can_unshare_user = (
        platform.system() == "Linux" and _probe_command_ok(["unshare", "-Urn", "true"])
    )
    can_sudo_nopass = (
        platform.system() == "Linux" and _probe_command_ok(["sudo", "-n", "true"])
    )
    return {
        "os": platform.system(),
        "kernel": platform.release(),
        "arch": platform.machine(),
        "cpu_model": cpu_model,
        "cpu_cores": os.cpu_count() or 1,
        "hw_aes_crypto": hw_aes,
        "mem_total_mib": mem_total_mib,
        "mem_available_mib": mem_avail_mib,
        "is_root": is_root,
        "has_dev_net_tun": pathlib.Path("/dev/net/tun").exists(),
        "udp_gso_supported": udp_gso_supported,
        "udp_gro_supported": udp_gro_supported,
        "can_unshare_user": can_unshare_user,
        "can_sudo_nopass": can_sudo_nopass,
        "in_ci": (
            os.environ.get("GITHUB_ACTIONS", "").lower() == "true"
            or os.environ.get("CI", "").lower() == "true"
        ),
    }


def validate_env_claim(
    requested_env: str,
    *,
    confirm_real_vps: bool,
    environ: Mapping[str, str],
) -> None:
    if requested_env not in VALID_SERVER_ENVS:
        raise ValueError(f"非法 --env={requested_env!r}，允许值为: {', '.join(VALID_SERVER_ENVS)}")
    if requested_env in ("real-vps", "baremetal"):
        if not confirm_real_vps:
            raise ValueError(
                f"--env {requested_env} 必须同时显式传入 --confirm-real-vps，防止本机/模拟器误标真实 VPS 验收"
            )
        if (
            environ.get("GITHUB_ACTIONS", "").lower() == "true"
            or environ.get("CI", "").lower() == "true"
        ):
            raise ValueError(
                f"检测到 CI 环境（CI/GITHUB_ACTIONS=true），禁止声明 --env {requested_env}"
            )


def select_netns_wrapper(
    is_root: bool,
    can_unshare_user: bool,
    can_sudo_nopass: bool,
) -> list[str] | None:
    """选择可用的 Linux netns 执行封装命令；无权限时返回 None。"""
    if is_root:
        return []
    if can_unshare_user:
        return ["unshare", "-Urn", "--"]
    if can_sudo_nopass:
        return ["sudo", "-n", "unshare", "-n", "--"]
    return None


def _default_bench_bin() -> pathlib.Path:
    cargo_target = os.environ.get("CARGO_TARGET_DIR")
    if cargo_target:
        candidate = pathlib.Path(cargo_target) / "release/dataplane_bench"
        if candidate.is_file():
            return candidate
    return ROOT / "target/release/dataplane_bench"


def _ensure_bench_binary(bench_bin: pathlib.Path, *, force_build: bool) -> pathlib.Path:
    if bench_bin.is_file() and not force_build:
        return bench_bin
    cmd = [
        "cargo",
        "build",
        "--release",
        "--locked",
        "-p",
        "nexus-dataplane",
        "--bin",
        "dataplane_bench",
    ]
    subprocess.run(cmd, cwd=str(ROOT), check=True)
    if bench_bin.is_file():
        return bench_bin
    cargo_target = os.environ.get("CARGO_TARGET_DIR")
    if cargo_target:
        alt = pathlib.Path(cargo_target) / "release/dataplane_bench"
        if alt.is_file():
            return alt
    raise FileNotFoundError(f"编译完成后仍未找到 dataplane_bench: {bench_bin}")


def build_gate_bundle(
    bench_doc: dict[str, Any],
    gates_cfg: dict[str, Any],
    *,
    requested_env: str,
    env_probe: dict[str, Any],
    commit: str | None,
    max_rss_mib: float,
) -> dict[str, Any]:
    """将 `dataplane_bench` 输出规范化为兼容 15-gate 与 17-gate 的门禁测量包。"""
    known_ids = {g["id"] for g in gates_cfg["gates"]}
    raw_all = bench_doc.get("all_metrics") or bench_doc.get("metrics") or {}
    details = dict(bench_doc.get("details") or {})

    alloc_env = requested_env
    # `server_*_scaling_ratio` 在门禁定义中允许 ["host", "real-vps", "baremetal"]，不包含 "netns"。
    scale_env = "host" if requested_env == "netns" else requested_env
    throughput_env = requested_env

    all_metrics: dict[str, dict[str, Any]] = {}

    if "server_hotpath_heap_allocs_per_pkt" in raw_all:
        entry = dict(raw_all["server_hotpath_heap_allocs_per_pkt"])
        entry["env"] = alloc_env
        all_metrics["server_hotpath_heap_allocs_per_pkt"] = entry

    for scale_id in ("server_2core_scaling_ratio", "server_4core_scaling_ratio"):
        if scale_id in raw_all:
            entry = dict(raw_all[scale_id])
            entry["env"] = scale_env
            all_metrics[scale_id] = entry

    for gbps_id in ("server_2core_gbps", "server_4core_gbps"):
        if gbps_id in raw_all:
            entry = dict(raw_all[gbps_id])
            entry["env"] = throughput_env
            all_metrics[gbps_id] = entry

    filtered_metrics = {k: v for k, v in all_metrics.items() if k in known_ids}

    mem = dict(details.get("memory") or {})
    vm_hwm_mib = float(mem.get("vm_hwm_mib", 0.0))
    rss_budget_pass = vm_hwm_mib <= max_rss_mib
    mem["max_rss_mib"] = max_rss_mib
    mem["rss_budget_pass"] = rss_budget_pass
    details["memory"] = mem
    details["env_probe"] = env_probe
    details["filtered_out_gate_ids"] = sorted(set(all_metrics.keys()) - set(filtered_metrics.keys()))

    return {
        "schema": 1,
        "commit": commit,
        "env": requested_env,
        "metrics": filtered_metrics,
        "all_metrics": all_metrics,
        "details": details,
    }


def evaluate_and_check(
    bundle: dict[str, Any],
    gates_cfg: dict[str, Any],
    *,
    max_rss_mib: float,
) -> tuple[dict[str, Any], list[str]]:
    """调用 `bench_vs_easytier_mihomo.evaluate_measurements` 并检查硬失败项（FAIL 或超 RSS 预算）。"""
    report = gate_eval.evaluate_measurements(gates_cfg, bundle)
    failures: list[str] = []
    for rec in report["results"]:
        if rec["status"] == "FAIL":
            failures.append(
                f"{rec['id']}: {rec['verdict']} (actual={rec.get('actual')}, threshold={rec['threshold']})"
            )
    mem = (bundle.get("details") or {}).get("memory") or {}
    vm_hwm_mib = float(mem.get("vm_hwm_mib", 0.0))
    if vm_hwm_mib > max_rss_mib:
        failures.append(f"memory_rss_budget: VmHWM={vm_hwm_mib:.2f} MiB > max_rss_mib={max_rss_mib:.2f} MiB")
    return report, failures


def run_dataplane_bench(
    bench_bin: pathlib.Path,
    *,
    requested_env: str,
    workers: int,
    also_4core: bool,
    duration: float,
    payload_bytes: int,
    sessions: int,
    gso: bool,
    gro: bool,
    reuseport: bool,
    check_tun_offload: bool,
    require_tun_offload: bool,
    max_rss_mib: float,
    env_probe: dict[str, Any],
) -> dict[str, Any]:
    cmd = [
        str(bench_bin),
        "--env",
        requested_env,
        "--workers",
        str(workers),
        "--duration",
        str(duration),
        "--payload-bytes",
        str(payload_bytes),
        "--sessions",
        str(sessions),
        "--gso" if gso else "--no-gso",
        "--gro" if gro else "--no-gro",
        "--reuseport" if reuseport else "--no-reuseport",
        "--max-rss-mib",
        str(max_rss_mib),
    ]
    if also_4core and int(env_probe.get("cpu_cores", 1)) >= 4:
        cmd.append("--also-4core")
    if check_tun_offload:
        cmd.append("--check-tun-offload")
    if require_tun_offload:
        cmd.append("--require-tun-offload")

    final_cmd = cmd
    if requested_env == "netns" and not env_probe.get("is_root", False):
        wrapper = select_netns_wrapper(
            is_root=bool(env_probe.get("is_root", False)),
            can_unshare_user=bool(env_probe.get("can_unshare_user", False)),
            can_sudo_nopass=bool(env_probe.get("can_sudo_nopass", False)),
        )
        if wrapper is None:
            raise PermissionError(
                "BLOCKED(netns/CAP_NET_ADMIN): neither root, unshare -Urn, nor passwordless sudo is available"
            )
        if wrapper:
            shell_cmd = "ip link set lo up && exec " + " ".join(
                subprocess.list2cmdline([arg]) for arg in cmd
            )
            final_cmd = [*wrapper, "bash", "-c", shell_cmd]

    proc = subprocess.run(
        final_cmd,
        cwd=str(ROOT),
        capture_output=True,
        text=True,
        check=False,
    )
    if proc.returncode != 0:
        raise RuntimeError(
            f"dataplane_bench failed (exit={proc.returncode}): {proc.stderr.strip() or proc.stdout.strip()}"
        )
    stdout_lines = [line.strip() for line in proc.stdout.splitlines() if line.strip()]
    if not stdout_lines:
        raise RuntimeError("dataplane_bench produced empty stdout")
    return json.loads(stdout_lines[-1])


def build_arg_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        description="Nexus Mesh v2 2-vCPU VPS 服务端数据面基准与门禁验收工具（R411 / R412）"
    )
    p.add_argument("--env", choices=VALID_SERVER_ENVS, default="host")
    p.add_argument(
        "--confirm-real-vps",
        action="store_true",
        help="显式确认当前运行在真实目标 VPS/裸金属环境（--env real-vps|baremetal 时必填）",
    )
    p.add_argument("--workers", type=int, default=2)
    p.add_argument("--also-4core", action="store_true")
    p.add_argument("--duration", type=float, default=3.0)
    p.add_argument("--payload-bytes", type=int, default=1350)
    p.add_argument("--sessions", type=int, default=32)
    p.add_argument("--gso", action=argparse.BooleanOptionalAction, default=True)
    p.add_argument("--gro", action=argparse.BooleanOptionalAction, default=True)
    p.add_argument("--reuseport", action=argparse.BooleanOptionalAction, default=True)
    p.add_argument("--check-tun-offload", action="store_true")
    p.add_argument("--require-tun-offload", action="store_true")
    p.add_argument("--dataplane-bench-bin", type=pathlib.Path, default=_default_bench_bin())
    p.add_argument("--build", action="store_true")
    p.add_argument("--gates", type=pathlib.Path, default=DEFAULT_GATES)
    p.add_argument("--output", "--out", dest="output", type=pathlib.Path, default=DEFAULT_OUTPUT)
    p.add_argument("--markdown", type=pathlib.Path, default=None)
    p.add_argument("--evaluate-gates", action="store_true")
    p.add_argument("--max-rss-mib", type=float, default=200.0)
    p.add_argument("--probe-only", action="store_true")
    return p


def main(argv: list[str] | None = None) -> int:
    parser = build_arg_parser()
    args = parser.parse_args(argv)

    env_probe = probe_system_env()
    if args.probe_only:
        print(json.dumps(env_probe, indent=2, ensure_ascii=False))
        return 0

    try:
        validate_env_claim(
            args.env,
            confirm_real_vps=args.confirm_real_vps,
            environ=os.environ,
        )
    except ValueError as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 2

    gates_cfg = gate_eval.load_gates(args.gates)
    bench_bin = _ensure_bench_binary(args.dataplane_bench_bin, force_build=args.build)

    bench_doc = run_dataplane_bench(
        bench_bin,
        requested_env=args.env,
        workers=args.workers,
        also_4core=args.also_4core,
        duration=args.duration,
        payload_bytes=args.payload_bytes,
        sessions=args.sessions,
        gso=args.gso,
        gro=args.gro,
        reuseport=args.reuseport,
        check_tun_offload=args.check_tun_offload,
        require_tun_offload=args.require_tun_offload,
        max_rss_mib=args.max_rss_mib,
        env_probe=env_probe,
    )

    bundle = build_gate_bundle(
        bench_doc,
        gates_cfg,
        requested_env=args.env,
        env_probe=env_probe,
        commit=_git_head_sha(),
        max_rss_mib=args.max_rss_mib,
    )

    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(json.dumps(bundle, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")

    report, failures = evaluate_and_check(bundle, gates_cfg, max_rss_mib=args.max_rss_mib)
    md = gate_eval.render_markdown(report)
    if args.markdown is not None:
        args.markdown.parent.mkdir(parents=True, exist_ok=True)
        args.markdown.write_text(md, encoding="utf-8")

    summary_out = {
        "env": bundle["env"],
        "output": str(args.output),
        "all_metrics": bundle["all_metrics"],
        "gate_summary": report["summary"],
        "memory": bundle["details"]["memory"],
        "offload_caps": (bundle["details"].get("udp_forwarding") or {}).get("offload_caps"),
        "tun_offload": bundle["details"].get("tun_offload"),
        "failures": failures,
    }
    print(json.dumps(summary_out, indent=2, ensure_ascii=False))

    if args.evaluate_gates and failures:
        for f in failures:
            print(f"GATE_FAIL: {f}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
