#!/usr/bin/env python3
"""Nexus Mesh v2 单进程 proxy_bench vs Mihomo + EasyTier 进程常驻 RSS 对比基准（R406 / R407 / F407-3）。

使用与 `crates/nexus-proxy/src/bin/proxy_bench.rs` 完全同构的 100,000 条混合规则
（50,000 DOMAIN-SUFFIX + 40,000 DOMAIN + 9,900 IP-CIDR + 100 DOMAIN-KEYWORD），
分别测量：
  - `proxy_bench`（单进程加载 10 万条规则并跑完 2 万次匹配后的 VmRSS）
  - `mihomo`（加载同等 10 万条规则稳态 VmRSS）
  - `easytier-core`（无 TUN 稳态进程 VmRSS）

输出 JSON 直接兼容 `tools/bench_vs_easytier_mihomo.py --evaluate`。
"""
# covers: R400 F400-1, F400-2, F400-5
from __future__ import annotations

import argparse
import json
import pathlib
import shutil
import subprocess
import sys
import tempfile
import time


def read_vm_rss_mib(pid: int) -> float:
    status = pathlib.Path(f"/proc/{pid}/status").read_text(encoding="utf-8")
    for line in status.splitlines():
        if line.startswith("VmRSS:"):
            kb = float(line.split()[1])
            return round(kb / 1024.0, 2)
    raise RuntimeError(f"VmRSS not found for pid {pid}")


def generate_mihomo_yaml(out_path: pathlib.Path, mixed_port: int = 17890) -> int:
    """生成与 proxy_bench.rs 同构的 100,000 条混合规则 Clash/Mihomo YAML。"""
    lines = [
        f"mixed-port: {mixed_port}",
        "allow-lan: false",
        "mode: rule",
        "log-level: silent",
        "rules:",
    ]
    count = 0
    for i in range(50_000):
        lines.append(f"  - DOMAIN-SUFFIX,s{i}.example.net,DIRECT")
        count += 1
    for i in range(40_000):
        lines.append(f"  - DOMAIN,exact-{i}.svc.test,DIRECT")
        count += 1
    for i in range(9_900):
        b1 = (i >> 8) & 0xFF
        b2 = i & 0xFF
        lines.append(f"  - IP-CIDR,10.{b1}.{b2}.0/24,DIRECT,no-resolve")
        count += 1
    for i in range(100):
        lines.append(f"  - DOMAIN-KEYWORD,keyword-{i},REJECT")
        count += 1
    lines.append("  - MATCH,DIRECT")
    out_path.write_text("\n".join(lines) + "\n", encoding="utf-8")
    return count


def build_rss_bundle(
    nexus_rss_mib: float,
    nexus_p99_us: float,
    mihomo_rss_mib: float,
    easytier_rss_mib: float,
    rules: int = 100_000,
) -> dict[str, object]:
    combined = round(mihomo_rss_mib + easytier_rss_mib, 2)
    return {
        "env": "host",
        "raw": {
            "rules": rules,
            "nexus_vm_rss_mib": nexus_rss_mib,
            "nexus_p99_us": nexus_p99_us,
            "mihomo_vm_rss_mib": mihomo_rss_mib,
            "easytier_vm_rss_mib": easytier_rss_mib,
            "combined_vm_rss_mib": combined,
        },
        "metrics": {
            "proxy_rule_match_us": {"value": round(nexus_p99_us, 3), "env": "host"},
            "proxy_rss_ratio_vs_combined": {
                "nexus": round(nexus_rss_mib, 2),
                "baseline_parts": [round(mihomo_rss_mib, 2), round(easytier_rss_mib, 2)],
                "env": "host",
            },
        },
    }


def _wait_rss(proc: subprocess.Popen[bytes], settle_s: float = 3.0) -> float:
    deadline = time.time() + settle_s
    while time.time() < deadline:
        if proc.poll() is not None:
            raise RuntimeError(f"process exited early with code {proc.returncode}")
        time.sleep(0.25)
    return read_vm_rss_mib(proc.pid)


def _stop(proc: subprocess.Popen[bytes] | None) -> None:
    if proc is None:
        return
    try:
        proc.terminate()
        proc.wait(timeout=3)
    except Exception:
        try:
            proc.kill()
        except Exception:
            pass


def main() -> int:
    parser = argparse.ArgumentParser(description="Nexus proxy_bench vs Mihomo + EasyTier RSS benchmark")
    parser.add_argument("--proxy-bench-bin", type=pathlib.Path, default=pathlib.Path("target/release/proxy_bench"))
    parser.add_argument("--mihomo-bin", type=pathlib.Path, default=pathlib.Path(shutil.which("mihomo") or "mihomo"))
    parser.add_argument("--easytier-bin", type=pathlib.Path, default=pathlib.Path(shutil.which("easytier-core") or "easytier-core"))
    parser.add_argument("--settle-s", type=float, default=3.0)
    parser.add_argument("--out", type=pathlib.Path, default=pathlib.Path("target/mesh-v2-proxy-rss-measurements.json"))
    parser.add_argument("--require", action="store_true")
    args = parser.parse_args()

    missing = []
    if not args.proxy_bench_bin.is_file():
        missing.append(str(args.proxy_bench_bin))
    if not (args.mihomo_bin.is_file() or shutil.which(str(args.mihomo_bin))):
        missing.append("mihomo")
    if not (args.easytier_bin.is_file() or shutil.which(str(args.easytier_bin))):
        missing.append("easytier-core")
    if not pathlib.Path("/proc/self/status").is_file():
        missing.append("/proc/<pid>/status")
    if missing:
        print(f"BLOCKED({', '.join(missing)})", file=sys.stderr)
        return 1 if args.require else 0

    # 1. Nexus 单进程 10 万条规则基准
    r_nx = subprocess.run([str(args.proxy_bench_bin)], check=True, capture_output=True, text=True)
    nx_doc = json.loads(r_nx.stdout.strip())
    nexus_rss = float(nx_doc["details"]["vm_rss_mib"])
    nexus_p99 = float(nx_doc["metrics"]["proxy_rule_match_us"]["value"])

    tmp = pathlib.Path(tempfile.mkdtemp(prefix="nexus-rss-bench-"))
    mh_proc: subprocess.Popen[bytes] | None = None
    et_proc: subprocess.Popen[bytes] | None = None
    try:
        cfg_path = tmp / "mihomo-100k.yaml"
        rules_count = generate_mihomo_yaml(cfg_path)
        mh_log = (tmp / "mihomo.log").open("wb")
        mh_proc = subprocess.Popen(
            [str(args.mihomo_bin), "-d", str(tmp), "-f", str(cfg_path)],
            stdout=mh_log,
            stderr=mh_log,
        )
        mihomo_rss = _wait_rss(mh_proc, settle_s=max(args.settle_s, 4.0))

        et_log = (tmp / "easytier.log").open("wb")
        et_proc = subprocess.Popen(
            [
                str(args.easytier_bin),
                "--no-tun",
                "--network-name",
                "rss-bench",
                "--network-secret",
                "rss-bench-secret",
                "-l",
                "udp://127.0.0.1:19110",
            ],
            stdout=et_log,
            stderr=et_log,
        )
        easytier_rss = _wait_rss(et_proc, settle_s=args.settle_s)
    finally:
        _stop(mh_proc)
        _stop(et_proc)
        shutil.rmtree(tmp, ignore_errors=True)

    bundle = build_rss_bundle(nexus_rss, nexus_p99, mihomo_rss, easytier_rss, rules=rules_count)
    args.out.parent.mkdir(parents=True, exist_ok=True)
    args.out.write_text(json.dumps(bundle, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    print(json.dumps(bundle, ensure_ascii=False, indent=2))
    return 0


if __name__ == "__main__":
    sys.exit(main())
