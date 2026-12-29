#!/usr/bin/env python3
"""Full-CI step -> shard mapping and timing helpers.

`tools/ci.sh` is the single source of truth for the commands. This module only
decides which shard owns each named step, and records per-step timings for CI
visibility. Unknown steps fail closed so a newly added CI step can never be
silently dropped from the sharded workflow.
"""
from __future__ import annotations

import argparse
import json
from pathlib import Path
import re
import sys

ROOT = Path(__file__).resolve().parent.parent
CI_SH = ROOT / "tools" / "ci.sh"

# Every step in tools/ci.sh must appear exactly once here. Tests assert the
# mapping stays in lockstep with the script.
SHARD_STEPS: dict[str, tuple[str, ...]] = {
    "build": (
        "构建运行二进制",
        "编译测试",
    ),
    "l0": (
        "L0 结构、追溯、许可证",
        "L0 检查脚本自检",
        "L0 clippy",
        "vendor iroh 路径选择单测",
        "vendor iroh DNS 预算格式",
        "vendor iroh DNS 预算回归",
        "vendor noq-proto 交互冗余回归",
    ),
    "l1-core": (
        "L1 纯逻辑",
        "统一分流预览",
        "L1 命令行与运行时单元",
    ),
    "l2-sim-a": (
        "L2 仿真场景 A",
        "L2 运行时网络（出口 UDP、DNS）",
    ),
    "l2-sim-b": (
        "L2 仿真场景 B",
    ),
    "l3-core-a": (
        "设备审批入网与发现服务",
        "L3 本机中继",
        "Product V1 服务、流量与本机管理",
        "远程节点管理与策略发布",
        "实测第三批：端口组、分享 TCP 服务与恢复分片",
    ),
    "l3-core-b": (
        "补齐：此前未进 CI 的场景",
        "补齐：连通诊断（iroh 后端）",
        "Drive 增删复制副本、本机转发与测速验收",
        "iroh 真实拨号与代理出口验收",
        "L3 core 发布包二进制校验",
        "nexus ui 发布包布局",
        "agent 结构化询问 ask_human（R139）",
        "管理界面恢复分片页（R165）",
    ),
    "l3-core-c": (
        "agent 收件箱（R140）",
        "硬件签名审批与 Vault 签名释放（R137、R138）",
        "手机传感器（R141）",
        "审批与询问的推送唤醒（R136）",
        "分享 SSH 服务：浏览器内终端（R164）",
        "网页节点收件箱、推送、签名与上传验收",
    ),
    "l3-real-a": (
        "准备 l3-real-a 完整节点二进制",
        "L3 真实场景 A",
    ),
    "l3-real-b": (
        "准备 l3-real-b 完整节点二进制",
        "R261 bound owner test helper",
        "L3 真实场景 B",
        "Workspace 目录增量交付",
        "L3 real worker 二进制校验",
        "R261 真实本机 worker 回执",
    ),
    "l3-infra": (
        "准备 l3-infra 辅助二进制",
        "L3 用户手册",
        "L3 新旧混跑（自检）",
        "L3 满载测量",
        "编译测试用中继",
        "L3 多路径",
        "HTTP 显式网卡绑定实验",
        "HTTP Rust 测试程序构建",
        "Rust HTTP 显式网卡绑定实验",
        "L3 多路径（延迟）",
    ),
}
SHARD_NAMES: tuple[str, ...] = tuple(SHARD_STEPS)

STEP_TO_SHARD: dict[str, str] = {
    step: shard for shard, steps in SHARD_STEPS.items() for step in steps
}


def ci_sh_step_names(path: Path = CI_SH) -> list[str]:
    """Return step names in source order, rejecting duplicate definitions."""
    names = re.findall(r'^\s*step\s+"([^"]+)"', path.read_text(encoding="utf-8"), re.M)
    duplicates = sorted({name for name in names if names.count(name) > 1})
    if duplicates:
        raise ValueError(f"duplicate CI step names: {duplicates}")
    return names


def coverage_errors(path: Path = CI_SH) -> list[str]:
    errors: list[str] = []
    source_steps = set(ci_sh_step_names(path))
    mapped_steps = set(STEP_TO_SHARD)
    missing = sorted(source_steps - mapped_steps)
    extra = sorted(mapped_steps - source_steps)
    if missing:
        errors.append(f"CI steps missing from shard map: {missing}")
    if extra:
        errors.append(f"shard map references missing CI steps: {extra}")
    # A step must belong to exactly one shard (STEP_TO_SHARD itself would
    # silently overwrite a duplicate; check the source tuple as well).
    seen: dict[str, str] = {}
    for shard, steps in SHARD_STEPS.items():
        local_seen: set[str] = set()
        for step in steps:
            if step in local_seen:
                errors.append(f"step {step!r} listed twice in shard {shard!r}")
            local_seen.add(step)
            if step in seen and seen[step] != shard:
                errors.append(f"step {step!r} assigned to both {seen[step]!r} and {shard!r}")
            seen[step] = shard
    return errors


def should_run(group: str, step: str) -> bool:
    if group == "all":
        return True
    if group not in SHARD_STEPS:
        raise ValueError(f"unknown shard: {group!r}; expected all or one of {list(SHARD_STEPS)}")
    if step not in STEP_TO_SHARD:
        raise ValueError(f"unknown CI step: {step!r}")
    return STEP_TO_SHARD[step] == group


def vendor_noq_required(groups_json: str) -> bool:
    """Full or uncertain impact requires the excluded vendor test.

    The current impact map always selects every shard for vendor, wire and
    other unknown/global changes. Only a known strict subset may skip here.
    """
    known = set(SHARD_NAMES) - {"build", "l0"}
    try:
        groups = json.loads(groups_json)
        if type(groups) is not list or any(type(g) is not str for g in groups):
            return True
        selected = set(groups)
        if len(selected) != len(groups) or not selected <= known:
            return True
        return selected == known
    except (TypeError, ValueError):
        return True


def record(path: str, name: str, seconds: float, status: int, command: list[str]) -> None:
    target = Path(path)
    target.parent.mkdir(parents=True, exist_ok=True)
    row = {
        "name": name,
        "seconds": round(seconds, 3),
        "status": status,
        "command": command,
    }
    with target.open("a", encoding="utf-8") as fh:
        fh.write(json.dumps(row, ensure_ascii=False) + "\n")


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="CI shard mapping/timing helper")
    sub = parser.add_subparsers(dest="cmd", required=True)

    p_run = sub.add_parser("should-run", help="print run/skip for a step in a shard")
    p_run.add_argument("group")
    p_run.add_argument("step")

    p_rec = sub.add_parser("record", help="append one timing JSONL row")
    p_rec.add_argument("--file", required=True)
    p_rec.add_argument("--name", required=True)
    p_rec.add_argument("--seconds", required=True, type=float)
    p_rec.add_argument("--status", required=True, type=int)
    p_rec.add_argument("command", nargs=argparse.REMAINDER)

    p_vendor = sub.add_parser("vendor-noq", help="full/unknown impact requires excluded vendor test")
    p_vendor.add_argument("groups_json")
    sub.add_parser("verify-coverage", help="fail if ci.sh steps and shard map drift")
    sub.add_parser("list", help="print shard names")

    args = parser.parse_args(argv)
    if args.cmd == "should-run":
        try:
            print("run" if should_run(args.group, args.step) else "skip")
        except ValueError as exc:
            print(str(exc), file=sys.stderr)
            return 2
        return 0
    if args.cmd == "vendor-noq":
        print("run" if vendor_noq_required(args.groups_json) else "skip")
        return 0
    if args.cmd == "record":
        command = list(args.command)
        if command and command[0] == "--":
            command = command[1:]
        record(args.file, args.name, args.seconds, args.status, command)
        return 0
    if args.cmd == "verify-coverage":
        errors = coverage_errors()
        if errors:
            print("\n".join(errors), file=sys.stderr)
            return 1
        print(f"CI shard coverage ok: {len(STEP_TO_SHARD)} steps across {len(SHARD_STEPS)} shards")
        return 0
    if args.cmd == "list":
        for name in SHARD_NAMES:
            print(name)
        return 0
    return 2


if __name__ == "__main__":
    sys.exit(main())
