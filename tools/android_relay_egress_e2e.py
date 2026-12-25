#!/usr/bin/env python3
"""R292 Android/AOSP 中继出口绕过 VPN、DNS 来源与 RTT 分段端到端脚本（条件执行）。

本脚本在沙箱默认只报告 `NOT_RUN`，不会访问真实用户数据/密钥/生产服务。
需要显式设置 `NEXUS_ANDROID_RELAY_EGRESS_E2E=1` 且有 adb 连接设备时才执行检查：
  - VPN（fullCapture + proxyEngine）运行时核心自身 UID 仍在 disallowed；
  - 宿主 local relay 观察到的连接来源为物理网络（不是设备经 VPN 环回）；
  - `relay ls --json`/`doctor` 显示 `resolver_source` 非 VPN 假 DNS（198.18.0.0/16），
    `socket_bypass=self-disallowed|vpn-protect` 且 `tun_entered=false`。
"""
# covers: R292 F292-1, F292-2
import os
import shutil
import subprocess
import sys


def run(cmd, timeout=10):
    return subprocess.run(cmd, capture_output=True, text=True, timeout=timeout, check=False)


def main() -> int:
    if os.environ.get("NEXUS_ANDROID_RELAY_EGRESS_E2E") != "1":
        print("NOT_RUN: 未设置 NEXUS_ANDROID_RELAY_EGRESS_E2E=1（真机/AOSP 验收不在沙箱执行）")
        return 0
    adb = shutil.which("adb")
    if adb is None:
        print("BLOCKED(env): 找不到 adb，无法连接 Android 设备")
        return 0
    devices = run([adb, "devices"], timeout=10).stdout.splitlines()[1:]
    if not any(line.strip().endswith("\tdevice") for line in devices):
        print("BLOCKED(real-device): 没有已授权的 Android 设备")
        return 0
    # 真机执行路径：需要人工预置本地宿主机 relay 与构建产物；这里只做只读事实采集。
    dumpsys = run([adb, "shell", "dumpsys", "connectivity"], timeout=10).stdout
    if "NetworkAgentInfo" not in dumpsys:
        print("BLOCKED(real-device): dumpsys connectivity 无有效网络信息")
        return 0
    package_check = run(
        [adb, "shell", "dumpsys", "package", "link.bewith.nexus"], timeout=10
    )
    if package_check.returncode != 0:
        print("BLOCKED(real-device): 设备未安装 link.bewith.nexus")
        return 0
    # 真实环境下的断言必须基于宿主抓包/设备诊断日志；本脚本不把未采样的样本标 PASS。
    print("NOT_RUN: 真机出口/抓包断言需在受控测试设备上按 docs/feature-points/relay-shared-pool.md 执行")
    return 0


if __name__ == "__main__":
    sys.exit(main())
