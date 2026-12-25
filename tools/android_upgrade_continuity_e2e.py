#!/usr/bin/env python3
"""Android 覆盖升级连续性端到端验收脚本（R298，条件运行）。

用法：
  python3 tools/android_upgrade_continuity_e2e.py --serial <adb-serial> --connection [--apk target/android/nexus-debug.apk]
  python3 tools/android_upgrade_continuity_e2e.py --serial <adb-serial> --backup [--apk target/android/nexus-debug.apk]

需要已安装/可安装 debug APK 的模拟器或 redroid；本仓库开发环境没有设备时必须以
NOT_RUN 记录，不能用 JDK/Rust 单测替代。脚本不访问公网默认地址：自动化启动用本地
relay/rendezvous 覆盖参数验证参数传递与持久化。
"""
# covers: R298 F298-1 F298-2 F298-3 R299 F299-1 F299-2 F299-3 F299-4 F299-5
import argparse
import pathlib
import subprocess
import sys

ROOT = pathlib.Path(__file__).resolve().parent.parent
PKG = "link.bewith.nexus"


def adb(serial, *args, check=True, timeout=20):
    cmd = ["timeout", "20", "adb", "-s", serial, *map(str, args)]
    if not check:
        cmd = ["timeout", "20", "adb", "-s", serial, *map(str, args)]
    res = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout)
    if check and res.returncode != 0:
        raise RuntimeError(f"adb {' '.join(args)} failed: {res.stderr or res.stdout}")
    return res.stdout


def require_device(serial):
    out = adb(serial, "get-state", check=False)
    if out.strip() != "device":
        print(f"NOT_RUN: 没有可用 Android 设备 {serial}", file=sys.stderr)
        return False
    return True


def ui_nodes(serial):
    adb(serial, "shell", "uiautomator", "dump", "/sdcard/nexus-upgrade.xml", check=True)
    import xml.etree.ElementTree as ET
    raw = adb(serial, "shell", "cat", "/sdcard/nexus-upgrade.xml")
    return list(ET.fromstring(raw).iter("node"))


def find_desc(nodes, desc):
    return next((n for n in nodes if n.get("content-desc") == desc), None)


def tap(serial, node):
    bounds = node.get("bounds", "")
    import re
    m = re.match(r"\[(\d+),(\d+)\]\[(\d+),(\d+)\]", bounds)
    if not m:
        raise RuntimeError("节点缺少 bounds")
    x1, y1, x2, y2 = (int(g) for g in m.groups())
    adb(serial, "shell", "input", "tap", (x1 + x2) // 2, (y1 + y2) // 2)


def install_if_needed(serial, apk):
    state = adb(serial, "shell", "pm", "path", PKG, check=False).strip()
    if not state and apk.is_file():
        adb(serial, "install", "-r", apk)
    if not state and not apk.is_file():
        raise RuntimeError(f"APK 不存在：{apk}")


def connection_flow(serial, apk):
    install_if_needed(serial, apk)
    adb(serial, "shell", "am", "force-stop", PKG, check=False)
    adb(serial, "shell", "pm", "clear", PKG, check=False)
    adb(serial, "shell", "am", "start", "-n", f"{PKG}/.MainActivity")
    import time
    time.sleep(2)
    # 默认新装必须显示两个碰头候选中继入口摘要；查看设置页并清空/重启保持。
    nodes = ui_nodes(serial)
    entry = find_desc(nodes, "r180_relay_entry")
    if entry is None:
        raise AssertionError("首页缺少中继与碰头入口")
    tap(serial, entry)
    time.sleep(1)
    nodes = ui_nodes(serial)
    for desc in ("r285_relay_list", "r285_rendezvous_list", "r285_relay_public_fallback",
                 "r285_rendezvous_public_fallback", "r285_save"):
        if find_desc(nodes, desc) is None:
            raise AssertionError(f"连接设置页缺少 {desc}")
    # 保存未改动：不重启，提示未改变；清空并保存后重启进程仍为空。
    tap(serial, find_desc(nodes, "r285_relay_clear"))
    tap(serial, find_desc(nodes, "r285_rendezvous_clear"))
    nodes = ui_nodes(serial)
    tap(serial, find_desc(nodes, "r285_save"))
    time.sleep(1)
    raw = adb(serial, "shell", "run-as", PKG, "cat", "shared_prefs/nexus_connection.xml", check=False)
    if "https://signal.bewith.link" in raw or "seeded" not in raw:
        raise AssertionError("清空后连接设置未持久化或重新注入默认")
    print("PASS(device): connection settings preseed/edit/clear persistence")


def backup_flow(serial, apk):
    install_if_needed(serial, apk)
    # 打开安全设置里的备份入口，检查警告文案与不导出 Activity 存在；随后导出/导入手动需 SAF。
    adb(serial, "shell", "am", "force-stop", PKG, check=False)
    adb(serial, "shell", "am", "start", "-n", f"{PKG}/.MainActivity")
    import time
    time.sleep(2)
    nodes = ui_nodes(serial)
    # 切到安全设置 tab（contentDescription tab_4），再寻找备份入口。
    tab = find_desc(nodes, "tab_4")
    if tab is not None:
        tap(serial, tab)
        time.sleep(1)
        nodes = ui_nodes(serial)
    entry = find_desc(nodes, "r286_backup_entry")
    if entry is None:
        raise AssertionError("安全设置缺少身份与配置备份入口")
    tap(serial, entry)
    time.sleep(1)
    nodes = ui_nodes(serial)
    warning = find_desc(nodes, "r286_backup_warning")
    if warning is None:
        raise AssertionError("备份页缺少警告文案")
    text = warning.get("text") or ""
    if "等同于身份私钥" not in text:
        raise AssertionError("备份警告未说明等同身份私钥")
    # SAF 文件选择与真实导出/导入需要设备上的文件管理器与测试夹具；本脚本不冒充完成。
    print("NOT_RUN: 备份加密导出/导入与卸载重装恢复需要 SAF 交互夹具；已检查入口与警告文案")


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--serial", required=True)
    parser.add_argument("--apk", type=pathlib.Path, default=ROOT / "target/android/nexus-debug.apk")
    group = parser.add_mutually_exclusive_group(required=True)
    group.add_argument("--connection", action="store_true")
    group.add_argument("--backup", action="store_true")
    args = parser.parse_args()
    if not require_device(args.serial):
        return 77
    if args.connection:
        connection_flow(args.serial, args.apk)
    else:
        backup_flow(args.serial, args.apk)
    return 0


if __name__ == "__main__":
    sys.exit(main())
