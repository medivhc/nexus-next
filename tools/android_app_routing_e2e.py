#!/usr/bin/env python3
"""Android 应用分流（R167、R168）的产品路径：列表能显示、点选即生效。

只在专用、干净的模拟器上运行；脚本会安装并卸载 Nexus 和一个探针应用。
covers: R167, R168
"""
import argparse
from contextlib import ExitStack
import os
from pathlib import Path
import re
import secrets
import socket
import tempfile
import threading

from android_enrollment_e2e import APP, ROOT, Device, wait_for
from android_proxy_e2e import BYPASS as PROBE, BYPASS_FILE, PREFS, build_probes


def node_text(device, desc):
    tree = device.ui()
    if tree is None:
        return None
    for node in tree.iter("node"):
        if node.get("content-desc", "").strip() == desc:
            return node.get("text", "").strip()
    return None


def has_desc(device, desc):
    return desc in device.ui_values()


def fake_socks(stack):
    """A minimal SOCKS5 that accepts no-auth and answers CONNECT with success; records the requested target."""
    server = socket.socket()
    server.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    server.bind(("0.0.0.0", 0))
    server.listen(8)
    stack.callback(server.close)
    seen = []

    def serve():
        while True:
            try:
                conn, _ = server.accept()
            except OSError:
                return
            with conn:
                try:
                    conn.settimeout(10)
                    conn.recv(3)
                    conn.sendall(b"\x05\x00")
                    head = conn.recv(5)
                    rest = b""
                    while len(rest) < head[4] + 2:
                        rest += conn.recv(head[4] + 2 - len(rest))
                    seen.append(f"{rest[:-2].decode()}:{int.from_bytes(rest[-2:], 'big')}")
                    conn.sendall(b"\x05\x00\x00\x01\x00\x00\x00\x00\x00\x00")
                except (OSError, IndexError):
                    pass

    threading.Thread(target=serve, daemon=True).start()
    return server.getsockname()[1], seen


def run(args, work):
    proof = "app-routing-" + secrets.token_hex(6)
    remote = "/data/local/tmp/" + proof
    device = Device(args.adb, args.serial, remote)
    if device.adb("get-state") != "device":
        raise RuntimeError("没有可用的专用测试模拟器")
    if "package:" in device.shell("pm", "path", APP, check=False):
        raise RuntimeError("拒绝修改已安装 Nexus 的模拟器；请使用干净的 AOSP 模拟器")
    if device.shell("id", "-u") != "0":
        device.adb("root")
        device.adb("wait-for-device")
    build_probes(args.sdk, work)
    device.shell("pm", "uninstall", PROBE, check=False)

    with ExitStack() as stack:
        device.shell("mkdir", "-p", remote)
        stack.callback(device.shell, "rm", "-rf", remote, check=False)
        device.adb("install", "-g", args.apk, timeout=180)
        stack.callback(device.adb, "uninstall", APP, check=False)
        stack.callback(device.shell, "pm", "uninstall", PROBE, check=False)
        previous_size = re.search(r"Override size:\s*(\d+x\d+)", device.shell("wm", "size"))
        device.shell("wm", "size", "720x3000")
        stack.callback(device.shell, "wm", "size", previous_size[1] if previous_size else "reset", check=False)
        device.shell("input", "keyevent", "KEYCODE_WAKEUP")
        device.shell("wm", "dismiss-keyguard", check=False)
        device.shell("pm", "grant", APP, "android.permission.POST_NOTIFICATIONS", check=False)

        third_party = [
            line.split(":", 1)[1] for line in device.shell("pm", "list", "packages", "-3").splitlines()
            if line.startswith("package:") and line.split(":", 1)[1] != APP
        ]
        device.shell("am", "start", "-n", f"{APP}/.MainActivity")
        device.wait_tap("打开底栏分流", lambda v: v == "tab_2", timeout=40)
        wait_for("应用分流读完列表", lambda: (node_text(device, "apps_summary") or "").startswith(("已设置", "还没有")),
                 timeout=40)
        if not third_party:
            # AL-1：干净模拟器上只有系统应用，等同国产系统未授权——必须说明原因，而不是「没有匹配」。
            wait_for("只看到系统应用时显示受限横幅", lambda: has_desc(device, "apps_restricted"), timeout=20)
            print("PASS(AOSP-R167): 只有系统应用 → 显示「系统只给了部分应用列表」横幅与打开系统设置")
        else:
            print(f"跳过受限横幅检查：模拟器已有第三方应用 {third_party}")

        # AL-5：装上一个普通应用，回到 Nexus 后列表重读并显示它。
        device.adb("install", "-r", str(work / (PROBE + ".apk")), timeout=120)
        device.shell("input", "keyevent", "KEYCODE_HOME")
        device.shell("am", "start", "-n", f"{APP}/.MainActivity")
        device.wait_tap("回到分流", lambda v: v == "tab_2", timeout=40)
        row = "app_row_" + PROBE
        wait_for("列表显示探针应用", lambda: has_desc(device, row), timeout=40)
        assert not has_desc(device, "apps_restricted"), "有普通应用时不应显示受限横幅"
        assert node_text(device, "app_mode_" + PROBE) == "按规则", "默认走法应为按规则"
        print("PASS(AOSP-R167): 普通应用出现在应用分流列表")

        def bypass():
            return {line.strip() for line in device.shell("cat", BYPASS_FILE, check=False).splitlines() if line.strip()}

        def prefs():
            return device.shell("cat", PREFS, check=False)

        # AR-2：点选「直连」即写绕过名单。
        device.wait_tap("打开探针应用的走法面板", lambda v: v == row, timeout=20)
        device.wait_tap("选直连", lambda v: v == "app_mode_direct", timeout=20)
        wait_for("绕过名单写入探针应用", lambda: PROBE in bypass(), timeout=20)
        wait_for("行内显示直连", lambda: node_text(device, "app_mode_" + PROBE) == "直连", timeout=20)

        # 改成设备出口：绕过名单被清掉，出口写入。
        device.wait_tap("再次打开走法面板", lambda v: v == row, timeout=20)
        device.wait_tap("展开设备出口下拉菜单", lambda v: v == "app_exit_spinner", timeout=20)
        device.wait_tap("下拉菜单里选其他设备名", lambda v: v == "其他设备名…", timeout=20)
        device.wait_tap("聚焦设备名输入框", lambda v: v == "app_exit_input", timeout=20)
        device.shell("input", "text", "home-e2e")
        device.wait_tap("保存出口", lambda v: v == "保存", timeout=20)
        wait_for("出口写入设置", lambda: f'name="app_route:{PROBE}">exit:home-e2e<' in prefs(), timeout=20)
        assert PROBE not in bypass(), "改成出口后绕过名单必须清掉该应用"
        wait_for("行内显示出口", lambda: node_text(device, "app_mode_" + PROBE) == "出口 · home-e2e", timeout=20)

        # 改回按规则：两边都清。
        device.wait_tap("第三次打开走法面板", lambda v: v == row, timeout=20)
        device.wait_tap("选按规则", lambda v: v == "app_mode_rules", timeout=20)
        wait_for("出口设置被清掉", lambda: f"app_route:{PROBE}" not in prefs(), timeout=20)
        assert PROBE not in bypass(), "按规则时不在绕过名单"
        print("PASS(AOSP-R168): 一个应用一种走法，直连 → 出口 → 按规则 点选即保存且互斥")

        # SOCKS5：先添加并测试，没通过的不加入；通过后才能在应用的下拉菜单里选。
        socks_port, seen = fake_socks(stack)
        closed = socket.socket()
        closed.bind(("127.0.0.1", 0))
        dead_port = closed.getsockname()[1]
        closed.close()
        dead = f"10.0.2.2:{dead_port}"
        device.wait_tap("打开添加 SOCKS5", lambda v: v == "socks5_add", timeout=20)
        device.wait_tap("聚焦地址输入框", lambda v: v == "socks5_input", timeout=20)
        device.shell("input", "text", dead)
        device.wait_tap("测试并添加（端口没人监听）", lambda v: v == "测试并添加", timeout=20)
        wait_for("没通过时说明原因", lambda: (node_text(device, "socks5_add_status") or "").startswith("测试失败"), timeout=30)
        assert f"socks5_row_{dead}" not in device.ui_values(), "没通过测试的 SOCKS5 不应加入"
        device.wait_tap("取消", lambda v: v == "取消", timeout=20)

        good = f"10.0.2.2:{socks_port}"
        device.wait_tap("再次打开添加 SOCKS5", lambda v: v == "socks5_add", timeout=20)
        device.wait_tap("聚焦地址输入框", lambda v: v == "socks5_input", timeout=20)
        device.shell("input", "text", good)
        device.wait_tap("测试并添加（假 SOCKS5）", lambda v: v == "测试并添加", timeout=20)
        wait_for("通过后加入并显示已验证",
                 lambda: (node_text(device, f"socks5_status_{good}") or "").startswith("已验证"), timeout=30)
        assert seen and seen[-1] == "www.gstatic.com:80", f"测试应经上游连接公网目标：{seen}"
        assert good in prefs(), "已验证的上游应保存"

        device.wait_tap("打开走法面板选 SOCKS5", lambda v: v == row, timeout=20)
        device.wait_tap("展开 SOCKS5 下拉菜单", lambda v: v == "app_socks5_spinner", timeout=20)
        device.wait_tap("下拉菜单里选已验证的上游", lambda v: v == good, timeout=20)
        wait_for("SOCKS5 写入设置", lambda: f'name="app_route:{PROBE}">socks5:{good}<' in prefs(), timeout=20)
        wait_for("行内显示 SOCKS5", lambda: node_text(device, "app_mode_" + PROBE) == f"SOCKS5 · {good}", timeout=20)
        print("PASS(AOSP-R168): SOCKS5 先添加并测试（没通过的不加入），再在应用里从下拉菜单选用")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--serial", required=True)
    parser.add_argument("--apk", type=Path, default=ROOT / "target/android/nexus-debug.apk")
    parser.add_argument("--sdk", type=Path, default=Path(os.environ.get("ANDROID_HOME", str(Path.home() / "android-sdk"))))
    parser.add_argument("--adb", type=Path, default=None)
    args = parser.parse_args()
    if args.adb is None:
        args.adb = args.sdk / "platform-tools/adb"
    for key in ("apk", "sdk", "adb"):
        setattr(args, key, getattr(args, key).resolve(strict=True))
    with tempfile.TemporaryDirectory(prefix="nexus-android-app-routing-") as directory:
        run(args, Path(directory))


if __name__ == "__main__":
    main()
