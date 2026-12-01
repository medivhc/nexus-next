#!/usr/bin/env python3
# covers: R122, R123
"""Approve an Android management UI enrollment from an isolated Linux owner."""

import argparse
from contextlib import ExitStack
from ipaddress import IPv4Address
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import tempfile
from urllib.parse import urlsplit

from android_management_e2e import APP, ROOT, Device, stop_process, ui_values
from android_proxy_e2e import wait_for


def start_http(stack, command, log_path, address, label):
    with log_path.open("w", encoding="utf-8") as log:
        process = subprocess.Popen(command, stdout=log, stderr=subprocess.DEVNULL)
    stack.callback(stop_process, process)

    def listening():
        if process.poll() is not None:
            raise RuntimeError(f"{label}启动失败")
        for line in log_path.read_text(encoding="utf-8").splitlines():
            url = urlsplit(line)
            if url.scheme == "http" and url.hostname == address and url.port:
                return line
        return None

    return wait_for(f"{label}已启动", listening, timeout=20)


def start_home(stack, work, binary, relay):
    data = work / "home"
    data.mkdir()
    command = [binary, "--data-dir", data]
    env = {key: value for key, value in os.environ.items()
           if key not in ("NEXUS_AGENT", "NEXUS_AGENT_SOCKET", "NEXUS_OFFICIAL_DISCOVERY_URL")}
    env["NEXUS_AGENT_SOCKET"] = str(data / "agent.sock")
    process = subprocess.Popen([*command, "daemon", "--name", "home", "--relay", relay,
                                "--no-discovery", "--rendezvous", "disabled"], env=env,
                               stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    stack.callback(stop_process, process)
    wait_for("Linux 管理端已启动", lambda: (data / "ctl.sock").is_socket(), timeout=30)

    def home(*args, check=True):
        # Do not include invitation responses, request identifiers or stderr in failure logs.
        label = " ".join(args[:2]) if args[0] == "enroll" else args[0]
        try:
            result = subprocess.run([*command, *args, "--json"], env=env, text=True,
                                    capture_output=True, timeout=25)
        except subprocess.TimeoutExpired:
            raise RuntimeError(f"Linux 管理端的 {label} 调用超时") from None
        if result.returncode:
            if check:
                raise RuntimeError(f"Linux 管理端的 {label} 失败（退出码 {result.returncode}）")
            return {}
        try:
            return json.loads(result.stdout)
        except json.JSONDecodeError:
            raise RuntimeError(f"Linux 管理端的 {label} 返回无效 JSON") from None

    home("init", "--name", "home")
    if not home("enroll", "status")["can_manage"]:
        raise RuntimeError("Linux 管理端没有获得设备审批权限")
    return home


def coordinates(tree, matches):
    if tree is None:
        return None
    for node in tree.iter("node"):
        if not matches(node):
            continue
        numbers = re.findall(r"\d+", node.get("bounds", ""))
        if len(numbers) == 4:
            x1, y1, x2, y2 = map(int, numbers)
            if x2 > x1 and y2 > y1:
                return (x1 + x2) // 2, (y1 + y2) // 2
    return None


def submit_invitation(device, invitation):
    def form():
        tree = device.ui()
        field = coordinates(tree, lambda node: node.get("class") == "android.widget.EditText")
        submit = coordinates(tree, lambda node: "提交入网申请" in (node.get("text"), node.get("content-desc")))
        return (field, submit) if field and submit else None

    field, submit = wait_for("Android 显示邀请链接和申请按钮", form, timeout=45)
    if not re.fullmatch(r"nexus-enroll:[A-Za-z0-9_-]{1,8179}", invitation):
        raise RuntimeError("邀请格式无法通过 Android 测试键盘输入")
    device.shell("input", "tap", *field)
    # ADB receives the invitation on stdin. The UI snapshot above was taken before input.
    result = subprocess.run([device.adb_bin, "-s", device.serial, "shell", "-T",
                             'input text "$(cat)"'], input=invitation, text=True,
                            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=35)
    if result.returncode:
        raise RuntimeError("Android 无法输入邀请链接")
    ime = device.shell("dumpsys", "input_method")
    if re.search(r"\b(?:mInputShown|mIsInputViewShown|mImeWindowVis)=(?:true|[37])\b", ime):
        device.shell("input", "keyevent", "KEYCODE_BACK")
    device.shell("input", "tap", *submit)


def run(args, work):
    remote = f"/data/local/tmp/{work.name}"
    device = Device(args.adb, args.serial, remote)
    device.require_clean_fixture()
    with ExitStack() as stack:
        provider = start_http(stack, [args.discovery_bin, "--listen", "127.0.0.1:0"],
                              work / "provider.log", "127.0.0.1", "本地发现服务")
        relay_address = str(args.relay_host)
        relay = start_http(stack, [args.relay_bin, f"{relay_address}:0"], work / "relay.log", relay_address, "本地中继")
        home = start_home(stack, work, args.bin, relay)
        invitation = home("enroll", "invite", "--provider", provider)
        port = f"tcp:{urlsplit(provider).port}"
        device.adb("reverse", "--no-rebind", port, port)
        stack.callback(device.adb, "reverse", "--remove", port, check=False)
        device.shell("mkdir", remote)
        stack.callback(device.shell, "rm", "-r", remote, check=False)
        device.adb("install", "-g", args.apk, timeout=180)
        stack.callback(device.adb, "uninstall", APP, check=False)
        device.adb("push", args.android_bin, f"{remote}/nexus")
        device.shell("chmod", "700", f"{remote}/nexus")
        previous_size = re.search(r"Override size:\s*(\d+x\d+)", device.shell("wm", "size"))
        device.shell("wm", "size", "720x3400")
        stack.callback(device.shell, "wm", "size", previous_size[1] if previous_size else "reset", check=False)
        device.shell("input", "keyevent", "KEYCODE_WAKEUP")
        device.shell("wm", "dismiss-keyguard", check=False)
        device.shell("appops", "set", APP, "ACTIVATE_VPN", "allow")
        device.shell("am", "start", "-n", f"{APP}/.Automation", "--es", "name", "phone", "--es", "relay", relay,
                     "--ez", "discovery", "false", "--es", "rendezvous", "disabled")
        wait_for("Android VPN 核心已启动", lambda: device.nexus("status", check=False).get("name"), timeout=45)
        device.wait_tap("打开 Android 设备管理", lambda value: value == "设备与服务")
        device.wait_tap("打开 Android 设备入网", lambda value: value == "设备入网")
        submit_invitation(device, invitation["invitation"])

        def owner_sees_request():
            for request in home("enroll", "list", check=False).get("requests", []):
                if (request["name"], request["platform"], request["provider"], request["state"]) == (
                    "phone", "android", invitation["provider"], "pending"
                ):
                    return request
            return None

        request = wait_for("Linux 管理端收到 Android 入网申请", owner_sees_request, timeout=45)

        def pending():
            values = ui_values(device.ui())
            return all(label in values for label in ("等待批准", "验证代码", "公钥指纹", "到期时间",
                                                       request["verification"], request["fingerprint"],
                                                       request["provider"]))

        wait_for("Android 待审批页与管理员显示的验证码、公钥指纹和发现服务一致", pending, timeout=45)
        if home("status", "phone", check=False).get("online"):
            raise RuntimeError("Android 在审批前已能访问网络")
        approved = home("enroll", "approve", request["id"])["request"]
        if approved["state"] != "approved":
            raise RuntimeError("Linux 管理端未确认批准申请")
        # Check the rendered state before issuing an Android CLI command that also polls the provider.
        wait_for("Android 无需重新提交或手动刷新即显示已加入", lambda: "本机已加入网络。" in ui_values(device.ui()),
                 timeout=90)
        wait_for("Android 已能访问 Linux 管理节点", lambda: device.nexus("status", "home", check=False).get("online"),
                 timeout=75)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--serial", required=True, help="未安装 Nexus 的专用 AOSP 或 redroid 实例")
    parser.add_argument("--relay-host", required=True, type=IPv4Address,
                        help="宿主机所绑定且 Android 来宾可直接访问的同一 IPv4 地址")
    parser.add_argument("--adb", type=Path, help="默认使用 ANDROID_HOME/platform-tools/adb 或 PATH 中的 adb")
    parser.add_argument("--apk", type=Path, default=ROOT / "target/android/nexus.apk")
    parser.add_argument("--bin", type=Path, default=ROOT / "target/release/nexus")
    parser.add_argument("--android-bin", type=Path, default=ROOT / "target/android/x86_64/nexus")
    parser.add_argument("--discovery-bin", type=Path, default=ROOT / "target/release/nexus-discovery")
    parser.add_argument("--relay-bin", type=Path, default=ROOT / "target/release/examples/local_relay")
    args = parser.parse_args()
    if args.relay_host.is_loopback or args.relay_host.is_unspecified or args.relay_host.is_multicast:
        parser.error("--relay-host 必须是 Android 可以访问的宿主机单播地址")
    if args.adb is None:
        sdk_adb = Path(os.environ.get("ANDROID_HOME", Path.home() / "android-sdk")) / "platform-tools/adb"
        found = sdk_adb if sdk_adb.is_file() else shutil.which("adb")
        if found is None:
            parser.error("找不到 adb，请用 --adb 指定位置")
        args.adb = Path(found)
    for key in ("adb", "apk", "bin", "android_bin", "discovery_bin", "relay_bin"):
        try:
            setattr(args, key, getattr(args, key).resolve(strict=True))
        except FileNotFoundError:
            parser.error(f"找不到 --{key.replace('_', '-')} 指定的文件")
    with tempfile.TemporaryDirectory(prefix="nexus-android-enrollment-") as directory:
        run(args, Path(directory))


if __name__ == "__main__":
    main()
