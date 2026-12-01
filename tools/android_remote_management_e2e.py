#!/usr/bin/env python3
"""Apply and verify authorized management changes on a clean Android test device.

Dependencies: the Android SDK and an AOSP userdebug emulator or clean redroid
container. The Linux controller, Android CLI, APK and relay are local artifacts.
Two test applications use two distinguishable TCP/UDP SOCKS5 fixtures.
"""
# covers: R124, R125
import argparse
from contextlib import ExitStack
from ipaddress import IPv4Address
import json
from pathlib import Path
import os
import secrets
import subprocess
import tempfile
import threading
import xml.etree.ElementTree as ET

from android_enrollment_e2e import APP, DATA, Device, host_fixture, wait_for
from android_proxy_e2e import BYPASS, PROXY, Emulator, build_probes
from android_proxy_fixtures import EchoTcp, EchoUdp, Socks5, TcpServer, UdpServer


def start_server(stack, server_type, bind, handler, events):
    server = stack.enter_context(server_type(bind, handler))
    server.record = lambda protocol, destination, data: events.append((protocol, destination, data))
    server.refuse_udp = False
    threading.Thread(target=server.serve_forever, daemon=True).start()
    stack.callback(server.shutdown)
    return server.server_address[1]


def prepare_device(stack, device, probe, args, work, relay_url, host, first_socks):
    qemu = device.shell("getprop", "ro.boot.qemu") == "1"
    product = device.shell("getprop", "ro.product.name") + device.shell("getprop", "ro.hardware")
    if device.shell("getprop", "ro.build.type") not in ("userdebug", "eng") or not (
            qemu or "redroid" in product.lower()):
        raise RuntimeError("需要专用 AOSP userdebug 模拟器或全新 redroid 容器")
    for package in (APP, PROXY, BYPASS):
        if device.shell("pm", "path", package, check=False).startswith("package:"):
            raise RuntimeError(f"测试专用设备上已安装 {package}。使用一台没有现有应用数据的实例")
    if device.shell("id", "-u") != "0":
        device.adb("root")
        device.adb("wait-for-device")
    if device.shell("id", "-u") != "0":
        raise RuntimeError("测试夹具需要 adb root")

    device.shell("mkdir", "-p", device.remote)
    stack.callback(device.shell, "rm", "-rf", device.remote, check=False)
    apk_paths = [(APP, args.apk), (PROXY, work / f"{PROXY}.apk"), (BYPASS, work / f"{BYPASS}.apk")]
    for package, path in apk_paths:
        device.adb("install", str(path), timeout=180)
        stack.callback(device.adb, "uninstall", package, check=False)
    stack.callback(device.shell, "am", "force-stop", APP, check=False)
    device.adb("push", args.android_bin, f"{device.remote}/nexus")
    device.shell("chmod", "755", f"{device.remote}/nexus")

    # Start with a local app assignment so the existing VPN already captures both app UIDs.
    # The remote publication must change the rules without a new Android VPN session.
    settings = ET.Element("map")
    ET.SubElement(settings, "boolean", name="vpn_enabled", value="true")
    ET.SubElement(settings, "string", name=f"app_route:{PROXY}").text = f"socks5:{host}:{first_socks}"
    prefs = work / "vpn.xml"
    ET.ElementTree(settings).write(prefs, encoding="utf-8", xml_declaration=True)
    device.adb("push", prefs, f"{device.remote}/vpn.xml")
    package_dir = f"/data/data/{APP}"
    device.adb(
        "shell",
        f'set -e; owner=$(stat -c %u:%g {package_dir}); mkdir -p {package_dir}/shared_prefs {DATA}; '
        f'chown "$owner" {package_dir}/shared_prefs {DATA}; chmod 771 {package_dir}/shared_prefs {DATA}; '
        f'cat {device.remote}/vpn.xml > {package_dir}/shared_prefs/vpn.xml; '
        f'chown "$owner" {package_dir}/shared_prefs/vpn.xml; chmod 660 {package_dir}/shared_prefs/vpn.xml; '
        f'restorecon -R {package_dir}/shared_prefs {DATA}; appops set {APP} ACTIVATE_VPN allow',
    )
    device.shell("input", "keyevent", "KEYCODE_WAKEUP", check=False)
    device.shell("wm", "dismiss-keyguard", check=False)
    device.shell(
        "am", "start", "-n", f"{APP}/.Automation", "--es", "name", "phone",
        "--es", "relay", relay_url, "--ez", "discovery", "false", "--es", "rendezvous", "disabled",
    )
    vpn = wait_for("Android VPN 已接管", probe.vpn_id)
    wait_for("Android VPN 全量接管", lambda: "0.0.0.0/0 ->" in probe.vpn_agent())
    wait_for("Android Nexus CLI 已就绪", lambda: device.nexus("status", check=False).get("name"))
    return vpn


def publish(admin, config, target_revision, work, label):
    candidate_file = work / f"{label}.json"
    candidate_file.write_text(json.dumps(config), encoding="utf-8")
    preview = admin("manage", "preview", "phone", str(candidate_file), "--expected-revision", str(target_revision))
    assert preview["preview"]["activation"] == "hot_update", preview
    preview_file = work / f"{label}-preview.json"
    preview_file.write_text(json.dumps(preview), encoding="utf-8")
    result = admin("manage", "apply", "phone", str(candidate_file), "--preview", str(preview_file))
    receipt = result["operation"]
    assert receipt["status"] == "applied", receipt
    assert receipt["active_revision"] == target_revision + 1, receipt
    return receipt


def app_config(config, host, first_socks, second_socks):
    return {**config, "app_routes": [
        {"selector": {"android_package": package}, "action": {"route": {"Socks5": f"{host}:{port}"}}}
        for package, port in ((PROXY, first_socks), (BYPASS, second_socks))
    ]}


def verify_egress(probe, events, echo, host, label, swapped):
    first = probe.probe(PROXY, label + "-first", echo, "socks-tcp", "socks-udp", host=host)
    second = probe.probe(BYPASS, label + "-second", echo, "socks-tcp", "socks-udp", host=host)
    for index, wanted in enumerate((second, first) if swapped else (first, second)):
        seen = {(protocol, data) for protocol, _, data in list(events[index]) if data in (first, second)}
        assert seen == {("socks-tcp", wanted), ("socks-udp", wanted)}, seen
    assert not any(payload in (first, second) for _, _, payload in list(events[2])), "unexpected direct egress"


def run(args, work):
    host = str(args.relay_host)
    adb = args.adb or args.sdk / "platform-tools/adb"
    probe = Emulator(adb, args.serial, work, "AndroidWifi")
    device = Device(adb, args.serial, probe.remote)
    build_probes(args.sdk, work)
    with ExitStack() as stack:
        events = ([], [], [])
        first_socks, second_socks = (
            start_server(stack, TcpServer, (host, 0), Socks5, event_list)
            for event_list in events[:2]
        )
        echo = start_server(stack, TcpServer, (host, 0), EchoTcp, events[2])
        start_server(stack, UdpServer, (host, echo), EchoUdp, events[2])
        relay_url, discovery_url, admin, _ = host_fixture(stack, args, work, "nexus-remote-test-" + secrets.token_hex(6))
        vpn = prepare_device(stack, device, probe, args, work, relay_url, host, first_socks)
        invite = admin("enroll", "invite", "--discovery", discovery_url)
        pending = device.nexus("enroll", "request", invite["invite"], "--name", "phone", "--platform", "android")
        admin("enroll", "approve", pending["record"]["request_id"])
        assert device.nexus("enroll", "status", "--wait", "--timeout", "30")["joined"]
        wait_for("手机已通过 Nexus 入网", lambda: admin("status", "phone").get("online"), timeout=60)

        env = {key: value for key, value in os.environ.items() if key not in ("NEXUS_AGENT", "NEXUS_AGENT_SOCKET")}
        denied = subprocess.run(
            [str(args.bin), "--data-dir", str(work / "admin"), "manage", "capabilities", "phone", "--json"],
            env=env, capture_output=True, text=True, timeout=30,
        )
        assert denied.returncode == 105, (denied.returncode, denied.stderr)
        device.nexus("manage", "grant", "admin", "--scope", "read-state", "--scope", "read-diagnostics",
                     "--scope", "read-policy", "--scope", "write-policy")
        features = admin("manage", "capabilities", "phone")["capabilities"]
        assert features["platform"] == "android", features
        assert features["app_routing"]["readiness"] == "ready", features
        assert features["app_routing"]["tcp"] and features["app_routing"]["udp"], features
        network = admin("manage", "state", "phone", "--view", "network")["state"]["network"]
        assert network["links"], network
        snapshot = admin("manage", "policy", "phone")["policy"]
        first_receipt = publish(admin, app_config(snapshot["config"], host, first_socks, second_socks),
                                snapshot["active_revision"], work, "first")
        verify_egress(probe, events, echo, host, "initial", swapped=False)
        second_receipt = publish(admin, app_config(snapshot["config"], host, second_socks, first_socks),
                                 first_receipt["active_revision"], work, "swap")
        verify_egress(probe, events, echo, host, "changed", swapped=True)
        assert probe.vpn_id() == vpn, "changing app egress rebuilt the VPN"
        flows = admin("manage", "state", "phone", "--view", "flows")["state"]["flows"]["flows"]
        observed = {(f["app_id"], f["protocol"]) for f in flows if f["ingress"] == "tun"}
        assert observed >= {(PROXY, "tcp"), (PROXY, "udp"), (BYPASS, "tcp"), (BYPASS, "udp")}, flows
        log = admin("manage", "events", "phone")["events"]
        assert any(event["operation_id"] == second_receipt["operation_id"] and
                   event["active_revision"] == second_receipt["active_revision"] for event in log["items"]), log
        device.nexus("manage", "revoke", "admin")
        denied = subprocess.run(
            [str(args.bin), "--data-dir", str(work / "admin"), "manage", "events", "phone", "--json"],
            env=env, capture_output=True, text=True, timeout=30,
        )
        assert denied.returncode == 105, (denied.returncode, denied.stderr)
        print(f"PASS({'AOSP' if device.shell('getprop', 'ro.boot.qemu') == '1' else 'redroid'}): "
              "authorized app policy, independent TCP/UDP egress, live update, observation and revocation")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--serial", required=True, help="专用且未安装测试应用的 Android 测试设备")
    parser.add_argument("--relay-host", required=True, type=IPv4Address, help="宿主机与测试设备均可访问的宿主机 IPv4")
    parser.add_argument("--adb", type=Path, help="ADB 可执行文件，默认使用 Android SDK 中的版本")
    for flag in ("sdk", "apk", "bin", "android-bin", "relay-bin"):
        parser.add_argument(f"--{flag}", required=True, type=Path)
    args = parser.parse_args()
    for name in ("sdk", "apk", "bin", "android_bin", "relay_bin"):
        setattr(args, name, getattr(args, name).resolve(strict=True))
    if args.adb:
        args.adb = args.adb.resolve(strict=True)
    with tempfile.TemporaryDirectory(prefix="nexus-android-remote-") as work:
        run(args, Path(work))


if __name__ == "__main__":
    main()
