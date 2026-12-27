#!/usr/bin/env python3
"""Validate the private M7 screen with a real Agent request and Vault metadata,
and that a phone without strong biometrics cannot enroll as a signed approver (R137).

Run only on a disposable emulator; this fixture installs and removes the app.
"""
import argparse
from contextlib import ExitStack
from ipaddress import IPv4Address
import os
import json
from pathlib import Path
import re
import secrets
import subprocess
import tempfile

from android_enrollment_e2e import APP, ROOT, Device, host_fixture, stop_process, wait_for


def security_evidence_flags(labels):
    """Fixed booleans only; never copy text, reason, Vault identifiers or values."""
    return {
        "nonempty_ui": bool(labels),
        "overview_status_marker": "m7_agent_status" in labels,
        "overview_vault_marker": "m7_vault_summary" in labels,
        "expected_pending": any("m7 fixture approval" in v for v in labels),
        "vault_one_prefix": any("本机可见条目：1" in v for v in labels),
        "vault_exact_one": any(re.match(r"^本机可见条目：1(?:\s|$)", v) for v in labels),
        "vault_zero": any(re.match(r"^本机可见条目：0(?:\s|$)", v) for v in labels),
        "approval_loading": "正在读取待审批" in labels,
        "approval_empty": any(v.startswith("本次未查到待审批的 Agent 请求") for v in labels),
        "approval_partial": any("有设备未响应" in v for v in labels),
        "approval_unavailable": "暂时无法读取 Agent 待审批" in labels,
        "vault_loading": "正在读取本机摘要" in labels,
        "vault_unavailable": "暂时无法读取 Vault 摘要" in labels,
        "network_not_ready": "请先连接当前网络" in labels,
        "resolution_action": any(v in ("放行一次", "放行 10 分钟", "拒绝") for v in labels),
        "fixture_secret_marker": any("m7-fixture-" in v for v in labels),
    }


def local_vault_flags(device):
    """Failure-only sample from the local CLI; never log raw output or exceptions."""
    result = {"cli_ok": False, "visible_fixture": False, "admin_only_fixture": False}
    try:
        response = device.nexus_raw("vault", "ls", timeout=5)
        if response.returncode != 0:
            return result
        entries = json.loads(response.stdout).get("entries")
        if not isinstance(entries, list) or not all(isinstance(e, dict) for e in entries):
            return result
        result["cli_ok"] = True
        result["visible_fixture"] = any(e.get("name") == "m7-fixture-visible-label" for e in entries)
        result["admin_only_fixture"] = any(e.get("name") == "m7-fixture-admin-only-label" for e in entries)
    except (AttributeError, ValueError, TypeError, OSError, subprocess.TimeoutExpired):
        pass
    return result


def run(args, work):
    proof = "m7-security-" + secrets.token_hex(6)
    remote = "/data/local/tmp/" + proof
    device = Device(args.adb, args.serial, remote)
    if device.adb("get-state") != "device":
        raise RuntimeError("没有可用的专用测试模拟器")
    if "package:" in device.shell("pm", "path", APP, check=False):
        raise RuntimeError("拒绝修改已安装 Nexus 的模拟器；请使用干净的 AOSP 模拟器")
    if device.shell("id", "-u") != "0":
        device.adb("root")
        device.adb("wait-for-device")

    with ExitStack() as stack:
        relay, _, admin, _ = host_fixture(stack, args, work, proof)
        device.shell("mkdir", "-p", remote)
        stack.callback(device.shell, "rm", "-rf", remote, check=False)
        device.adb("install", "-g", args.apk, timeout=180)
        stack.callback(device.adb, "uninstall", APP, check=False)
        device.adb("push", args.android_bin, f"{remote}/nexus")
        device.shell("chmod", "755", f"{remote}/nexus")
        previous_size = re.search(r"Override size:\s*(\d+x\d+)", device.shell("wm", "size"))
        device.shell("wm", "size", "720x3000")
        stack.callback(device.shell, "wm", "size", previous_size[1] if previous_size else "reset", check=False)
        device.shell("input", "keyevent", "KEYCODE_WAKEUP")
        device.shell("wm", "dismiss-keyguard", check=False)
        device.shell("appops", "set", APP, "ACTIVATE_VPN", "allow")
        device.shell("pm", "grant", APP, "android.permission.POST_NOTIFICATIONS", check=False)
        device.shell("am", "start", "-n", f"{APP}/.Automation", "--es", "name", "phone",
                     "--es", "relay", relay, "--ez", "discovery", "false", "--es", "rendezvous", "disabled")
        wait_for("Android daemon 就绪", lambda: bool(device.nexus("status", check=False).get("name")), timeout=45)
        admin("device", "approve", device.nexus("join")["code"], "--name", "phone")
        wait_for("测试手机看见已加入的管理设备",
                 lambda: device.nexus("status", "admin", check=False).get("online"), timeout=60)
        admin("device", "set-approver", "phone", "on")
        admin("approval", "timeout", "4m")
        admin("vault", "put", "m7-fixture-visible-label", "--value", "m7-fixture-visible-value", "--device", "phone")
        admin("vault", "put", "m7-fixture-admin-only-label", "--value", "m7-fixture-admin-only-value", "--device", "admin")

        permit = admin("agent", "issue", "--label", "m7-ci", "--ttl", "1h", "--ask", "term.exec@admin")
        env = {k: v for k, v in os.environ.items() if k not in ("NEXUS_AGENT", "NEXUS_AGENT_SOCKET")}
        env["NEXUS_DATA_DIR"] = str(work / "admin")
        env["NEXUS_AGENT_SOCKET"] = str(work / "admin" / "agent.sock")
        request = subprocess.Popen([
            str(args.bin), "--agent", permit["credential"], "exec", "admin",
            "--reason", "m7 fixture approval", "--", "echo", "fixture",
        ], env=env, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        stack.callback(stop_process, request)

        def waiting():
            if request.poll() is not None:
                raise RuntimeError(f"测试 Agent 未等待裁决：{request.returncode}")
            rows = admin("approval", "ls", "--node", "admin")["approvals"]
            return next((row for row in rows if row.get("reason") == "m7 fixture approval"), None)

        pending = wait_for("Agent 请求处于待审批", waiting, timeout=25)
        device.wait_tap("打开底栏安全", lambda v: v == "tab_3", timeout=30)
        device.wait_tap("打开只读安全概览", lambda v: v == "m7_agent_vault_open", timeout=30)

        last_flags = {}
        ever_flags = {}

        def evidence():
            labels = device.ui_values()
            last_flags.update(security_evidence_flags(labels))
            for key, value in last_flags.items():
                ever_flags[key] = ever_flags.get(key, False) or value
            assert all("m7-fixture-" not in label for label in labels), "Vault 标识或值泄露"
            return any("m7 fixture approval" in label for label in labels) and any(
                "本机可见条目：1" in label for label in labels
            ) and not any(label in ("放行一次", "放行 10 分钟", "拒绝") for label in labels)

        try:
            wait_for("同屏显示真实待办及本机可见 Vault 摘要，不新增裁决入口", evidence, timeout=40)
        except RuntimeError:
            # Capture after the original deadline; no retry, refresh, or substitute pass.
            try:
                print("M7_FAILURE_DIAGNOSTIC " + json.dumps({
                    "schema": 1, "diagnostic_only": True,
                    "last_ui": last_flags, "ever_ui": ever_flags,
                    "request_still_waiting": request.poll() is None,
                    "post_timeout_local_vault": local_vault_flags(device),
                }, sort_keys=True), flush=True)
            except Exception:  # The original failure is authoritative.
                print("M7_FAILURE_DIAGNOSTIC unavailable", flush=True)
            raise
        assert request.poll() is None, "只读页面不得改变 Agent 请求"
        admin("approval", "deny", pending["id"], "--node", "admin", "--note", "test fixture cleanup")
        assert request.wait(timeout=30) == 105, "清理由既有管理路径执行"
        device.wait_tap("刷新只读页面", lambda v: v == "刷新", timeout=20)
        wait_for("现有裁决后刷新清掉旧审批", lambda: any(
            "本次未查到待审批的 Agent 请求" in label for label in device.ui_values()
        ), timeout=30)
        print("PASS(android-m7): real Agent pending → read-only view → normal denial → refresh; Vault aggregate contains no entry names or values.")

        # R137：干净的 AOSP 模拟器没有录入强生物识别，不能登记为签名审批设备，页面说明原因；目标设备上也没有登记。
        device.wait_tap("打开签名审批页", lambda v: v == "r137_signed_open", timeout=30)
        wait_for("签名审批页显示强生物识别检测结果", lambda: any(
            "强生物识别" in label for label in device.ui_values()), timeout=30)
        labels = device.ui_values()
        if any(label == "这台设备支持强生物识别。" for label in labels):
            raise RuntimeError("测试模拟器已录入强生物识别；本用例需要没有录入指纹/面容的干净模拟器")
        # 不支持时登记按钮直接置灰（不能点），原因写在按钮上方。
        def enroll_disabled():
            tree = device.ui()
            if tree is None:
                return None
            nodes = [n for n in tree.iter("node") if n.get("content-desc", "").strip() == "r137_enroll"]
            return bool(nodes) and all(n.get("enabled", "true") != "true" for n in nodes)
        wait_for("登记按钮置灰、不能点", enroll_disabled, timeout=20)
        reason = wait_for("说明不能登记的原因", lambda: next((
            label for label in device.ui_values() if label.startswith("不能登记为签名审批设备：")), None), timeout=20)
        assert not any(label.startswith("已登记为签名审批设备") for label in device.ui_values()), "不支持强生物识别却登记成功"
        assert admin("approval", "signer", "ls")["signers"] == [], "目标设备上不应出现签名审批登记"
        print(f"PASS(android-r137): 不支持强生物识别不能登记，原因：{reason}")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--serial", required=True)
    parser.add_argument("--security-overview", action="store_true", required=True,
                        help="仅在没有 Nexus 的专用模拟器上安装并验证只读页")
    parser.add_argument("--relay-host", required=True, type=IPv4Address)
    parser.add_argument("--relay-bin", type=Path, required=True)
    parser.add_argument("--bin", type=Path, required=True)
    parser.add_argument("--apk", type=Path, default=ROOT / "target/android/nexus-debug.apk")
    parser.add_argument("--android-bin", type=Path, default=ROOT / "target/android/x86_64/nexus")
    parser.add_argument("--adb", type=Path, default=Path(os.environ.get("ANDROID_HOME", str(Path.home() / "android-sdk"))) / "platform-tools/adb")
    args = parser.parse_args()
    for key in ("apk", "bin", "android_bin", "relay_bin", "adb"):
        setattr(args, key, getattr(args, key).resolve(strict=True))
    with tempfile.TemporaryDirectory(prefix="nexus-android-m7-") as directory:
        run(args, Path(directory))


if __name__ == "__main__":
    main()
