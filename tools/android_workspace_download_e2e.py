#!/usr/bin/env python3
"""Fixed-commit Android Workspace acceptance on a dedicated AOSP/redroid guest.
Uses the production MainActivity UI and checks actual app-private files independently.
Do not run on a user's phone. CLI sync is fixture setup, not a UI capability.
"""
from contextlib import ExitStack
import argparse
import hashlib
from ipaddress import IPv4Address
import json
import os
from pathlib import Path
import re
import shutil
import shlex
import uuid
import tempfile
import time

from android_management_e2e import APP, DATA, Device, host_fixture, type_text
from android_proxy_e2e import wait_for
import secrets

ROOT = Path(__file__).resolve().parent.parent

def setup_snapshot(home, work):
    ws = "android-fixture"
    source = work / "source"
    (source / "nested").mkdir(parents=True)
    (source / "empty").mkdir()
    old = b"old Android Workspace fixture\x00\xff\n"
    (source / "nested/payload.bin").write_bytes(old)
    home("drive", "serve", "on")
    # A serving device can expose its local workspace. Explicit self replicas are invalid.
    home("drive", "create", ws)
    home("drive", "import", str(source), ws + ":/")
    # drive import intentionally omits empty directories. Create this entry explicitly.
    home("drive", "mkdir", ws + ":/empty")
    pin = home("drive", "commit", ws, "-m", "fixture-old")["commit"]
    (source / "nested/payload.bin").write_bytes(b"new value, must never appear in pinned download")
    home("drive", "import", str(source), ws + ":/")
    latest = home("drive", "commit", ws, "-m", "fixture-new")["commit"]
    assert pin != latest and re.fullmatch(r"[0-9a-f]{64}", pin), "fixture history invalid"
    return ws, pin, latest, hashlib.sha256(old).hexdigest()


def assert_file(device, path, expected_hash):
    digest = device.shell("sha256sum", path).split()[0]
    assert digest == expected_hash, "on-disk content is not the pinned commit"
    assert device.shell("stat", "-c", "%a", path) == "600", "file not private"


def field_text(device, name):
    tree = device.ui()
    if tree is None:
        return ""
    for node in tree.iter("node"):
        if node.get("content-desc") == name:
            return node.get("text", "")
    return ""


def fill(device, name, value):
    device.wait_tap("focus " + name, lambda item: item == name)
    device.shell("input", "keyevent", "KEYCODE_MOVE_END", *(["KEYCODE_DEL"] * 96))
    type_text(device, value)
    wait_for("input " + name, lambda: field_text(device, name) == value, timeout=35)
    ime = device.adb("shell", "dumpsys input_method", check=False)
    if re.search(r"mInputShown=true|mIsInputViewShown=true", ime):
        device.shell("input", "keyevent", "KEYCODE_BACK")


def check_ui(device, ws, pin, expected_hash, relay):
    def open_download():
        tree = device.ui()
        if device.tap(tree, lambda item: item == "workspace_download_open"):
            return True
        height = 0
        if tree is not None:
            for node in tree.iter("node"):
                bounds = re.findall(r"\d+", node.get("bounds", ""))
                if len(bounds) == 4:
                    height = max(height, int(bounds[3]))
        height = height or 1600
        device.shell("input", "swipe", 360, height * 4 // 5, 360, height // 3, 450)
        return False
    def open_page():
        device.shell("am", "start", "-n", f"{APP}/.MainActivity")
        wait_for("open real Workspace download UI", open_download, timeout=75)

    def force_stop_reconnect():
        # Same enrolled identity and relay. No fresh enrollment or data clear.
        device.shell("am", "force-stop", APP)
        device.shell("am", "start", "-n", f"{APP}/.Automation", "--es", "name", "phone",
                     "--es", "relay", relay, "--ez", "discovery", "false", "--es", "rendezvous", "disabled")
        wait_for("same enrolled Android sees home after restart",
                 lambda: device.nexus("status", "home", check=False).get("online"), timeout=100)
        open_page()

    def resume(job_dir):
        job = job_dir.rsplit("/", 1)[-1]
        wait_for("same job restored but not started",
                 lambda: field_text(device, "workspace_download_job") == job
                 and field_text(device, "workspace_download_state") == "下载失败", timeout=35)
        # A restored request is a prompt, not a background job.
        time.sleep(1)
        assert field_text(device, "workspace_download_state") == "下载失败"
        device.wait_tap("explicit continue same job", lambda item: item == "workspace_download_resume")
        wait_for("same pinned job completed",
                 lambda: field_text(device, "workspace_download_job") == job
                 and field_text(device, "workspace_download_state") == "下载完成", timeout=330)

    open_page()

    def submit(path, expected_state):
        prior_job = field_text(device, "workspace_download_job")
        fill(device, "workspace_download_path", path)
        fill(device, "workspace_download_commit", pin)
        device.wait_tap("start pinned Workspace download", lambda item: item == "workspace_download_start")
        def complete():
            job = field_text(device, "workspace_download_job")
            if not job or job == prior_job or not re.fullmatch(r"[0-9a-f-]{36}", job):
                return None
            return job if field_text(device, "workspace_download_state") == expected_state else None
        job = wait_for("download status " + expected_state, complete, timeout=330)
        return f"{DATA}/downloads/{job}"

    def assert_payload(reused, materialized):
        expected = f"本次复用 {reused} 字节，新写入 {materialized} 字节（内容大小，非网络流量）"
        wait_for("Android receipt separates logical payload from network traffic",
                 lambda: expected in field_text(device, "workspace_download_detail"), timeout=25)

    # Local owner registration through actual production Activity + JNI.
    # No endpoint is contacted; reserved .test host is merely metadata.
    def source_dialog():
        device.wait_tap("owner HTTPS source UI", lambda item: item == "workspace_source_open")

    def source_status(prefix):
        wait_for("source authority " + prefix,
                 lambda: field_text(device, "workspace_source_result").startswith(prefix), timeout=45)

    profile_mode_before = device.shell("stat", "-c", "%a", DATA)
    source_dialog()
    source_id = "android-owner-source"
    fill(device, "workspace_source_id", source_id)
    fill(device, "workspace_source_path", ws + ":/nested/payload.bin")
    fill(device, "workspace_source_commit", pin)
    fill(device, "workspace_source_https", "https://source-fixture.test/payload.bin")
    fill(device, "workspace_source_cert", "a" * 64)
    device.wait_tap("register owner source", lambda item: item == "workspace_source_register")
    device.wait_tap("cancel owner source", lambda item: item == "取消")
    device.wait_tap("inspect cancelled source", lambda item: item == "workspace_source_inspect")
    source_status("来源授权未确认")
    assert device.shell("stat", "-c", "%a", DATA) == profile_mode_before
    device.wait_tap("register owner source again", lambda item: item == "workspace_source_register")
    device.wait_tap("approve owner source", lambda item: item == "确认")
    source_status("已登记 · " + source_id + " · 修订 1")
    # Independent read of the app's persisted record, not just a UI message.
    source_record = f"{DATA}/workspace-source-authority-v1/{source_id}.json"
    record = json.loads(device.shell("cat", source_record))
    assert record["commit"] == pin and record["path"] == ws + ":/nested/payload.bin"
    assert record["https"] == "https://source-fixture.test/payload.bin"
    assert record["cert_sha256"] == "a" * 64 and record["revoked"] is False
    assert device.shell("stat", "-c", "%a", source_record) == "600"
    device.wait_tap("close source dialog", lambda item: item == "关闭")
    force_stop_reconnect()
    source_dialog()
    fill(device, "workspace_source_id", source_id)
    device.wait_tap("inspect persisted source", lambda item: item == "workspace_source_inspect")
    source_status("已登记 · " + source_id + " · 修订 1")
    device.wait_tap("revoke source", lambda item: item == "workspace_source_revoke")
    device.wait_tap("approve revoke", lambda item: item == "确认")
    source_status("已撤销 · " + source_id + " · 修订 2")
    revoked = json.loads(device.shell("cat", source_record))
    assert revoked == dict(record, revision=2, revoked=True)
    device.wait_tap("close source dialog", lambda item: item == "关闭")
    force_stop_reconnect()
    source_dialog()
    fill(device, "workspace_source_id", source_id)
    device.wait_tap("inspect revoked source", lambda item: item == "workspace_source_inspect")
    source_status("已撤销 · " + source_id + " · 修订 2")
    device.wait_tap("repeat revoke", lambda item: item == "workspace_source_revoke")
    device.wait_tap("approve repeated revoke", lambda item: item == "确认")
    source_status("来源授权未确认")
    fill(device, "workspace_source_path", ws + ":/nested/payload.bin")
    fill(device, "workspace_source_commit", pin)
    fill(device, "workspace_source_https", "https://source-fixture.test/payload.bin")
    fill(device, "workspace_source_cert", "a" * 64)
    device.wait_tap("attempt to re-register tombstone", lambda item: item == "workspace_source_register")
    device.wait_tap("approve attempted re-registration", lambda item: item == "确认")
    source_status("来源授权未确认")
    assert json.loads(device.shell("cat", source_record)) == revoked
    device.wait_tap("inspect tombstone after rejected mutations", lambda item: item == "workspace_source_inspect")
    source_status("已撤销 · " + source_id + " · 修订 2")
    device.wait_tap("close source dialog", lambda item: item == "关闭")

    file_job = submit(ws + ":/nested/payload.bin", "下载完成")
    assert_file(device, file_job + "/content/payload.bin", expected_hash)
    payload_bytes = int(device.shell("stat", "-c", "%s", file_job + "/content/payload.bin"))
    assert_payload(0, payload_bytes)
    assert device.shell("stat", "-c", "%a", file_job + "/content") == "700"
    dir_job = submit(ws + ":/", "下载完成")
    assert_file(device, dir_job + "/content/nested/payload.bin", expected_hash)
    assert device.shell("stat", "-c", "%a", dir_job + "/content/empty") == "700"
    assert_payload(0, payload_bytes)
    # Verify real process-death recovery of the already published receipt. Its
    # immutable ID and contents survive, and an explicit retry is idempotent.
    # Convert the persisted v2 local job to the exact old (unversioned)
    # record shape while the app is stopped, then exercise real UI recovery.
    request_record = f"{DATA}/workspace-download.request"
    persisted = device.shell("cat", request_record)
    assert "version=2" in persisted and "mode=workspace" in persisted
    legacy = "\n".join(line for line in persisted.splitlines()
                       if line not in ("version=2", "mode=workspace")) + "\n"
    device.shell("am", "force-stop", APP)
    device.adb("shell", f"printf %s {shlex.quote(legacy)} > {request_record}")
    force_stop_reconnect()
    resume(dir_job)
    assert_file(device, dir_job + "/content/nested/payload.bin", expected_hash)
    assert_payload(payload_bytes, 0)
    assert device.adb("shell", f"test ! -e {dir_job}/.partial && echo absent") == "absent"

    # Submit while the VPN/daemon is stopped. This is an actual offline task
    # submission (not a fake stage), followed by app process death/reconnect.
    # Completed-file reuse after an interruption *mid-directory* is covered
    # separately by the native fault-injection integration test.
    # Match the proven stop fixture in android_proxy_e2e.py: clear the task so
    # MainActivity.onCreate receives the DUMP-authorized alias stop intent even
    # when WorkspaceDownloadActivity is on top.
    device.shell("am", "start", "-f", "0x10008000", "-n", f"{APP}/.Automation", "--es", "action", "stop")

    def core_stopped():
        connectivity = device.shell("dumpsys", "connectivity")
        vpn = any("ni{VPN CONNECTED" in line and "sessionId=Nexus" in line
                  for line in connectivity.splitlines())
        socket = device.adb("shell", f"if [ -S {DATA}/ctl.sock ]; then echo present; else echo absent; fi")
        return not vpn and socket == "absent" and not device.nexus("status", check=False).get("name")

    wait_for("VPN and actual control socket stopped", core_stopped, timeout=45)
    open_page()
    assert core_stopped(), "opening the download UI must not restart the VPN"
    offline_job = submit(ws + ":/nested/payload.bin", "下载失败")
    assert core_stopped(), "offline submission must not restart the VPN"
    assert device.adb("shell", f"test ! -e {offline_job}/content && echo absent") == "absent"
    force_stop_reconnect()
    # Before explicit Resume the offline task still has no published content.
    assert device.adb("shell", f"test ! -e {offline_job}/content && echo absent") == "absent"
    resume(offline_job)
    assert_file(device, offline_job + "/content/payload.bin", expected_hash)
    empty_job = submit(ws + ":/empty", "下载完成")
    assert device.shell("stat", "-c", "%a", empty_job + "/content") == "700"
    assert device.shell("ls", "-A", empty_job + "/content") == "", "empty directory not empty"
    assert_payload(0, 0)
    bad_job = submit(ws + ":/not-present", "下载失败")
    # test -e prints no output; explicitly ask the shell to report the result.
    assert device.adb("shell", f"test ! -e {bad_job}/content && echo absent") == "absent"
    assert_file(device, file_job + "/content/payload.bin", expected_hash)

    # Inject only a durable registered request from the old process. Its
    # terminal state and network grant are not persisted. This exact source is
    # already revoked; the same file is retrievable via Cat, so downgrade or
    # auto-resume would publish and fail the independent disk checks.
    registered_job = str(uuid.uuid4())
    registered_record = (f"version=2\nmode=registered-source\nnetwork=legacy\n"
                         f"path={ws}:/nested/payload.bin\ncommit={pin}\njob={registered_job}\n"
                         f"source_id={source_id}\nsource_revision=1\n")
    device.shell("am", "force-stop", APP)
    device.adb("shell", f"printf %s {shlex.quote(registered_record)} > {request_record}")
    force_stop_reconnect()
    wait_for("registered-source request restored with unknown result",
             lambda: field_text(device, "workspace_download_job") == registered_job
             and field_text(device, "workspace_download_state") == "上次任务状态待确认"
             and field_text(device, "workspace_download_source_id") == source_id, timeout=35)
    tree = device.ui()
    assert tree is not None
    assert not any(n.get("content-desc") == "workspace_download_resume" for n in tree.iter("node")), "ordinary Cat resume must not be offered"
    assert any(n.get("content-desc") == "workspace_download_registered_resume" for n in tree.iter("node")), "explicit source reconfirmation must be offered"
    assert device.adb("shell", f"test ! -e {DATA}/downloads/{registered_job}/content && echo absent") == "absent"
    download_inventory = device.shell("ls", "-A", f"{DATA}/downloads")
    # Explicitly request a fresh confirmation. The revoked descriptor must
    # fail preparation, not launch either transport or persist a new task.
    device.wait_tap("reconfirm exact revoked registered task", lambda item: item == "workspace_download_registered_resume")
    wait_for("revoked source denied before network choice without Cat",
             lambda: "不会回退到 Workspace" in field_text(device, "workspace_download_detail"), timeout=60)
    assert field_text(device, "workspace_download_job") == registered_job
    assert field_text(device, "workspace_download_state") == "上次任务状态待确认"
    assert device.adb("shell", f"test ! -e {DATA}/downloads/{registered_job}/content && echo absent") == "absent"
    assert device.shell("cat", request_record).strip() == registered_record.strip()
    assert device.shell("ls", "-A", f"{DATA}/downloads") == download_inventory
    assert_file(device, file_job + "/content/payload.bin", expected_hash)


def run(args, work):
    proof = "nexus-workspace-download-" + secrets.token_hex(8)
    device = Device(args.adb, args.serial, "/data/local/tmp/" + proof)
    device.require_clean_fixture()
    with ExitStack() as stack:
        relay, home, _records = host_fixture(stack, args, work, proof)
        ws, pin, latest, expected_hash = setup_snapshot(home, work)
        device.shell("mkdir", device.remote)
        stack.callback(device.shell, "rm", "-r", device.remote, check=False)
        device.adb("install", "-g", args.apk, timeout=180)
        stack.callback(device.adb, "uninstall", APP, check=False)
        device.adb("push", args.android_bin, f"{device.remote}/nexus")
        device.shell("chmod", "755", f"{device.remote}/nexus")
        previous_size = re.search(r"Override size:\s*(\d+x\d+)", device.shell("wm", "size"))
        device.shell("wm", "size", "720x3400")
        stack.callback(device.shell, "wm", "size", previous_size[1] if previous_size else "reset", check=False)
        device.shell("input", "keyevent", "KEYCODE_WAKEUP")
        device.shell("wm", "dismiss-keyguard", check=False)
        device.shell("appops", "set", APP, "ACTIVATE_VPN", "allow")
        device.shell("am", "start", "-n", f"{APP}/.Automation", "--es", "name", "phone",
                     "--es", "relay", relay, "--ez", "discovery", "false", "--es", "rendezvous", "disabled")
        wait_for("Android VPN core started", lambda: bool(device.nexus("status", check=False).get("name")), timeout=45)
        home("device", "approve", device.nexus("join")["code"], "--name", "phone")
        wait_for("Android sees home online", lambda: device.nexus("status", "home", check=False).get("online"), timeout=100)
        synced = device.nexus("drive", "sync", ws)
        assert synced.get("state") == "pulled", synced
        # Actual pinned tree is established independently from the UI.
        before = device.nexus("drive", "ls", ws + ":/", "--at", pin)
        assert before, "could not inspect pinned snapshot"

        # UI interaction and independent file verification are provided below.
        check_ui(device, ws, pin, expected_hash, relay)
        after = device.nexus("drive", "ls", ws + ":/", "--at", pin)
        assert after == before, "download mutated pinned tree metadata"
        print(json.dumps({"verified": "Android pinned Workspace file + directory; old content hash; empty directory; private storage; failed path does not publish; process restart restores same job; explicit retry of published and offline tasks",
                          "old_commit": pin, "latest_commit": latest}, ensure_ascii=False), flush=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--serial", required=True, help="dedicated clean AOSP/redroid guest only")
    parser.add_argument("--relay-host", required=True, type=IPv4Address)
    parser.add_argument("--sdk", type=Path, default=Path(os.environ.get("ANDROID_HOME", Path.home() / "android-sdk")))
    parser.add_argument("--adb", type=Path, default=None)
    parser.add_argument("--apk", type=Path, default=ROOT / "target/android/nexus-debug.apk")
    parser.add_argument("--bin", type=Path, default=ROOT / "target/release/nexus")
    parser.add_argument("--android-bin", type=Path, default=ROOT / "target/android/x86_64/nexus")
    parser.add_argument("--relay-bin", type=Path, default=ROOT / "target/release/examples/local_relay")
    args = parser.parse_args()
    for key in ("apk", "bin", "android_bin", "relay_bin", "sdk"):
        setattr(args, key, getattr(args, key).resolve(strict=True))
    if args.adb is None:
        sdk_adb = args.sdk / "platform-tools/adb"
        args.adb = sdk_adb if sdk_adb.is_file() else shutil.which("adb")
    if not args.adb:
        parser.error("adb is required")
    if args.relay_host.is_loopback or args.relay_host.is_unspecified or args.relay_host.is_multicast:
        parser.error("relay-host must be reachable from the Android guest")
    with tempfile.TemporaryDirectory(prefix="nexus-android-workspace-download-") as directory:
        run(args, Path(directory))


if __name__ == "__main__":
    main()
