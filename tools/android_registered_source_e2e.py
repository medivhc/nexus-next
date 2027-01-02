#!/usr/bin/env python3
"""Real owner UI -> registered-source JNI -> local TLS fixture in clean AOSP only."""
import argparse
from contextlib import ExitStack
import hashlib
from ipaddress import IPv4Address
import json
import os
from pathlib import Path
import re
import secrets
import shlex
import tempfile

from android_management_e2e import APP, DATA, Device, host_fixture
from android_proxy_e2e import wait_for
from android_workspace_download_e2e import assert_file, field_text, fill

ROOT = Path(__file__).resolve().parent.parent
JOBS = ("registered-good", "registered-leaf", "registered-corrupt", "registered-revoked",
        "registered-cancel", "registered-wrong-profile")
PAYLOAD = bytes((i * 31 + 7) & 255 for i in range(32768))
UI_PAYLOAD = bytes((i * 13 + 11) & 255 for i in range(32768))


def scroll_confirmation(device, tree):
    """Scroll only inside the actual native confirmation ScrollView."""
    if tree is None or not any(n.get("text") == "确认下载" for n in tree.iter("node")):
        return False
    for n in tree.iter("node"):
        if n.get("class") != "android.widget.ScrollView" or n.get("scrollable") != "true":
            continue
        b = re.findall(r"-?\d+", n.get("bounds", ""))
        if len(b) != 4:
            continue
        x1, y1, x2, y2 = map(int, b)
        if min(x1, y1) < 0 or x2 - x1 < 40 or y2 - y1 < 80:
            continue
        height = y2 - y1
        device.shell("input", "swipe", (x1 + x2) // 2, y2 - height // 5,
                     (x1 + x2) // 2, y1 + height // 5, 350)
        return True
    return False

def report(path, rows, status, facts=None):
    doc = {"diagnostic_only": True, "status": status, "jobs": rows, "facts": facts or {}}
    target = path.with_suffix(".tmp")
    target.write_text(json.dumps(doc, sort_keys=True), encoding="utf-8")
    target.replace(path)

def parse_receipt(text):
    fixed = {}
    for key in (*JOBS, "registered_probe", "verified_bytes", "source_confirmation", "network_confirmation"):
        found = re.findall(r"^INSTRUMENTATION_RESULT: " + re.escape(key) + r"=(PASS|FAIL|NOT_RUN|32768)$", text, re.M)
        if len(found) == 1:
            fixed[key] = found[0]
    stages = "setup|live-owner|wifi-admission|source-confirmation|network-confirmation|" + "|".join(JOBS)
    found = re.findall(r"^INSTRUMENTATION_RESULT: failure_step=(" + stages + r")$", text, re.M)
    if len(found) == 1: fixed["failure_step"] = found[0]
    return fixed

def observed_counts(text):
    lines = text.splitlines()
    positives = ("TLS_ATTEMPT_GOOD", "TLS_HANDSHAKE_GOOD", "TLS_FIXTURE_GOOD_P",
                 "TLS_FIXTURE_GOOD_C", "TLS_FIXTURE_GOOD_L", "TLS_FIXTURE_GOOD_U", "UI_PERSISTED_BEFORE_TLS", "TLS_ATTEMPT_ALTERNATE_LEAF",
                 "TLS_HANDSHAKE_ALTERNATE_LEAF", "TLS_NO_APP_BYTES_ALTERNATE_LEAF")
    return {key: lines.count(key) for key in (*positives, "TLS_APP_BYTES_GOOD",
        "TLS_APP_BYTES_ALTERNATE_LEAF", "TLS_ATTEMPT_WRONG_HOST", "TLS_ATTEMPT_UNTRUSTED")}

def fixture_counts(text, ui=False):
    lines = text.splitlines()
    count = observed_counts(text)
    assert count["TLS_ATTEMPT_GOOD"] == count["TLS_HANDSHAKE_GOOD"] == (4 if ui else 3)
    assert count["TLS_FIXTURE_GOOD_U"] == count["UI_PERSISTED_BEFORE_TLS"] == int(ui)
    assert "UI_PERSISTENCE_DENIED" not in lines
    for key in ("TLS_FIXTURE_GOOD_P", "TLS_FIXTURE_GOOD_C", "TLS_FIXTURE_GOOD_L",
                "TLS_ATTEMPT_ALTERNATE_LEAF", "TLS_HANDSHAKE_ALTERNATE_LEAF", "TLS_NO_APP_BYTES_ALTERNATE_LEAF"):
        assert count[key] == 1
    assert not any(line.startswith(("TLS_APP_BYTES_ALTERNATE_LEAF", "TLS_FIXTURE_ALTERNATE_LEAF_"))
                   for line in lines)
    assert lines.count("TLS_APP_BYTES_GOOD") == (4 if ui else 3)
    assert not any(line.startswith(("TLS_ATTEMPT_WRONG_HOST", "TLS_ATTEMPT_UNTRUSTED")) for line in lines)
    return count

def setup_snapshot(home, directory):
    ws = "registered-fixture"
    src = directory / "source"
    src.mkdir()
    (src / "payload.bin").write_bytes(PAYLOAD)
    (src / "ui.bin").write_bytes(UI_PAYLOAD)
    home("drive", "serve", "on")
    home("drive", "create", ws)
    home("drive", "import", str(src), ws + ":/")
    pin = home("drive", "commit", ws, "-m", "registered-old")["commit"]
    (src / "payload.bin").write_bytes(b"not the pinned fixture")
    home("drive", "import", str(src), ws + ":/")
    latest = home("drive", "commit", ws, "-m", "registered-new")["commit"]
    assert pin != latest and re.fullmatch(r"[0-9a-f]{64}", pin)
    return ws, pin, latest

def register_ui(device, path, pin, args):
    device.shell("am", "start", "-n", f"{APP}/.MainActivity")
    device.wait_tap_scroll("open real Workspace download UI", lambda x: x == "workspace_download_open")
    device.wait_tap_scroll("open actual source owner UI", lambda x: x == "workspace_source_open")
    for name, port, operation in (("good", args.tls_port, "P"), ("leaf", args.alternate_port, "P"),
                                  ("corrupt", args.tls_port, "C"), ("revoked", args.tls_port, "P"),
                                  ("cancel", args.tls_port, "L"), ("ui", args.tls_port, "U")):
        source_id = "fixture-" + name
        url = f"https://scope-fixture.test:{port}/pinned/{operation}"
        source_path = path if name != "ui" else path.rsplit("/", 1)[0] + "/ui.bin"
        for field, value in (("id", source_id), ("path", source_path), ("commit", pin), ("https", url),
                             ("cert", args.leaf_sha256)):
            fill(device, "workspace_source_" + field, value)
        device.wait_tap("register source", lambda x: x == "workspace_source_register")
        device.wait_tap("approve local source", lambda x: x == "确认")
        wait_for("owner registered source", lambda: field_text(device, "workspace_source_result")
                 .startswith("已登记 · " + source_id + " · 修订 1"), timeout=45)
        record = json.loads(device.shell("cat", f"{DATA}/workspace-source-authority-v1/{source_id}.json"))
        assert record["path"] == source_path and record["commit"] == pin and record["https"] == url
        assert record["cert_sha256"] == args.leaf_sha256 and record["size"] == len(PAYLOAD)
        assert record["revision"] == 1 and record["revoked"] is False
        if name == "revoked":
            device.wait_tap("revoke fixture source", lambda x: x == "workspace_source_revoke")
            device.wait_tap("approve revoke", lambda x: x == "确认")
            wait_for("revoked descriptor", lambda: field_text(device, "workspace_source_result")
                     .startswith("已撤销 · " + source_id + " · 修订 2"), timeout=45)
    device.wait_tap("close owner source dialog", lambda x: x == "关闭")
    good_record = json.loads(device.shell("cat", f"{DATA}/workspace-source-authority-v1/fixture-good.json"))
    return good_record["manifest"]

def registered_ui_download(device, path, pin, relay, args, facts):
    """Actual Activity entry, not direct JNI. New content avoids cache contamination."""
    record = f"{DATA}/workspace-download.request"
    def no_request_or_transfer():
        assert device.shell("sh", "-c", "test ! -e " + shlex.quote(record) + " && printf OK") == "OK"
        assert "TLS_ATTEMPT_" not in args.fixture_log.read_text()
    facts["ui_failure_step"] = "initial-form"
    no_request_or_transfer()
    size = re.findall(r"(\d+)x(\d+)", device.shell("wm", "size", check=False))
    if size:
        width, height = map(int, size[-1])
        device.shell("input", "swipe", width // 2, height // 5, width // 2, height * 4 // 5, 400)
    for field, value in (("workspace_download_path", path), ("workspace_download_commit", pin),
                         ("workspace_download_source_id", "fixture-ui")):
        fill(device, field, value)
    def open_confirmation(recovery=False):
        control = "workspace_download_registered_resume" if recovery else "workspace_download_registered_start"
        device.wait_tap_scroll("open registered download confirmation", lambda x: x == control)
        def inspect():
            tree = device.ui()
            if tree is None:
                return False
            nodes = list(tree.iter("node"))
            radios = [n for n in nodes if n.get("content-desc", "").startswith("workspace_registered_path_")]
            positive = [n for n in nodes if n.get("text") == "确认下载"]
            if not radios:
                scroll_confirmation(device, tree)
                return False
            if not positive:
                return False
            assert all(n.get("checked") == "false" for n in radios)
            assert all(n.get("enabled") == "false" for n in positive)
            return True
        wait_for("no default network and confirm disabled", inspect, timeout=60)
    facts["ui_failure_step"] = "initial-confirmation"
    open_confirmation()
    facts["ui_failure_step"] = "first-dismiss"
    device.wait_tap("dismiss without consent", lambda x: x == "取消")
    wait_for("registered page after dismiss", lambda: field_text(device, "workspace_download_source_id") == "fixture-ui", timeout=30)
    no_request_or_transfer()
    facts["ui_dismiss_no_dispatch"] = "PASS"
    facts["ui_failure_step"] = "reopen-confirmation"
    open_confirmation()
    def choose_wifi():
        tree = device.ui()
        if tree is None:
            return False
        options = [n for n in tree.iter("node")
                   if n.get("content-desc", "").startswith("workspace_registered_path_")]
        matching = [n for n in options if "Wi-Fi" in n.get("text", "")
                    and "（非计费）" in n.get("text", "") and "蜂窝" not in n.get("text", "")]
        facts["ui_wifi_options"] = {"all": min(len(options), 64), "nonmetered": min(len(matching), 64)}
        for n in matching:
            desc = n.get("content-desc")
            if device.tap(tree, lambda item: item == desc):
                return True
        scroll_confirmation(device, tree)
        return False
    facts["ui_failure_step"] = "choose-wifi"
    wait_for("choose explicit nonmetered Wi-Fi", choose_wifi, timeout=45)
    facts["ui_failure_step"] = "confirm-wifi"
    # The independent host TCP listener checks the persisted request at accept,
    # before wrapping the socket in TLS. The marker is removed before old cases.
    marker = args.fixture_log.parent / "ui-before-tls"
    marker.write_text(pin + "\n")
    try:
        device.wait_tap("confirm chosen Wi-Fi", lambda x: x == "确认下载")
        facts["ui_failure_step"] = "ui-terminal"
        wait_for("actual UI terminal success", lambda: field_text(device, "workspace_download_state") == "下载完成", timeout=100)
        facts["ui_failure_step"] = "ui-receipt"
        job = field_text(device, "workspace_download_job")
        assert re.fullmatch(r"[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}", job)
        text = device.shell("cat", record)
        assert "job=" + job in text.splitlines()
        assert "mode=registered-source" in text.splitlines() and "source_id=fixture-ui" in text.splitlines()
        assert "commit=" + pin in text.splitlines() and "source_revision=1" in text.splitlines()
        published = f"{DATA}/downloads/{job}/content/ui.bin"
        assert_file(device, published, hashlib.sha256(UI_PAYLOAD).hexdigest())
        assert int(device.shell("stat", "-c", "%s", published)) == len(UI_PAYLOAD)
        lines = args.fixture_log.read_text().splitlines()
        assert lines.count("UI_PERSISTED_BEFORE_TLS") == 1 and "UI_PERSISTENCE_DENIED" not in lines
        assert lines.count("TLS_FIXTURE_GOOD_U") == 1
        facts["ui_actual_download"] = "PASS"
        facts["ui_persist_before_tls"] = "PASS"
        facts["ui_verified_bytes"] = len(UI_PAYLOAD)
    finally:
        marker.unlink(missing_ok=True)

    # Lose the process-local success receipt deliberately. Restoring the job
    # must NOT revive any previous network authorization or make another TLS
    # request. Recover the exact published job only with a new local grant.
    def transport_markers():
        return [line for line in args.fixture_log.read_text().splitlines()
                if line.startswith("TLS_") or line.startswith("UI_")]
    def durable_fields():
        return sorted(line for line in device.shell("cat", record).splitlines() if not line.startswith("#"))
    facts["ui_failure_step"] = "restart-recovery"
    original_fields = durable_fields()
    original_downloads = device.shell("ls", "-A", f"{DATA}/downloads")
    original_transport = transport_markers()
    device.shell("am", "force-stop", APP)
    device.shell("am", "start", "-n", f"{APP}/.Automation", "--es", "name", "phone",
                 "--es", "relay", relay, "--ez", "discovery", "false", "--es", "rendezvous", "disabled")
    wait_for("same enrolled Android sees home after registered restart",
             lambda: device.nexus("status", "home", check=False).get("online"), timeout=100)
    device.shell("am", "start", "-n", f"{APP}/.MainActivity")
    device.wait_tap_scroll("open actual Workspace UI after restart", lambda x: x == "workspace_download_open")
    wait_for("registered published job restored, terminal result unknown",
             lambda: field_text(device, "workspace_download_job") == job
             and field_text(device, "workspace_download_state") == "上次任务状态待确认"
             and field_text(device, "workspace_download_source_id") == "fixture-ui", timeout=45)
    assert durable_fields() == original_fields and transport_markers() == original_transport
    assert device.shell("ls", "-A", f"{DATA}/downloads") == original_downloads
    assert_file(device, published, hashlib.sha256(UI_PAYLOAD).hexdigest())
    facts["ui_recovery_no_auto_dispatch"] = "PASS"
    # Edited on-screen fields cannot retarget recovery. The displayed durable
    # identity and all result/disk checks still refer to the original job.
    facts["ui_failure_step"] = "recovery-dismiss"
    fill(device, "workspace_download_source_id", "fixture-revoked")
    open_confirmation(recovery=True)
    device.wait_tap("dismiss restored confirmation without consent", lambda x: x == "取消")
    wait_for("registered recovery remains unknown after dismissal",
             lambda: field_text(device, "workspace_download_state") == "上次任务状态待确认", timeout=30)
    assert durable_fields() == original_fields and transport_markers() == original_transport
    assert device.shell("ls", "-A", f"{DATA}/downloads") == original_downloads
    open_confirmation(recovery=True)
    facts["ui_failure_step"] = "recovery-choose-wifi"
    wait_for("fresh Wi-Fi grant for exact registered recovery", choose_wifi, timeout=45)
    facts["ui_failure_step"] = "recovery-confirm"
    device.wait_tap("confirm fresh network for recovered job", lambda x: x == "确认下载")
    facts["ui_failure_step"] = "recovery-terminal"
    wait_for("actual UI same-job recovery success", lambda: field_text(device, "workspace_download_job") == job
             and field_text(device, "workspace_download_state") == "下载完成", timeout=100)
    wait_for("actual recovery reuses complete verified payload",
             lambda: "本次复用 32768 字节，新写入 0 字节" in field_text(device, "workspace_download_detail"), timeout=25)
    assert durable_fields() == original_fields
    assert device.shell("ls", "-A", f"{DATA}/downloads") == original_downloads
    assert transport_markers() == original_transport
    assert_file(device, published, hashlib.sha256(UI_PAYLOAD).hexdigest())
    assert int(device.shell("stat", "-c", "%s", published)) == len(UI_PAYLOAD)
    facts["ui_recovery_exact_job"] = "PASS"
    facts["ui_recovery_fresh_grant_no_tls"] = "PASS"
    facts["ui_recovery_reused_bytes"] = len(UI_PAYLOAD)
    facts.pop("ui_failure_step", None)
    facts.pop("ui_wifi_options", None)

def run(args, directory, rows, facts):
    proof = "nexus-registered-fixture-" + secrets.token_hex(8)
    device = Device(args.adb, args.serial, "/data/local/tmp/" + proof)
    device.require_clean_fixture()
    with ExitStack() as stack:
        relay, home, _records = host_fixture(stack, args, directory, proof)
        ws, pin, latest = setup_snapshot(home, directory)
        path = ws + ":/payload.bin"
        device.shell("mkdir", device.remote)
        stack.callback(device.shell, "rm", "-r", device.remote, check=False)
        device.adb("install", "-g", args.apk, timeout=180)
        stack.callback(device.adb, "uninstall", APP, check=False)
        device.adb("push", args.android_bin, f"{device.remote}/nexus")
        device.shell("chmod", "755", f"{device.remote}/nexus")
        device.shell("wm", "size", "720x3400")
        stack.callback(device.shell, "wm", "size", "reset", check=False)
        device.shell("input", "keyevent", "KEYCODE_WAKEUP")
        device.shell("wm", "dismiss-keyguard", check=False)
        device.shell("appops", "set", APP, "ACTIVATE_VPN", "allow")
        device.shell("am", "start", "-n", f"{APP}/.Automation", "--es", "name", "phone",
                     "--es", "relay", relay, "--ez", "discovery", "false", "--es", "rendezvous", "disabled")
        wait_for("Android VPN core started", lambda: bool(device.nexus("status", check=False).get("name")), timeout=45)
        home("device", "approve", device.nexus("join")["code"], "--name", "phone")
        wait_for("Android sees home online", lambda: device.nexus("status", "home", check=False).get("online"), timeout=100)
        assert device.nexus("drive", "sync", ws).get("state") == "pulled"
        before = device.nexus("drive", "ls", ws + ":/", "--at", pin)
        assert before
        manifest = register_ui(device, path, pin, args)
        # Actual UI route on distinct content precedes unchanged direct JNI cases.
        registered_ui_download(device, ws + ":/ui.bin", pin, relay, args, facts)
        report(args.report, rows, "FAIL", facts)
        raw = device.shell("am", "instrument", "-w", "-e", "relay", relay, "-e", "path", path, "-e", "commit", pin, "-e", "wrong_commit", latest, "-e", "manifest", manifest, "-e", "leaf", args.leaf_sha256,
                           "link.bewith.nexus/link.bewith.nexus.RegisteredWorkspaceProbe",
                           timeout=440, check=False)
        evidence = parse_receipt(raw)
        facts["fixture_counts"] = observed_counts(args.fixture_log.read_text())
        facts["instrumentation"] = evidence.get("registered_probe", "NOT_RUN")
        for key in ("source_confirmation", "network_confirmation"): facts[key] = evidence.get(key, "NOT_RUN")
        if "failure_step" in evidence: facts["failure_step"] = evidence["failure_step"]
        for row in rows: row["instrumentation"] = evidence.get(row["job"], "NOT_RUN")
        # Publish inventory before any independent checks; failure is retained.
        report(args.report, rows, "FAIL", facts)
        assert evidence.get("registered_probe") == "PASS" and evidence.get("verified_bytes") == "32768"
        assert all(evidence.get(job) == "PASS" for job in JOBS)
        assert evidence.get("source_confirmation") == evidence.get("network_confirmation") == "PASS"
        assert "INSTRUMENTATION_CODE: -1" in raw
        good = f"{DATA}/downloads/registered-good/content/payload.bin"
        assert_file(device, good, hashlib.sha256(PAYLOAD).hexdigest())
        assert int(device.shell("stat", "-c", "%s", good)) == len(PAYLOAD)
        rows[0]["disk"] = "PASS"
        rows[0]["bytes"] = len(PAYLOAD)
        for row in rows[1:]:
            root = DATA if row["job"] != "registered-wrong-profile" else DATA + "/registered-fixture-wrong-profile"
            path = f"{root}/downloads/{row['job']}/content"
            assert device.shell("sh", "-c", "test ! -e " + shlex.quote(path) + " && printf OK") == "OK"
            row["disk"] = "PASS"
            row["bytes"] = 0
        counts = fixture_counts(args.fixture_log.read_text(), ui=True)
        facts["fixture_counts"] = counts
        facts["verified_bytes"] = len(PAYLOAD)
        report(args.report, rows, "PASS", facts)

def main():
    p = argparse.ArgumentParser(description=__doc__)
    for key in ("serial", "leaf-sha256"):
        p.add_argument("--" + key, required=True)
    p.add_argument("--relay-host", required=True, type=IPv4Address)
    for key in ("tls-port", "alternate-port"):
        p.add_argument("--" + key, required=True, type=int)
    for key in ("apk", "bin", "android-bin", "relay-bin", "fixture-log", "report"):
        p.add_argument("--" + key, required=True, type=Path)
    p.add_argument("--adb", required=True, type=Path)
    p.add_argument("--sdk", required=True, type=Path)
    args = p.parse_args()
    assert args.serial == "emulator-5554" and re.fullmatch(r"[0-9a-f]{64}", args.leaf_sha256)
    assert args.tls_port != args.alternate_port and all(1 <= port <= 65535 for port in (args.tls_port, args.alternate_port))
    for key in ("apk", "bin", "android_bin", "relay_bin", "fixture_log", "adb", "sdk"):
        setattr(args, key, getattr(args, key).resolve(strict=True))
    rows = [{"job": job, "instrumentation":"NOT_RUN", "disk":"NOT_RUN"} for job in JOBS]
    facts = {"ui_dismiss_no_dispatch":"NOT_RUN", "ui_actual_download":"NOT_RUN",
             "ui_persist_before_tls":"NOT_RUN", "ui_verified_bytes":0,
             "ui_recovery_no_auto_dispatch":"NOT_RUN", "ui_recovery_exact_job":"NOT_RUN",
             "ui_recovery_fresh_grant_no_tls":"NOT_RUN", "ui_recovery_reused_bytes":0}
    args.report.parent.mkdir(parents=True, exist_ok=True)
    report(args.report, rows, "NOT_RUN")
    try:
        with tempfile.TemporaryDirectory(prefix="registered-android-fixture-") as directory:
            run(args, Path(directory), rows, facts)
    except Exception:
        # Preserve only allowlisted inventory. Raw fixture errors may contain identity,
        # control socket paths or admission details; never upload them.
        if "ui_failure_step" in facts:
            # Fixed marker counts only, never upload raw tracebacks/log text.
            try:
                facts["fixture_counts"] = observed_counts(args.fixture_log.read_text())
            except (OSError, UnicodeError):
                pass
        report(args.report, rows, "FAIL", facts)
        return 1
    return 0

if __name__ == "__main__":
    raise SystemExit(main())
