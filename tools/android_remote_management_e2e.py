#!/usr/bin/env python3
"""Apply and verify authorized management changes on a clean Android test device.

Dependencies: the Android SDK and an AOSP userdebug emulator or clean redroid
container. The Linux controller, Android CLI, APK and relay are local artifacts.
Two test applications use two distinguishable TCP/UDP SOCKS5 fixtures.
Use --confirm-capture to exercise owner confirmation on Android 12 or newer.
This mode requires the root ADB shell to access the system VPN manager Binder.
"""
# covers: R124, R125, R153
import argparse
from contextlib import ExitStack
from ipaddress import IPv4Address
import json
from pathlib import Path
import os
import secrets
import shlex
import subprocess
import tempfile
import threading
import xml.etree.ElementTree as ET

from android_enrollment_e2e import APP, DATA, Device, command, host_fixture, wait_for
from android_proxy_e2e import BYPASS, LOG_TAG, PROBE_ACTIVITY, PROXY, Emulator, build_probes
from android_proxy_fixtures import EchoTcp, EchoUdp, Socks5, TcpServer, UdpServer
from android_capture_diagnostic import collect, probe_with_failure_evidence


LOCKDOWN_CONTROLLER = """
import android.os.IBinder;
import java.util.Collections;
import java.util.List;
import java.util.Objects;

public final class NexusE2eLockdown {
    public static void main(String[] args) throws Exception {
        int user = Integer.parseInt(args[0]);
        String packageName = args[1];
        boolean enable = Boolean.parseBoolean(args[2]);
        Class<?> manager = Class.forName("android.net.IVpnManager");
        Object binder = Class.forName("android.os.ServiceManager")
                .getMethod("getService", String.class).invoke(null, "vpn_management");
        Object vpn = Class.forName("android.net.IVpnManager$Stub")
                .getMethod("asInterface", IBinder.class).invoke(null, binder);
        java.lang.reflect.Method getPackage = manager.getMethod("getAlwaysOnVpnPackage", int.class);
        java.lang.reflect.Method getLockdown = manager.getMethod("isVpnLockdownEnabled", int.class);
        java.lang.reflect.Method getAllowlist = manager.getMethod("getVpnLockdownAllowlist", int.class);
        String current = (String) getPackage.invoke(vpn, user);
        if (args[2].equals("check")) {
            if (!packageName.equals(current) || !(boolean) getLockdown.invoke(vpn, user)
                    || !Collections.emptyList().equals(getAllowlist.invoke(vpn, user))) {
                throw new IllegalStateException("VPN lockdown must be active with an empty exemption list");
            }
            System.out.println("lockdown verified");
            return;
        }
        if (enable && (current != null || (boolean) getLockdown.invoke(vpn, user))) {
            throw new IllegalStateException("Test requires a device without an existing always-on VPN");
        }
        if (!enable && !packageName.equals(current)) {
            return;
        }
        String wanted = enable ? packageName : null;
        boolean accepted = (boolean) manager.getMethod("setAlwaysOnVpnPackage", int.class, String.class,
                boolean.class, List.class).invoke(vpn, user, wanted, enable, Collections.emptyList());
        if (!accepted || !Objects.equals(wanted, getPackage.invoke(vpn, user))
                || enable != (boolean) getLockdown.invoke(vpn, user)) {
            throw new IllegalStateException("VPN manager did not apply the requested lockdown state");
        }
        if (enable && !Collections.emptyList().equals(getAllowlist.invoke(vpn, user))) {
            throw new IllegalStateException("VPN lockdown must have an empty exemption list");
        }
    }
}
"""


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
        device.adb("install", "-g", str(path), timeout=180)  # -g: Android 13+ drops notifications without POST_NOTIFICATIONS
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
    bypass = (
        f'printf "%s\\n" {BYPASS} > {DATA}/app_bypass.txt; '
        f'chown "$owner" {DATA}/app_bypass.txt; chmod 660 {DATA}/app_bypass.txt; '
        if args.confirm_capture else ""
    )
    device.adb(
        "shell",
        f'set -e; owner=$(stat -c %u:%g {package_dir}); mkdir -p {package_dir}/shared_prefs {DATA}; '
        f'chown "$owner" {package_dir}/shared_prefs {DATA}; chmod 771 {package_dir}/shared_prefs {DATA}; '
        f'cat {device.remote}/vpn.xml > {package_dir}/shared_prefs/vpn.xml; '
        f'chown "$owner" {package_dir}/shared_prefs/vpn.xml; chmod 660 {package_dir}/shared_prefs/vpn.xml; '
        f'{bypass}'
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


def publish(admin, config, target_revision, work, label, activation="hot_update"):
    candidate_file = work / f"{label}.json"
    candidate_file.write_text(json.dumps(config), encoding="utf-8")
    preview = admin("manage", "preview", "phone", str(candidate_file), "--expected-revision", str(target_revision))
    assert preview["preview"]["activation"] == activation, preview
    preview_file = work / f"{label}-preview.json"
    preview_file.write_text(json.dumps(preview), encoding="utf-8")
    result = admin("manage", "apply", "phone", str(candidate_file), "--preview", str(preview_file))
    receipt = result["operation"]
    if activation == "vpn_rebuild":
        assert receipt["status"] == "awaiting_local_confirmation", receipt
        assert receipt["active_revision"] == target_revision, receipt
    else:
        assert receipt["status"] == "applied", receipt
        assert receipt["active_revision"] == target_revision + 1, receipt
    return receipt


def enable_lockdown(stack, device, sdk, work):
    if int(device.shell("getprop", "ro.build.version.sdk")) < 31:
        raise RuntimeError("--confirm-capture requires Android 12 or newer for the test VPN manager helper")
    platform = sdk / "platforms/android-34/android.jar"
    src = work / "NexusE2eLockdown.java"
    src.write_text(LOCKDOWN_CONTROLLER, encoding="utf-8")
    command("javac", "-source", "8", "-target", "8", "-bootclasspath", platform, "-d", work, src)
    archive = work / "nexus-e2e-lockdown.jar"
    tools = Path(os.environ.get("ANDROID_BUILD_TOOLS", sdk / "build-tools/34.0.0"))
    command(tools / "d8", "--min-api", "31", "--lib", platform, "--output", archive, work / "NexusE2eLockdown.class")
    remote = f"{device.remote}/{archive.name}"
    device.adb("push", str(archive), remote)
    user = str(int(device.shell("am", "get-current-user")))
    control = ("env", f"CLASSPATH={remote}", "app_process", "/system/bin", "NexusE2eLockdown", user, APP)
    stack.callback(device.shell, *control, "false", check=False)
    # Lockdown may briefly interrupt the redroid ADB TCP connection. Verify
    # the persisted state after it reconnects instead of trusting the setter.
    device.shell(*control, "true", check=False)
    wait_for("Android system confirmed VPN lockdown", lambda: device.shell(*control, "check") == "lockdown verified",
             timeout=30)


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


def verify_blocked(probe, events, echo, host, label):
    token = f"{probe.tag}-{label}"
    probe.shell(f"am force-stop {BYPASS}; am start -n {BYPASS}/{PROBE_ACTIVITY} "
                f"--es host {shlex.quote(host)} --es token {token} --ei port {echo}")

    def report():
        log = probe.adb("logcat", "-d", "-s", f"{LOG_TAG}:I", "*:S")
        return next((line.partition(token + " ")[2] for line in log.splitlines() if f"{token} dns=" in line), None)

    result = wait_for(f"Android blocked probe {label}", report)
    print(f"{token} {result}", flush=True)
    fields = dict(field.split("=", 1) for field in result.split())
    failures = {"SocketException", "ConnectException", "NoRouteToHostException",
                "PortUnreachableException", "SocketTimeoutException"}
    assert fields["dns"] == host, result
    assert fields.get("tcp") in failures | {"EOF"} and fields.get("udp") in failures, result
    assert not any(data == token.encode() for records in events for _, _, data in list(records)), result


def verify_capture_confirmation(stack, args, work, device, probe, admin, snapshot, events, echo, host, socks):
    bypassed = probe.probe(BYPASS, "before-lockdown", echo, "direct-tcp", "direct-udp", host=host)
    assert {proto for proto, _, data in list(events[2]) if data == bypassed} == {"direct-tcp", "direct-udp"}
    assert not any(data == bypassed for records in events[:2] for _, _, data in list(records))
    initial_vpn = wait_for("Android VPN before lockdown", probe.vpn_id)
    revision = snapshot["active_revision"]
    config = {**snapshot["config"], "app_routes": [
        {"selector": {"android_package": PROXY}, "action": {"route": {"Socks5": f"{host}:{socks}"}}},
        {"selector": {"android_package": BYPASS}, "action": {"route": "Reject"}},
    ]}
    # The same candidate must not be accepted for rebuild without both system protections.
    unprotected_candidate = work / "capture-without-lockdown.json"
    unprotected_candidate.write_text(json.dumps(config), encoding="utf-8")
    unprotected = subprocess.run(
        [str(args.bin), "--data-dir", str(work / "admin"), "manage", "preview", "phone",
         str(unprotected_candidate), "--expected-revision", str(revision), "--json"],
        env={k: v for k, v in os.environ.items() if k not in ("NEXUS_AGENT", "NEXUS_AGENT_SOCKET")},
        capture_output=True, text=True, timeout=45,
    )
    assert unprotected.returncode != 0 and "始终开启 VPN" in unprotected.stdout + unprotected.stderr, unprotected
    assert device.nexus("manage", "pending")["pending"] is None
    assert admin("manage", "policy", "phone")["policy"]["active_revision"] == revision
    assert probe.vpn_id() == initial_vpn, "failed rebuild prerequisites changed the active VPN"
    still_direct = probe.probe(BYPASS, "after-failed-prerequisites", echo, "direct-tcp", "direct-udp", host=host)
    assert {proto for proto, _, data in list(events[2]) if data == still_direct} == {"direct-tcp", "direct-udp"}

    # Diagnostic-only: prove the original PROXY egress even before lockdown.
    # Keep the first post-lockdown probe at its original location, no retry or delay.
    from android_capture_diagnostic import attempt, flow_counts, hits
    import re

    def uid_snapshot():
        line = probe.vpn_agent()
        uids = {}
        for name, package in (("PROXY", PROXY), ("BYPASS", BYPASS), ("VPN", APP)):
            listing = device.shell("cmd", "package", "list", "packages", "-U", package)
            matches = re.findall(r"package:" + re.escape(package) + r" uid:(\d+)(?:\s|$)", listing)
            uids[name] = int(matches[0]) if len(matches) == 1 else None
        match = re.search(r"\bUids?:\s*[<{\[]([^>}\]]+)", line, re.I)
        ranges = []
        if match:
            for a, b in re.findall(r"(\d+)(?:\s*-\s*(\d+))?", match.group(1)):
                ranges.append((int(a), int(b or a)))
        return {"vpn_uid_ranges_observed": bool(ranges),
                "covered": {name: any(a <= uid <= b for a, b in ranges) if uid is not None and ranges else None
                            for name, uid in uids.items()}}

    def lifecycle():
        log = device.adb("logcat", "-d", "-s", "NexusDiag:I", "*:S")
        kinds = ("service.start_command", "vpn.establish", "vpn.started", "vpn.start_failed", "vpn.state", "process.exit")
        rows = []
        for line in log.splitlines():
            try:
                row = json.loads(line[line.index("{"):])
            except (ValueError, TypeError):
                continue
            if row.get("kind") not in kinds:
                continue
            vals = {k: row[k] for k in ("t", "kind", "ok", "full_capture", "strict_apps", "bypass_apps", "sticky_restart", "tun_up")
                    if k in row and (isinstance(row[k], (bool, int)) or k == "kind")}
            action = row.get("action")
            if row.get("kind") == "service.start_command":
                vals["action"] = "always_on" if action == "android.net.VpnService" else "null" if action is None else "other"
            rows.append(vals)
        return rows[-30:]

    def state():
        return {
            "vpn": attempt(lambda: {"present": bool(probe.vpn_id()), "same_as_before": probe.vpn_id() == initial_vpn,
                                    "default_route": "0.0.0.0/0 ->" in probe.vpn_agent()}),
            "uid_admission": attempt(uid_snapshot),
            "flows": attempt(lambda: flow_counts(admin("manage", "state", "phone", "--view", "flows"), echo, PROXY, BYPASS)),
            "policy": attempt(lambda: {"pending_cleared": device.nexus("manage", "pending")["pending"] is None,
                                       "expected_revision": admin("manage", "policy", "phone")["policy"]["active_revision"] == revision}),
            "native_control_responding": attempt(lambda: bool(device.nexus("status", check=False).get("name"))),
            "lifecycle": attempt(lifecycle),
        }

    destination = os.environ.get("NEXUS_CAPTURE_DIAGNOSTIC_FILE")
    before = None
    probe_with_failure_evidence(
        lambda: probe.probe(PROXY, "diagnostic-before-lockdown", echo, "socks-tcp", "socks-udp", host=host),
        lambda: {"phase": "before-lockdown-proxy", "state": state(),
                 "hits": attempt(lambda: hits(events, f"{probe.tag}-diagnostic-before-lockdown".encode("ascii"),
                                              f"{probe.tag}-after-failed-prerequisites".encode("ascii")))}, destination)
    before = state()
    enable_lockdown(stack, device, args.sdk, work)
    probe_with_failure_evidence(
        lambda: probe.probe(PROXY, "with-lockdown", echo, "socks-tcp", "socks-udp", host=host),
        lambda: {"phase": "with-lockdown", "before": before, "after": state(),
                 "hits": attempt(lambda: hits(events, f"{probe.tag}-with-lockdown".encode("ascii"),
                                              f"{probe.tag}-after-failed-prerequisites".encode("ascii")))}, destination)
    locked_vpn = wait_for("Android VPN with lockdown", probe.vpn_id)
    rejected = publish(admin, config, revision, work, "capture-reject", activation="vpn_rebuild")
    reject_pending = device.nexus("manage", "pending")["pending"]
    assert reject_pending and reject_pending["operation_id"] == rejected["operation_id"], reject_pending
    decision = device.nexus("manage", "confirm", reject_pending["publisher"], rejected["operation_id"], "reject")["operation"]
    assert decision["status"] == "rejected" and decision["active_revision"] == revision, decision
    # A rejected operation is reported on stdout and the CLI exits with the denial code (105).
    observed = subprocess.run(
        [str(args.bin), "--data-dir", str(work / "admin"), "manage", "operation", "phone",
         rejected["operation_id"], "--json"],
        env={k: v for k, v in os.environ.items() if k not in ("NEXUS_AGENT", "NEXUS_AGENT_SOCKET")},
        capture_output=True, text=True, timeout=45,
    )
    assert observed.returncode == 105, observed
    reported = json.loads(observed.stdout)["operation"]
    assert reported["status"] == "rejected" and reported["operation_id"] == rejected["operation_id"], reported
    assert reported["active_revision"] == decision["active_revision"], (reported, decision)
    assert device.nexus("manage", "pending")["pending"] is None
    assert admin("manage", "policy", "phone")["policy"]["active_revision"] == revision
    assert probe.vpn_id() == locked_vpn, "owner rejection changed the active VPN"
    verify_blocked(probe, events, echo, host, "after-owner-rejection")
    print("PASS: missing Android protection and owner rejection preserve VPN, revision and routing", flush=True)

    waiting = publish(admin, config, revision, work, "capture", activation="vpn_rebuild")
    operation_id = waiting["operation_id"]
    pending = device.nexus("manage", "pending")["pending"]
    assert pending and pending["operation_id"] == operation_id and pending["confirmed"] is False, pending
    assert pending["preview"]["activation"] == "vpn_rebuild" and pending["preview"]["closes_disallowed_flows"], pending
    assert pending["candidate"]["app_routes"] == config["app_routes"], pending
    assert admin("manage", "operation", "phone", operation_id)["operation"] == waiting
    verify_blocked(probe, events, echo, host, "waiting-for-owner")
    assert admin("manage", "policy", "phone")["policy"]["active_revision"] == revision
    assert probe.vpn_id() == locked_vpn, "pending publication changed the VPN"
    # R153: the target shows who changed what and posts a confirmation notice.
    status = device.nexus("manage", "status")["policy_status"]
    assert status["pending"] and status["pending"]["operation_id"] == operation_id, status
    assert status["pending"]["publisher_name"], status
    wait_for("policy confirmation notification (R153)",
             lambda: "policy-confirm" in device.shell("dumpsys", "notification", "--noredact"), timeout=30)

    confirmation = device.nexus_raw("manage", "confirm", pending["publisher"], operation_id, "approve")
    if confirmation.returncode == 0:
        assert json.loads(confirmation.stdout)["operation"] == waiting, confirmation.stdout
    else:
        # The TUN handover can close the redroid ADB connection after the
        # owner command arrives. A terminal target receipt is still required.
        assert confirmation.returncode == 255 and not confirmation.stdout.strip(), confirmation
        print("ADB disconnected during the VPN handover. Waiting for the target receipt.", flush=True)

    def applied():
        operation = admin("manage", "operation", "phone", operation_id)["operation"]
        return operation if operation["status"] != "awaiting_local_confirmation" else None

    receipt = wait_for("manager received the confirmed capture result", applied, timeout=90)
    assert receipt["status"] == "applied" and receipt["active_revision"] == revision + 1, receipt
    wait_for("ADB reconnected after VPN handover", lambda: device.shell("id", "-u") == "0", timeout=30)
    assert device.nexus("manage", "pending")["pending"] is None
    source = device.nexus("manage", "status")["policy_status"]["source"]
    assert source["kind"] == "remote" and source["operation_id"] == operation_id, source
    wait_for("policy confirmation notification withdrawn (R153)",
             lambda: "policy-confirm" not in device.shell("dumpsys", "notification", "--noredact"), timeout=30)
    rebuilt_vpn = probe.vpn_id()
    assert rebuilt_vpn and rebuilt_vpn != locked_vpn, "confirmed publication did not replace the VPN"
    verify_blocked(probe, events, echo, host, "captured-and-rejected")
    probe_with_failure_evidence(
        lambda: probe.probe(PROXY, "after-capture-rebuild", echo, "socks-tcp", "socks-udp", host=host),
        lambda: collect(admin, device, probe, events, echo, PROXY, BYPASS, operation_id, revision + 1, locked_vpn),
        os.environ.get("NEXUS_CAPTURE_DIAGNOSTIC_FILE"),
    )
    flows = admin("manage", "state", "phone", "--view", "flows")["state"]["flows"]["flows"]
    rejected = {
        flow["protocol"] for flow in flows
        if flow["app_id"] == BYPASS and flow["ingress"] == "tun" and flow["target"].endswith(f":{echo}")
        and flow["decision"] == "reject" and flow["decision_reason"] == "android_application_policy"
        and flow["outcome"] == "blocked"
    }
    assert rejected == {"tcp", "udp"}, flows
    return receipt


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
        if args.confirm_capture:
            receipt = verify_capture_confirmation(stack, args, work, device, probe, admin, snapshot, events,
                                                  echo, host, first_socks)
            summary = "owner-confirmed VPN rebuild, receipt update, TCP/UDP rejection and revocation"
        else:
            first = publish(admin, app_config(snapshot["config"], host, first_socks, second_socks),
                            snapshot["active_revision"], work, "first")
            verify_egress(probe, events, echo, host, "initial", swapped=False)
            receipt = publish(admin, app_config(snapshot["config"], host, second_socks, first_socks),
                              first["active_revision"], work, "swap")
            verify_egress(probe, events, echo, host, "changed", swapped=True)
            assert probe.vpn_id() == vpn, "changing app egress rebuilt the VPN"
            flows = admin("manage", "state", "phone", "--view", "flows")["state"]["flows"]["flows"]
            observed = {(f["app_id"], f["protocol"]) for f in flows if f["ingress"] == "tun"}
            assert observed >= {(PROXY, "tcp"), (PROXY, "udp"), (BYPASS, "tcp"), (BYPASS, "udp")}, flows
            summary = "authorized app policy, independent TCP/UDP egress, live update, observation and revocation"
        log = admin("manage", "events", "phone")["events"]
        assert any(event["operation_id"] == receipt["operation_id"] and
                   event["active_revision"] == receipt["active_revision"] for event in log["items"]), log
        device.nexus("manage", "revoke", "admin")
        denied = subprocess.run(
            [str(args.bin), "--data-dir", str(work / "admin"), "manage", "events", "phone", "--json"],
            env=env, capture_output=True, text=True, timeout=30,
        )
        assert denied.returncode == 105, (denied.returncode, denied.stderr)
        print(f"PASS({'AOSP' if device.shell('getprop', 'ro.boot.qemu') == '1' else 'redroid'}): {summary}")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--serial", required=True, help="专用且未安装测试应用的 Android 测试设备")
    parser.add_argument("--relay-host", required=True, type=IPv4Address, help="宿主机与测试设备均可访问的宿主机 IPv4")
    parser.add_argument("--adb", type=Path, help="ADB 可执行文件，默认使用 Android SDK 中的版本")
    parser.add_argument("--confirm-capture", action="store_true", help="通过本机确认执行受保护的 VPN 接管范围变更")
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
