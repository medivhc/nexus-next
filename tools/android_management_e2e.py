#!/usr/bin/env python3
# covers: R119, R121, R136, R140, R155, R156
"""Open an authorized HTTP service from the Android management UI in an isolated guest.

可选：--check-dns-probe 在诊断页探测 home.internal 与 web.home.internal（R155）；
--check-terminal 在管理页“终端”标签附着 home 的 main 会话、输入命令、断开并结束会话（R156）；
--check-inbox 从通知同一入口（ManagementActivity section=inbox）打开收件箱，放行 agent 的审批单并看到最近的裁决（R140）。
--check-sensors 手机传感器（R141）：默认关闭时 agent 的调用立即失败并说明原因；在「安全 → 手机传感器」页打开单次定位，
对 agent 开放后，agent 的调用在收件箱里单次放行，App 的采集页经 LocationManager 定位一次（位置由 adb emu geo fix 设定），
agent 拿到这一次的位置，App 缓存里不留采集文件。
--check-push 推送唤醒（R136，UnifiedPush）：没有分发器时「推送唤醒」页说明不可用、打开按钮置灰，home 的 nexus doctor
说明 phone 没有登记推送；装上测试用的假分发器后在页面上打开推送，home 收到登记；agent 的请求命中 ask 时 home 向宿主机上的
假推送中继 POST 唤醒句柄（核对其中没有 agent、命令、理由、设备名），假分发器按 UnifiedPush MESSAGE 广播投给 App，
App 认出句柄；关闭推送后 home 删除登记。
"""

import argparse
from contextlib import ExitStack
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from ipaddress import IPv4Address
import json
import os
from pathlib import Path
import re
import secrets
import shlex
import shutil
import subprocess
import tempfile
import threading
import time
from urllib.parse import urlsplit
import xml.etree.ElementTree as ET
import zipfile

from android_proxy_e2e import command, wait_for


ROOT = Path(__file__).resolve().parent.parent
APP = "link.bewith.nexus"
DATA = f"/data/data/{APP}/files"
VIEWER = "link.bewith.nexus.management.probe"
VIEWER_LABEL = "Nexus E2E Viewer"
DISTRIBUTOR = "link.bewith.nexus.e2e.distributor"


def build_viewer(sdk, tools, work):
    jar = sdk / "platforms/android-34/android.jar"
    classes = work / "classes"
    classes.mkdir()
    command("javac", "-source", "8", "-target", "8", "-bootclasspath", jar, "-d", classes,
            ROOT / "tools/android-management-probe/ViewerActivity.java")
    dex = work / "dex"
    dex.mkdir()
    command(tools / "d8", "--min-api", "26", "--lib", jar, "--output", dex, *sorted(classes.rglob("*.class")))
    manifest = work / "AndroidManifest.xml"
    manifest.write_text(f'''<manifest xmlns:android="http://schemas.android.com/apk/res/android" package="{VIEWER}">
  <uses-permission android:name="android.permission.INTERNET" />
  <application android:label="{VIEWER_LABEL}" android:allowBackup="false" android:usesCleartextTraffic="true">
    <activity android:name=".ViewerActivity" android:exported="true">
      <intent-filter>
        <action android:name="android.intent.action.VIEW" />
        <category android:name="android.intent.category.DEFAULT" />
        <category android:name="android.intent.category.BROWSABLE" />
        <data android:scheme="http" android:host="web.home.internal" />
        <data android:scheme="http" android:host="127.0.0.1" />
      </intent-filter>
    </activity>
  </application>
</manifest>
''', encoding="utf-8")
    unsigned = work / "viewer-unsigned.apk"
    aligned = work / "viewer-aligned.apk"
    signed = work / "viewer.apk"
    key = work / "viewer.keystore"
    command(tools / "aapt2", "link", "--manifest", manifest, "-I", jar, "--min-sdk-version", "26",
            "--target-sdk-version", "34", "-o", unsigned)
    with zipfile.ZipFile(unsigned, "a") as apk:
        apk.write(dex / "classes.dex", "classes.dex")
    command(tools / "zipalign", "-f", "4", unsigned, aligned)
    command("keytool", "-genkeypair", "-keystore", key, "-storepass", "android", "-keypass", "android",
            "-alias", "viewer", "-keyalg", "RSA", "-keysize", "2048", "-validity", "14", "-dname", "CN=Nexus E2E")
    command(tools / "apksigner", "sign", "--ks", key, "--ks-pass", "pass:android", "--out", signed, aligned)
    return signed


def build_distributor(sdk, tools, work):
    """R136：测试用的假 UnifiedPush 分发器（只实现广播协议，不连任何推送服务器）。"""
    jar = sdk / "platforms/android-34/android.jar"
    out = work / "distributor"
    classes = out / "classes"
    classes.mkdir(parents=True)
    command("javac", "-source", "8", "-target", "8", "-bootclasspath", jar, "-d", classes,
            ROOT / "tools/android-management-probe/FakeDistributor.java")
    dex = out / "dex"
    dex.mkdir()
    command(tools / "d8", "--min-api", "26", "--lib", jar, "--output", dex, *sorted(classes.rglob("*.class")))
    manifest = out / "AndroidManifest.xml"
    manifest.write_text(f'''<manifest xmlns:android="http://schemas.android.com/apk/res/android" package="{DISTRIBUTOR}">
  <application android:label="Fake UnifiedPush" android:allowBackup="false">
    <receiver android:name=".FakeDistributor" android:exported="true">
      <intent-filter>
        <action android:name="org.unifiedpush.android.distributor.REGISTER" />
        <action android:name="org.unifiedpush.android.distributor.UNREGISTER" />
        <action android:name="org.unifiedpush.android.distributor.MESSAGE_ACK" />
        <action android:name="link.bewith.nexus.e2e.CONFIG" />
        <action android:name="link.bewith.nexus.e2e.FORWARD" />
      </intent-filter>
    </receiver>
  </application>
</manifest>
''', encoding="utf-8")
    unsigned = out / "unsigned.apk"
    aligned = out / "aligned.apk"
    signed = out / "distributor.apk"
    key = out / "distributor.keystore"
    command(tools / "aapt2", "link", "--manifest", manifest, "-I", jar, "--min-sdk-version", "26",
            "--target-sdk-version", "34", "-o", unsigned)
    with zipfile.ZipFile(unsigned, "a") as apk:
        apk.write(dex / "classes.dex", "classes.dex")
    command(tools / "zipalign", "-f", "4", unsigned, aligned)
    command("keytool", "-genkeypair", "-keystore", key, "-storepass", "android", "-keypass", "android",
            "-alias", "dist", "-keyalg", "RSA", "-keysize", "2048", "-validity", "14", "-dname", "CN=Nexus E2E")
    command(tools / "apksigner", "sign", "--ks", key, "--ks-pass", "pass:android", "--out", signed, aligned)
    return signed


class Device:
    def __init__(self, adb, serial, remote):
        self.adb_bin = adb
        self.serial = serial
        self.remote = remote

    def adb(self, *args, **options):
        return command(self.adb_bin, "-s", self.serial, *args, **options)

    def shell(self, *args, **options):
        return self.adb("shell", shlex.join(map(str, args)), **options)

    def require_clean_fixture(self):
        if self.adb("get-state") != "device":
            raise RuntimeError("ADB 测试设备未就绪")
        qemu = self.shell("getprop", "ro.boot.qemu") == "1"
        redroid = any("redroid" in self.shell("getprop", key).lower() for key in (
            "ro.product.device", "ro.product.model",
        ))
        if not (qemu or redroid) or self.shell("getprop", "ro.build.type") not in ("userdebug", "eng"):
            raise RuntimeError("需要一台专用 AOSP 或 redroid 测试设备")
        if self.shell("id", "-u") != "0":
            self.adb("root")
            self.adb("wait-for-device")
        if self.shell("id", "-u") != "0":
            raise RuntimeError("需要 adb root 读取 APK 的本机控制套接字")
        for package in (APP, VIEWER):
            if self.shell("pm", "path", package, check=False).startswith("package:"):
                raise RuntimeError("请使用未安装 Nexus 和测试查看器的专用实例")

    def nexus(self, *args, check=True):
        raw = self.shell("env", f"NEXUS_DATA_DIR={DATA}", f"{self.remote}/nexus", *args, "--json", check=check)
        try:
            return json.loads(raw)
        except json.JSONDecodeError:
            if check:
                raise RuntimeError("Android Nexus 常驻程序未返回有效 JSON") from None
            return {}

    def ui(self):
        try:
            dump = self.adb("shell", f"uiautomator dump {self.remote}/ui.xml >/dev/null && cat {self.remote}/ui.xml",
                            timeout=18, check=False)
            return ET.fromstring(dump)
        except (ET.ParseError, subprocess.TimeoutExpired):
            return None

    def tap(self, tree, predicate):
        if tree is None:
            return False
        parents = {child: parent for parent in tree.iter() for child in parent}
        for node in tree.iter("node"):
            if not any(predicate(value.strip()) for value in (node.get("text", ""), node.get("content-desc", ""))):
                continue
            clickable = node
            while clickable is not None and clickable.attrib.get("clickable") != "true":
                clickable = parents.get(clickable)
            if clickable is None or clickable.get("enabled", "true") != "true":
                continue
            bounds = re.findall(r"\d+", clickable.get("bounds", ""))
            if len(bounds) == 4:
                x1, y1, x2, y2 = map(int, bounds)
                if x2 > x1 and y2 > y1:
                    self.shell("input", "tap", (x1 + x2) // 2, (y1 + y2) // 2)
                    return True
        return False

    def wait_tap(self, description, predicate):
        wait_for(description, lambda: self.tap(self.ui(), predicate), timeout=75)

    def wait_tap_scroll(self, description, predicate):
        # 目标可能在长页面下方（发布面板变高后服务列表更靠下）：找不到就上滑一屏再找。
        def attempt():
            tree = self.ui()
            if self.tap(tree, predicate):
                return True
            height = 0
            if tree is not None:
                for node in tree.iter("node"):
                    bounds = re.findall(r"\d+", node.get("bounds", ""))
                    if len(bounds) == 4:
                        height = max(height, int(bounds[3]))
            if height > 400:
                self.shell("input", "swipe", 360, int(height * 0.8), 360, int(height * 0.3), 300)
            return None
        wait_for(description, attempt, timeout=75)


def ui_values(tree):
    if tree is None:
        return []
    return [value.strip() for node in tree.iter("node")
            for value in (node.get("text", ""), node.get("content-desc", "")) if value.strip()]


def matches_number(values, label, number):
    rendered = f"{number:,} 毫秒"
    raw = f"{number} 毫秒"
    return any(
        (value == label and any(item in (rendered, raw) for item in values[index + 1:index + 3]))
        or value in (f"{label} {rendered}", f"{label} {raw}")
        for index, value in enumerate(values)
    )


def stop_process(process):
    if process.poll() is None:
        process.terminate()
        try:
            process.wait(timeout=10)
        except subprocess.TimeoutExpired:
            process.kill()
            process.wait(timeout=5)


def host_fixture(stack, args, work, proof):
    records = []

    class Service(BaseHTTPRequestHandler):
        def do_HEAD(self):
            if self.path == "/health":
                records.append("head-health")
                time.sleep(0.15)
                self.send_response(200)
                self.end_headers()
            else:
                self.send_error(404)

        def do_GET(self):
            if self.path == "/":
                records.append("viewer-get")
                body = (proof + "\n").encode("ascii")
                self.send_response(200)
                self.send_header("Content-Type", "text/plain")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)
            else:
                self.send_error(404)

        def log_message(self, _format, *args):
            return

    http = stack.enter_context(ThreadingHTTPServer(("127.0.0.1", 0), Service))
    threading.Thread(target=http.serve_forever, daemon=True).start()
    stack.callback(http.shutdown)

    relay_log = work / "relay.log"
    with relay_log.open("w") as log:
        relay = subprocess.Popen([args.relay_bin, f"{args.relay_host}:0"], stdout=log, stderr=log)
    stack.callback(stop_process, relay)

    def relay_url():
        if relay.poll() is not None:
            raise RuntimeError("本地中继无法监听指定的公共测试地址")
        for line in relay_log.read_text(encoding="utf-8").splitlines():
            if line.startswith(f"http://{args.relay_host}:") and urlsplit(line).port:
                return line
        return None

    url = wait_for("来宾和宿主共用的本地中继已监听", relay_url, timeout=20)
    data_dir = work / "home"
    base = [args.bin, "--data-dir", data_dir]
    environment = {key: value for key, value in os.environ.items()
                   if key not in ("NEXUS_AGENT", "NEXUS_AGENT_SOCKET")}
    # R136：假推送中继在宿主机回环上，用明文 http（只在测试里允许）。
    environment["NEXUS_PUSH_ALLOW_LOOPBACK_HTTP"] = "1"
    with (work / "home.log").open("w") as log:
        home = subprocess.Popen([*base, "daemon", "--name", "home", "--relay", url,
                                 "--no-discovery", "--rendezvous", "disabled"], env=environment, stdout=log, stderr=log)
    stack.callback(stop_process, home)
    wait_for("home 常驻程序已启动", lambda: (data_dir / "ctl.sock").is_socket(), timeout=30)

    def control(*args):
        # Join codes are transient credentials. Keep command arguments and stderr out of the evidence logs.
        result = subprocess.run([*base, *args, "--json"], env=environment, capture_output=True, text=True, timeout=45)
        if result.returncode:
            raise RuntimeError(f"home 控制请求 {args[0]} 失败（退出码 {result.returncode}）")
        return json.loads(result.stdout)

    # R140：收件箱用例要以 agent 身份在 home 上发请求。
    control.base = base
    control.env = environment
    control("init", "--skip-recovery-check", "--name", "home")
    control("publish", "web", "--port", str(http.server_port), "--proto", "http")
    control("service", "health-check", "web", "--http-path", "/health")
    return url, control, records


def open_service(device, proof, records):
    device.wait_tap("打开已发布的 HTTP 服务", lambda value: value == "打开服务")

    def shows_response():
        top = device.adb("shell", "dumpsys activity activities | grep -E 'topResumedActivity|mResumedActivity'",
                         check=False)
        if "ResolverActivity" in top:
            device.tap(device.ui(), lambda val: val == VIEWER_LABEL)
            device.tap(device.ui(), lambda val: val.lower() in ("just once", "仅此一次"))
        return "viewer-get" in records and proof in ui_values(device.ui())

    # 自 R209 起 App 的「打开服务」把 http 服务映射到本机回环端口（安全上下文），查看器收到的是 127.0.0.1:<端口>。
    wait_for("Android 系统查看器显示映射到本机端口的服务内容", shows_response, timeout=75)


def type_text(device, text):
    # `input text` 不接受空格：用 %s 代替。
    device.shell("input", "text", text.replace(" ", "%s"))


def check_dns_probe(device):
    """R155：诊断页的 DNS 解析探测说明两段式名字的正确写法，并给出服务名的临时地址。"""
    device.shell("am", "start", "-n", f"{APP}/.MainActivity")
    device.wait_tap("进入诊断标签", lambda value: value == "诊断")
    for name, expected in (("home.internal", "需要写成 <服务>.home.internal"), ("web.home.internal", "198.18.")):
        device.wait_tap("聚焦 DNS 探测输入框", lambda value: value == "dns_probe_input")
        device.shell("input", "keyevent", "KEYCODE_MOVE_END", *(["KEYCODE_DEL"] * 48))
        type_text(device, name)
        device.wait_tap("开始探测", lambda value: value == "探测解析")
        wait_for(f"探测 {name} 显示“{expected}”",
                 lambda: any(expected in value for value in ui_values(device.ui())), timeout=45)


def check_terminal(device, home, work):
    """R156：手机上附着 home 的 main 会话，输入的命令在 home 上生效，结束会话后列表里没有它。"""
    proof = work / ("terminal-proof-" + secrets.token_hex(4))
    device.shell("am", "start", "-n", f"{APP}/.MainActivity")
    device.wait_tap("从底栏打开设备终端", lambda value: value == "tab_1")
    device.wait_tap("进入终端标签", lambda value: value == "终端")
    device.wait_tap("选择 home", lambda value: value == "home" or value.startswith("home 在线"))
    device.wait_tap("附着或新建 main", lambda value: value == "附着或新建")
    wait_for("终端显示已附着", lambda: "已附着" in ui_values(device.ui()), timeout=60)
    type_text(device, f"touch {proof}")
    device.shell("input", "keyevent", "KEYCODE_ENTER")
    wait_for("手机上输入的命令在 home 上执行", proof.exists, timeout=30)
    names = [item["name"] for item in home("session", "ls", "home")["sessions"]]
    assert "main" in names, names
    device.wait_tap("断开（会话继续运行）", lambda value: value.startswith("断开"))
    assert "main" in [item["name"] for item in home("session", "ls", "home")["sessions"]], "断开后会话应继续运行"
    device.wait_tap("结束会话", lambda value: value == "结束会话 main" or value == "结束会话")
    device.wait_tap("确认结束", lambda value: value == "确认结束会话 main" or value == "确认结束")
    wait_for("home 上的 main 会话已结束",
             lambda: "main" not in [item["name"] for item in home("session", "ls", "home")["sessions"]], timeout=30)


def check_inbox(device, home):
    """R140：手机是 home 的审批设备；agent 的请求挂起后，从通知同一入口打开收件箱，在收件箱里放行，
    agent 得到结果，最近的裁决里出现“单次放行”。"""
    home("device", "set-approver", "phone", "on")
    home("approval", "timeout", "3m")
    cred = home("agent", "issue", "--label", "ci", "--ttl", "1h", "--ask", "term.exec@home")["credential"]
    agent = subprocess.Popen([*home.base, "--agent", cred, "exec", "home", "--reason", "inbox-e2e", "--", "echo", "ok"],
                             env=home.env, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
    try:
        device.shell("am", "start", "-n", f"{APP}/.ManagementActivity", "--es", "section", "inbox")
        wait_for("收件箱显示 agent 的待审批单",
                 lambda: (lambda values: "收件箱" in values and any("echo ok" in v for v in values)
                          and any("理由：inbox-e2e" in v for v in values))(ui_values(device.ui())), timeout=60)
        device.wait_tap("在收件箱里放行一次", lambda value: value == "放行一次")
        out, err = agent.communicate(timeout=60)
        assert agent.returncode == 0 and out == "ok\n", f"agent 没有得到放行：{agent.returncode} {err[-400:]}"
        # WebView 里折叠线以下的节点不在 UIAutomator 树里：没看到就往下滑一屏再看。
        def recent_shows_approved_once():
            # WebView 可能把一行的几段文字并成一个节点，按包含比较。
            if any("单次放行" in value for value in ui_values(device.ui())):
                return True
            device.shell("input", "swipe", "540", "1500", "540", "600", "300")
            return False
        recent = home("inbox")
        assert "approved_once" in json.dumps(recent), f"home 的最近结局里没有单次放行：{recent}"
        wait_for("最近的裁决里出现单次放行", recent_shows_approved_once, timeout=60)
    finally:
        stop_process(agent)


def agent_capture(home, cred, kind):
    return subprocess.Popen([*home.base, "--agent", cred, "sensor", "capture", "phone", kind, "--json"],
                            env=home.env, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)


def check_sensors(device, home):
    """R141：默认关闭时立即失败；打开定位并对 agent 开放后，经手机上的单次放行得到一次定位。"""
    cred = home("agent", "issue", "--label", "cam", "--ttl", "1h", "--grant", "sensor.*@phone")["credential"]
    # 默认全部关闭：立即失败并说明原因（不排队、手机上不出现审批单）。
    started = time.monotonic()
    first = agent_capture(home, cred, "location")
    out, err = first.communicate(timeout=60)
    assert first.returncode == 105 and "没有开放定位" in err, f"默认关闭时应立即拒绝：{first.returncode} {err[-400:]}"
    assert time.monotonic() - started < 30, "默认关闭时应立即失败，不等待审批"
    assert not device.nexus("approval", "ls")["approvals"], "默认关闭时手机上不应出现审批单"

    # 在「安全 → 手机传感器」页打开单次定位；开放给 cam 用设备上的命令行（WebView 输入框不稳定）。
    device.shell("am", "start", "-n", f"{APP}/.ManagementActivity", "--es", "section", "sensors")
    wait_for("手机传感器页显示默认全部关闭", lambda: (lambda values: any("默认全部关闭" in v for v in values)
                                                and any("单次定位" in v for v in values))(ui_values(device.ui())), timeout=60)

    def tapped_location_on():
        tree = device.ui()
        if device.tap(tree, lambda value: value == "打开单次定位（一次）"):
            return True
        device.shell("input", "swipe", "360", "2400", "360", "900", "300")
        return False

    wait_for("点“打开单次定位”", tapped_location_on, timeout=60)
    wait_for("定位已打开", lambda: any(k["kind"] == "location" and k["enabled"]
                                       for k in device.nexus("sensor", "status")["kinds"]), timeout=30)
    device.nexus("sensor", "set", "location", "--allow", "cam")
    device.shell("cmd", "location", "set-location-enabled", "true", check=False)
    device.adb("emu", "geo", "fix", "121.4737", "31.2304", check=False)
    wait_for("App 报告能定位", lambda: any(k["kind"] == "location" and k["available"]
                                         for k in device.nexus("sensor", "status")["kinds"]), timeout=30)

    agent = agent_capture(home, cred, "location")
    try:
        device.shell("am", "start", "-n", f"{APP}/.ManagementActivity", "--es", "section", "inbox")
        wait_for("收件箱显示手机传感器的审批单", lambda: (lambda values: any("手机传感器" in v for v in values)
                                                       and any("定位（一次）" in v for v in values))(ui_values(device.ui())), timeout=60)
        values = ui_values(device.ui())
        assert not any("放行 10 分钟" in v for v in values), "手机传感器的审批单不应提供限时放行"
        device.wait_tap("在收件箱里放行一次", lambda value: value == "放行一次")
        # 采集页由 App 打开；模拟器的 GPS 要有新的位置才回应单次定位。
        deadline = time.monotonic() + 90
        while agent.poll() is None and time.monotonic() < deadline:
            device.adb("emu", "geo", "fix", "121.4737", "31.2304", check=False)
            time.sleep(3)
        out, err = agent.communicate(timeout=30)
        assert agent.returncode == 0, f"agent 没有得到定位：{agent.returncode} {err[-400:]}"
        v = json.loads(out)
        assert v["kind"] == "location" and abs(v["lat"] - 31.2304) < 0.01 and abs(v["lon"] - 121.4737) < 0.01, v
        print(json.dumps({"sensor_location": {"lat": v["lat"], "lon": v["lon"]}}, ensure_ascii=False), flush=True)
    finally:
        stop_process(agent)
    cache = device.shell("ls", f"/data/data/{APP}/cache", check=False)
    assert "sensor-" not in cache, f"采集文件不应留在手机上：{cache}"
    audit = device.nexus("audit")
    assert any(e.get("capability") == "sensor.location" and e.get("outcome") == "approved"
               for e in audit.get("events", [])), "手机审计里应有单次放行的定位"


def push_relay(stack):
    """R136：宿主机回环上的假推送中继（UnifiedPush 推送地址），记下收到的完整请求。"""
    received = []

    class Relay(BaseHTTPRequestHandler):
        def do_POST(self):
            body = self.rfile.read(int(self.headers.get("Content-Length", "0")))
            received.append((self.requestline + "\n" + str(self.headers), body.decode("utf-8", "replace")))
            self.send_response(201)
            self.send_header("Content-Length", "0")
            self.end_headers()

        def log_message(self, _format, *args):
            return

    server = stack.enter_context(ThreadingHTTPServer(("127.0.0.1", 0), Relay))
    threading.Thread(target=server.serve_forever, daemon=True).start()
    stack.callback(server.shutdown)
    return f"http://127.0.0.1:{server.server_port}/up/e2eTok", received


def node_enabled(device, desc):
    tree = device.ui()
    if tree is None:
        return None
    for node in tree.iter("node"):
        if node.get("content-desc", "") == desc:
            return node.get("enabled", "true") == "true"
    return None


def home_doctor(home, name):
    result = subprocess.run([*home.base, "doctor", "--json"], env=home.env, capture_output=True, text=True, timeout=60)
    checks = json.loads(result.stdout)["checks"]
    return next((c for c in checks if c["name"] == name), None)


def check_push(device, home, args, work, stack):
    """R136：推送唤醒的开关、不可用说明、经 UnifiedPush 广播协议的唤醒与关闭。"""
    home("device", "set-approver", "phone", "on")
    home("approval", "timeout", "3m")
    # 没有分发器：页面说明推送不可用，打开按钮置灰；home 的 doctor 说明 phone 没有登记推送。
    device.shell("am", "start", "-n", f"{APP}/.PushWakeActivity")
    wait_for("推送唤醒页说明没有分发器", lambda: (lambda values: any("没有找到 UnifiedPush 分发器" in v for v in values)
                                             and any("官方推送中继未部署" in v for v in values))(ui_values(device.ui())), timeout=60)
    assert node_enabled(device, "r136_enable") is False, "没有分发器时“打开推送唤醒”应置灰"
    hint = home_doctor(home, "push")
    assert hint and "推送不可用" in hint["detail"] and "phone" in hint["detail"], hint

    # 装上假分发器，推送地址指向宿主机上的假推送中继；在页面上打开推送。
    url, received = push_relay(stack)
    device.adb("install", "-g", build_distributor(args.sdk, args.build_tools, work), timeout=180)
    stack.callback(device.adb, "uninstall", DISTRIBUTOR, check=False)
    device.shell("am", "broadcast", "-n", f"{DISTRIBUTOR}/.FakeDistributor", "-a", "link.bewith.nexus.e2e.CONFIG",
                 "--es", "endpoint", url)
    device.shell("am", "start", "-n", f"{APP}/.PushWakeActivity")
    device.wait_tap("打开推送唤醒", lambda value: value == "r136_enable")
    wait_for("home 收到 phone 的推送登记",
             lambda: any(t["device"] == "phone" for t in home("push", "status")["targets"]), timeout=60)
    assert device.nexus("push", "status")["enabled"] is True

    # 命中 ask：home 向推送地址发句柄；假分发器把它按 MESSAGE 投给 App，App 认出句柄。
    cred = home("agent", "issue", "--label", "pushbot", "--ttl", "1h", "--ask", "term.exec@home")["credential"]
    agent = subprocess.Popen([*home.base, "--agent", cred, "exec", "home", "--reason", "r136-reason", "--", "echo", "r136-cmd"],
                             env=home.env, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
    try:
        wait_for("假推送中继收到唤醒", lambda: bool(received), timeout=60)
        head, body = received[0]
        seen = head + body
        for secret in ("pushbot", "r136-cmd", "r136-reason", "term.exec", "home", "phone"):
            assert secret not in seen, f"推送里出现了 {secret!r}"
        assert re.fullmatch(r"[0-9a-f]{64}", body), f"推送内容应当只是唤醒句柄：{body!r}"
        device.shell("am", "broadcast", "-n", f"{DISTRIBUTOR}/.FakeDistributor", "-a", "link.bewith.nexus.e2e.FORWARD",
                     "--es", "message", body)
        wait_for("App 认出唤醒句柄", lambda: device.nexus("push", "status").get("last_wake_ms") is not None, timeout=60)
        ticket = wait_for("手机取回审批单", lambda: next(iter(device.nexus("approval", "ls")["approvals"]), None), timeout=60)
        device.nexus("approval", "approve", ticket["id"])
        out, err = agent.communicate(timeout=60)
        assert agent.returncode == 0 and out == "r136-cmd\n", f"agent 没有得到放行：{agent.returncode} {err[-400:]}"
    finally:
        stop_process(agent)
    audit = home("audit")
    assert any(e.get("capability") == "approval.push" and e.get("outcome") == "allow" for e in audit["events"]), "home 应记下已发推送"

    # 关闭推送：home 删除登记，手机不再认旧句柄。
    device.shell("am", "start", "-n", f"{APP}/.PushWakeActivity")
    device.wait_tap("关闭推送唤醒", lambda value: value == "r136_disable")
    # The existing home-unregister acceptance window remains 60 seconds.
    # Sample only fixed status scalars; never print endpoint, token, handle or UI text.
    began = time.monotonic()
    deadline = began + 60
    observed = {"phone_enabled": None, "home_has_phone": None, "old_handle_known": None,
                "first_local_disabled_ms": None, "first_home_absent_ms": None,
                "old_handle_checked_ms": None}

    def elapsed_ms():
        return int((time.monotonic() - began) * 1000)

    def sample_disable():
        phone = device.nexus("push", "status", check=False)
        enabled = phone.get("enabled")
        observed["phone_enabled"] = enabled if type(enabled) is bool else None
        if enabled is False and observed["first_local_disabled_ms"] is None:
            observed["first_local_disabled_ms"] = elapsed_ms()
        # Read home independently even when the phone has not yet applied disable.
        observed["home_has_phone"] = any(t["device"] == "phone" for t in home("push", "status")["targets"])
        if observed["home_has_phone"] is False and observed["first_home_absent_ms"] is None:
            observed["first_home_absent_ms"] = elapsed_ms()
        # Once local disable is observed, make the original old-handle check.
        # Do not send the old handle while status is still enabled or unknown.
        if enabled is False and observed["old_handle_checked_ms"] is None:
            if time.monotonic() >= deadline:
                return False
            wake = device.nexus("push", "wake", body)
            known = wake.get("known")
            observed["old_handle_checked_ms"] = elapsed_ms()
            observed["old_handle_known"] = known if type(known) is bool else None
            assert known is False, "关闭推送后旧句柄应失效"
        return (observed["phone_enabled"] is False and observed["home_has_phone"] is False
                and observed["old_handle_known"] is False and time.monotonic() < deadline)

    try:
        wait_for("手机核心关闭且旧句柄失效、home 删除 phone 登记", sample_disable,
                 timeout=max(0, deadline - time.monotonic()))
        assert time.monotonic() < deadline, "关闭推送验收超过原有60秒"
    except Exception:
        # Failure-time read-only snapshots are supplemental, never acceptance or retry.
        diag = dict(observed, elapsed_ms=elapsed_ms())
        try:
            phone = device.nexus("push", "status", check=False)
            enabled = phone.get("enabled")
            diag["failure_phone_enabled"] = enabled if type(enabled) is bool else None
            nodes = phone.get("nodes")
            if isinstance(nodes, list):
                diag["failure_phone_node_count"] = len(nodes)
                diag["failure_phone_registered_count"] = sum(n.get("registered") is True for n in nodes)
                diag["failure_phone_error_count"] = sum(isinstance(n.get("error"), str) and bool(n["error"]) for n in nodes)
        except Exception:
            diag["phone_status_unavailable"] = True
        try:
            diag["failure_home_has_phone"] = any(t["device"] == "phone" for t in home("push", "status")["targets"])
            diag["home_push_audit"] = [
                {"capability": e.get("capability"),
                 "outcome": e.get("outcome") if e.get("outcome") in ("allow", "deny") else "other"}
                for e in home("audit")["events"]
                if e.get("capability") in ("approval.push.register", "approval.push.unregister")
            ][-12:]
        except Exception:
            diag["home_status_unavailable"] = True
        try:
            diag["disable_button_enabled"] = node_enabled(device, "r136_disable")
        except Exception:
            diag["ui_status_unavailable"] = True
        print(json.dumps({"push_disable_failure": diag}, ensure_ascii=False), flush=True)
        raise
    print(json.dumps({"push_disable_observation": dict(observed, elapsed_ms=elapsed_ms())},
                     ensure_ascii=False), flush=True)
    print(json.dumps({"push_wake": {"relay_requests": len(received)}}, ensure_ascii=False), flush=True)


def run(args, work):
    proof = "nexus-management-" + secrets.token_hex(8)
    remote = "/data/local/tmp/" + proof
    device = Device(args.adb, args.serial, remote)
    device.require_clean_fixture()
    viewer = build_viewer(args.sdk, args.build_tools, work)
    with ExitStack() as stack:
        relay, home, records = host_fixture(stack, args, work, proof)
        device.shell("mkdir", remote)
        stack.callback(device.shell, "rm", "-r", remote, check=False)
        for apk, package in ((args.apk, APP), (viewer, VIEWER)):
            device.adb("install", "-g", apk, timeout=180)
            stack.callback(device.adb, "uninstall", package, check=False)
        device.adb("push", args.android_bin, f"{remote}/nexus")
        device.shell("chmod", "755", f"{remote}/nexus")
        previous_size = re.search(r"Override size:\s*(\d+x\d+)", device.shell("wm", "size"))
        device.shell("wm", "size", "720x3400")
        stack.callback(device.shell, "wm", "size", previous_size[1] if previous_size else "reset", check=False)
        device.shell("input", "keyevent", "KEYCODE_WAKEUP")
        device.shell("wm", "dismiss-keyguard", check=False)
        device.shell("appops", "set", APP, "ACTIVATE_VPN", "allow")
        device.shell("am", "start", "-n", f"{APP}/.Automation", "--es", "name", "phone",
                     "--es", "relay", relay, "--ez", "discovery", "false", "--es", "rendezvous", "disabled")
        wait_for("Android VPN 核心已启动", lambda: bool(device.nexus("status", check=False).get("name")), timeout=45)

        code = device.nexus("join")["code"]
        home("device", "approve", code, "--name", "phone")

        def observed_home():
            status = device.nexus("status", "home", check=False)
            return status if (status.get("online") and status.get("path") in ("direct", "relay")
                              and isinstance(status.get("rtt_ms"), int)) else None

        status = wait_for("Android 看到已授权的 home 和实际链路数据", observed_home, timeout=100)
        device.wait_tap("从底栏进入真实的设备终端界面", lambda value: value == "tab_1")
        device.wait_tap("选择远端 home", lambda value: value == "home" or value.startswith("home 在线"))
        def matching_path():
            labels = ui_values(device.ui())
            sample = observed_home()
            if not sample:
                return None
            kind = "直连" if sample["path"] == "direct" else "中继"
            return sample if kind in labels and "链路详情" in labels else None

        status = wait_for("界面显示与 CLI 一致的 home 传输类型和链路详情", matching_path, timeout=60)
        device.wait_tap_scroll("选择 home/web", lambda value: value == "web" or value.startswith("web HTTP"))
        assert "head-health" not in records, "页面读取缓存时不应发送探测请求"

        # Use the actual WebView's visible bounds, not the screen's configured
        # size or a clipped accessibility rectangle. Keep one explicit click;
        # a coordinate dispatch alone is not proof that the probe was accepted.
        seen = {}

        def bounds(node):
            values = re.findall(r"-?\d+", node.get("bounds", ""))
            return tuple(map(int, values)) if len(values) == 4 else None

        def tap_health_check():
            tree = device.ui()
            seen["tree"] = tree
            if tree is None:
                return False
            nodes = list(tree.iter("node"))
            box = next((bounds(node) for node in nodes
                        if node.get("class") == "android.webkit.WebView" and bounds(node)), None)
            if not box or box[3] - box[1] < 80:
                return False
            x1, y1, x2, y2 = box
            for node in nodes:
                if "检查服务" not in (node.get("text", "").strip(), node.get("content-desc", "").strip()):
                    continue
                b = bounds(node)
                seen["button_bounds"] = b
                if not b:
                    continue
                l, t, r, bottom = b
                left, top, right, visible_bottom = max(x1, l), max(y1, t), min(x2, r), min(y2, bottom)
                if (node.get("clickable") == "true" and node.get("enabled") == "true"
                        and r > l and bottom > t
                        and right - left >= 24 and visible_bottom - top >= 24):
                    device.shell("input", "tap", (left + right) // 2, (top + visible_bottom) // 2)
                    print(f"服务检查按钮实际 WebView 内可见点击 bounds={b}, intersection={(left, top, right, visible_bottom)}", flush=True)
                    return True
            # An offscreen WebView node may be reported as [0,0][0,0];
            # it provides no direction. The exact AOSP failure artifact
            # showed this sentinel while the screen was already at the top.
            # Reset towards the top (bounded), then search down through the
            # actual WebView until a fresh, clickable visible intersection.
            attempts = seen.get("scroll_attempts", 0)
            if attempts >= 24:
                return False
            seen["scroll_attempts"] = attempts + 1
            direction = "up" if attempts < 4 else "down"
            x = (x1 + x2) // 2
            top, bottom = y1 + (y2 - y1) // 5, y2 - (y2 - y1) // 5
            start, end = (bottom, top) if direction == "down" else (top, bottom)
            device.shell("input", "swipe", x, start, x, end, 400)
            return False

        def health_observation():
            health = device.nexus("service", "health", "home/web", check=False)
            seen["health"] = health
            if health.get("state") != "observed":
                return None
            if health.get("reachable") is not True:
                raise RuntimeError(f"健康检查报告失败（{health.get('error') or '未知'}）")
            return health

        try:
            wait_for("用户触发服务健康检查", tap_health_check, timeout=75)
            wait_for("界面已进入检查中或宿主收到真实 HEAD 请求",
                     lambda: records.count("head-health") > 0 or "检查中…" in ui_values(device.ui()), timeout=25)
            health = wait_for("CLI 读到界面触发的健康检查", health_observation, timeout=45)
        except RuntimeError:
            # Synthetic fixture only. Preserve evidence without retrying a potentially
            # accepted probe or pretending a successful adb tap is an HTTP request.
            last = seen.get("health", {})
            print("健康检查超时诊断:", {
                "head_requests": records.count("head-health"),
                "scroll_attempts": seen.get("scroll_attempts", 0),
                "button_bounds": seen.get("button_bounds"),
                "cli_state": last.get("state"),
                "cli_reachable": last.get("reachable"),
                "cli_error": last.get("error"),
                "visible_labels": [v for v in ui_values(device.ui())
                                   if "检查" in v or "服务" in v or "耗时" in v][:25],
            }, flush=True)
            evidence = ROOT / "target" / "android-m1"
            evidence.mkdir(parents=True, exist_ok=True)
            case = "push" if args.check_push else "sensors" if args.check_sensors else "inbox" if args.check_inbox else "management"
            png = f"{device.remote}/health-failure.png"
            device.shell("screencap", "-p", png, check=False)
            device.adb("pull", png, evidence / f"health-{case}-failure.png", check=False)
            raw = device.adb("shell", f"uiautomator dump {device.remote}/ui.xml >/dev/null && cat {device.remote}/ui.xml",
                             timeout=18, check=False)
            (evidence / f"health-{case}-failure.xml").write_text(raw)
            raise
        assert records.count("head-health") == 1, records
        assert health["connect_ms"] is not None and health["ttfb_ms"] >= 100 and health["total_ms"] >= health["ttfb_ms"], health

        def times():
            values = ui_values(device.ui())
            return all(matches_number(values, label, health[key]) for label, key in (
                ("服务连接耗时", "connect_ms"), ("HTTP 首字节耗时", "ttfb_ms"), ("HTTP 总耗时", "total_ms"),
            )) and any(
                value == "节点往返时间" and any(re.fullmatch(r"[\d,.]+ 毫秒", item) for item in values[index + 1:index + 3])
                or re.fullmatch(r"节点往返时间\s+[\d,.]+ 毫秒", value)
                for index, value in enumerate(values)
            )

        wait_for("界面服务耗时与结构化 CLI 一致，并有独立的节点 RTT 字段", times, timeout=65)
        print(json.dumps({"path": status["path"], "node_rtt_ms": status["rtt_ms"],
                          **{key: health[key] for key in ("connect_ms", "ttfb_ms", "total_ms", "observed_at")}},
                         ensure_ascii=False), flush=True)
        if args.check_push:
            check_push(device, home, args, work, stack)
            if args.push_only:
                return
        if args.check_sensors:
            check_sensors(device, home)
            if args.sensors_only and not args.check_inbox:
                return
        if args.check_inbox:
            check_inbox(device, home)
            if args.inbox_only:
                # CI 的 AOSP 镜像没有能打开 web.home.internal 的系统查看器，收件箱用例只跑到这里。
                return
        open_service(device, proof, records)
        if args.check_dns_probe:
            check_dns_probe(device)
        if args.check_terminal:
            check_terminal(device, home, work)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--serial", required=True, help="未安装 Nexus 的专用 AOSP 或 redroid 实例")
    parser.add_argument("--relay-host", required=True, type=IPv4Address,
                        help="宿主机所绑定且 Android 来宾可直接访问的同一 IPv4 地址")
    parser.add_argument("--sdk", type=Path, default=os.environ.get("ANDROID_HOME", Path.home() / "android-sdk"))
    parser.add_argument("--build-tools", type=Path, default=os.environ.get("ANDROID_BUILD_TOOLS"))
    parser.add_argument("--adb", type=Path, help="ADB 可执行文件，默认优先使用 Android SDK 中的版本")
    parser.add_argument("--apk", type=Path, default=ROOT / "target/android/nexus-debug.apk")
    parser.add_argument("--bin", type=Path, default=ROOT / "target/release/nexus")
    parser.add_argument("--android-bin", type=Path, default=ROOT / "target/android/x86_64/nexus")
    parser.add_argument("--relay-bin", type=Path, default=ROOT / "target/release/examples/local_relay")
    parser.add_argument("--check-dns-probe", action="store_true", help="另外验收诊断页的 DNS 解析探测（R155）")
    parser.add_argument("--check-terminal", action="store_true", help="另外验收管理页的终端标签（R156）")
    parser.add_argument("--check-inbox", action="store_true", help="另外验收收件箱：从通知入口打开并放行审批单（R140）")
    parser.add_argument("--check-sensors", action="store_true",
                        help="另外验收手机传感器：默认关闭立即失败，打开定位后经单次放行得到一次定位（R141）")
    parser.add_argument("--sensors-only", action="store_true", help="和 --check-sensors 一起用：传感器验收后结束")
    parser.add_argument("--check-push", action="store_true",
                        help="另外验收推送唤醒：不可用说明、经假 UnifiedPush 分发器登记与唤醒、关闭后句柄失效（R136）")
    parser.add_argument("--push-only", action="store_true", help="和 --check-push 一起用：推送唤醒验收后结束")
    parser.add_argument("--inbox-only", action="store_true", help="和 --check-inbox 一起用：收件箱验收后结束，不打开系统查看器")
    args = parser.parse_args()
    for key in ("apk", "bin", "android_bin", "relay_bin", "sdk"):
        setattr(args, key, getattr(args, key).resolve(strict=True))
    if args.adb is None:
        sdk_adb = args.sdk / "platform-tools/adb"
        args.adb = sdk_adb if sdk_adb.is_file() else shutil.which("adb")
    if args.adb is None:
        parser.error("找不到 adb，请用 --adb 指定位置")
    if args.build_tools is None:
        installed = [path for path in (args.sdk / "build-tools").glob("*")
                     if path.is_dir() and re.fullmatch(r"\d+\.\d+\.\d+", path.name)]
        if not installed:
            parser.error("找不到 Android Build Tools，请用 --build-tools 指定位置")
        args.build_tools = max(installed, key=lambda path: tuple(map(int, path.name.split("."))))
    if args.relay_host.is_loopback or args.relay_host.is_unspecified or args.relay_host.is_multicast:
        parser.error("--relay-host 必须是 Android 可以访问的宿主机单播地址")
    with tempfile.TemporaryDirectory(prefix="nexus-android-management-") as directory:
        run(args, Path(directory))


if __name__ == "__main__":
    main()
