#!/usr/bin/env python3
"""Android 14 容器（redroid）审批入网、WebView 管理界面与撤销 fail-closed 实测（R122、R123）。

验证范围：
  - 宿主机运行真实 `nexus discovery serve --mode self-hosted`、`local_relay`、以及 Linux `admin` 常驻程序；
  - Android 14 容器安装最新编译的 `nexus.apk`（内嵌含“入网审批”标签页的 React 管理界面与 `libnexus_android.so`）；
  - Android 节点提交 PoP 入网申请（`--platform android`）；
  - 在 Android 底栏“安全设置”打开真实 WebView 的“入网审批”，确认展示“官方生产默认服务尚未部署”，
    点击“检查本机审批状态”经 WebMessagePort + JNI 读出本机待审批的 SAS 校验串与公钥指纹；
  - 宿主机管理员拉取队列核对 SAS/指纹后批准；
  - 在 Android WebView 观察申请自动校验授权并加入网络；
  - 验证 Android 与宿主机 admin 跨容器连通并完成真实 HTTP 服务探测；
  - 宿主机管理员撤销 Android 设备，验证 Android 立即 fail-closed（返回 105 / denied）。

注：本测试运行于 Android 14 容器（redroid），标注为 PASS(android-container)，不等同于真机实测。
用法：python3 tools/android_enrollment_e2e.py --serial 127.0.0.1:5555 --relay-host <宿主机可达IP>
      --apk target/android/nexus-debug.apk --bin /var/tmp/nexus-target/debug/nexus
      --android-bin target/android/x86_64/nexus --relay-bin /var/tmp/nexus-target/debug/examples/local_relay
可加 --delegated-notice 实测委托通知；此脚本会卸载测试设备上的 Nexus，只能运行在专用容器/模拟器。
"""
# covers: R122, R123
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
import socket
import subprocess
import sys
import tempfile
import threading
import time
from urllib.parse import urlsplit
import urllib.request
import xml.etree.ElementTree as ET

ROOT = Path(__file__).resolve().parent.parent
APP = "link.bewith.nexus"
DATA = f"/data/data/{APP}/files"


def command(*args, check=True, timeout=60):
    res = subprocess.run(list(map(str, args)), capture_output=True, text=True, timeout=timeout)
    if check and res.returncode != 0:
        raise RuntimeError(
            f"命令失败（{res.returncode}）：{' '.join(map(str, args))}\nSTDOUT: {res.stdout}\nSTDERR: {res.stderr}"
        )
    return res.stdout.strip()


def wait_for(what, pred, timeout=60.0, interval=0.5):
    deadline = time.monotonic() + timeout
    last_err = None
    while True:
        try:
            v = pred()
            if v:
                return v
        except Exception as e:  # noqa: BLE001
            last_err = e
        if time.monotonic() > deadline:
            raise RuntimeError(f"超时未就绪：{what}（最后错误：{last_err}）")
        time.sleep(interval)


def stop_process(proc):
    if proc is None or proc.poll() is not None:
        return
    proc.terminate()
    try:
        proc.wait(timeout=10)
    except subprocess.TimeoutExpired:
        proc.kill()
        proc.wait(timeout=5)


def pick_free_port(host):
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind((host, 0))
        return s.getsockname()[1]


def enrollment_network_diagnostic(device, stage, discovery_url, relay_host):
    """Read-only isolated fixture observation; emit fixed categories, never raw dumps."""
    if stage not in ("PRE_AUTOMATION", "PRE_REQUEST", "REQUEST_FAILURE"):
        raise ValueError("unknown enrollment diagnostic stage")
    endpoint = urlsplit(discovery_url)
    if (endpoint.scheme != "http" or endpoint.hostname != str(IPv4Address(relay_host))
            or endpoint.port is None or endpoint.username is not None
            or endpoint.password is not None or endpoint.path or endpoint.query or endpoint.fragment):
        raise ValueError("not an exact local fixture discovery endpoint")

    def emit(key, value):
        print(f"ENROLL_DIAG {stage} {key} {value}", flush=True)

    try:
        dump = device.shell("dumpsys", "connectivity", timeout=5)
        active = re.search(r"Active default network:\s*(\d+)", dump)
        rows = [line for line in dump.splitlines() if "NetworkAgentInfo{" in line]
        row = next((line for line in rows if active and f"network{{{active[1]}}}" in line), "")
        kind = next((kind for kind in ("WIFI", "MOBILE", "CELLULAR", "ETHERNET", "VPN")
                     if re.search(r"ni\{" + kind + r"(?:\[[^]]+\])? CONNECTED", row)), "UNKNOWN")
        emit("DEFAULT", kind if active else "NONE")
        emit("VALIDATION", ("YES" if re.search(r"\bVALIDATED\b", row) else "NOT_OBSERVED") if row else "UNKNOWN")
        emit("VPN", "OBSERVED" if any("ni{VPN CONNECTED" in line for line in rows) else "NOT_OBSERVED")
    except (RuntimeError, OSError, subprocess.TimeoutExpired):
        emit("CONNECTIVITY", "UNAVAILABLE")

    try:
        route = device.shell("ip", "-4", "route", "get", endpoint.hostname, timeout=5)
        match = re.search(r"\bdev ([a-zA-Z0-9_-]+)", route)
        iface = match[1] if match else ""
        kind = next((kind for kind, prefix in (("WIFI", "wlan"), ("CELLULAR", "rmnet"),
                    ("ETHERNET", "eth"), ("VPN", "tun")) if iface.startswith(prefix)), "UNKNOWN")
        emit("ADB_SHELL_ROUTE", kind)
    except (RuntimeError, OSError, subprocess.TimeoutExpired) as error:
        emit("ADB_SHELL_ROUTE", "NO_ROUTE" if re.search(r"Network is unreachable|No route to host|ENETUNREACH", str(error)) else "UNAVAILABLE")

    # Only after a failed request, check the exact host fixture listener; no
    # client-side probing or warming, no HTTP body or credentials.
    if stage == "REQUEST_FAILURE":
        try:
            with socket.create_connection((endpoint.hostname, endpoint.port), timeout=2):
                emit("HOST_FIXTURE_TCP", "CONNECTED")
        except OSError:
            emit("HOST_FIXTURE_TCP", "UNAVAILABLE")


def enrollment_failure_category(error):
    """Do not include the signed invitation or arbitrary error text."""
    if isinstance(error, subprocess.TimeoutExpired):
        return "CLI_TIMEOUT"
    value = str(error)
    for category, pattern in (
        ("NETWORK_UNREACHABLE", r"Network is unreachable|ENETUNREACH"),
        ("NO_ROUTE", r"No route to host|EHOSTUNREACH"),
        ("CONNECTION_REFUSED", r"Connection refused|ECONNREFUSED"),
        ("TIMED_OUT", r"timed out|ETIMEDOUT"),
    ):
        if re.search(pattern, value, re.I):
            return category
    return "OTHER"


def observed_enrollment_request(device, invite, discovery_url, relay_host):
    if os.environ.get("NEXUS_ENROLL_PRE_DIAG") == "1":
        safe_enrollment_network_diagnostic(device, "PRE_REQUEST", discovery_url, relay_host)
    try:
        return device.nexus("enroll", "request", invite, "--name", "phone", "--platform", "android")
    except (RuntimeError, OSError, subprocess.TimeoutExpired) as error:
        category = enrollment_failure_category(error)
        safe_enrollment_network_diagnostic(device, "REQUEST_FAILURE", discovery_url, relay_host)
        raise RuntimeError("Android enrollment request failed: " + category) from None


def safe_enrollment_network_diagnostic(device, stage, discovery_url, relay_host):
    # An observation failure must not replace the original product failure.
    try:
        enrollment_network_diagnostic(device, stage, discovery_url, relay_host)
    except (ValueError, RuntimeError, OSError, subprocess.TimeoutExpired):
        print(f"ENROLL_DIAG {stage} OBSERVATION UNAVAILABLE", flush=True)


class Device:
    def __init__(self, adb, serial, remote):
        self.adb_bin = str(adb)
        self.serial = serial
        self.remote = remote

    def adb(self, *args, check=True, timeout=60):
        return command(self.adb_bin, "-s", self.serial, *args, check=check, timeout=timeout)

    def shell(self, *args, check=True, timeout=60):
        return self.adb("shell", shlex.join(map(str, args)), check=check, timeout=timeout)

    def nexus_raw(self, *args, timeout=45, data_dir=DATA, json_flag=True):
        return subprocess.run(
            [
                self.adb_bin, "-s", self.serial, "shell",
                shlex.join(["env", f"NEXUS_DATA_DIR={data_dir}", f"{self.remote}/nexus", *args, *(["--json"] if json_flag else [])]),
            ],
            capture_output=True,
            text=True,
            timeout=timeout,
        )

    def nexus(self, *args, check=True, timeout=45, data_dir=DATA, json_flag=True):
        p = self.nexus_raw(*args, timeout=timeout, data_dir=data_dir, json_flag=json_flag)
        if check and p.returncode != 0:
            raise RuntimeError(
                f"Android nexus {' '.join(args)} 失败（{p.returncode}）\nSTDOUT: {p.stdout}\nSTDERR: {p.stderr}"
            )
        raw = p.stdout.strip()
        try:
            return json.loads(raw)
        except json.JSONDecodeError:
            if check:
                raise RuntimeError(f"Android nexus 未返回有效 JSON：{raw}\nSTDERR: {p.stderr}") from None
            return {}

    def ui(self, timeout=20):
        try:
            dump = self.adb(
                "shell",
                f"uiautomator dump {self.remote}/ui.xml >/dev/null && cat {self.remote}/ui.xml",
                timeout=timeout,
                check=False,
            )
            idx = dump.find("<")
            if idx < 0:
                return None
            return ET.fromstring(dump[idx:])
        except (ET.ParseError, subprocess.TimeoutExpired):
            return None

    def ui_values(self):
        tree = self.ui()
        if tree is None:
            return []
        return [
            value.strip()
            for node in tree.iter("node")
            for value in (node.get("text", ""), node.get("content-desc", ""))
            if value.strip()
        ]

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
            target = clickable if clickable is not None else node
            if target.get("enabled", "true") != "true":
                continue
            bounds = re.findall(r"\d+", target.get("bounds", ""))
            if len(bounds) == 4:
                x1, y1, x2, y2 = map(int, bounds)
                if x2 > x1 and y2 > y1:
                    self.shell("input", "tap", (x1 + x2) // 2, (y1 + y2) // 2)
                    return True
        return False

    def wait_tap(self, what, predicate, timeout=60):
        wait_for(what, lambda: self.tap(self.ui(), predicate), timeout=timeout, interval=1.0)

    def wait_tap_scrolling(self, what, predicate, timeout=30):
        # An element that appears below the fold when a panel expands (the
        # delegated inbox list on the 320x640 emulator) is absent from the
        # accessibility tree until scrolled into view, so waiting in place
        # can never succeed. Scroll down in small steps between attempts;
        # if the label is already visible but not tappable (e.g. disabled),
        # wait in place instead of scrolling past it.
        deadline = time.monotonic() + timeout
        match = re.findall(r"(\d+)x(\d+)", self.shell("wm", "size", check=False))
        width, height = map(int, match[-1]) if match else (320, 640)
        while True:
            tree = self.ui()
            if self.tap(tree, predicate):
                return
            if time.monotonic() > deadline:
                raise RuntimeError(f"超时未就绪：{what}（可见文本：{self.ui_values()[:40]}）")
            visible = tree is not None and any(
                predicate(value.strip())
                for node in tree.iter("node")
                for value in (node.get("text", ""), node.get("content-desc", ""))
                if value.strip()
            )
            if visible:
                time.sleep(1.0)
                continue
            # 使用与 open_delegated_inbox 相同、已在安全页内嵌 WebView 验证可滚动的手势幅度，
            # 避免 20% 短距离慢滑在嵌套原生容器中被吞掉或每轮滚动量过小。
            self.shell(
                "input", "swipe", width // 2, height * 4 // 5, width // 2, height * 2 // 5, 400,
                check=False,
            )
            time.sleep(0.8)

    @staticmethod
    def _visible_bounds(node, pane_bounds=None):
        match = re.fullmatch(r"\[(-?\d+),(-?\d+)\]\[(-?\d+),(-?\d+)\]", node.get("bounds", ""))
        if not match:
            return None
        a, b, c, d = map(int, match.groups())
        if pane_bounds is not None:
            x1, y1, x2, y2 = pane_bounds
            a, b, c, d = max(a, x1), max(b, y1), min(c, x2), min(d, y2)
        return (a, b, c, d) if c > a and d > b else None

    def wait_delegated_control(self, what, label, *, tap, timeout, direction="down"):
        """Positive accessible target in the real Security WebView, not the native header."""
        deadline = time.monotonic() + timeout
        attempted = set()
        flags = {"security": False, "webview": False, "enrollment": False, "label": False, "visible": False, "enabled": False}
        while time.monotonic() < deadline:
            tree = self.ui(timeout=min(10, max(0.1, deadline - time.monotonic())))
            if tree is None or not any(
                node.get("content-desc") == "m1_subtitle" and node.get("text") == "安全"
                and self._visible_bounds(node) for node in tree.iter("node")
            ):
                time.sleep(0.6)
                continue
            flags["security"] = True
            panes = []
            for node in tree.iter("node"):
                if node.get("class") != "android.webkit.WebView":
                    continue
                bounds = self._visible_bounds(node)
                if bounds is not None:
                    x1, y1, x2, y2 = bounds
                    if y2 - y1 >= 60:
                        panes.append(((x2-x1)*(y2-y1), bounds, node))
            if not panes:
                time.sleep(0.6)
                continue
            flags["webview"] = True
            _, bounds, pane = max(panes, key=lambda item: item[0])
            x1, y1, x2, y2 = bounds
            page_labels = {"入网审批", "受委托审批普通设备", "选择签发设备 admin", "查看委托收件箱", "notice-applicant", label}
            flags["enrollment"] |= any(self._visible_bounds(child, bounds) and
                any(child.get(attr, "").strip() in page_labels for attr in ("text", "content-desc"))
                for child in pane.iter("node"))
            if not flags["enrollment"]:
                time.sleep(0.6)
                continue
            parents = {child: parent for parent in pane.iter() for child in parent}
            visible = False
            targets = {}
            for node in pane.iter("node"):
                if label not in (node.get("text", "").strip(), node.get("content-desc", "").strip()):
                    continue
                flags["label"] = True
                area = self._visible_bounds(node, bounds)
                if area is None:
                    continue
                flags["visible"] = True
                visible = True
                if node.get("enabled") != "true":
                    continue
                flags["enabled"] = True
                if not tap:
                    print(f"通过  {what}（滚动 {len(attempted)} 次）", flush=True)
                    return
                target = node
                while target is not None and target is not pane and target.get("clickable") != "true":
                    target = parents.get(target)
                if target is None or target is pane or target.get("enabled") != "true":
                    continue
                common = self._visible_bounds(target, area)
                if common is not None:
                    a, b, c, d = common
                    targets.setdefault(target, ((a+c)//2, (b+d)//2))
            # Nested accessibility labels can describe the same physical button;
            # ambiguous distinct clickable ancestors must not select an arbitrary applicant.
            if len(targets) == 1:
                x, y = next(iter(targets.values()))
                self.shell("input", "tap", x, y, timeout=min(5, max(0.1, deadline - time.monotonic())))
                print(f"通过  {what}（滚动 {len(attempted)} 次）", flush=True)
                return
            if visible:
                # Do not scroll past a genuinely visible disabled/ambiguous target.
                time.sleep(0.6)
                continue
            if not any(child.get("text") or child.get("content-desc")
                       for child in pane.iter("node") if child is not pane):
                time.sleep(0.6)
                continue
            signature = tuple((node.get("class"), node.get("text"), node.get("content-desc"), node.get("bounds"))
                              for node in pane.iter("node"))
            if signature not in attempted and len(attempted) < 8:
                attempted.add(signature)
                x, low, high = (x1+x2)//2, y1+(y2-y1)//4, y1+3*(y2-y1)//4
                start, end = (high, low) if direction == "down" else (low, high)
                self.shell("input", "swipe", x, start, x, end, 400,
                           timeout=min(5, max(0.1, deadline - time.monotonic())))
            time.sleep(0.6)
        raise RuntimeError(f"超时未就绪：{what}（安全页/控件标志：{flags}，滚动 {len(attempted)} 次）")


def host_fixture(stack, args, work, proof):
    records = []

    class Service(BaseHTTPRequestHandler):
        def do_HEAD(self):
            if self.path == "/health":
                records.append("head-health")
                self.send_response(200)
                self.end_headers()
            else:
                self.send_error(404)

        def do_GET(self):
            if self.path == "/":
                records.append("get-root")
                body = (proof + "\n").encode("ascii")
                self.send_response(200)
                self.send_header("Content-Type", "text/plain")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)
            else:
                self.send_error(404)

        def log_message(self, _fmt, *_args):
            return

    http = stack.enter_context(ThreadingHTTPServer(("127.0.0.1", 0), Service))
    threading.Thread(target=http.serve_forever, daemon=True).start()
    stack.callback(http.shutdown)

    relay_host = str(args.relay_host)
    relay_log = work / "relay.log"
    with relay_log.open("w") as log:
        relay = subprocess.Popen([str(args.relay_bin), f"{relay_host}:0"], stdout=log, stderr=log)
    stack.callback(stop_process, relay)

    def relay_url():
        if relay.poll() is not None:
            raise RuntimeError("local_relay 提前退出")
        for line in relay_log.read_text(encoding="utf-8").splitlines():
            if line.startswith(f"http://{relay_host}:") and urlsplit(line).port:
                return line
        return None

    r_url = wait_for("宿主机 local_relay 监听", relay_url, timeout=20)

    disc_port = pick_free_port(relay_host)
    disc_url = f"http://{relay_host}:{disc_port}"
    disc_log = work / "discovery.log"
    with disc_log.open("w") as log:
        disc = subprocess.Popen(
            [str(args.bin), "discovery", "serve", "--listen", f"{relay_host}:{disc_port}", "--mode", "self-hosted"],
            stdout=log,
            stderr=log,
        )
    stack.callback(stop_process, disc)
    wait_for(
        "宿主机自建发现服务就绪",
        lambda: urllib.request.urlopen(f"{disc_url}/v1/health", timeout=3).status == 200,
        timeout=20,
    )

    data_dir = work / "admin"
    base = [str(args.bin), "--data-dir", str(data_dir)]
    env = {k: v for k, v in os.environ.items() if k not in ("NEXUS_AGENT", "NEXUS_AGENT_SOCKET")}
    with (work / "admin.log").open("w") as log:
        admin_proc = subprocess.Popen(
            [*base, "daemon", "--name", "admin", "--relay", r_url, "--no-discovery", "--rendezvous", "disabled"],
            env=env,
            stdout=log,
            stderr=log,
        )
    stack.callback(stop_process, admin_proc)
    wait_for("admin 常驻程序就绪", lambda: (data_dir / "ctl.sock").is_socket(), timeout=30)

    def admin(*cmd):
        p = subprocess.run([*base, *cmd, "--json"], env=env, capture_output=True, text=True, timeout=45)
        if p.returncode != 0:
            raise RuntimeError(f"admin {' '.join(cmd)} 失败（{p.returncode}）：{p.stdout}{p.stderr}")
        return json.loads(p.stdout)

    initialized = admin("init", "--skip-recovery-check", "--name", "admin")
    admin("publish", "web", "--port", str(http.server_port), "--proto", "http")
    admin("service", "health-check", "web", "--http-path", "/health")
    def enable_authority(owner, target):
        # Test-only local disposable host. Never expose a production grant.
        assert os.environ.get("NEXUS_OWNER_TASK_SCREEN_FIXTURE") == "1"
        config = {"mode":"initialize", "policy":{
            "root":list(bytes.fromhex(initialized["root"])),
            "authority":list(bytes.fromhex(initialized["node_id"])),
            "revision":1, "grants":[{"submitter":list(bytes.fromhex(owner)),
                 "target":list(bytes.fromhex(target)), "capability":"echo"}]}}
        (data_dir/"task-authority.json").write_text(json.dumps(config),encoding="utf-8")
        stop_process(admin_proc)
        with (work/"authority-restart.log").open("w") as log:
            proc = subprocess.Popen([*base,"daemon","--name","admin","--relay",r_url,
                "--no-discovery","--rendezvous","disabled"],env=env,stdout=log,stderr=log)
        stack.callback(stop_process, proc)
        wait_for("real authority restart", lambda: (data_dir/"ctl.sock").is_socket() and proc.poll() is None, timeout=45)
    admin.enable_authority=enable_authority
    return r_url, disc_url, admin, records


def check_delegated_enrollment(stack, args, work, device, r_url, disc_url, admin, invite):
    """Run only against the isolated Android enrollment fixture, not a user's phone."""
    denied = device.nexus_raw("enroll", "approver", "inbox", "admin")
    assert denied.returncode != 0, "an ordinary device cannot read the delegated queue without a grant"
    grant = admin("enroll", "approver", "grant", "phone")
    assert any(row["device"] == "phone" for row in grant["approvers"]), "phone grant was not issued"

    applicant_dir = work / "notice-applicant"
    base = [str(args.bin), "--data-dir", str(applicant_dir)]
    with (work / "notice-applicant.log").open("w") as log:
        proc = subprocess.Popen(
            [*base, "daemon", "--name", "notice-applicant", "--relay", r_url, "--no-discovery", "--rendezvous", "disabled"],
            stdout=log, stderr=log,
        )
    stack.callback(stop_process, proc)
    wait_for("test applicant daemon", lambda: (applicant_dir / "ctl.sock").is_socket())
    fixture = json.loads(command(*base, "enroll", "request", invite, "--name", "notice-applicant", "--json"))["record"]
    assert fixture["status"] == "pending"
    assert fixture["provider_url"] == disc_url

    def notice():
        # Match only the active record with the app's separate channel/tag.
        dump = device.shell("dumpsys", "notification", "--noredact")
        match = re.search(r"NotificationRecord\([^\n]*pkg=link\.bewith\.nexus [^\n]*tag=nexus-enrollment-inbox\b[^\n]*", dump)
        return match.group(0) if match else ""

    assert not notice(), "a signed grant alone does not start background polling"
    def open_delegated_inbox():
        # Use the actual accessible signer button, not the WebView's native select popup.
        # Scroll the page until the focused section is visible; passive polling cannot do that.
        size = device.shell("wm", "size")
        width, height = map(int, re.findall(r"(\d+)x(\d+)", size)[-1])
        label = lambda value: value == "选择签发设备 admin"
        refreshed_signers = False
        diagnostics = {"panel": False, "no_admin": False, "picker": False}
        for _ in range(10):
            tree = device.ui()
            if tree is not None:
                tokens = [n.get(attr, "") for n in tree.iter("node") for attr in ("text", "content-desc")]
                diagnostics["panel"] |= any("受委托审批普通设备" in token for token in tokens)
                diagnostics["no_admin"] |= any("名册未报告管理员设备" in token for token in tokens)
                diagnostics["picker"] |= any(label(token) for token in tokens)
            if device.tap(tree, label):
                break
            if not refreshed_signers and device.tap(tree, lambda value: value == "刷新签发设备"):
                refreshed_signers = True
                time.sleep(0.8)
                continue
            device.shell("input", "swipe", width // 2, height * 4 // 5, width // 2, height * 2 // 5, 400)
        else:
            roles = [row.get("role") for row in device.nexus("ls").get("devices", [])]
            raise AssertionError(f"cannot open signer picker: {diagnostics}; trust roles={roles}")
        device.wait_delegated_control("查阅核验后的收件箱", "查看委托收件箱", tap=True, timeout=30)
        device.wait_delegated_control("手机收件箱确实看见测试申请", "notice-applicant", tap=False, timeout=35)

    if args.delegated_approval:
        open_delegated_inbox()
        print("通过  Android 选择签发设备并通过真实委托收件箱读取待审申请")
        # The only pending fixture request must be the actual row we just
        # observed on the phone, not another applicant with an identical action.
        pending = [row["request_id"] for row in admin("enroll", "list")["records"] if row["status"] == "pending"]
        assert pending == [fixture["request_id"]], "delegated approval fixture must have exactly the expected pending applicant"
        try:
            device.wait_delegated_control("在手机收件箱核对并批准", "核对并批准", tap=True, timeout=30)
        except RuntimeError:
            tokens = device.ui_values()
            print("委托收件箱超时诊断:", {
                "panel_visible": "受委托审批普通设备" in tokens,
                "signer_visible": "选择签发设备 admin" in tokens,
                "applicant_visible": "notice-applicant" in tokens,
                "approve_visible": "核对并批准" in tokens,
                "busy_visible": "正在联系签发设备…" in tokens,
            }, flush=True)
            raise
        # WebView may omit the DOM id on the accessibility EditText. Limit any
        # fallback to the unique password field in the visible approval form.
        diagnostics = {"tree": False, "confirm": False, "exact_field": False, "password_field": False}
        def focus_sas():
            tree = device.ui()
            if tree is None:
                return False
            diagnostics["tree"] = True
            nodes = list(tree.iter("node"))
            confirm = any(n.get(k, "") == "确认批准普通设备" for n in nodes for k in ("text", "content-desc"))
            diagnostics["confirm"] |= confirm
            fields = []
            for node in nodes:
                if node.get("class") != "android.widget.EditText" and node.get("password") != "true":
                    continue
                bounds = re.findall(r"\d+", node.get("bounds", ""))
                if len(bounds) != 4:
                    continue
                x1, y1, x2, y2 = map(int, bounds)
                if x2 <= x1 or y2 <= y1:
                    continue
                labels = " ".join(node.get(k, "") for k in ("resource-id", "content-desc", "text"))
                exact = any(mark in labels for mark in ("delegated-approval-sas", "完整校验串", "XXXX-XXXX"))
                masked = node.get("password") == "true"
                fields.append((node, exact, masked, (x1 + x2) // 2, (y1 + y2) // 2))
                diagnostics["exact_field"] |= exact
                diagnostics["password_field"] |= masked
            candidates = [f for f in fields if f[1]]
            if not candidates and confirm:
                candidates = [f for f in fields if f[2]]
            if len(candidates) != 1:
                return False
            field, _, _, px, py = candidates[0]
            if field.get("focused") != "true":
                device.shell("input", "tap", px, py)
                return False
            return True

        try:
            wait_for("完整校验串输入框确实获得焦点", focus_sas, timeout=32)
        except RuntimeError as err:
            raise AssertionError(f"approval form accessibility flags: {diagnostics}") from err
        # Synthetic SAS is captured in-process; never print it or invoke a shell on the host.
        typed = subprocess.run(
            [device.adb_bin, "-s", device.serial, "shell", shlex.join(["input", "text", fixture["challenge_sas"]])],
            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=15, check=False,
        )
        assert typed.returncode == 0, "cannot enter synthetic confirmation code"
        if re.search(r"\bmInputShown=true\b", device.shell("dumpsys", "input_method", check=False)):
            device.shell("input", "keyevent", "KEYCODE_BACK")
        before = next(row for row in admin("enroll", "list")["records"] if row["request_id"] == fixture["request_id"])
        assert before["status"] == "pending", "selecting an applicant and entering a code must not approve it"
        device.wait_tap("从 Android 发出真实批准", lambda v: v == "确认批准普通设备", timeout=30)
        wait_for("UI 确认签发设备已批准并送达",
                 lambda: any("签发设备已批准并送交发现服务" in text for text in device.ui_values()), timeout=40)
        record = next(row for row in admin("enroll", "list")["records"] if row["request_id"] == fixture["request_id"])
        assert record["status"] == "approved", "the root signer must record the actual decision"
        joined = json.loads(command(*base, "enroll", "status", "--wait", "--timeout", "30", "--json"))
        assert joined["joined"], "the separate applicant must validate membership and enter the network"
        expected_admin = next(row["node_id"] for row in admin("ls")["devices"] if row["self"])
        observed_admin = json.loads(command(*base, "status", "admin", "--json"))
        assert observed_admin["node_id"] == expected_admin, "the separate applicant must see the expected signer identity"
        response = json.loads(command(*base, "service", "health", "admin/web", "--probe", "--json", timeout=45))
        assert response["reachable"] and response["device"] == "admin", "joined applicant must reach the fixture service"
        assert response["source"] == "notice-applicant", "the joiner must make the probe itself"
        print("PASS(android-delegated-approval): phone decision, root delivery, applicant signed join and service probe")
        return

    def enable_notice_on_phone():
        open_delegated_inbox()
        device.wait_delegated_control("显式启用本次连接提醒", "开启本次连接的入网提醒", tap=True, timeout=25, direction="up")
    enable_notice_on_phone()
    # Check the unlocked overview using the same authenticated inbox observation.
    device.shell("am", "start", "-n", f"{APP}/.MainActivity")
    device.wait_tap("返回连接", lambda v: v == "tab_0", timeout=25)
    wait_for("总览显示 1 条由签发端核验的待审申请",
             lambda: "待审入网申请 · 1（查看）" in device.ui_values(), timeout=25)
    device.wait_tap("总览待办跳到安全设置", lambda v: v == "m1_pending_enrollment", timeout=25)
    wait_for("待办只打开入网审批", lambda: "查看委托收件箱" in device.ui_values(), timeout=25)

    entry = wait_for("Android 系统收到专用入网提醒", notice, timeout=25)
    assert "vis=SECRET" in entry, "notification must hide from lock screen"
    for sensitive in ("notice-applicant", fixture["challenge_sas"], fixture["request_id"]):
        assert sensitive not in entry, "notification must not include applicant, SAS, or request ID"

    device.shell("cmd", "statusbar", "expand-notifications", check=False)
    lines = device.ui_values()
    assert "确认批准普通设备" not in lines and fixture["challenge_sas"] not in lines
    device.wait_tap("在系统通知栏打开入网审批", lambda v: v == "有待审入网申请", timeout=25)
    wait_for("通知仅导航到入网审批页", lambda: "查看委托收件箱" in device.ui_values(), timeout=35)
    current = admin("enroll", "list")
    row = next(row for row in current["records"] if row["request_id"] == fixture["request_id"])
    assert row["status"] == "pending", "opening a notification must not approve its request"
    device.wait_tap("关闭已存在的提醒", lambda v: v == "关闭入网提醒", timeout=25)
    # Reopen from home to reset the signer picker and re-arm the watcher.
    device.shell("input", "keyevent", "KEYCODE_BACK")
    device.wait_tap("从 Android 底栏重新打开安全", lambda v: v == "tab_3", timeout=25)
    enable_notice_on_phone()
    wait_for("撤销前确认通知仍在系统通知栏", notice, timeout=25)
    admin("enroll", "approver", "revoke", "phone")
    assert device.nexus_raw("enroll", "approver", "inbox", "admin").returncode != 0
    wait_for("管理员撤授权后通知消失", lambda: not notice(), timeout=85)
    device.wait_tap("撤销后返回连接", lambda v: v == "tab_0", timeout=25)
    wait_for("总览清掉已撤权的角标", lambda: "m1_pending_enrollment" not in device.ui_values(), timeout=25)
    print("通过  Android 委托提醒：授权后显式开启、系统记录隐藏锁屏、点击不裁决、撤权后清除")


def check_profile_enrollment(stack, args, work, device, old_admin, original_relay):
    """A real second network, not a seeded profile or a fake joined report."""
    directory = work / "second-network"
    directory.mkdir()
    relay, discovery, admin, _ = host_fixture(stack, args, directory, "profile-enrollment-fixture")
    invite = admin("enroll", "invite", "--discovery", discovery)
    print("多网络：核对旧网络持久化文件")
    old = device.shell("sha256sum", f"{DATA}/device_key.bin", f"{DATA}/root_pub.bin")
    index = f"{DATA}/network-profiles.properties"
    pending = f"{DATA}/network-profile-enrollment.properties"

    def tap(text):
        device.wait_tap(text, lambda v: v == text, timeout=40)

    def shows(text):
        return any(text in value for value in device.ui_values())

    def no_vpn():
        return not device.shell("sh", "-c", f"test -S {DATA}/ctl.sock && echo running", check=False)

    device.shell("am", "start", "-W", "-f", "0x10008000", "-n", f"{APP}/.Automation", "--es", "action", "stop")
    wait_for("先断开旧网络的 VPN", lambda: no_vpn() and shows("未连接（VPN 未启动）"), timeout=35)
    before_link = len(admin("enroll", "list")["records"])
    uri = "nexus://join?invite=" + invite["invite"]
    started = subprocess.run(
        [device.adb_bin, "-s", device.serial, "shell",
         shlex.join(["am", "start", "-W", "-a", "android.intent.action.VIEW", "-d", uri, APP])],
        stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=20, check=False,
    )
    assert started.returncode == 0, "could not open the signed invite link on Android"
    wait_for("Android 打开扫码邀请的本地签名预览", lambda: shows("邀请签名有效"), timeout=25)
    assert len(admin("enroll", "list")["records"]) == before_link, "opening intent must not submit an enrollment"
    assert not device.shell("cat", pending, check=False), "opening intent must not stage an identity"
    tap("知道了")
    tap("switch_network")
    tap("验证入网邀请")
    tap("preview_network_invite_input")
    # This is a disposable signed fixture, but do not reproduce the invite in exceptions.
    entered = subprocess.run(
        [device.adb_bin, "-s", device.serial, "shell", shlex.join(["input", "text", invite["invite"]])],
        stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=20, check=False,
    )
    assert entered.returncode == 0, "failed to enter synthetic invite"
    device.shell("input", "keyevent", "KEYCODE_BACK")
    tap("验证")
    wait_for("确认页显示签名发现服务", lambda: shows(discovery), timeout=25)
    print("多网络：签名邀请已在 Android 验证，尚未发起申请")
    queue_before = len(admin("enroll", "list")["records"])
    tap("继续申请")
    wait_for("申请确认页或明确的 VPN 状态提示",
             lambda: shows("确认申请加入新网络") or shows("暂不能申请入网"), timeout=25)
    for reason in ("请先断开 VPN", "始终开启或锁定 VPN", "此 VPN 由管理员管理",
                   "无法确认当前 VPN", "另一个网络操作"):
        assert not shows(reason), f"second network preflight refused: {reason}"
    assert shows("确认申请加入新网络"), "did not open the staging form"
    device.wait_tap("选择网络显示名输入框",
                    lambda v: v in ("staged_network_label", "给网络取一个本机显示名"), timeout=30)
    device.shell("input", "text", "SecondFixture")
    device.wait_tap("选择本机名称输入框",
                    lambda v: v in ("staged_device_label", "设备名（英文、数字、- 或 _）"), timeout=30)
    device.shell("input", "text", "second-phone")
    device.shell("input", "keyevent", "KEYCODE_BACK")
    assert len(admin("enroll", "list")["records"]) == queue_before, "only explicit submit may publish an enrollment"
    tap("提交入网申请")
    wait_for("Android 显示等待管理员审批", lambda: shows("等待管理员审批"), timeout=50)
    record = next(row for row in admin("enroll", "list")["records"]
                  if row["device_name"] == "second-phone" and row["status"] == "pending")
    # Confirm the code locally and do not write it to CI logs.
    assert shows(record["challenge_sas"])
    assert not device.shell("cat", index, check=False), "an unapproved profile must not be indexed"
    assert no_vpn() and device.shell("sha256sum", f"{DATA}/device_key.bin", f"{DATA}/root_pub.bin") == old
    stage = device.shell("cat", pending)
    match = re.search(r"(?m)^id=([a-f0-9-]{36})$", stage)
    assert match, "missing staged profile identity"
    profile = match.group(1)
    staged_dir = f"{DATA}/network-profiles/{profile}"

    tap("知道了")
    signed = admin("enroll", "approve", record["request_id"])
    assert signed["delivered"]
    tap("switch_network")
    tap("查看待入网申请")
    wait_for("获批后 Android 验签并保存新网络", lambda: shows("新网络已保存"), timeout=50)
    saved = device.shell("cat", index)
    assert "active=legacy" in saved and profile in saved and no_vpn()
    assert device.shell("sha256sum", f"{DATA}/device_key.bin", f"{DATA}/root_pub.bin") == old
    assert device.shell("sha256sum", f"{staged_dir}/root_pub.bin").split()[0] != old.splitlines()[1].split()[0]
    assert len([r for r in old_admin("enroll", "list")["records"] if r["device_name"] == "second-phone"]) == 0

    tap("知道了")
    tap("switch_network")
    tap("SecondFixture · second-phone")
    tap("选择")
    wait_for("只手动选网，不启动 VPN",
             lambda: f"active={profile}" in device.shell("cat", index) and no_vpn(), timeout=35)
    device.shell(
        "am", "start", "-W", "-f", "0x10008000", "-n", f"{APP}/.Automation",
        "--es", "name", "second-phone", "--es", "relay", relay,
        "--ez", "discovery", "false", "--es", "rendezvous", "disabled",
    )
    received = wait_for("新档案真正连到第二个网络的管理员",
                        lambda: (lambda status: status if status.get("online") else None)(
                            device.nexus("status", "admin", data_dir=staged_dir, check=False)), timeout=55)
    signed_admin = next(row for row in admin("ls")["devices"] if row["self"])
    assert received["node_id"] == signed_admin["node_id"], "must connect to the new network, not the old admin"
    if os.environ.get("NEXUS_OWNER_LIFECYCLE_FIXTURE") == "1":
        def owner_marker(mark):
            return device.shell("cat", f"{staged_dir}/daemon.log", check=False).splitlines().count(mark)
        wait_for("new profile owner context ready", lambda: owner_marker("TASK_OWNER_LIFECYCLE_READY") == 1, timeout=30)
        identity = device.shell("sha256sum", f"{staged_dir}/task-authority-profile-id-v1").split()[0]
        assert len(identity) == 64
        before_retire = owner_marker("TASK_OWNER_LIFECYCLE_RETIRED")
        if os.environ.get("NEXUS_OWNER_TASK_SCREEN_FIXTURE") == "1":
            owner = device.nexus("status", data_dir=staged_dir)["node_id"]
            target = signed_admin["node_id"]
            admin.enable_authority(owner,target)
            wait_for("authority reconnected",lambda: device.nexus("status","admin",data_dir=staged_dir,check=False).get("online"),timeout=70)
            def open_task_screen():
                device.shell("am","start","-W","-n",f"{APP}/.MainActivity")
                device.wait_tap_scrolling("native task entry",lambda v:v=="task_authority_open",timeout=40)
            def upward():
                size=device.shell("wm","size")
                w,h=map(int,re.findall(r"(\d+)x(\d+)",size)[-1])
                for _ in range(4):device.shell("input","swipe",w//2,h//3,w//2,4*h//5,300)
            def preview_values():
                for value in device.ui_values():
                    if value.startswith("{") and '"intent_id"' in value:
                        try:return json.loads(value)
                        except json.JSONDecodeError:continue
                return None
            def read_preview():
                upward()
                # Preview below fields, potentially below fold at default density.
                def scan():
                    result=preview_values()
                    if result:return result
                    size=device.shell("wm","size")
                    w,h=map(int,re.findall(r"(\d+)x(\d+)",size)[-1])
                    device.shell("input","swipe",w//2,4*h//5,w//2,h//3,400)
                    return None
                return wait_for("exact native preview",scan,timeout=30)
            def screen_tap(label):
                device.wait_tap_scrolling(label,lambda v:v==label,timeout=40)
            open_task_screen()
            for label,value in [("task_authority_id",target),("task_authority_target",target),("task_authority_input","native-screen-echo")]:
                screen_tap(label)
                device.shell("input","text",value)
                device.shell("input","keyevent","KEYCODE_BACK")
            screen_tap("task_authority_draft")
            shown=read_preview()
            assert shown["authority_hex"]==target and shown["target_hex"]==target and shown["owner_hex"]==owner
            assert shown["input_hex"]==b"native-screen-echo".hex() and shown["state"]=="local_draft"
            intent_id=shown["intent_id"]
            draft_path=f"{staged_dir}/task-authority-intents-v1/{intent_id}.json"
            before=device.shell("sha256sum",draft_path)
            screen_tap("task_authority_dismiss")
            assert device.shell("sha256sum",draft_path)==before
            # Retire the whole native screen, then reopen the persisted record.
            device.shell("input","keyevent","KEYCODE_BACK")
            open_task_screen()
            screen_tap("task_authority_record_"+intent_id)
            assert read_preview()==shown
            screen_tap("task_authority_confirm")
            # The native receipt is durably stored asynchronously; compare to the
            # independent owner CLI status, not merely a UI success message.
            wait_for("durable native submit changed draft",lambda: device.shell("sha256sum",draft_path)!=before,timeout=30)
            def receipt_view():
                upward(); screen_tap("task_authority_refresh"); screen_tap("task_authority_record_"+intent_id)
                value=read_preview()
                return value if value["state"]=="authority_confirmed_not_executed" else None
            receipt=wait_for("authority receipt in Android record",receipt_view,timeout=70)
            job=receipt["authority_receipt_job_id"]
            # Authority status always emits JSON; it does not accept --json.
            remote=device.nexus("job","authority","status","--authority",target,
                "--reason","verify disposable Android task receipt",job,data_dir=staged_dir,json_flag=False)
            assert remote["schema"]=="nexus.task-authority.receipt.v1"
            assert bytes(remote["authority"]).hex()==target and bytes(remote["target"]).hex()==target
            authority_job=remote["job"]
            assert authority_job["id"]==job and authority_job["status"]=="queued" and authority_job["owner"]==owner
            assert authority_job["capability"]=="echo" and authority_job["input_bytes"]==len(b"native-screen-echo")
            assert receipt["input_hex"]==b"native-screen-echo".hex()
            # Status deliberately redacts the input bytes. Independently check the
            # exact queued Job prefix in the isolated authority's persisted postcard
            # snapshot, without logging or decoding any claim token. This prefix is
            # pinned to core Job field order and Queued enum index 0; all fixture
            # strings are short ASCII, so their postcard length is one byte.
            def short_field(value):
                assert isinstance(value, bytes) and len(value)<128
                return bytes([len(value)])+value
            prefix=(short_field(job.encode("ascii"))+short_field(b"echo")+
                    short_field(owner.encode("ascii"))+b"\x00"+
                    short_field(b"native-screen-echo"))
            snapshot=(directory/"admin"/"authority-jobs-v1.bin").read_bytes()
            assert snapshot.count(prefix)==1, "authority must durably persist the exact queued input for this job"
            device.shell("input","keyevent","KEYCODE_BACK")
            print("TASK_OWNER_ACTUAL_ANDROID_FOREGROUND_RECEIPT_PASS")
    device.shell("am", "start", "-W", "-f", "0x10008000", "-n", f"{APP}/.Automation", "--es", "action", "stop")
    wait_for("断开第二个网络", lambda: not device.shell("sh", "-c", f"test -S {staged_dir}/ctl.sock && echo running", check=False), timeout=35)
    if os.environ.get("NEXUS_OWNER_LIFECYCLE_FIXTURE") == "1":
        assert owner_marker("TASK_OWNER_LIFECYCLE_RETIRED") > before_retire
        device.shell("am", "start", "-W", "-f", "0x10008000", "-n", f"{APP}/.Automation",
                     "--es", "name", "second-phone", "--es", "relay", relay,
                     "--ez", "discovery", "false", "--es", "rendezvous", "disabled")
        wait_for("same profile owner context re-ready", lambda: owner_marker("TASK_OWNER_LIFECYCLE_READY") == 2, timeout=60)
        assert device.shell("sha256sum", f"{staged_dir}/task-authority-profile-id-v1").split()[0] == identity
        if os.environ.get("NEXUS_OWNER_TASK_SCREEN_FIXTURE") == "1":
            open_task_screen()
            screen_tap("task_authority_record_"+intent_id)
            reopened=read_preview()
            assert reopened==receipt, "reopening after owner restart must preserve exact authority receipt"
            device.shell("input","keyevent","KEYCODE_BACK")
            print("TASK_OWNER_ACTUAL_ANDROID_FOREGROUND_REOPEN_PASS")
        before_retire = owner_marker("TASK_OWNER_LIFECYCLE_RETIRED")
        device.shell("am", "start", "-W", "-f", "0x10008000", "-n", f"{APP}/.Automation", "--es", "action", "stop")
        wait_for("same profile VPN stopped", lambda: not device.shell("sh", "-c", f"test -S {staged_dir}/ctl.sock && echo running", check=False), timeout=35)
        assert owner_marker("TASK_OWNER_LIFECYCLE_RETIRED") > before_retire
        assert owner_marker("TASK_OWNER_LIFECYCLE_READY") == 2
        print("TASK_OWNER_ACTUAL_ANDROID_RESTART_PASS")
    tap("switch_network")
    tap("已有网络")
    tap("选择")
    wait_for("切回旧档案", lambda: "active=legacy" in device.shell("cat", index), timeout=30)

    # A local forget is not a remote revocation. The tested device is a member
    # of the disposable second network, never its root signing device.
    saved_before_forget = device.shell("cat", index)
    tap("switch_network")
    tap("SecondFixture · second-phone")
    tap("忘记此网络")
    tap("取消")
    assert device.shell("cat", index) == saved_before_forget
    assert device.shell("sha256sum", f"{staged_dir}/device_key.bin").strip()

    tap("switch_network")
    tap("SecondFixture · second-phone")
    tap("忘记此网络")
    tap("确认忘记")
    # MainActivity reports the outcome in a transient Toast, not an accessible
    # dialog. Require durable evidence from the on-device index and directory.
    def local_profile_removed():
        current = device.shell("cat", index)
        return "active=legacy" in current and profile not in current and not device.shell(
            "sh", "-c", f"test -e {staged_dir} && echo exists", check=False,
        )

    wait_for("仅移除本机第二网络身份", local_profile_removed, timeout=35)
    forgotten = device.shell("cat", index)
    assert "active=legacy" in forgotten and profile not in forgotten and no_vpn()
    assert not device.shell("sh", "-c", f"test -e {staged_dir} && echo exists", check=False)
    assert device.shell("sha256sum", f"{DATA}/device_key.bin", f"{DATA}/root_pub.bin") == old
    assert any(row["request_id"] == record["request_id"] for row in admin("enroll", "list")["records"])
    print("PASS(android-profile-forget): cancel preserves; confirm removes only the inactive local profile")
    device.shell(
        "am", "start", "-W", "-f", "0x10008000", "-n", f"{APP}/.Automation",
        "--es", "name", "phone", "--es", "relay", original_relay,
        "--ez", "discovery", "false", "--es", "rendezvous", "disabled",
    )
    wait_for("旧档案身份仍正常运行", lambda: bool(device.nexus("status", check=False).get("name")), timeout=45)
    assert device.shell("sha256sum", f"{DATA}/device_key.bin", f"{DATA}/root_pub.bin") == old
    print("通过  多网络真入网：旧身份不变、已签名才保存、只手动切换并连接真实第二网络")


def check_joined_topology_navigation(device):
    """Topology is available only after a real signed roster has been joined."""
    def vpn_id():
        dump = device.shell("dumpsys", "connectivity")
        agent = next((line for line in dump.splitlines()
                      if "ni{VPN CONNECTED" in line and "sessionId=Nexus" in line), "")
        match = re.search(r"network\{(\d+)\}", agent)
        return match[1] if match else None

    vpn = wait_for("已入网的真实 VPN 会话", vpn_id, timeout=25)

    for case in ("cold", "warm"):
        device.wait_tap(f"{case} 返回连接首页", lambda v: v == "tab_0", timeout=30)
        device.wait_tap_scrolling(f"{case} 已入网首页拓扑入口", lambda v: v == "m1_topology", timeout=45)
        wait_for(f"{case} 实际拓扑面板", lambda: "本机观测拓扑" in device.ui_values(), timeout=35)
        assert vpn_id() == vpn, "拓扑导航不应重启 VPN"
        print(f"PASS Android joined {case} home topology", flush=True)
        if case == "cold":
            device.wait_tap_scrolling("进入同栏终端", lambda v: v == "终端", timeout=30)
            wait_for("已离开拓扑页面", lambda: "本机观测拓扑" not in device.ui_values(), timeout=30)
    device.wait_tap("拓扑验收完成后回连接首页", lambda v: v == "tab_0", timeout=30)


def run(args, work):
    proof = "nexus-android-enroll-" + secrets.token_hex(6)
    remote = "/data/local/tmp/" + proof
    device = Device(args.adb, args.serial, remote)

    if device.adb("get-state") != "device":
        raise RuntimeError("ADB 测试设备未就绪")
    if device.shell("id", "-u") != "0":
        device.adb("root")
        device.adb("wait-for-device")
    device.adb(
        "shell",
        "[ -e /dev/tun ] || { mknod /dev/tun c 10 200 && chmod 666 /dev/tun && chcon u:object_r:tun_device:s0 /dev/tun; }",
        check=False,
    )
    device.shell("am", "force-stop", APP, check=False)
    device.adb("uninstall", APP, check=False)

    with ExitStack() as stack:
        r_url, disc_url, admin, records = host_fixture(stack, args, work, proof)
        device.shell("mkdir", "-p", remote)
        stack.callback(device.shell, "rm", "-rf", remote, check=False)

        device.adb("install", "-r", "-g", str(args.apk), timeout=180)
        stack.callback(device.adb, "uninstall", APP, check=False)
        stack.callback(device.shell, "am", "force-stop", APP, check=False)

        device.adb("push", str(args.android_bin), f"{remote}/nexus")
        device.shell("chmod", "755", f"{remote}/nexus")

        prev_size = re.search(r"Override size:\s*(\d+x\d+)", device.shell("wm", "size", check=False))
        device.shell("wm", "size", "720x4800", check=False)
        stack.callback(device.shell, "wm", "size", prev_size[1] if prev_size else "reset", check=False)
        device.shell("input", "keyevent", "KEYCODE_WAKEUP", check=False)
        device.shell("wm", "dismiss-keyguard", check=False)
        device.shell("appops", "set", APP, "ACTIVATE_VPN", "allow")
        device.shell("pm", "grant", APP, "android.permission.POST_NOTIFICATIONS", check=False)

        if os.environ.get("NEXUS_ENROLL_PRE_DIAG") == "1":
            safe_enrollment_network_diagnostic(device, "PRE_AUTOMATION", disc_url, args.relay_host)
        device.shell(
            "am", "start", "-n", f"{APP}/.Automation",
            "--es", "name", "phone",
            "--es", "relay", r_url,
            "--ez", "discovery", "false",
            "--es", "rendezvous", "disabled",
        )
        wait_for("Android VPN 常驻核心已启动", lambda: bool(device.nexus("status", check=False).get("name")), timeout=45)
        print("通过  1. Android 14 容器安装最新 nexus.apk 并启动 VPN 核心")

        # 1. 宿主机管理员生成签名邀请
        inv = admin("enroll", "invite", "--discovery", disc_url)
        assert inv["invite"].startswith("nxi1-") and inv["discovery_url"] == disc_url, inv

        # 2. Android 端提交 PoP 入网申请
        req = observed_enrollment_request(device, inv["invite"], disc_url, args.relay_host)
        rec = req["record"]
        assert rec["status"] == "pending" and rec["platform"] == "android", rec
        sas = rec["challenge_sas"]
        fp = rec["fingerprint"]
        req_id = rec["request_id"]
        print("通过  2. Android 提交 PoP 入网申请（platform=android）")

        # 3. 从底栏安全设置打开真实 WebView 的入网审批，经 JNI 查询状态
        device.wait_tap("从 Android 底栏打开安全", lambda v: v == "tab_3", timeout=60)

        def shows_enrollment_page():
            vals = device.ui_values()
            joined = "\n".join(vals)
            return ("提交入网申请" in joined and "尚未部署" in joined)

        wait_for("Android WebView 渲染“入网审批”界面及官方默认服务未部署提示", shows_enrollment_page, timeout=60, interval=1.0)
        print("通过  3. Android WebView 渲染“入网审批”界面并展示官方默认发现服务未部署说明")

        # 点击“检查本机审批状态”按钮，验证 WebView -> WebMessagePort -> JNI -> 守护进程闭环显示真实 SAS 与待审批状态
        device.wait_tap("点击 WebView 中“检查本机审批状态”", lambda v: v == "检查本机审批状态", timeout=60)

        def shows_pending_sas():
            vals = device.ui_values()
            joined = "\n".join(vals)
            return sas in joined and "待审批" in joined

        wait_for("Android WebView 显示与本机一致的 SAS 校验串与待审批状态", shows_pending_sas, timeout=45, interval=1.0)
        print("通过  4. Android WebView 经 JNI 展示真实待审批 SAS")

        # 4. 宿主机管理员拉取队列、核对 SAS/指纹并批准
        listed = admin("enroll", "list")
        matched = [r for r in listed["records"] if r["request_id"] == req_id]
        assert len(matched) == 1, listed
        assert matched[0]["challenge_sas"] == sas and matched[0]["fingerprint"] == fp, matched
        assert matched[0]["platform"] == "android", matched
        approved = admin("enroll", "approve", req_id)
        assert approved["record"]["status"] == "approved" and approved["delivered"] is True, approved
        print("通过  5. 宿主机管理员核对 Android SAS/指纹并批准入网")

        # 5. 保持页面打开，观察守护进程自动入网和 WebView 状态更新。
        def shows_joined_ui():
            vals = device.ui_values()
            joined = "\n".join(vals)
            return "已批准" in joined and "已加入" in joined

        wait_for("Android WebView 自动完成入网并显示“已批准/已加入”", shows_joined_ui, timeout=60, interval=1.0)
        print("通过  6. Android 无需再次操作即可完成授权校验和入网")

        # 6. 验证 Android 与宿主机 admin 实际连通并成功探测已发布服务
        last_diag = {}

        def admin_online():
            st = device.nexus("status", "admin", check=False)
            last_diag["phone_status_admin"] = st
            if st.get("online") and st.get("path") in ("direct", "relay") and isinstance(st.get("rtt_ms"), int):
                return st
            return None

        try:
            st = wait_for("Android 观测到 admin 在线链路", admin_online, timeout=25, interval=1.0)
        except RuntimeError as e:
            last_diag["phone_ls"] = device.nexus("ls", check=False)
            p_exec = device.nexus_raw("exec", "admin", "--", "echo", "hi")
            last_diag["phone_exec_admin"] = {"rc": p_exec.returncode, "out": p_exec.stdout, "err": p_exec.stderr}
            p_health = device.nexus_raw("service", "health", "admin/web", "--probe")
            last_diag["phone_probe_web"] = {"rc": p_health.returncode, "out": p_health.stdout, "err": p_health.stderr}
            last_diag["phone_daemon_log"] = device.shell("cat", f"{DATA}/daemon.log", check=False)[-1500:]
            last_diag["phone_addrs_ls"] = device.shell("ls", "-la", DATA, check=False)
            last_diag["phone_addrs_b64"] = device.shell("base64", f"{DATA}/addrs", check=False)
            last_diag["admin_ls"] = admin("ls")
            last_diag["admin_status_phone"] = admin("status", "phone")
            last_diag["phone_status_admin_after_admin_ping"] = device.nexus("status", "admin", check=False)
            last_diag["relay_log"] = (work / "relay.log").read_text(encoding="utf-8", errors="replace")[-1000:]
            last_diag["admin_log"] = (work / "admin.log").read_text(encoding="utf-8", errors="replace")[-1000:]
            raise RuntimeError(f"{e}\nDIAG={json.dumps(last_diag, ensure_ascii=False)}") from None
        health = wait_for(
            "Android 跨网探测宿主机 admin/web 服务健康",
            lambda: (lambda h: h if h.get("reachable") is True else None)(
                device.nexus("service", "health", "admin/web", "--probe", check=False)
            ),
            timeout=45,
            interval=1.0,
        )
        assert "head-health" in records, records
        print(f"通过  7. Android 入网后与 admin 跨容器连通（path={st['path']}, rtt={st['rtt_ms']}ms, ttfb={health.get('ttfb_ms')}ms）")

        if args.delegated_notice or args.delegated_approval:
            check_delegated_enrollment(stack, args, work, device, r_url, disc_url, admin, inv["invite"])
        if args.profile_enrollment:
            check_joined_topology_navigation(device)
            check_profile_enrollment(stack, args, work, device, admin, r_url)

        # 7. 宿主机管理员撤销 Android 设备 -> 验证 Android fail-closed
        rev = admin("enroll", "revoke", "phone", "--reason", "Android 容器验收撤销")
        assert rev["name"] == "phone" and rev["roster_version"] >= 2, rev
        after_list = admin("enroll", "list")
        rev_rec = [r for r in after_list["records"] if r["request_id"] == req_id]
        assert len(rev_rec) == 1 and rev_rec[0]["status"] == "revoked", after_list

        def android_fail_closed():
            p = device.nexus_raw("service", "health", "admin/web", "--probe")
            combined = (p.stdout + p.stderr).lower()
            return p.returncode == 105 or '"code": "denied"' in combined or '"code":"denied"' in combined

        wait_for("Android 被撤销后 fail-closed（denied / 105）", android_fail_closed, timeout=30, interval=1.0)
        print("通过  8. Android 被撤销后严格 fail-closed（denied / 105）且入网记录标记 revoked")

    print("PASS(android-container): R122/R123 Android 14 容器全栈验收全部通过")
    return 0


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--serial", default="127.0.0.1:5555", help="ADB 设备序列号")
    parser.add_argument("--relay-host", required=True, type=IPv4Address, help="宿主机且 Android 容器可达的 IPv4 地址")
    parser.add_argument("--adb", type=Path, help="ADB 路径")
    parser.add_argument("--apk", type=Path, default=ROOT / "target/android/nexus-debug.apk")
    parser.add_argument("--bin", type=Path, default=ROOT / "target/debug/nexus")
    parser.add_argument("--android-bin", type=Path, default=ROOT / "target/android/x86_64/nexus")
    parser.add_argument("--relay-bin", type=Path, default=ROOT / "target/debug/examples/local_relay")
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument("--delegated-notice", action="store_true", help="在专用测试设备验证普通成员委托通知")
    mode.add_argument("--delegated-approval", action="store_true", help="在专用测试设备验证裁决、签发、真实入网和服务探测")
    mode.add_argument("--profile-enrollment", action="store_true", help="仅专用模拟器：验证第二个网络的真正入网")
    args = parser.parse_args()
    for key in ("apk", "bin", "android_bin", "relay_bin"):
        setattr(args, key, getattr(args, key).resolve(strict=True))
    if args.adb is None:
        sdk = Path(os.environ.get("ANDROID_HOME", Path.home() / "android-sdk"))
        sdk_adb = sdk / "platform-tools/adb"
        args.adb = sdk_adb if sdk_adb.is_file() else Path(shutil.which("adb") or "")
    if not args.adb or not Path(args.adb).is_file():
        parser.error("找不到 adb，请用 --adb 指定")
    with tempfile.TemporaryDirectory(prefix="nexus-android-enroll-") as d:
        return run(args, Path(d))


if __name__ == "__main__":
    sys.exit(main())
