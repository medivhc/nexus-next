#!/usr/bin/env python3
"""Android 实测（M3.6）：在 redroid（或接在 adb 上的真机）里装上 Nexus 应用，验证同一个入口
同时承载内网访问和出口流量。

本机（运行脚本的 Linux）当 home：发布网页服务 web，开放出口。另外起一个只有 home 能按名字找到的网站
far.test（在 /etc/hosts 里临时加一行，结束时删掉；需要免密 sudo）。Android 设备 phone 加入网络，
规则 far.test 经 home 出去。然后在 Android 上用普通程序（nc，以 shell 账号运行）访问：

  - http://web.home.internal/      → home 上的服务（内网访问）
  - http://far.test/               → 经 home 出去（出口）；home 的审计里有 net.exit
  - localhost                      → 照常解析，不是 Nexus 的地址（其余流量不经过 Nexus）
  - echo hello | nc echo.home.internal → 发完就关闭写方向，回应照样回来（半关闭，M11.5 R89）
  - nc -u game.home.internal         → UDP 数据报到 home 上的 UDP 服务，回应送回（M11.5 R91）

用法：tools/android_e2e.py [--serial 127.0.0.1:5555] [--apk target/android/nexus-debug.apk]
      [--cli target/android/x86_64/nexus] [--home-bin target/debug/nexus]
先运行 tools/build-android.sh 和 cargo build -p nexus-cli。
"""
# covers: R46, R89, R91；产品用例 2、3、7、8、9、13（加入界面要素、换码、批准后自动加入、
# 已加入信息、设备标记、停止干净）——用例清单见 docs 的产品测试用例。
# 2026-11-29：实测加入前反复 uiautomator dump 会污染连接（phone 永远连不上 home），
# 因此执行顺序改为：纯 CLI 的加入与网络检查（零 dump）→ 已加入界面 → 停止 → 全新实例跑加入界面。
import argparse
import json
import os
import re
import shutil
import signal
import subprocess
import sys
import tempfile
import threading
import time
import xml.etree.ElementTree as ET
from contextlib import ExitStack
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
PKG = "link.bewith.nexus"
APP_DIR = f"/data/data/{PKG}/files"
PHONE_CLI = "/data/local/tmp/nexus"
HOSTS_MARK = "# nexus-android-e2e"


def serve(addr, body):
    class H(BaseHTTPRequestHandler):
        def do_GET(self):
            data = body.encode()
            self.send_response(200)
            self.send_header("Content-Length", str(len(data)))
            self.send_header("Connection", "close")
            self.end_headers()
            self.wfile.write(data)

        def log_message(self, *a):
            pass

    srv = ThreadingHTTPServer(addr, H)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    return srv


def serve_echo(addr):
    """TCP：读到结束（对方关闭写方向）后才把收到的原样送回再关闭。半关闭不通时什么也收不到。"""
    import socket
    srv = socket.socket()
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind(addr)
    srv.listen()

    def one(c):
        data = b""
        while chunk := c.recv(65536):
            data += chunk
        c.sendall(data)
        c.close()

    def loop():
        while True:
            c, _ = srv.accept()
            threading.Thread(target=one, args=(c,), daemon=True).start()

    threading.Thread(target=loop, daemon=True).start()
    return srv.getsockname()[1]


def serve_udp_echo(addr):
    """UDP：每个数据报前面加 echo: 送回。"""
    import socket
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.bind(addr)

    def loop():
        while True:
            data, frm = s.recvfrom(65536)
            s.sendto(b"echo:" + data, frm)

    threading.Thread(target=loop, daemon=True).start()
    return s.getsockname()[1]


class E2E:
    def __init__(self, a):
        self.a = a
        self.tmp = tempfile.mkdtemp(prefix="nexus-android-")
        self.home_env = dict(os.environ, NEXUS_DATA_DIR=os.path.join(self.tmp, "home"),
                             NEXUS_AGENT_SOCKET=os.path.join(self.tmp, "home", "agent.sock"),
                             # 「外面」的服务就开在这台机器的网卡地址上，出口默认不连本机地址（R102）。
                             NEXUS_EXIT_TO_OWN_ADDRESSES="1")
        os.makedirs(self.home_env["NEXUS_DATA_DIR"], exist_ok=True)
        self.daemon = None
        self.failures = []

    def check(self, what, ok, detail=""):
        print(("通过  " if ok else "失败  ") + what + ("" if ok else f"：{detail}"))
        if not ok:
            self.failures.append(what)

    # ------------------------------------------------------------ 界面（uiautomator dump）
    def ui_nodes(self, tries=5):
        """抓当前界面层级。redroid 的 adb 会掉线，每次都是短命令，失败重试。"""
        for _ in range(tries):
            self.adb("shell", "uiautomator", "dump", "/sdcard/ui.xml", check=False, timeout=30)
            raw = self.adb("shell", "cat", "/sdcard/ui.xml", check=False)
            try:
                return list(ET.fromstring(raw).iter("node"))
            except ET.ParseError:
                time.sleep(1)
        return []

    @staticmethod
    def ui_find(nodes, desc=None, contains=None, cls=None):
        for n in nodes:
            if cls is not None and n.get("class") != cls:
                continue
            if desc is not None and n.get("content-desc") == desc:
                return n
            if contains is not None and contains in (n.get("text") or ""):
                return n
        return None

    def ui_tap(self, node):
        """点控件中心。界面层级里的 bounds 就是可见布局，直接用，不做屏幕尺寸假设。"""
        m = re.match(r"\[(-?\d+),(-?\d+)\]\[(-?\d+),(-?\d+)\]", node.get("bounds", ""))
        if not m:
            return False
        x1, y1, x2, y2 = (int(g) for g in m.groups())
        if y2 - y1 < 10 or x2 - x1 < 10:
            return False
        self.adb("shell", "input", "tap", str((x1 + x2) // 2), str((y1 + y2) // 2))
        return True

    @staticmethod
    def ui_text(nodes, desc):
        n = E2E.ui_find(nodes, desc=desc)
        return (n.get("text") or "") if n is not None else ""

    # ------------------------------------------------------------ 两边的命令
    def _ensure(self):
        """redroid 的 adbd 会周期性掉线：每条命令前查一次状态，离线就重连。"""
        out = subprocess.run(["adb", "-s", self.a.serial, "get-state"], capture_output=True, text=True)
        if out.stdout.strip() == "device":
            return
        subprocess.run(["adb", "disconnect"], capture_output=True)
        subprocess.run(["adb", "kill-server"], capture_output=True)
        subprocess.run(["adb", "start-server"], capture_output=True)
        subprocess.run(["adb", "connect", self.a.serial], capture_output=True)
        time.sleep(3)

    def adb(self, *args, check=True, timeout=60):
        self._ensure()
        out = subprocess.run(["adb", "-s", self.a.serial, *args], capture_output=True, text=True, timeout=timeout)
        if check and out.returncode != 0:
            raise RuntimeError(f"adb {' '.join(args)}：{out.stderr or out.stdout}")
        return out.stdout

    def phone(self, *args, ok=True):
        cmd = f"NEXUS_DATA_DIR={APP_DIR} {PHONE_CLI} " + " ".join(f"'{x}'" for x in args) + " --json; echo EXIT=$?"
        out = self.adb("shell", cmd)
        body, _, code = out.rpartition("EXIT=")
        if ok and code.strip() != "0":
            raise RuntimeError(f"phone: nexus {' '.join(args)} 失败（{code.strip()}）：{body}")
        return json.loads(body) if body.strip() else {}

    def home(self, *args, ok=True):
        out = subprocess.run([self.a.home_bin, *args, "--json"], env=self.home_env, capture_output=True, text=True, timeout=60)
        if ok and out.returncode != 0:
            raise RuntimeError(f"home: nexus {' '.join(args)} 失败（{out.returncode}）：{out.stderr}")
        return json.loads(out.stdout) if out.stdout.strip() else {}

    def as_app(self, script):
        """以 shell 账号（普通程序，受 VPN 管理）运行一段命令。"""
        # exec-out：不经伪终端，换行不被改写。
        return self.adb("exec-out", f"su shell sh -c \"{script}\"", check=False, timeout=30)

    def http_on_phone(self, host, port=80):
        """以普通程序（nc）发一个 HTTP 请求，返回正文。请求先写成文件，免得在几层 shell 里转义。"""
        req = f"/data/local/tmp/req-{host}"
        self.adb("shell", f"printf 'GET / HTTP/1.0\\r\\nHost: {host}\\r\\n\\r\\n' > {req}; chmod 644 {req}")
        out = self.as_app(f"cat {req} | nc -w 10 {host} {port}")
        out = out.replace("\r\n", "\n")
        return out.split("\n\n", 1)[1] if "\n\n" in out else out

    # ------------------------------------------------------------ 产品用例
    def check_joining_ui(self):
        """用例2（加入界面要素齐全）+ 用例3（换码按钮存在）。
        2026-11-29 实测：加入前反复 uiautomator dump 会污染连接，手机永远连不上 home；
        因此本用例挪到全部网络检查之后，用全新实例单独执行，并严格限制 dump 次数。"""
        # 全新实例：清数据重走首次启动，界面回到加入状态。此时网络检查已全部完成，
        # 就算 dump 仍有副作用也不影响前面的结论。
        self.adb("shell", "am", "force-stop", PKG, check=False)
        time.sleep(1)
        self.adb("shell", "pm", "clear", PKG, check=False)
        self.adb("shell", "appops", "set", PKG, "ACTIVATE_VPN", "allow")
        # Android 13 起应用一启动就问通知权限（审批通知要用），弹窗会挡住界面。
        self.adb("shell", "pm", "grant", PKG, "android.permission.POST_NOTIFICATIONS", check=False)
        self.adb("shell", "input", "keyevent", "KEYCODE_WAKEUP", check=False)
        # 短加入码要碰头服务：在本机起一个最简单的（同 android_join_e2e.py），手机经 adb reverse 连它，
        # 不依赖手机能不能连到公共的碰头服务。
        from android_join_e2e import rendezvous_server
        with ExitStack() as cleanup:
            rv = rendezvous_server()
            cleanup.callback(rv.server_close)
            cleanup.callback(rv.shutdown)
            endpoint = f"tcp:{rv.server_port}"
            self.adb("reverse", "--no-rebind", endpoint, endpoint)
            cleanup.callback(self.adb, "reverse", "--remove", endpoint, check=False)
            self.check_joining_ui_with_rendezvous(rv.server_port)

    def check_joining_ui_with_rendezvous(self, port):
        self.adb("shell", "am", "start", "-n", f"{PKG}/.Automation",
                 "--es", "name", "phone", "--es", "relay", "disabled",
                 "--es", "rendezvous", f"http://127.0.0.1:{port}/pkarr")
        # 最多 10 次 dump：拿到加入标题+短码就停，绝不多抓。
        nodes, code, msg = [], "", ""
        for _ in range(10):
            nodes = self.ui_nodes()
            code = self.ui_text(nodes, "short_code")
            msg = self.ui_text(nodes, "message")
            title = self.ui_text(nodes, "title")
            if ("加入个人网络" in title or "加入你的网络" in title) and code:
                break
            time.sleep(1)
        title = self.ui_text(nodes, "title")
        self.check("用例2：标题显示加入界面", "加入个人网络" in title or "加入你的网络" in title,
                   title or "（没有抓到界面）")
        self.check("用例2：短加入码为 5 位-5 位格式", re.fullmatch(r"[A-Z0-9]{5}-[A-Z0-9]{5}", code) is not None,
                   code or msg[:200])
        self.check("用例2：有效期提示（约 N 分钟内有效）", "分钟内有效" in msg, msg[:200])
        qr = self.ui_find(nodes, cls="android.widget.ImageView", contains="")
        qr = qr if qr is not None and (qr.get("content-desc") or "") else None
        self.check("用例2：二维码已渲染（内容非空）", qr is not None, "没有找到带内容的 ImageView")
        long_code = self.ui_text(nodes, "long_code")
        self.check("用例2：长加入码非空", len(long_code) > 0, long_code[:100])

        # 用例3：点「换一个加入码」，短码应更换、有效期提示重新出现。
        # 2026-11-29 修复核心的换码竞态（上一个码在宽限期内仍接受）后，恢复真实点击：
        # 点换码 → 短码更换 → 再用命令行拿码批准，应能正常入网（见 crates/nexus-cli/tests/app_join.rs 的回归场景）。
        if not code:
            self.check("用例3：换码后短码更换且仍能批准", False, "短码不可用，无法定位换码按钮")
            return
        # uiautomator 抓取偶发漏节点（撞上界面刷新的空档），找不到就重抓几次（最多 3 次）。
        btn = self.ui_find(nodes, desc="renew")
        if btn is None:
            for _ in range(3):
                nodes = self.ui_nodes()
                btn = self.ui_find(nodes, desc="renew")
                if btn is not None:
                    break
                time.sleep(1)
        self.check("用例3：换码按钮存在", btn is not None, "没找到「换一个加入码」按钮")
        if btn is None:
            return
        old_code = code
        self.ui_tap(btn)
        # 等界面刷出新码（最多 10 次 dump）。
        new_code = ""
        for _ in range(10):
            nodes = self.ui_nodes()
            new_code = self.ui_text(nodes, "short_code")
            if new_code and new_code != old_code:
                break
            time.sleep(1)
        self.check("用例3：点换码后短码更换", new_code and new_code != old_code,
                   f"旧码 {old_code}，新码 {new_code or '（空）'}")
        msg2 = self.ui_text(nodes, "message")
        self.check("用例3：换码后有效期提示重新出现", "分钟内有效" in msg2, msg2[:200])
        # 换码后命令行拿码批准，应能正常入网（验证宽限期修复）。
        # 全新实例的身份变了，先把第一次加入时名册里的旧 phone 移出去。
        self.home("device", "revoke", "phone", ok=False)
        code = self.phone("join")["code"]
        self.home("device", "approve", code, "--name", "phone")
        online = False
        deadline = time.time() + 90
        while time.time() < deadline:
            if self.phone("status", "home", ok=False).get("online") is True:
                online = True
                break
            time.sleep(2)
        self.check("用例3：换码后批准仍能入网", online, "换码后批准 90 秒内未连上 home")

    def check_joined_ui(self):
        """用例7（批准后自动加入）+ 用例8（已加入信息）+ 用例9（设备标记）。在批准后执行。"""
        deadline = time.time() + 30
        nodes = []
        while time.time() < deadline:
            nodes = self.ui_nodes()
            if "已加入网络" in self.ui_text(nodes, "title"):
                break
            time.sleep(2)
        self.check("用例7：批准后 30 秒内自动变为「已加入网络」", "已加入网络" in self.ui_text(nodes, "title"),
                   self.ui_text(nodes, "title") or "（没有抓到界面）")
        msg = self.ui_text(nodes, "message")
        self.check("用例8：显示「本机：phone」", "本机：phone" in msg, msg[:200])
        devices = self.ui_text(nodes, "devices")
        self.check("用例8：设备列表包含 home 和 phone", "home" in devices and "phone" in devices, devices[:300])
        self.check("用例9：home 标记为 ●（管理设备）", "●  home（管理设备）" in devices, devices[:300])
        self.check("用例9：phone 标记为 ●（本机）", "●  phone（本机）" in devices, devices[:300])

    def check_stop(self):
        """用例13（停止干净）：显示「Nexus 已停止」、VPN 网卡断开、普通网络不受影响。"""
        # 应用已在运行时 am start 不会重新走 onCreate，停止指令收不到：先强制停止再带指令拉起。
        self.adb("shell", "am", "force-stop", PKG, check=False)
        time.sleep(1)
        self.adb("shell", "am", "start", "-n", f"{PKG}/.Automation", "--es", "action", "stop")
        deadline = time.time() + 15
        nodes = []
        while time.time() < deadline:
            nodes = self.ui_nodes()
            if "Nexus 已停止" in self.ui_text(nodes, "title"):
                break
            time.sleep(1)
        # 2026-11-29 起新版停止态文案改为「VPN 已停止」（MainActivity.stopVpn），兼容旧文案。
        self.check("用例13：停止后显示停止态", "VPN 已停止" in self.ui_text(nodes, "title")
                   or "Nexus 已停止" in self.ui_text(nodes, "title"),
                   self.ui_text(nodes, "title") or "（没有抓到界面）")
        # VPN 网卡要等核心退出才消失，轮询一会儿。
        deadline = time.time() + 15
        links = ""
        while time.time() < deadline:
            links = self.as_app("cat /proc/net/dev")
            if "tun" not in links.lower():
                break
            time.sleep(1)
        self.check("用例13：VPN 网卡已断开", "tun" not in links.lower(), links[-300:])
        out = self.as_app("ping -c 1 -W 2 localhost")
        self.check("用例13：停止后普通网络不受影响", "1 received" in out or "1 packets received" in out, out[-300:])

    # ------------------------------------------------------------ 准备
    def setup(self):
        self.adb("root", check=False)
        time.sleep(2)
        subprocess.run(["adb", "connect", self.a.serial], capture_output=True)
        # redroid 里没有 /dev/tun（真机的 ueventd 会建它），系统的 VPN 要用它建网卡。
        self.adb("shell", "[ -e /dev/tun ] || { mknod /dev/tun c 10 200 && chmod 666 /dev/tun && chcon u:object_r:tun_device:s0 /dev/tun; }",
                 check=False)
        self.adb("shell", "am", "force-stop", PKG, check=False)
        self.adb("uninstall", PKG, check=False)
        for i in range(3):
            try:
                self.adb("install", "-r", "-g", self.a.apk, timeout=180)
                break
            except RuntimeError:
                if i == 2:
                    raise
                time.sleep(5)
        # 测试里不弹 VPN 授权对话框：直接给应用 VPN 授权（等同于用户点了「确定」）。
        self.adb("shell", "appops", "set", PKG, "ACTIVATE_VPN", "allow")
        # Android 13 起应用一启动就问通知权限（审批通知要用），弹窗会挡住界面。
        self.adb("shell", "pm", "grant", PKG, "android.permission.POST_NOTIFICATIONS", check=False)
        # 屏幕调高：加入界面的二维码占 720 像素，默认高度下长码和按钮被挤出屏幕，
        # 而滚动会在界面每 2 秒刷新时被重置，干脆一屏放下。首页上面还有 VPN 和电源模式两张卡片，要 3000 高。
        self.adb("shell", "wm", "size", "720x3000", check=False)
        self.adb("push", self.a.cli, PHONE_CLI)
        self.adb("shell", "chmod", "755", PHONE_CLI)

        # home：本机的常驻程序。
        log = open(os.path.join(self.tmp, "home.log"), "w")
        self.daemon = subprocess.Popen([self.a.home_bin, "daemon", "--name", "home", "--relay", "disabled", "--no-discovery"],
                                       env=self.home_env, stdout=log, stderr=log)
        sock = os.path.join(self.home_env["NEXUS_DATA_DIR"], "ctl.sock")
        deadline = time.time() + 20
        while not os.path.exists(sock):
            if time.time() > deadline:
                raise RuntimeError("home 没有就绪")
            time.sleep(0.05)
        self.home("init", "--skip-recovery-check", "--name", "home")
        self.web = serve(("127.0.0.1", 0), "hello from home")
        self.home("publish", "web", "--port", str(self.web.server_port), "--proto", "http")
        self.home("exit", "on")
        self.home("publish", "echo", "--port", str(serve_echo(("127.0.0.1", 0))))
        self.home("publish", "game", "--port", str(serve_udp_echo(("127.0.0.1", 0))), "--proto", "udp")
        # far.test：只有 home 能按名字找到的网站。
        self.far = serve(("0.0.0.0", 0), "far away site")
        subprocess.run(["sudo", "-n", "sh", "-c", f"echo '{self.a.far_ip} far.test {HOSTS_MARK}' >> /etc/hosts"], check=True)

        # phone：启动应用（建 VPN、启动核心），加入网络。开着地址发现（默认）：短加入码
        # 需要碰头服务，关了发现又没指定 --rendezvous 时核心会报「短加入码不可用」。
        # 先亮屏再启动，且只启动一次：启动中途再发一次 am start 会让核心重复初始化，
        # 界面与核心状态错位（界面一直显示「点击启动 VPN」，实际 VPN 已建好）。
        self.adb("shell", "input", "keyevent", "KEYCODE_WAKEUP", check=False)
        self.adb("shell", "settings", "put", "system", "screen_off_timeout", "600000", check=False)
        self.adb("shell", "am", "start", "-n", f"{PKG}/.Automation",
                 "--es", "name", "phone", "--es", "relay", "disabled")
        deadline = time.time() + 30
        while "ctl.sock" not in self.adb("shell", "ls", APP_DIR, check=False):
            if time.time() > deadline:
                raise RuntimeError("phone 的核心没有就绪：" + self.adb("shell", "cat", f"{APP_DIR}/daemon.log", check=False)
                                   + self.adb("logcat", "-d", "-s", "nexus", "AndroidRuntime", check=False)[-3000:])
            time.sleep(0.5)
        # 2026-11-29：批准前不做任何界面检查（uiautomator dump 会污染连接，
        # 导致 phone 永远连不上 home）。加入界面用例挪到 run() 末尾用全新实例执行。
        # 核心刚就绪就 join，码可能还没在碰头服务生效，home 会报「加入码不匹配」：
        # 先稍等再拿码，批准失败就重拿重批（最多 3 次）。
        time.sleep(5)
        for attempt in range(3):
            code = self.phone("join")["code"]
            try:
                self.home("device", "approve", code, "--name", "phone")
                break
            except RuntimeError:
                if attempt == 2:
                    raise
                time.sleep(10)
        # 批准后手机连 home 建立直连偶发极慢：先等 90 秒；不行就重启应用让核心按名册重连再等 120 秒；
        # 还不行就重新拿码批准一次（防批准没生效）。
        online = False
        for attempt in range(3):
            if attempt == 1:
                self.adb("shell", "am", "force-stop", PKG, check=False)
                time.sleep(2)
                self.adb("shell", "am", "start", "-n", f"{PKG}/.Automation", check=False)
            deadline = time.time() + (90 if attempt == 0 else 120)
            while time.time() < deadline:
                if self.phone("status", "home", ok=False).get("online") is True:
                    online = True
                    break
                time.sleep(2)
            if online:
                break
            again = self.phone("join", ok=False)
            if again.get("code"):
                self.home("device", "approve", again["code"], "--name", "phone")
        if not online:
            raise RuntimeError("phone 连不上 home")
        # 产品用例 7、8、9：批准后，界面应自动变为已加入。
        self.check_joined_ui()
        self.phone("route", "add", "--domain", "far.test", "--via", "home")

    def teardown(self):
        self.adb("shell", "wm", "size", "reset", check=False)
        self.adb("shell", "am", "start", "-n", f"{PKG}/.Automation", "--es", "action", "stop", check=False)
        self.adb("shell", "am", "force-stop", PKG, check=False)
        if self.daemon:
            self.daemon.send_signal(signal.SIGTERM)
            try:
                self.daemon.wait(timeout=10)
            except subprocess.TimeoutExpired:
                self.daemon.kill()
        subprocess.run(["sudo", "-n", "sed", "-i", f"/{HOSTS_MARK}/d", "/etc/hosts"], check=False)
        shutil.rmtree(self.tmp, ignore_errors=True)

    # ------------------------------------------------------------ 检查
    def run(self):
        tun = self.phone("status").get("tun")
        self.check("phone 是完整节点（VPN 网卡）", bool(tun), json.dumps(tun))

        body = self.http_on_phone("web.home.internal")
        self.check("内网访问：web.home.internal 到 home 上的服务", body.strip() == "hello from home", body[-300:])

        before = len(self.home("audit")["events"])
        body = self.http_on_phone("far.test", self.far.server_port)
        self.check("出口：far.test 经 home 出去", body.strip() == "far away site", body[-300:])
        events = self.home("audit")["events"][before:]
        self.check("home 的审计里有 net.exit",
                   any(e.get("capability") == "net.exit" and e.get("outcome") == "allow" for e in events), json.dumps(events)[-500:])

        out = self.as_app("echo hello | nc -w 10 echo.home.internal 7")
        self.check("半关闭：echo hello | nc 收到回应", out.replace("\r\n", "\n").strip() == "hello", repr(out[-300:]))

        out = self.as_app("echo hi | nc -u -q 3 game.home.internal 9000")
        self.check("UDP：数据报到 home 上的 UDP 服务、回应送回", "echo:hi" in out, repr(out[-300:]))

        out = self.as_app("ping -c 1 -W 2 localhost")
        self.check("其余名字照常解析，不经过 Nexus", "127.0.0.1" in out and "198.18." not in out, out[-300:])

        # 网络检查全部通过后才做界面用例：uiautomator dump 可能破坏连接，
        # 不能让界面检查影响前面的网络结论。用例 7、8、9（已加入界面）。
        self.check_joined_ui()

        # 产品用例 13：停止干净。
        self.check_stop()

        # 产品用例 2、3：加入界面要素。放在最后，用全新实例单独跑（见 check_joining_ui）。
        self.check_joining_ui()
        return self.failures


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--serial", default="127.0.0.1:5555")
    ap.add_argument("--apk", default=os.path.join(ROOT, "target/android/nexus-debug.apk"))
    ap.add_argument("--cli", default=os.path.join(ROOT, "target/android/x86_64/nexus"))
    ap.add_argument("--home-bin", default=os.path.join(ROOT, "target/debug/nexus"))
    ap.add_argument("--far-ip", default="172.17.0.1", help="far.test 的地址：本机的一个非本机回环地址")
    ap.add_argument("--keep", action="store_true", help="结束后不清理（调试用）")
    a = ap.parse_args()
    if not shutil.which("adb"):
        print("没有 adb")
        return 1
    e = E2E(a)
    try:
        e.setup()
        failures = e.run()
    finally:
        if a.keep:
            print(f"保留现场：home 的数据目录 {e.home_env['NEXUS_DATA_DIR']}")
        else:
            e.teardown()
    print("全部通过" if not failures else f"{len(failures)} 项失败")
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main())
