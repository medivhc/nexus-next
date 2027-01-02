#!/usr/bin/env python3
"""Android 模拟器定向回归。用两个应用 UID 验证代理、绕过、失败关闭和切网。"""

# covers: R111, R112, R147, R176
# R111：被指定 SOCKS5 上游的应用发出的 UDP（IPv4、IPv6、域名）经上游 UDP ASSOCIATE 转发，域名原样交给上游；
#       上游拒绝 UDP 时核心记下原因，目标端收不到回退直连的数据报（check_scenarios、check_refusal_and_stop）。
# R112：按应用选择出口：指定了 SOCKS5 出口的应用全部走它，绕过的应用直连（check_scenarios）。
#       「确认不了归属的连接关闭」这里没有覆盖。
# R176：只覆盖「常驻通知的标题就是连接状态」（STATUS_TITLE）；锁屏隐藏设备名、展开列表、统一图标没有覆盖。

import argparse
import json
import os
from pathlib import Path
import re
import secrets
import shlex
import subprocess
import tempfile
import time
from urllib.parse import urlsplit
import xml.etree.ElementTree as ET
import zipfile

from android_proxy_fixtures import fixtures
from android_sensor_pilot_e2e import check_local_sensor_pilot


ROOT = Path(__file__).resolve().parent.parent
NEXUS = "link.bewith.nexus"
# R176 常驻状态通知的标题（vpn_state::view）。
STATUS_TITLE = r"^(已连接|已入网|正在连接…|未入网|等待网络|连接已断开|VPN 已停止)"
APP = f"/data/data/{NEXUS}"
PREFS = f"{APP}/shared_prefs/vpn.xml"
BYPASS_FILE = f"{APP}/files/app_bypass.txt"
POWER_FILE = f"{APP}/files/power_mode.txt"
PROXY = f"{NEXUS}.e2e.proxy"
BYPASS = f"{NEXUS}.e2e.bypass"
PROBE_ACTIVITY = f"{NEXUS}.probe.ProbeActivity"
GUEST_HOST = "10.0.2.2"
LOG_TAG = "NexusProxyE2E"
MAIN_COMPONENTS = {"MainActivity", "Automation"}


def nexus_activity_component(top):
    # Android reports the launcher alias that originally opened the retained
    # task (including the test-only .Automation alias for MainActivity).
    match = re.search(
        rf"(?<![\w.]){re.escape(NEXUS)}/(?:{re.escape(NEXUS)})?\."
        r"(MainActivity|Automation|ManagementActivity)(?=\s|\}|$)", top
    )
    return match.group(1) if match else None



def flow_list_scroll_direction(view, box):
    """Move the outer page toward a partially clipped connection list."""
    # UIAutomator reports clipped list bounds. If the list starts at the top
    # edge, scrolling down hides it further; return toward the previous rows.
    if view and box and box[3] > box[1] and box[1] <= view[1] + 1:
        return "up"
    return "down"


def command(*args, timeout=60, check=True):
    result = subprocess.run(args, capture_output=True, text=True, timeout=timeout)
    if check and result.returncode:
        raise RuntimeError(f"{shlex.join(str(a) for a in args)} 失败：{result.stderr or result.stdout}")
    return result.stdout.strip()


def wait_for(description, ready, timeout=90):
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        result = ready()
        if result:
            print(f"通过  {description}", flush=True)
            return result
        time.sleep(2)
    print(f"失败  {description}：等待超时", flush=True)
    raise RuntimeError(f"等待超时：{description}")


def build_probes(sdk, work):
    platform = sdk / "platforms/android-34/android.jar"
    tools = Path(os.environ.get("ANDROID_BUILD_TOOLS", sdk / "build-tools/34.0.0"))
    classes = work / "classes"
    classes.mkdir()
    command("javac", "-source", "8", "-target", "8", "-bootclasspath", platform, "-d", classes,
            ROOT / "tools/android-proxy-probe/ProbeActivity.java")
    dex = work / "dex"
    dex.mkdir()
    command(tools / "d8", "--min-api", "29", "--lib", platform, "--output", dex, *sorted(classes.rglob("*.class")))
    key = work / "probe.keystore"
    command("keytool", "-genkeypair", "-keystore", key, "-storepass", "android", "-keypass", "android",
            "-alias", "probe", "-keyalg", "RSA", "-keysize", "2048", "-validity", "14", "-dname", "CN=Nexus E2E")
    for package in (PROXY, BYPASS):
        manifest = work / "AndroidManifest.xml"
        manifest.write_text(f'''<manifest xmlns:android="http://schemas.android.com/apk/res/android" package="{package}">
    <uses-permission android:name="android.permission.INTERNET" />
    <application android:allowBackup="false" android:usesCleartextTraffic="true">
        <activity android:name="{PROBE_ACTIVITY}" android:exported="true">
            <intent-filter>
                <action android:name="android.intent.action.MAIN" />
                <category android:name="android.intent.category.LAUNCHER" />
            </intent-filter>
        </activity>
    </application>
</manifest>
''', encoding="utf-8")
        unsigned = work / "unsigned.apk"
        command(tools / "aapt2", "link", "--manifest", manifest, "-I", platform, "--min-sdk-version", "29",
                "--target-sdk-version", "34", "-o", unsigned)
        with zipfile.ZipFile(unsigned, "a") as apk:
            apk.write(dex / "classes.dex", "classes.dex")
        aligned = work / "aligned.apk"
        command(tools / "zipalign", "-f", "4", unsigned, aligned)
        command(tools / "apksigner", "sign", "--ks", key, "--ks-pass", "pass:android", "--out",
                work / (package + ".apk"), aligned)


class Emulator:
    def __init__(self, adb, serial, work, wifi):
        self.adb_bin = adb
        self.serial = serial
        self.work = work
        self.wifi = wifi
        self.tag = secrets.token_hex(5)
        self.remote = f"/data/local/tmp/nexus-proxy-e2e-{self.tag}"

    def adb(self, *args, **options):
        return command(self.adb_bin, "-s", self.serial, *args, **options)

    def shell(self, script, **options):
        return self.adb("shell", script, **options)

    def root(self):
        if (self.shell("getprop ro.boot.qemu") != "1"
                or self.shell("getprop ro.build.type") not in ("userdebug", "eng")):
            raise RuntimeError("需要专用的 AOSP userdebug Android Emulator")
        if self.shell("id -u") != "0":
            self.adb("root")
            self.adb("wait-for-device")
        if self.shell("id -u") != "0":
            raise RuntimeError("模拟器必须支持 adb root")

    def stop(self):
        self.shell(f"am force-stop {NEXUS}")
        wait_for("Nexus VPN 已释放", lambda: not self.vpn_id())

    def connectivity(self):
        return self.shell("dumpsys connectivity | grep -E 'Active default network|NetworkAgentInfo\\{network'", check=False)

    def vpn_agent(self):
        return next((line for line in self.connectivity().splitlines()
                     if "ni{VPN CONNECTED" in line and "sessionId=Nexus" in line), "")

    def vpn_id(self):
        match = re.search(r"network\{(\d+)\}", self.vpn_agent())
        return match[1] if match else None

    def default_is(self, kind):
        info = self.connectivity()
        active = re.search(r"Active default network: (\d+)", info)
        if active:
            return any(f"network{{{active[1]}}}" in line and re.search(r"ni\{" + kind + r"(?:\[[^]]+\])? CONNECTED", line)
                       for line in info.splitlines())
        return False

    def wifi_default(self):
        self.shell(f"svc wifi enable; cmd wifi connect-network {shlex.quote(self.wifi)} open")
        wait_for("已连接虚拟 Wi-Fi", lambda: "Wifi is connected" in (status := self.shell("cmd wifi status"))
                 and self.wifi in status)
        wait_for("虚拟 Wi-Fi 成为默认网络", lambda: self.default_is("WIFI"))

    def set_mobile_data(self, mode):
        expected = 1 if mode == "enable" else 0
        wait_for(f"虚拟蜂窝数据命令成功 {mode}",
                 lambda: self.shell(f"svc data {mode} && settings get global mobile_data",
                                    check=False) == str(expected), timeout=180)

    def cellular_only(self):
        # Reassert the virtual modem's packet-data registration before requesting a bearer.
        self.adb("emu", "gsm", "data", "home")
        wait_for("虚拟蜂窝已注册", lambda: "mDataRegState=0(IN_SERVICE)" in
                 self.shell("dumpsys telephony.registry | grep mServiceState", check=False), timeout=150)
        self.set_mobile_data("enable")
        if self.shell("settings get global mobile_data_always_on") == "1":
            # Give Telephony a chance to pre-warm the cellular bearer while Wi-Fi is still up,
            # but do not abort here: on AOSP API 34 emulators Telephony may stay DISCONNECTED until
            # Wi-Fi actually drops and the default network request shifts to cellular.
            prewarm_deadline = time.monotonic() + 25
            while time.monotonic() < prewarm_deadline:
                if self.mobile_network_ready():
                    print("通过  虚拟蜂窝网络代理已就绪", flush=True)
                    break
                time.sleep(2)
        self.shell("svc wifi disable")
        try:
            deadline = time.monotonic() + 180
            next_kick = time.monotonic() + 25
            kicks = 0
            while time.monotonic() < deadline:
                if self.default_is("MOBILE"):
                    print("通过  虚拟蜂窝成为默认网络", flush=True)
                    return
                if not self.mobile_network_ready() and time.monotonic() >= next_kick and kicks < 3:
                    kicks += 1
                    # On AOSP API 34 emulators, cycling packet-data registration forces
                    # DataNetworkController to re-evaluate SETUP_DATA_CALL without disturbing VpnService.
                    self.adb("emu", "gsm", "data", "unregistered", check=False)
                    time.sleep(2)
                    self.adb("emu", "gsm", "data", "home", check=False)
                    self.shell("svc data enable", check=False)
                    next_kick = time.monotonic() + 35
                time.sleep(2)
            print("失败  虚拟蜂窝成为默认网络：等待超时", flush=True)
            raise RuntimeError("等待超时：虚拟蜂窝成为默认网络")
        except RuntimeError:
            if self.mobile_network_ready():
                print("失败  虚拟蜂窝有网络代理但未成为默认网络", flush=True)
            else:
                print("失败  虚拟蜂窝没有网络代理", flush=True)
            raise

    def mobile_network_ready(self):
        return any(re.search(r"ni\{MOBILE(?:\[[^]]+\])? CONNECTED", line)
                   for line in self.connectivity().splitlines())

    def start_vpn(self, port):
        self.stop()
        settings = ET.Element("map")
        ET.SubElement(settings, "boolean", name="vpn_enabled", value="true")
        ET.SubElement(settings, "string", name=f"app_route:{PROXY}").text = f"socks5:{GUEST_HOST}:{port}"
        local = self.work / "vpn.xml"
        ET.ElementTree(settings).write(local, encoding="utf-8", xml_declaration=True)
        self.adb("push", local, f"{self.remote}/vpn.xml")
        self.shell(f'set -e; owner=$(stat -c %u:%g {APP}); mkdir -p {APP}/shared_prefs {APP}/files; '
                   f'chown "$owner" {APP}/shared_prefs {APP}/files; chmod 771 {APP}/shared_prefs {APP}/files; '
                   f'cat {self.remote}/vpn.xml > {PREFS}; chown "$owner" {PREFS}; chmod 660 {PREFS}; '
                   f'printf "%s\\n" {BYPASS} > {BYPASS_FILE}; chown "$owner" {BYPASS_FILE}; chmod 660 {BYPASS_FILE}; '
                   f'restorecon -R {APP}/shared_prefs {APP}/files; appops set {NEXUS} ACTIVATE_VPN allow; '
                   f'am start -n {NEXUS}/.Automation --es name proxy-e2e --es relay disabled '
                   '--ez discovery false --es power_mode balanced')
        vpn_id = wait_for("Nexus VPN 已启动", self.vpn_id)
        wait_for("VPN 接管 IPv4 和 IPv6", lambda: "0.0.0.0/0 ->" in (agent := self.vpn_agent())
                 and "::/0 ->" in agent)
        wait_for("Nexus 核心已就绪", lambda: self.shell(f"[ -S {APP}/files/ctl.sock ] && echo ready",
                 check=False) == "ready")
        return vpn_id

    def top_activity(self):
        return self.shell("dumpsys activity activities | grep topResumedActivity", check=False)

    def ui_tree(self, timeout=60):
        try:
            dump = self.shell(f"uiautomator dump {self.remote}/management.xml >/dev/null && cat {self.remote}/management.xml",
                              check=False, timeout=timeout)
            return ET.fromstring(dump)
        except (ET.ParseError, subprocess.TimeoutExpired):
            return None

    @staticmethod
    def parse_bounds(value):
        match = re.fullmatch(r"\[(-?\d+),(-?\d+)\]\[(-?\d+),(-?\d+)\]", value or "")
        if not match:
            return None
        x1, y1, x2, y2 = map(int, match.groups())
        return (x1, y1, x2, y2) if x2 > x1 and y2 > y1 else None

    @staticmethod
    def tree_position(root, text, resource_id=None, content_description=None, pattern=None):
        if root is None:
            return None
        for node in root.iter("node"):
            if text is not None and node.get("text") != text:
                continue
            if pattern is not None and not re.match(pattern, node.get("text") or ""):
                continue
            if resource_id and node.get("resource-id") != resource_id:
                continue
            if content_description and node.get("content-desc") != content_description:
                continue
            bounds = Emulator.parse_bounds(node.get("bounds"))
            if bounds is not None:
                x1, y1, x2, y2 = bounds
                return (x1 + x2) // 2, (y1 + y2) // 2
        return None

    def text_position(self, text, resource_id=None, content_description=None, pattern=None):
        return self.tree_position(self.ui_tree(), text, resource_id, content_description, pattern)

    def wait_scroll_control(self, description, *, page, text=None, content_description=None,
                            container_class, direction, timeout, max_swipes=6):
        """Find a real accessible control; only scroll the current pane on new viewport evidence."""
        deadline = time.monotonic() + timeout
        attempted = set()
        root = None
        while time.monotonic() < deadline:
            root = self.ui_tree(timeout=min(15, max(0.1, deadline - time.monotonic())))
            # A bottom-tab tap can race Activity recreation. A visible nav
            # button doesn't prove the requested native page was selected.
            if root is None or not self.tree_position(root, page, content_description="m1_subtitle"):
                time.sleep(0.5)
                continue
            containers = []
            for node in root.iter("node"):
                if node.get("class") != container_class:
                    continue
                bounds = self.parse_bounds(node.get("bounds"))
                if bounds is None:
                    continue
                x1, y1, x2, y2 = bounds
                if y2 - y1 < 60:
                    continue
                containers.append(((x2 - x1) * (y2 - y1), (x1, y1, x2, y2), node))
            if not containers:
                # A WebView that has not attached cannot be scrolled. Wait for
                # real accessibility content instead of gesturing at the shell.
                time.sleep(0.5)
                continue
            _, (x1, y1, x2, y2), pane = max(containers, key=lambda item: item[0])
            parents = {child: parent for parent in pane.iter() for child in parent}
            visible_match = False
            for node in pane.iter("node"):
                if (text is not None and node.get("text") != text
                        or content_description is not None and node.get("content-desc") != content_description):
                    continue
                # The label itself must be real, enabled and intersect the
                # pane. A hidden/disabled child cannot borrow its parent's
                # clickable bounds and accidentally satisfy acceptance.
                node_bounds = self.parse_bounds(node.get("bounds"))
                if node_bounds is None:
                    continue
                a, b, c, d = node_bounds
                a, b, c, d = max(x1, a), max(y1, b), min(x2, c), min(y2, d)
                if c <= a or d <= b:
                    continue
                visible_match = True
                if node.get("enabled") != "true":
                    continue
                target = node
                while target is not None and target is not pane and target.get("clickable") != "true":
                    target = parents.get(target)
                if target is None or target is pane or target.get("enabled") != "true":
                    continue
                bounds = self.parse_bounds(target.get("bounds"))
                if bounds is None:
                    continue
                # Tap only the intersection of both leaf and ancestor within
                # the visible pane, never a different area of a large parent.
                u, v, w, z = bounds
                a, b, c, d = max(a, u), max(b, v), min(c, w), min(d, z)
                if c > a and d > b:
                    print(f"通过  {description}（滚动 {len(attempted)} 次）", flush=True)
                    return (a + c) // 2, (b + d) // 2
            if visible_match:
                # The exact label is already in-view but disabled/non-clickable;
                # wait for it to become usable instead of scrolling past it.
                time.sleep(0.5)
                continue
            # A loading/empty WebView is not evidence that a control is
            # off-screen. Require actual children before moving its viewport.
            if not any(child.get("text") or child.get("content-desc")
                       for child in pane.iter("node") if child is not pane):
                time.sleep(0.5)
                continue
            signature = tuple((node.get("class"), node.get("resource-id"), node.get("content-desc"),
                               node.get("text"), node.get("bounds"))
                              for node in pane.iter("node"))
            if signature not in attempted and len(attempted) < max_swipes:
                attempted.add(signature)
                x = (x1 + x2) // 2
                low, high = y1 + (y2-y1)//4, y1 + 3*(y2-y1)//4
                start, end = (high, low) if direction == "down" else (low, high)
                self.shell(f"input swipe {x} {start} {x} {end} 400",
                           timeout=min(5, max(0.1, deadline - time.monotonic())))
            # No further gestures at a stationary viewport or after budget.
            time.sleep(0.6)
        identifiers = []
        if root is not None:
            identifiers = [(node.get("class"), node.get("resource-id"), node.get("content-desc"))
                           for node in root.iter("node")
                           if node.get("resource-id") or (node.get("content-desc") or "").startswith(("m1_", "tab_", "route_"))
                           or node.get("class") in ("android.webkit.WebView", "android.widget.ScrollView")]
        print(f"失败  {description}：页面 {page}，滚动 {len(attempted)} 次；控件标识 {identifiers[:80]}", flush=True)
        raise RuntimeError(f"等待超时：{description}")

    def select_primary_tab(self, index, label):
        # A located tab is not proof of navigation. Theme recreation in
        # particular may consume the first tap; only re-tap after two fresh
        # snapshots explicitly show a different native page.
        deadline = time.monotonic() + 90
        taps = 0
        observed_other = 0
        while time.monotonic() < deadline:
            root = self.ui_tree(timeout=min(15, max(0.1, deadline - time.monotonic())))
            position = self.tree_position(root, label, content_description=f"tab_{index}")
            on_page = self.tree_position(root, label, content_description="m1_subtitle")
            if taps and on_page:
                print(f"通过  底部导航进入 {label}（点击 {taps} 次）", flush=True)
                return
            other_page = self.tree_position(root, None, content_description="m1_subtitle") and not on_page
            observed_other = observed_other + 1 if position and other_page else 0
            if position and (taps == 0 or (taps == 1 and observed_other >= 2)):
                x, y = position
                self.shell(f"input tap {x} {y}", timeout=min(5, max(0.1, deadline - time.monotonic())))
                taps += 1
                observed_other = 0
            time.sleep(0.6)
        visible_page = next((name for name in ("连接", "设备", "路由", "安全", "诊断", "设置")
                             if self.tree_position(root, name, content_description="m1_subtitle")), "未识别")
        raise RuntimeError(f"底部导航未进入 {label}（当前 {visible_page}，点击 {taps} 次）")

    def open_management(self):
        self.select_primary_tab(1, "设备")
        wait_for("管理界面显示来自本机控制接口的节点", lambda: "proxy-e2e" in self.shell(
            f"uiautomator dump {self.remote}/management.xml >/dev/null && cat {self.remote}/management.xml",
            check=False,
        ))

    def check_lazy_webview_themes(self, vpn):
        # Explicit, adb-root-only marker on the disposable AOSP emulator.
        # Native probe reads the rendered DOM dataset and CSS root color,
        # not the intended theme value or a frame-wide brightness average.
        marker = f"{APP}/files/.nexus-test-theme-probe"
        pref = f"{APP}/shared_prefs/nexus_theme.xml"
        if self.shell("getprop ro.hardware") not in ("ranchu", "goldfish"):
            raise RuntimeError("主题 DOM 验收只支持专用 AOSP 模拟器硬件")
        if self.shell(f"[ ! -e {marker} ] && echo clean", check=False) != "clean":
            raise RuntimeError("主题测试标记已存在，拒绝覆盖")
        previous_night = self.shell("cmd uimode night").strip().rsplit(" ", 1)[-1].lower()
        if previous_night not in ("yes", "no", "auto", "custom"):
            raise RuntimeError("无法读取模拟器夜间模式")
        previous_mode = "system"
        if self.shell(f"[ -f {pref} ] && echo exists", check=False) == "exists":
            root = ET.fromstring(self.shell(f"cat {pref}"))
            entry = root.find("./string[@name='mode']")
            if entry is not None and entry.text in ("system", "light", "dark"):
                previous_mode = entry.text

        def tap_cd(cd):
            x, y = wait_for(f"显示 {cd}", lambda: self.text_position(None, content_description=cd))
            self.shell(f"input tap {x} {y}")

        def select_theme(mode):
            self.select_primary_tab(0, "连接")
            tap_cd("settings_button")
            tap_cd(f"theme_{mode}")
            wait_for("主题切换后返回连接页", lambda: self.text_position("连接", content_description="m1_subtitle"))

        def count(probe, theme):
            rgb = "11, 15, 23" if theme == "dark" else "244, 246, 250"
            line = f'{probe} "{theme}|rgb({rgb})"'
            return self.shell("logcat -d -s NexusThemeProbe:D '*:S'").count(line)

        def check_pane(probe, theme, tab, label, action, content):
            before = count(probe, theme)
            self.select_primary_tab(tab, label)
            if action == "route_proxy":
                tap_cd(action)
            else:
                x, y = wait_for("诊断连接详情入口", lambda: self.text_position(action))
                self.shell(f"input tap {x} {y}")
            wait_for(f"{probe} 实际 WebView 内容", lambda: self.text_position(content))
            wait_for(f"{probe} {theme} 实际 DOM 与 CSS 主题", lambda: count(probe, theme) > before, timeout=25)
            if self.vpn_id() != vpn:
                raise RuntimeError("主题验证不应改变 VPN 会话")
            print(f"通过  Android {probe} {theme} DOM dataset 与 CSS 根背景色一致", flush=True)

        try:
            self.shell(f"set -e; touch {marker}; chown \"$(stat -c %u:%g {APP}/files)\" {marker}; chmod 600 {marker}; restorecon {marker}")
            for theme, system in (("dark", "no"), ("light", "yes")):
                self.shell(f"cmd uimode night {system}")
                select_theme(theme)
                check_pane("proxy", theme, 2, "路由", "route_proxy", "统一分流预检")
                check_pane("diagnostics", theme, 4, "诊断", "连接详情", "实际连接")
                check_pane("proxy", theme, 2, "路由", "route_proxy", "统一分流预检")
                check_pane("diagnostics", theme, 4, "诊断", "连接详情", "实际连接")
        finally:
            # Remove opt-in before returning app/system preference to its prior values.
            self.shell(f"rm -f {marker}; cmd uimode night {previous_night}")
            select_theme(previous_mode)
            if self.shell(f"[ ! -e {marker} ] && echo clean") != "clean":
                raise RuntimeError("主题测试标记清理失败")
        if self.vpn_id() != vpn:
            raise RuntimeError("主题恢复不应改变 VPN 会话")

    def check_primary_navigation(self, vpn):
        self.select_primary_tab(1, "设备")
        self.wait_scroll_control("设备栏内嵌终端入口", page="设备", text="终端",
                                 container_class="android.webkit.WebView", direction="up", timeout=90)
        self.select_primary_tab(2, "路由")
        x, y = wait_for("分流规则内显示本机规则", lambda: self.text_position(None, content_description="route_rules"))
        self.shell(f"input tap {x} {y}")
        x, y = wait_for("同一栏内可进代理订阅", lambda: self.text_position(None, content_description="route_proxy"))
        self.shell(f"input tap {x} {y}")
        # The subscription screen places the real unified routing panel first. On narrow
        # emulators the engine status (second panel) is below the fold and absent from UIAutomator.
        wait_for("代理订阅的内嵌页面已加载", lambda: self.text_position("统一分流预检"))
        self.select_primary_tab(4, "诊断")
        wait_for("诊断保留 DNS 真包探针", lambda: self.text_position(None, content_description="dns_probe_title"))
        self.select_primary_tab(3, "安全")
        wait_for("安全显示入网审批", lambda: self.text_position("入网审批"))
        wait_for("安全显示本机确认入口", lambda: self.text_position("本机确认"))
        wait_for("安全保留身份与配置备份入口", lambda: self.text_position(None, content_description="r286_backup_entry"))
        self.select_primary_tab(0, "连接")
        wait_for("回到连接保留原网络与 VPN 会话", lambda: self.vpn_id() == vpn
                 and self.text_position(None, content_description="selected_network"))
        print("通过  Android 五栏功能入口可达，切换不重启 VPN", flush=True)
        self.check_home_measurements(vpn)

    def check_home_measurements(self, vpn):
        """R196：已连接、网络里只有本机时，首页如实显示没有可测的设备，测速给出失败原因而不是假数据。"""
        def honest():
            # 这台测试手机的网络里没有其他设备（或档案还没入网）：只能如实说，不能给数字或「未测」。
            for text in ("没有在线设备", "未入网"):
                if self.text_position(text, content_description="m1_latency"):
                    return text
            return None
        try:
            shown = wait_for("首页延迟如实显示没有在线设备或未入网", honest)
        except RuntimeError:
            xml = self.shell(f"uiautomator dump {self.remote}/m1.xml >/dev/null; cat {self.remote}/m1.xml", check=False)
            # 只打印测量面板与 VPN 状态控件的文字。
            print("首页测量面板:", re.findall(r'text="([^"]*)"[^>]*content-desc="(m1_[a-z_]+|vpn_badge)"', xml), flush=True)
            print(self.shell("logcat -d -t 400 | grep -E 'vpn.state|状态查询失败' | tail -8", check=False), flush=True)
            raise
        if shown == "没有在线设备":
            x, y = wait_for("已连接时测速按钮可点", lambda: self.text_position("测速", content_description="m1_speedtest"))
            self.shell(f"input tap {x} {y}")
            wait_for("没有其他设备时测速给出失败原因",
                     lambda: self.text_position(None, content_description="m1_throughput", pattern="测速失败："),
                     timeout=40)
        if self.vpn_id() != vpn:
            raise RuntimeError("测速后 VPN 会话发生变化")
        print("通过  首页延迟与测速在只有本机时如实显示（R196）", flush=True)

    def check_management_lifecycle(self, vpn):
        self.open_management()
        self.shell("input keyevent KEYCODE_HOME")
        wait_for("管理界面退到后台后 VPN 保持原会话", lambda: (top := self.top_activity()) and
                 NEXUS not in top and self.vpn_id() == vpn)
        def top_nexus():
            return nexus_activity_component(self.top_activity())

        self.shell("cmd statusbar expand-notifications")
        try:
            # R176 起常驻通知的标题就是连接状态（不再固定写“Nexus”）。
            x, y = wait_for("通知栏显示 Nexus 常驻通知",
                            lambda: self.text_position(None, "android:id/title", pattern=STATUS_TITLE))
            self.shell(f"input tap {x} {y}")
            try:
                component = wait_for("点击常驻通知后 Nexus 回到前台", top_nexus)
            except RuntimeError:
                print(f"Nexus notification return component: {top_nexus() or 'not Nexus'}", flush=True)
                raise
            wait_for("通过通知回到前台后 VPN 保持原会话", lambda: self.vpn_id() == vpn)
        finally:
            self.shell("cmd statusbar collapse", check=False)
        if component != "ManagementActivity":
            self.open_management()
        self.shell("input keyevent KEYCODE_BACK")
        wait_for("管理界面退出后 VPN 保持原会话", lambda: self.vpn_id() == vpn and
                 nexus_activity_component(self.top_activity()) in MAIN_COMPONENTS)

    def check_flow_diagnostics(self, port, outcomes):
        def observed_flows():
            output = self.shell(f"NEXUS_DATA_DIR={APP}/files {self.remote}/nexus flow decisions --json")
            report = json.loads(output)
            if report["source"] != "observed":
                return []
            return [
                flow for flow in report["flows"]
                if flow["ingress"] == "tun" and flow["app_id"] == PROXY
                and flow["target"].endswith(f":{port}") and GUEST_HOST not in flow["target"]
                and flow["decision"] == "socks5_upstream" and flow["decision_reason"] == "android_application_policy"
                and flow["policy_version"] and flow["exit_identity"] is None and flow["path_kind"] is None
                and (flow["outcome"] != "failed" or flow["error_code"])
            ]

        def matches():
            flows = observed_flows()
            return flows if outcomes.items() <= {(f["protocol"], f["outcome"]) for f in flows} else None

        return wait_for("实际连接记录保留应用 UID 归属和 SOCKS5 结果", matches)

    def check_observed_flow_ui(self, flows, vpn):
        self.shell("am start -n link.bewith.nexus/.MainActivity")
        self.select_primary_tab(4, "诊断")
        x, y = wait_for("进入诊断的实际连接", lambda: self.text_position("连接详情"))
        self.shell(f"input tap {x} {y}")
        expected = {
            f"连接 #{f['flow_id']} · {f['target']} · {f['protocol']} · {f['outcome']}": f
            for f in flows
        }
        ids = {f"连接 #{f['flow_id']}" for f in flows}
        region = f"{self.remote}/flow-evidence.xml"

        def ui():
            raw = self.shell(f"uiautomator dump {region} >/dev/null && cat {region}", check=False)
            try:
                return list(ET.fromstring(raw).iter("node"))
            except ET.ParseError:
                return []

        def bounds(node):
            values = re.findall(r"-?\d+", node.get("bounds", ""))
            return tuple(map(int, values)) if len(values) == 4 else None

        def viewport(nodes):
            return next((bounds(n) for n in nodes if n.get("class") == "android.webkit.WebView" and bounds(n)), None)

        def labels(node):
            return (node.get("text", ""), node.get("content-desc", ""))

        def point(node, box, clickable):
            b = bounds(node)
            if not b or not box:
                return None
            x1, y1, x2, y2 = b
            vx1, vy1, vx2, vy2 = box
            # Reject stale/inverted/clipped accessibility rectangles outside the actual WebView.
            left, top, right, bottom = max(x1, vx1), max(y1, vy1), min(x2, vx2), min(y2, vy2)
            minimum = 20 if clickable else 4
            return ((left + right) // 2, (top + bottom) // 2) if right - left >= minimum and bottom - top >= minimum else None

        def list_box(nodes):
            view = viewport(nodes)
            listing = next((bounds(n) for n in nodes if n.get("class") == "android.widget.ListView"
                            and "连接列表" in labels(n)), None)
            if not view or not listing:
                return None
            return (max(view[0], listing[0]), max(view[1], listing[1]),
                    min(view[2], listing[2]), min(view[3], listing[3]))

        def find(names, clickable=False, in_list=False):
            nodes = ui()
            box = list_box(nodes) if in_list else viewport(nodes)
            for node in nodes:
                label = next((v for v in labels(node) if v in names), None)
                if label is None:
                    continue
                if clickable and (node.get("clickable") != "true" or node.get("enabled") != "true"):
                    continue
                position = point(node, box, clickable)
                if position:
                    return label, position
            return None

        def swipe(direction, in_list=False):
            nodes = ui()
            box = list_box(nodes) if in_list else viewport(nodes)
            if not box or box[3] - box[1] < 80:
                raise RuntimeError("实际连接 WebView 可见区域不可用")
            x1, y1, x2, y2 = box
            x, top, bottom = (x1 + x2) // 2, y1 + (y2 - y1) // 5, y2 - (y2 - y1) // 5
            start, end = (bottom, top) if direction == "down" else (top, bottom)
            self.shell(f"input swipe {x} {start} {x} {end} 400")
            time.sleep(0.5)

        def seek(names, directions, clickable=False, in_list=False):
            for direction in [None, *directions]:
                if direction:
                    swipe(direction, in_list)
                match = find(names, clickable, in_list)
                if match:
                    return match
            return None

        try:
            # Freeze the same user-visible observation list before selecting. UIAutomator
            # snapshots are slower than the live 3s refresh, so a target-only coordinate
            # can otherwise refer to a different flow when the actual tap lands.
            control = seek({"暂停自动刷新", "恢复自动刷新"}, ["up"] * 24, clickable=True)
            if not control:
                raise RuntimeError("未找到实际连接自动刷新控制")
            if control[0] == "暂停自动刷新":
                self.shell(f"input tap {control[1][0]} {control[1][1]}")
            wait_for("真实连接列表已暂停自动刷新",
                     lambda: find({"恢复自动刷新"}, clickable=True), timeout=20)
            def last_read():
                return next((v for node in ui() for v in labels(node)
                             if v.startswith("自动刷新已暂停 · 上次读取：")), None)

            before_read = wait_for("暂停列表已有成功读取时间", last_read, timeout=20)
            # The displayed read timestamp has seconds precision.
            time.sleep(1.2)
            refresh = wait_for("已暂停列表可手动刷新",
                               lambda: find({"刷新连接"}, clickable=True), timeout=20)
            self.shell(f"input tap {refresh[1][0]} {refresh[1][1]}")
            wait_for("读取已完成且保持暂停",
                     lambda: (stamp := last_read()) and stamp != before_read
                     and find({"刷新连接"}, clickable=True) and find({"恢复自动刷新"}, clickable=True),
                     timeout=25)

            # The inner list has its own scroll clipping. UIAutomator can report
            # child bounds under the sibling detail card, outside the ListView.
            # First expose the list on the page, then scroll only inside its
            # actual visible intersection; never tap a row beneath that card.
            for _ in range(20):
                nodes = ui()
                box = list_box(nodes)
                if box and box[3] - box[1] >= 80 and box[2] - box[0] >= 20:
                    break
                swipe(flow_list_scroll_direction(viewport(nodes), box))
            else:
                raise RuntimeError("实际连接列表可见区域不足")
            chosen = seek(set(expected), ["up"] * 20 + ["down"] * 20, clickable=True, in_list=True)
            if not chosen:
                raise RuntimeError("未找到经 CLI 核对的准确连接 ID、目标、协议及结果")
            label, (x, y) = chosen
            flow = expected[label]
            selected_id = f"连接 #{flow['flow_id']}"
            print(f"通过  实际连接列表找到经验证的 {selected_id}", flush=True)
            self.shell(f"input tap {x} {y}")

            # WebView accessibility can expose a focusable detail card as one
            # region rather than individual headings/fields. Its exact accessible
            # name is derived from the same selected object rendered by FlowDetail.
            # Never accept a generic detail region or a target-only match.
            def selected():
                return any(n.get("checked") == "true" and label in labels(n) for n in ui())

            wait_for("真实连接按钮已选中准确 ID", selected, timeout=15)
            detail = f"所选连接归因 · {selected_id} · 经上游 SOCKS5 代理 · {PROXY}"
            if not seek({detail}, ["up"] * 8 + ["down"] * 20):
                raise RuntimeError(f"未展示准确 {selected_id} 的 SOCKS5 策略和应用归因区域")
            print(f"通过  {selected_id} 实际详情区域同时显示 SOCKS5 归因与应用身份", flush=True)
        except (RuntimeError, AssertionError):
            nodes = ui()
            related = sorted({v for n in nodes for v in labels(n) if "连接" in v or "#" in v})
            print(f"诊断：期望 {sorted(ids)}，界面上相关文字 {related[:40]}", flush=True)
            evidence = ROOT / "target" / "android-m1"
            evidence.mkdir(parents=True, exist_ok=True)
            self.shell(f"screencap -p {self.remote}/flow-detail.png", check=False)
            self.adb("pull", f"{self.remote}/flow-detail.png", evidence / "flow-detail-failure.png", check=False)
            raw = self.shell(f"uiautomator dump {region} >/dev/null && cat {region}", check=False)
            (evidence / "flow-detail-failure.xml").write_text(f"<!-- expected {sorted(ids)} -->\n{raw}")
            raise
        print("通过  打开同一条真实连接的归因", flush=True)
        assert self.vpn_id() == vpn, "读实际连接诊断不应重启 VPN"
        self.select_primary_tab(0, "连接")
        print("通过  Android 诊断页面打开真实 VPN 流的脱敏连接归因", flush=True)

    def probe(self, package, name, port, tcp, udp, host=GUEST_HOST, dns=None):
        token = f"{self.tag}-{name}"
        self.shell(f"am force-stop {package}; am start -n {package}/{PROBE_ACTIVITY} "
                   f"--es host {shlex.quote(host)} --es token {token} --ei port {port}")

        def read():
            log = self.adb("logcat", "-d", "-s", f"{LOG_TAG}:I", "*:S")
            return next((line.partition(token + " ")[2] for line in log.splitlines() if token + " dns=" in line), None)

        result = wait_for(f"探针完成 {name}", read)
        print(f"{token} {result}", flush=True)
        fields = dict(field.split("=", 1) for field in result.split())
        expected_tcp = f"{tcp}:{token}"
        expected_udp = udp if udp == "SocketTimeoutException" else f"{udp}:{token}"
        if (fields.get("tcp"), fields.get("udp")) != (expected_tcp, expected_udp) or (
                dns and not fields.get("dns", "").startswith(dns)):
            raise RuntimeError(f"{name} 预期 tcp={expected_tcp} udp={expected_udp}，实际 {result}")
        return token.encode("ascii")


def check_scenarios(device, records, socks, refusal, echo, product_v1):
    # Keep the alternate bearer enabled while Wi-Fi is the default. Cycling
    # mobile data here tears it down before the switch on some API 34 emulators.
    device.set_mobile_data("enable")
    device.wifi_default()
    try:
        device.probe(PROXY, "wifi-preflight", echo, "direct-tcp", "direct-udp")
    except RuntimeError as error:
        raise RuntimeError("VPN 启动前的 Wi-Fi 连通性失败，请检查 10.0.2.2 和模拟器宿主机 HTTP 代理配置") from error

    vpn = device.start_vpn(socks)
    if product_v1:
        device.check_management_lifecycle(vpn)
        device.check_primary_navigation(vpn)
    for name, host, dns in (("wifi-v4", GUEST_HOST, None), ("wifi-v6", "2001:db8::42", None),
                            ("wifi-domain", "proxy-e2e.test", "198.18.")):
        token = device.probe(PROXY, name, echo, "socks-tcp", "socks-udp", host, dns)
        for proto in ("socks-tcp", "socks-udp"):
            if (proto, (host, echo), token) not in records():
                raise RuntimeError(f"SOCKS5 上游没有收到 {name} {proto} 的目标和探针数据")
    device.probe(BYPASS, "wifi-bypass", echo, "direct-tcp", "direct-udp")
    if product_v1:
        flows = device.check_flow_diagnostics(echo, {"tcp": "established", "udp": "reply_observed"})
        device.check_observed_flow_ui(flows, vpn)

    try:
        for name, switch in (("cellular", device.cellular_only), ("wifi-return", device.wifi_default)):
            switch()
            if device.vpn_id() != vpn:
                raise RuntimeError(f"切到 {name} 后 VPN 会话发生变化")
            device.probe(PROXY, name, echo, "socks-tcp", "socks-udp")
        print("通过  Wi-Fi 与蜂窝切换使用同一个 VPN 会话", flush=True)
    finally:
        if not device.default_is("WIFI"):
            device.wifi_default()
        check_refusal_and_stop(device, records, refusal, echo, product_v1)


def check_refusal_and_stop(device, records, refusal, echo, product_v1):
    device.start_vpn(refusal)
    log = f"{APP}/files/daemon.log"
    offset = int(device.shell(f"wc -c < {log}"))
    token = device.probe(PROXY, "refused-udp", echo, "socks-tcp", "SocketTimeoutException")
    wait_for("核心记录了 SOCKS5 UDP 拒绝原因", lambda: "上游拒绝 UDP ASSOCIATE" in
             device.shell(f"tail -c +{offset + 1} {log}"))
    observed = records()
    if not any(proto == "socks-udp-refused" for proto, _, _ in observed) or any(
            proto == "direct-udp" and data == token for proto, _, data in observed):
        raise RuntimeError("测试上游未拒绝 UDP，或目标端收到回退直连的数据报")
    print("通过  UDP 被上游拒绝后，目标端没有收到回退流量", flush=True)
    if product_v1:
        device.check_flow_diagnostics(echo, {"tcp": "established", "udp": "failed"})
    # NEW_TASK | CLEAR_TASK ensures MainActivity.onCreate receives the stop intent.
    device.shell(f"am start -f 0x10008000 -n {NEXUS}/.Automation --es action stop")
    wait_for("停用 Nexus VPN 后系统释放了会话", lambda: not device.vpn_id())
    device.probe(PROXY, "after-stop", echo, "direct-tcp", "direct-udp")


def check_disconnected_network_selection(device, evidence_dir=None):
    """Exercise the actual settings button, service guard, and Android runtime directory."""
    files = f"{APP}/files"
    index = f"{files}/network-profiles.properties"
    profile_id = "f17e0000-0000-4000-8000-000000000011"
    directory = f"{files}/network-profiles/{profile_id}"
    if device.shell(f"[ ! -e {index} ] && [ ! -e {directory} ] && echo clean", check=False) != "clean":
        raise RuntimeError("多网络验收需要没有已保存档案的专用模拟器")

    def tap(text):
        x, y = wait_for(f"显示 {text}", lambda: device.text_position(text))
        device.shell(f"input tap {x} {y}")

    def open_profile_list(expected_name):
        device.shell("input keyevent KEYCODE_WAKEUP; wm dismiss-keyguard")
        launch = device.shell(f"am start -W -f 0x10008000 -n {NEXUS}/.MainActivity")
        if "Status: ok" not in launch:
            raise RuntimeError(f"未能启动测试首页：{launch}")
        wait_for("首页所选网络名称与档案一致",
                 lambda: device.text_position(expected_name, content_description="selected_network"))
        x, y = device.wait_scroll_control("首页显示已保存的网络按钮", page="连接",
                                           content_description="switch_network",
                                           container_class="android.widget.ScrollView",
                                           direction="down", timeout=40)
        device.shell(f"input tap {x} {y}")

    def active(profile):
        return device.shell(f"grep -Fx {shlex.quote('active=' + profile)} {index}", check=False) == "active=" + profile

    try:
        content = (
            f"version=1\nactive=legacy\nids=legacy,{profile_id}\n"
            f"{profile_id}.network=Fixture\n{profile_id}.device=fixture-phone\n"
        )
        device.shell(f"mkdir -p {directory}; owner=$(stat -c '%u:%g' {files}); "
                     f"printf %s {shlex.quote(content)} > {index}; "
                     f"chown \"$owner\" {index} {directory} {files}/network-profiles; "
                     f"chmod 700 {files}/network-profiles {directory}; chmod 600 {index}; "
                     f"restorecon -R {files}/network-profiles {index}")
        if evidence_dir is not None:
            capture_m1_themes(device, evidence_dir)
        open_profile_list("已有网络")
        tap("验证入网邀请")
        x, y = wait_for("验证邀请输入框", lambda: device.text_position(None, content_description="preview_network_invite_input"))
        device.shell(f"input tap {x} {y}; input text invalid-invite")
        tap("验证")
        wait_for("无效邀请只在本机拒绝，不改变所选网络",
                 lambda: active("legacy") and not device.vpn_id() and device.text_position("邀请未通过验证"))
        tap("知道了")
        open_profile_list("已有网络")
        tap("Fixture · fixture-phone")
        tap("选择")
        wait_for("已连接之前的网络保存为独立身份，选择 Fixture 不启动 VPN",
                 lambda: active(profile_id) and not device.vpn_id())
        device.shell(f"appops set {NEXUS} ACTIVATE_VPN allow; "
                     f"am start -f 0x10008000 -n {NEXUS}/.Automation "
                     "--es name fixture-ignored --es relay disabled --ez discovery false")
        wait_for("新档案的核心在独立目录就绪", lambda: device.vpn_id() and
                 device.shell(f"[ -S {directory}/ctl.sock ] && echo ready", check=False) == "ready")
        active_vpn = device.vpn_id()
        device.check_lazy_webview_themes(active_vpn)
        device.check_primary_navigation(active_vpn)
        check_local_sensor_pilot(device, wait_for, NEXUS, active_vpn)
        open_profile_list("Fixture")
        tap("已有网络")
        if device.text_position("选择") or not active(profile_id) or not device.vpn_id():
            raise RuntimeError("运行中的 VPN 不允许切换档案")
        device.shell(f"am start -f 0x10008000 -n {NEXUS}/.Automation --es action stop")
        wait_for("已主动断开 Fixture", lambda: not device.vpn_id() and
                 device.shell(f"[ ! -S {directory}/ctl.sock ] && echo stopped", check=False) == "stopped")
        open_profile_list("Fixture")
        tap("已有网络")
        tap("选择")
        wait_for("成功选择回原网络，保留两个数据目录", lambda: active("legacy") and
                 device.shell(f"[ -d {directory} ] && echo kept", check=False) == "kept")
    finally:
        device.stop()
        device.shell(f"rm -f {index}; rm -rf {directory}; rmdir {files}/network-profiles", check=False)


def run(args, work, upstream):
    emulator = Emulator(args.sdk / "platform-tools/adb", args.serial, work, args.wifi)
    emulator.root()
    build_probes(args.sdk, work)
    wait_for("Android 蜂窝服务已就绪", lambda: emulator.shell("service check phone") == "Service phone: found",
             timeout=180)
    mobile = emulator.shell("settings get global mobile_data")
    wifi = emulator.shell("cmd wifi status").startswith("Wifi is enabled")
    emulator.stop()
    emulator.adb("install", "-r", "-g", args.apk, timeout=180)
    backups = [(path, f"{emulator.remote}/original-{index}")
               for index, path in enumerate((PREFS, BYPASS_FILE, POWER_FILE))]
    emulator.shell(f"mkdir {emulator.remote}")
    for path, backup in backups:
        emulator.shell(f"if [ -f {path} ]; then cp -p {path} {backup}; fi")
    try:
        if args.product_v1:
            emulator.adb("push", args.cli, f"{emulator.remote}/nexus")
            emulator.shell(f"chmod 700 {emulator.remote}/nexus")
        for package in (PROXY, BYPASS):
            emulator.adb("uninstall", package, check=False)
            emulator.adb("install", work / (package + ".apk"), timeout=180)
        socks, refusal, echo = range(args.port_base, args.port_base + 3)
        with fixtures(socks, refusal, echo, args.local_http_port, upstream) as records:
            check_scenarios(emulator, records, socks, refusal, echo, args.product_v1)
    finally:
        emulator.shell(f"am force-stop {NEXUS}", check=False)
        for path, backup in backups:
            emulator.shell(f"if [ -f {backup} ]; then cp -p {backup} {path} && restorecon {path} && rm {backup}; "
                           f"else rm -f {path}; fi", check=False)
        emulator.shell(f"rm -f {emulator.remote}/vpn.xml {emulator.remote}/management.xml {emulator.remote}/nexus; "
                       f"rmdir {emulator.remote}", check=False)
        emulator.shell(f"svc data {'enable' if mobile == '1' else 'disable'}; svc wifi {'enable' if wifi else 'disable'}",
                       check=False)
        for package in (PROXY, BYPASS):
            emulator.adb("uninstall", package, check=False)


def capture_m1_themes(device, evidence_dir):
    """Capture synthetic fixture data through the real Android launcher activity."""
    evidence_dir.mkdir(parents=True, exist_ok=True)
    previous = device.shell("cmd uimode night").strip().rsplit(" ", 1)[-1].lower()
    if previous not in ("yes", "no", "auto", "custom"):
        raise RuntimeError("无法读取模拟器夜间模式")
    remote_png = f"{device.remote}/m1.png"
    try:
        for theme, mode in (("light", "no"), ("dark", "yes")):
            device.shell(f"cmd uimode night {mode}; input keyevent KEYCODE_WAKEUP; wm dismiss-keyguard; "
                         f"am force-stop {NEXUS}; am start -W -f 0x10008000 -n {NEXUS}/.MainActivity")
            wait_for("M1 当前网络和 VPN 状态可见",
                     lambda: device.text_position("已有网络", content_description="selected_network")
                     and device.text_position(None, content_description="m1_vpn_state"))
            # R196：VPN 未连接时延迟写「未连接」，吞吐写「未连接」（或上次的结果），不编造数字；测速按钮在。
            # covers: R196
            wait_for("M1 测量面板如实显示未连接，四个导航入口仍存在",
                     lambda: device.text_position("未连接", content_description="m1_latency")
                     and device.text_position(None, content_description="m1_throughput",
                                              pattern=r"^(未连接|未测|↓ .* Mbit/s)")
                     and device.text_position("测速", content_description="m1_speedtest")
                     and all(device.text_position(None, content_description=f"tab_{i}") for i in range(4)))
            device.shell(f"screencap -p {remote_png}")
            local_png = evidence_dir / f"android-m1-{theme}.png"
            device.adb("pull", remote_png, local_png)
            if local_png.read_bytes()[:8] != bytes.fromhex("89504e470d0a1a0a"):
                raise RuntimeError("Android M1 截图缺失或不是 PNG")
        if (evidence_dir / "android-m1-light.png").read_bytes() == (evidence_dir / "android-m1-dark.png").read_bytes():
            raise RuntimeError("浅色和深色结果完全相同，未检验到日夜切换")
        print("通过  Android M1 浅色／深色原生界面及四个导航入口；截图已保存。", flush=True)
    finally:
        device.shell(f"rm -f {remote_png}; cmd uimode night {previous}", check=False)


def run_profiles_only(args, work):
    emulator = Emulator(args.sdk / "platform-tools/adb", args.serial, work, args.wifi)
    emulator.root()
    emulator.adb("install", "-r", "-g", args.apk, timeout=180)
    emulator.stop()
    emulator.shell(f"set -e; mkdir {emulator.remote}; mkdir -p {APP}/files; "
                   f"chown \"$(stat -c '%u:%g' {APP})\" {APP}/files; restorecon {APP}/files")
    try:
        check_disconnected_network_selection(emulator, args.m1_evidence_dir)
    finally:
        emulator.shell(f"am force-stop {NEXUS}; rm -f {emulator.remote}/management.xml; "
                       f"rmdir {emulator.remote}", check=False)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--m1-evidence-dir", type=Path, help="保存专用模拟器的 M1 浅色和深色截图")
    parser.add_argument("--serial", default="emulator-5554", help="专用 AOSP Android Emulator 的 adb 序列号")
    parser.add_argument("--sdk", type=Path, default=os.environ.get("ANDROID_HOME", Path.home() / "android-sdk"))
    parser.add_argument("--apk", type=Path, default=ROOT / "target/android/nexus-debug.apk")
    parser.add_argument("--wifi", default="AndroidWifi", help="模拟器内用于测试的开放 Wi-Fi SSID")
    parser.add_argument("--port-base", type=int, default=19180, help="三个连续的宿主机测试端口，默认 19180–19182")
    parser.add_argument("--local-http-port", type=int, help="为 netsimd 提供只放行本地测试端口的 HTTP 转发器")
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument("--profiles-only", action="store_true", help="仅在专用 AOSP 模拟器验收断开后切网")
    mode.add_argument("--product-v1", action="store_true", help="验证管理界面生命周期与双 UID 的实际连接归因")
    parser.add_argument("--cli", type=Path, default=ROOT / "target/android/x86_64/nexus", help="Android 版本的 Nexus CLI")
    args = parser.parse_args()
    if not 1024 <= args.port_base <= 65533:
        parser.error("--port-base 必须在 1024–65533 之间")
    upstream = None
    if args.local_http_port is not None:
        if not 1024 <= args.local_http_port <= 65535 or args.local_http_port in range(args.port_base, args.port_base + 3):
            parser.error("--local-http-port 必须是另一个可用的非特权端口")
        proxy = urlsplit(os.environ.get("http_proxy") or os.environ.get("HTTP_PROXY", ""))
        if proxy.scheme != "http" or not proxy.hostname or not proxy.port or proxy.username:
            parser.error("--local-http-port 需要设置不带认证的 http_proxy 或 HTTP_PROXY")
        upstream = (proxy.hostname, proxy.port)
    if not args.apk.is_file():
        parser.error(f"找不到 Nexus APK：{args.apk}，请先运行 tools/build-android.sh x86_64")
    if args.product_v1 and not args.cli.is_file():
        parser.error(f"找不到 Android CLI：{args.cli}，请先运行 tools/build-android.sh x86_64")
    with tempfile.TemporaryDirectory(prefix="nexus-android-proxy-") as work:
        if args.profiles_only:
            run_profiles_only(args, Path(work))
            print("PASS(AOSP): Android 断开后选择已保存网络", flush=True)
        else:
            run(args, Path(work), upstream)
            print("Android 模拟器代理定向回归通过", flush=True)


if __name__ == "__main__":
    main()
