#!/usr/bin/env python3
"""Android IA 重构、日夜主题与 UI 美化的端到端与截图回归（R284 / 阶段 4）。

在已安装新版 Nexus APK 的 Android 14（redroid / InstaBox）或 AOSP 设备上运行：
  python3 tools/android_ia_theme_e2e.py [--serial 127.0.0.1:5555] [--shots DIR]

覆盖：新底栏 5 个标签布局/顺序、各页内容与原入口迁移、设置页、主题切换与
进程重启持久化、SYSTEM 跟随系统、重建后当前 tab 保留、320dp 宽度不换行不溢出、
浅色/深色截图（背景/主按钮颜色）与截图比例一致性。
"""
import argparse
import os
import re
import struct
import subprocess
import sys
import time
import xml.etree.ElementTree as ET

TABS = [("tab_0", "连接"), ("tab_1", "设备"), ("tab_2", "路由"), ("tab_3", "安全"), ("tab_4", "诊断")]
LIGHT_CANVAS = (0xF4, 0xF6, 0xFA)
DARK_CANVAS = (0x0B, 0x0F, 0x17)
LIGHT_PRIMARY = (0x00, 0x71, 0xE3)
DARK_PRIMARY = (0x3B, 0x9E, 0xFF)


class Failure(Exception):
    pass


class Device:
    def __init__(self, serial=None):
        self.serial = serial
        self.prefix = ["adb"] + (["-s", serial] if serial else [])

    def run(self, args, binary=False, timeout=60, attempts=4):
        last = None
        for attempt in range(attempts):
            try:
                p = subprocess.run(self.prefix + args, capture_output=True, timeout=timeout)
                if p.returncode == 0:
                    return p.stdout if binary else p.stdout.decode(errors="replace")
                last = Failure(f"{' '.join(args)}: {p.stderr.decode(errors='replace')[:300]}")
            except subprocess.TimeoutExpired:
                last = Failure(f"{' '.join(args)}: timeout {timeout}s")
            # redroid 的 adbd 偶尔卡住/offline：等待后重试同一短命令（不新建/不重置连接，避免重复设备）。
            time.sleep(1.5 + attempt)
        raise last

    def shell(self, script, timeout=25):
        return self.run(["shell", script], timeout=timeout)

    def start(self):
        self.shell("am start -n link.bewith.nexus/.MainActivity >/dev/null")
        time.sleep(1.0)
        self.bring_front()

    def bring_front(self):
        # redroid 在 force-stop / 多次 recreate 后偶发 FocusedWindows 为空导致 input tap 卡死；
        # singleTop 下 am start 只把任务拉回前台，不重建 Activity。
        self.shell("am start -n link.bewith.nexus/.MainActivity >/dev/null 2>&1", timeout=15)

    def stop(self):
        self.shell("am force-stop link.bewith.nexus")

    def clear(self):
        self.stop()
        self.shell("pm clear link.bewith.nexus >/dev/null")

    def _parse_nodes(self, xml):
        root = ET.fromstring(xml)
        nodes = []
        for n in root.iter("node"):
            b = [int(v) for v in re.findall(r"\d+", n.get("bounds", ""))]
            if len(b) != 4:
                continue
            nodes.append({
                "text": n.get("text", ""), "cd": n.get("content-desc", ""),
                "selected": n.get("selected") == "true",
                "clickable": n.get("clickable") == "true",
                "bounds": tuple(b),
            })
        return nodes

    def dump(self):
        # 输出到 /data/local/tmp（不经 /sdcard FUSE，避开偶发 Invalid argument）。
        path = "/data/local/tmp/nexus_ia_ui.xml"
        for attempt in range(4):
            try:
                r = subprocess.run(self.prefix + ["shell", f"uiautomator dump {path} >/dev/null 2>&1"],
                                   capture_output=True, timeout=25)
                if r.returncode == 0:
                    xml = self.shell(f"cat {path}", timeout=15)
                    return self._parse_nodes(xml)
            except (subprocess.TimeoutExpired, ET.ParseError, Failure):
                pass
            # null root node / 窗口切换瞬间的瞬时失败：刷新前台与无障碍开关后再试。
            time.sleep(1.5)
            try:
                self.shell("settings put secure accessibility_enabled 1", timeout=10)
                self.shell("am start -n link.bewith.nexus/.MainActivity >/dev/null 2>&1", timeout=15)
            except Failure:
                pass
            time.sleep(1.0)
        raise Failure("uiautomator dump 连续失败")

    def wait_node(self, pred, desc, timeout=30):
        end = time.time() + timeout
        last = None
        while time.time() < end:
            try:
                nodes = self.dump()
                last = nodes
                for n in nodes:
                    if pred(n):
                        return n, nodes
            except Failure:
                pass
            time.sleep(1.4)
        raise Failure(f"等待超时：{desc}（最后节点 {len(last or [])} 个）")

    def wait_subtitle(self, label, timeout=30):
        n, nodes = self.wait_node(lambda x: x["cd"] == "m1_subtitle" and x["text"] == label,
                                  f"标题为「{label}」", timeout)
        return nodes

    @staticmethod
    def tap_node(n):
        x1, y1, x2, y2 = n["bounds"]
        return f"input tap {(x1 + x2) // 2} {(y1 + y2) // 2}"

    def tap(self, n):
        # 不强杀 input（避免半截手势留在 InputDispatcher）；给足超时并在点击后留渲染时间。
        self.shell(self.tap_node(n), timeout=30)
        time.sleep(1.2)

    def tap_cd(self, cd, timeout=30):
        n, _ = self.wait_node(lambda x: x["cd"] == cd, f"节点 {cd}", timeout)
        self.tap(n)
        return n

    def open_tab(self, cd, label, timeout=40):
        self.bring_front()
        time.sleep(0.8)
        end = time.time() + timeout
        attempt = 0
        while time.time() < end:
            attempt += 1
            try:
                n, _ = self.wait_node(lambda x: x["cd"] == cd, f"节点 {cd}", 10)
                self.tap(n)
                time.sleep(1.0)
                return self.wait_subtitle(label, timeout=10)
            except Failure as e:
                sub = "?"
                try:
                    nodes = self.dump()
                    sub = ",".join(x["text"] for x in nodes if x["cd"] == "m1_subtitle") or "none"
                except Failure:
                    sub = "dump-fail"
                print(f"  [open_tab {cd} try{attempt}] sub={sub} err={str(e)[:80]}", flush=True)
                time.sleep(1.0)
        raise Failure(f"无法切换到「{label}」")

    def open_settings(self, timeout=40):
        self.bring_front()
        time.sleep(0.8)
        end = time.time() + timeout
        attempt = 0
        while time.time() < end:
            attempt += 1
            try:
                n, _ = self.wait_node(lambda x: x["cd"] == "settings_button", "设置按钮", 10)
                self.tap(n)
                time.sleep(1.0)
                return self.wait_subtitle("设置", timeout=10)
            except Failure as e:
                sub = "?"
                try:
                    nodes = self.dump()
                    sub = ",".join(x["text"] for x in nodes if x["cd"] == "m1_subtitle") or "none"
                except Failure:
                    sub = "dump-fail"
                print(f"  [open_settings try{attempt}] sub={sub} err={str(e)[:80]}", flush=True)
                time.sleep(1.0)
        raise Failure("无法打开设置页")

    def raw_screen(self):
        raw = self.run(["exec-out", "screencap"], binary=True, timeout=60)
        w, h, fmt, _ = struct.unpack("<IIII", raw[:16])
        if fmt != 1:
            raise Failure(f"未知截图格式 {fmt}")
        if len(raw) < 16 + w * h * 4:
            raise Failure("截图数据不完整")
        return w, h, raw[16:]

    def shot_png(self, path):
        data = self.run(["exec-out", "screencap", "-p"], binary=True, timeout=60)
        if not data.startswith(b"\x89PNG"):
            raise Failure("screencap 不是 PNG")
        with open(path, "wb") as f:
            f.write(data)
        return len(data)


def pixel(w, h, rgba, x, y):
    off = (y * w + x) * 4
    return rgba[off], rgba[off + 1], rgba[off + 2]


def avg_brightness(w, h, rgba, y0f, y1f, x0=8, x1=None, step=16):
    total = count = 0
    for y in range(int(h * y0f), int(h * y1f), max(1, step)):
        for x in range(x0, x1 or (w - 8), max(1, step)):
            r, g, b = pixel(w, h, rgba, x, y)
            total += (r * 299 + g * 587 + b * 114) // 1000
            count += 1
    return total / max(1, count)


def near(c, want, tol=22):
    return all(abs(a - b) <= tol for a, b in zip(c, want))


def check(cond, msg):
    if not cond:
        raise Failure(msg)
    print(f"  PASS {msg}")


class Runner:
    def __init__(self, dev, shots):
        self.d = dev
        self.shots = shots
        self.results = []
        os.makedirs(shots, exist_ok=True)

    def case(self, name, fn):
        print(f"\n== {name} ==")
        try:
            fn()
            self.results.append((name, "PASS", ""))
        except Failure as e:
            print(f"  FAIL {e}")
            self.results.append((name, "FAIL", str(e)))
        except Exception as e:  # noqa
            print(f"  ERROR {type(e).__name__}: {e}")
            self.results.append((name, "ERROR", f"{type(e).__name__}: {e}"))

    def shot(self, name):
        path = os.path.join(self.shots, name)
        n = self.d.shot_png(path)
        # 校验截图不是黑屏/未绘制帧（系统三键导航栏区域不参与均值）
        w, h, rgba = self.d.raw_screen()
        bright = avg_brightness(w, h, rgba, 0.05, 0.88, step=32)
        check(bright > 5, f"截图 {name} 非黑屏未绘制帧（内容区平均亮度 {bright:.0f}）")
        print(f"  shot {name} ({n} bytes)")
        return path

    # ---- 用例 ----
    def baseline(self):
        self.d.shell("svc power stayon true; input keyevent KEYCODE_WAKEUP; wm dismiss-keyguard")
        self.d.clear()
        self.d.start()
        self.d.wait_node(lambda x: x["cd"] == "tab_0", "底栏渲染")

    def norm(self):
        self.d.shell("wm size reset; wm density reset; settings put system accelerometer_rotation 1; settings put system user_rotation 0; settings put system screen_off_timeout 1800000; settings put secure accessibility_enabled 1")
        self.d.shell("cmd uimode night no")
        self.d.shell("svc power stayon true; input keyevent KEYCODE_WAKEUP; wm dismiss-keyguard")

    def case_tabs_layout(self):
        self.baseline()
        nodes = self.d.dump()
        w, h, _ = self.d.raw_screen()
        tabs = []
        for cd, label in TABS:
            n = next((x for x in nodes if x["cd"] == cd), None)
            if not n:
                raise Failure(f"缺少底栏节点 {cd}")
            check(n["text"] == label, f"{cd} 标签为「{label}」")
            tabs.append(n)
        ys = {t["bounds"][1] for t in tabs}
        check(len(ys) == 1, "5 个底栏标签在同一行（不换行）")
        for a, b in zip(tabs, tabs[1:]):
            check(a["bounds"][2] <= b["bounds"][0] + 1, f"{a['cd']} 与 {b['cd']} 从左到右且不重叠")
        left, right = tabs[0]["bounds"][0], w - tabs[-1]["bounds"][2]
        check(abs(left - right) <= 2, f"浮动底栏左右留白对称（{left}px / {right}px）")
        widths = [t["bounds"][2] - t["bounds"][0] for t in tabs]
        check(max(widths) - min(widths) <= 4, f"5 个标签宽度一致（{min(widths)}–{max(widths)}px）")
        heights = [t["bounds"][3] - t["bounds"][1] for t in tabs]
        check(all(88 <= v <= 190 for v in heights), f"标签触控高度约 48–64dp（{heights}px @2x）")

    def case_tab_pages_light(self):
        self.baseline()
        markers = {
            "tab_0": ["selected_network", "vpn_toggle", "m1_speedtest"],
            "tab_1": ["m1_subtitle"],
            "tab_2": ["route_apps", "route_rules", "route_proxy", "apps_title"],
            "tab_3": ["m7_agent_vault_open", "local_sensor_pilot", "phone_sensors_entry"],
            "tab_4": ["health_check_btn", "copy_diag_btn", "dns_probe_title", "dns_probe_input"],
        }
        for cd, label in TABS:
            nodes = self.d.open_tab(cd, label)
            cds = {n["cd"] for n in nodes}
            for m in markers[cd]:
                check(m in cds, f"{label} 页包含 {m}")
            sel = next(n for n in nodes if n["cd"] == cd)
            check(sel["selected"], f"{cd} 处于选中态")
            self.shot(f"0{TABS.index((cd, label))+1}-{label}-light.png")
        # 代理订阅分段点进去必须是代理订阅（统一分流预检），不能串到应用分流。
        self.d.open_tab("tab_2", "路由")
        self.d.tap_cd("route_proxy")
        _, nodes = self.d.wait_node(lambda x: x["text"] == "统一分流预检", "代理订阅显示统一分流预检")
        texts = {n["text"] for n in nodes}
        check("统一分流预检" in texts, "点代理订阅后 WebView 展示「统一分流预检」（非应用分流）")
        # 旧入口已从首页/安全页移走
        nodes = self.d.open_tab("tab_0", "连接")
        cds = {n["cd"] for n in nodes}
        check("battery_exemption_button" not in cds and "help_button" not in cds,
              "首页不再承载电池优化/使用说明（迁移到设置）")
        nodes = self.d.open_tab("tab_3", "安全")
        cds = {n["cd"] for n in nodes}
        check("r136_entry" not in cds and "r166_entry" not in cds,
              "安全页不再承载推送唤醒/分享链接（迁移到设置）")
        check("m7_agent_vault_open" in cds, "安全页保留审批与 Vault")

    def case_settings_light(self):
        nodes = self.d.open_settings()
        cds = {n["cd"] for n in nodes}
        for m in ["theme_system", "theme_light", "theme_dark", "battery_exemption_button"]:
            check(m in cds, f"设置页包含 {m}")
        tabs = [n for n in nodes if n["cd"] in {c for c, _ in TABS}]
        # 以实际像素为准（uiautomator 的 selected 属性在静态 RippleDrawable 背景上可能滞后）：
        # 设置页打开时 5 个底栏标签都应是未选中的白底卡片，而不是高亮胶囊。
        w, h, rgba = self.d.raw_screen()
        for t in tabs:
            x1, y1, x2, y2 = t["bounds"]
            c = pixel(w, h, rgba, x1 + 14, (y1 + y2) // 2)
            check(near(c, (0xFF, 0xFF, 0xFF), 2),
                  f"{t['cd']} 设置页下为未选中白底（#{c[0]:02X}{c[1]:02X}{c[2]:02X}）")
        self.shot("06-settings-light.png")
        # 设置页下半部（滚动后）：推送唤醒 / 分享链接 / 使用说明
        self.d.shell("input swipe 12 950 12 350 500", timeout=30)
        time.sleep(1.2)
        nodes = self.d.dump()
        cds = {n["cd"] for n in nodes}
        for m in ["r136_entry", "r166_entry", "help_button"]:
            check(m in cds, f"设置页包含 {m}")
        self.shot("07-settings-tools-light.png")
        self.d.shell("timeout 10 input swipe 12 400 12 950 500", timeout=15)
        time.sleep(0.8)

    def case_theme_dark(self):
        self.d.open_tab("tab_0", "连接")
        self.d.open_settings()
        self.d.tap_cd("theme_dark")
        time.sleep(2.0)
        self.d.wait_subtitle("连接", timeout=20)
        w, h, rgba = self.d.raw_screen()
        c = pixel(w, h, rgba, 6, int(h * 0.30))
        check(near(c, DARK_CANVAS), f"深色画布为 #0B0F17（实际 #{c[0]:02X}{c[1]:02X}{c[2]:02X}）")
        nodes = self.d.dump()
        vpn = next(n for n in nodes if n["cd"] == "vpn_toggle")
        b = vpn["bounds"]
        c2 = pixel(w, h, rgba, b[0] + 10, (b[1] + b[3]) // 2)
        check(near(c2, DARK_PRIMARY), f"深色主按钮为 #3B9EFF（实际 #{c2[0]:02X}{c2[1]:02X}{c2[2]:02X}）")
        self.shot("11-连接-dark.png")
        for i, (cd, label) in enumerate(TABS):
            if cd == "tab_0":
                continue
            self.d.open_tab(cd, label)
            # WebView 在深色切换后首帧可能尚未绘制：等内容区不再是纯黑过渡帧再截图。
            deadline = time.time() + 10
            while True:
                w, h, rgba = self.d.raw_screen()
                b = avg_brightness(w, h, rgba, 0.15, 0.55, step=24)
                if b > 6 or time.time() > deadline:
                    break
                time.sleep(0.5)
            check(b > 6, f"{label} 页深色内容已渲染（内容区平均亮度 {b:.1f} > 6）")
            self.shot(f"1{i+1}-{label}-dark.png")
        # Force the two separately owned, lazily created WebViews while the
        # Android system stays light. Wait for genuine Web content before sampling.
        self.d.open_tab("tab_2", "路由")
        self.d.tap_cd("route_proxy")
        self.d.wait_node(lambda x: x["text"] == "统一分流预检", "深色代理订阅 WebView")
        time.sleep(1.2)
        w, h, rgba = self.d.raw_screen()
        bright = avg_brightness(w, h, rgba, 0.45, 0.8)
        check(bright < 95, f"懒加载代理 WebView 深色内容已绘制（{bright:.0f} < 95）")
        self.d.open_tab("tab_4", "诊断")
        node, _ = self.d.wait_node(lambda x: x["text"] == "连接详情", "诊断连接详情入口")
        self.d.tap(node)
        self.d.wait_node(lambda x: x["text"] == "实际连接", "深色诊断 WebView")
        time.sleep(1.2)
        w, h, rgba = self.d.raw_screen()
        bright = avg_brightness(w, h, rgba, 0.45, 0.8)
        check(bright < 95, f"懒加载诊断 WebView 深色内容已绘制（{bright:.0f} < 95）")
        self.d.open_tab("tab_2", "路由")
        self.d.tap_cd("route_proxy")
        self.d.wait_node(lambda x: x["text"] == "统一分流预检", "重新激活代理 WebView")
        time.sleep(1.2)
        w, h, rgba = self.d.raw_screen()
        check(avg_brightness(w, h, rgba, 0.45, 0.8) < 95, "重新激活代理 WebView 保持深色")
        self.d.open_settings()
        self.shot("16-settings-dark.png")

    def case_theme_persist(self):
        # 此时处于深色 + 设置页；杀进程重启仍保持深色
        self.d.stop(); self.d.start(); self.d.wait_subtitle("连接", timeout=25)
        time.sleep(0.5)
        w, h, rgba = self.d.raw_screen()
        c = pixel(w, h, rgba, 6, int(h * 0.30))
        check(near(c, DARK_CANVAS), "杀进程重启后仍为深色")
        # 切主题 recreate 会按 onSaveInstanceState 保留 currentTab；先固定在连接页再进设置。
        self.d.open_tab("tab_0", "连接")
        self.d.open_settings()
        self.d.tap_cd("theme_light"); time.sleep(2.0)
        self.d.wait_subtitle("连接", timeout=20)
        w, h, rgba = self.d.raw_screen()
        c = pixel(w, h, rgba, 6, int(h * 0.30))
        check(near(c, LIGHT_CANVAS), f"切回日间后画布为 #F4F6FA（实际 #{c[0]:02X}{c[1]:02X}{c[2]:02X}）")
        nodes = self.d.dump()
        vpn = next(n for n in nodes if n["cd"] == "vpn_toggle")
        b = vpn["bounds"]
        c2 = pixel(w, h, rgba, b[0] + 10, (b[1] + b[3]) // 2)
        check(near(c2, LIGHT_PRIMARY), f"浅色主按钮为 #0071E3（实际 #{c2[0]:02X}{c2[1]:02X}{c2[2]:02X}）")
        self.d.stop(); self.d.start(); self.d.wait_subtitle("连接", timeout=25)
        time.sleep(0.5)
        w, h, rgba = self.d.raw_screen()
        c = pixel(w, h, rgba, 6, int(h * 0.30))
        check(near(c, LIGHT_CANVAS), "杀进程重启后仍为日间")

    def case_follow_system(self):
        self.d.open_tab("tab_0", "连接")
        self.d.open_settings()
        self.d.tap_cd("theme_system"); time.sleep(1.5)
        self.d.wait_subtitle("连接", timeout=20)
        self.d.shell("cmd uimode night yes")
        time.sleep(2.5)
        w, h, rgba = self.d.raw_screen()
        c = pixel(w, h, rgba, 6, int(h * 0.30))
        check(near(c, DARK_CANVAS), "SYSTEM 模式跟随系统切换为深色")
        self.d.shell("cmd uimode night no")
        time.sleep(2.5)
        w, h, rgba = self.d.raw_screen()
        c = pixel(w, h, rgba, 6, int(h * 0.30))
        check(near(c, LIGHT_CANVAS), "SYSTEM 模式跟随系统切回浅色")

    def case_recreate_keeps_tab(self):
        self.d.open_tab("tab_2", "路由")
        self.d.shell("settings put system accelerometer_rotation 0; settings put system user_rotation 1")
        time.sleep(3.0)
        nodes = self.d.dump()
        w, h, _ = self.d.raw_screen()
        check(w > h, f"已旋转为横屏（{w}x{h}）")
        sub = next(n for n in nodes if n["cd"] == "m1_subtitle")
        check(sub["text"] == "路由", "旋转重建后当前底栏仍是路由")
        self.d.shell("settings put system user_rotation 0")
        time.sleep(3.0)
        self.d.wait_subtitle("路由", timeout=20)
        w, h, _ = self.d.raw_screen()
        check(h > w, f"已恢复竖屏（{w}x{h}）")

    def case_narrow_320dp(self):
        # 用密度 360 得到 320dp 逻辑宽度（720px 物理宽不变），避免 wm size 改物理分辨率触发 redroid 输入/渲染异常。
        self.d.shell("wm density 360")
        time.sleep(2.0)
        self.d.stop(); self.d.start()
        deadline = time.time() + 30
        tabs = []
        while time.time() < deadline:
            self.d.wait_node(lambda x: x["cd"] == "tab_0", "320dp 底栏", timeout=20)
            nodes = self.d.dump()
            tabs = [next((n for n in nodes if n["cd"] == cd), None) for cd, _ in TABS]
            if all(t is not None for t in tabs):
                break
            time.sleep(1.5)
        check(all(t is not None for t in tabs), "320dp 下 5 个底栏标签均存在")
        check(len({t["bounds"][1] for t in tabs}) == 1, "320dp 下底栏标签不换行")
        # 屏幕逻辑宽 = 720 * 160 / 360 = 320dp；物理像素宽 720，逻辑宽对应像素右边界也应 ≤ 720。
        for t, (cd, label) in zip(tabs, TABS):
            dp_right = (t["bounds"][2] * 160.0) / 360.0
            check(t["text"] == label and dp_right <= 320.5, f"320dp 下 {cd}「{label}」不溢出屏幕（右边界 {dp_right:.0f}dp）")
        for a, b in zip(tabs, tabs[1:]):
            check(a["bounds"][2] <= b["bounds"][0] + 1, f"320dp 下 {a['cd']} 与 {b['cd']} 不重叠")
        s, _ = self.d.wait_node(lambda x: x["cd"] == "settings_button", "设置按钮")
        check(s["bounds"][2] <= 720, "320dp 下设置按钮不溢出")
        self.shot("21-连接-320dp-light.png")
        self.d.open_settings()
        nodes = self.d.dump()
        theme = next(n for n in nodes if n["cd"] == "theme_dark")
        check((theme["bounds"][2] * 160.0) / 360.0 <= 320.5, "320dp 设置页主题按钮不溢出")
        self.shot("22-settings-320dp-light.png")
        self.d.tap_cd("theme_dark"); time.sleep(2.5)
        self.shot("23-连接-320dp-dark.png")
        self.d.shell("wm density reset")
        time.sleep(2.0)

    def case_screenshots_proportion(self):
        sizes = {}
        for fn in sorted(os.listdir(self.shots)):
            if not fn.endswith(".png"):
                continue
            with open(os.path.join(self.shots, fn), "rb") as f:
                head = f.read(24)
            w, h = struct.unpack(">II", head[16:24])
            sizes.setdefault((w, h), []).append(fn)
        check(all(w * 16 == h * 9 for w, h in sizes), f"截图分辨率符合 16:9 物理宽比（{list(sizes)}）")
        for (w, h), files in sizes.items():
            ratio = w / h
            check(abs(ratio - 9 / 16) < 0.01, f"{w}x{h} 截图保持 9:16 比例（{len(files)} 张）")
        check(len([f for f in os.listdir(self.shots) if f.endswith('.png')]) >= 15,
              "已产出 ≥15 张浅/深/320dp 截图")


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--serial", default=None)
    ap.add_argument("--shots", default="target/android-ia-shots")
    args = ap.parse_args()
    dev = Device(args.serial)
    r = Runner(dev, args.shots)
    try:
        r.norm()
        r.case("C1 底栏 5 标签布局与比例", r.case_tabs_layout)
        r.case("C2 新 IA 五页内容与旧入口迁移（浅色）", r.case_tab_pages_light)
        r.case("C3 右上角设置页入口", r.case_settings_light)
        r.case("C4 夜间主题与 WebView 同步", r.case_theme_dark)
        r.case("C5 主题偏好跨进程持久化", r.case_theme_persist)
        r.case("C6 SYSTEM 跟随系统深浅色", r.case_follow_system)
        r.case("C7 旋转重建保留当前 tab", r.case_recreate_keeps_tab)
        r.case("C8 320dp 窄屏不换行不溢出", r.case_narrow_320dp)
        r.case("C9 截图比例与覆盖", r.case_screenshots_proportion)
    finally:
        try:
            r.norm()
            dev.clear()
            dev.start()
        except Exception:
            pass
    failed = [x for x in r.results if x[1] != "PASS"]
    print("\n=== 汇总 ===")
    for name, status, detail in r.results:
        print(f"  {status:5s} {name}" + (f" :: {detail}" if detail else ""))
    if failed:
        print(f"FAILED {len(failed)}/{len(r.results)}")
        return 1
    print(f"ALL PASS ({len(r.results)} cases)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
