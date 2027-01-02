#!/usr/bin/env python3
"""Deterministic accessibility viewport tests; real AOSP remains required."""
import unittest
from unittest.mock import patch
import xml.etree.ElementTree as ET

from android_proxy_e2e import Emulator, flow_list_scroll_direction


def tree(page="连接", klass="android.widget.ScrollView", body=""):
    return ET.fromstring(
        f'<hierarchy><node class="android.widget.TextView" text="{page}" '
        'content-desc="m1_subtitle" bounds="[0,0][320,40]"/>'
        '<node class="android.widget.Button" text="设备" content-desc="tab_1" bounds="[0,580][80,640]"/>'
        f'<node class="{klass}" bounds="[0,40][320,580]">{body}</node></hierarchy>')


def child(text, y=100, enabled="true", clickable="true", desc=""):
    return (f'<node class="android.widget.Button" text="{text}" content-desc="{desc}" '
            f'enabled="{enabled}" clickable="{clickable}" bounds="[0,{y}][150,{y+40}]"/>')


class Fake(Emulator):
    def __init__(self, snapshots):
        self.snapshots = list(snapshots)
        self.commands = []

    def ui_tree(self, timeout=60):
        if len(self.snapshots) > 1:
            return self.snapshots.pop(0)
        return self.snapshots[0]

    def shell(self, script, **kwargs):
        self.commands.append(script)
        return ""


class Clock:
    value = 0.0

    def monotonic(self):
        return self.value

    def sleep(self, seconds):
        self.value += seconds


class FlowListGeometryTests(unittest.TestCase):
    def test_captured_aosp_clipped_list_returns_toward_top(self):
        # Exact geometry in product-v1-aosp artifact 18461633592.
        self.assertEqual(flow_list_scroll_direction((0, 159, 320, 506), (29, 159, 291, 218)), "up")
        self.assertEqual(flow_list_scroll_direction((0, 159, 320, 506), (29, 465, 291, 506)), "down")
        self.assertEqual(flow_list_scroll_direction((0, 159, 320, 506), None), "down")


class NavigationTests(unittest.TestCase):
    def run_scroll(self, snapshots, **kw):
        device = Fake(snapshots)
        clock = Clock()
        with patch("android_proxy_e2e.time", clock):
            result = device.wait_scroll_control("fixture", timeout=3, **kw)
        return device, result

    def test_native_control_after_two_distinct_scrolls(self):
        device, position = self.run_scroll(
            [tree(body=child("row", 100)), tree(body=child("row", 60)),
             tree(body=child("saved", 100, desc="switch_network"))],
            page="连接", content_description="switch_network",
            container_class="android.widget.ScrollView", direction="down")
        self.assertEqual(position, (75, 120))
        self.assertEqual(device.commands, ["input swipe 160 445 160 175 400"] * 2)

    def test_terminal_waits_for_correct_page_and_webview_then_scrolls_up(self):
        web = "android.webkit.WebView"
        device, position = self.run_scroll(
            [tree(page="连接", klass=web, body=child("终端")),
             tree(page="设备", klass=web), tree(page="设备", klass=web, body=child("device")),
             tree(page="设备", klass=web, body=child("终端"))],
            page="设备", text="终端", container_class=web, direction="up")
        self.assertEqual(position, (75, 120))
        self.assertEqual(device.commands, ["input swipe 160 175 160 445 400"])

    def test_visible_disabled_does_not_scroll_past(self):
        device, _ = self.run_scroll(
            [tree(body=child("saved", enabled="false", desc="switch_network")),
             tree(body=child("saved", desc="switch_network"))],
            page="连接", content_description="switch_network",
            container_class="android.widget.ScrollView", direction="down")
        self.assertEqual(device.commands, [])

    def test_stationary_view_does_not_repeat_gesture_or_pass(self):
        device = Fake([tree(body=child("row"))])
        clock = Clock()
        with patch("android_proxy_e2e.time", clock), self.assertRaises(RuntimeError):
            device.wait_scroll_control("fixture", page="连接", content_description="switch_network",
                                       container_class="android.widget.ScrollView", direction="down", timeout=3)
        self.assertEqual(len(device.commands), 1)

    def test_hidden_descendant_cannot_borrow_clickable_parent(self):
        for bounds in ("bad", "[0,100][0,140]", "[0,600][100,640]", "[-100,100][-20,140]"):
            with self.subTest(bounds=bounds):
                body = ('<node class="android.widget.Button" clickable="true" enabled="true" bounds="[0,60][320,200]">'
                        f'<node class="android.widget.TextView" text="saved" content-desc="switch_network" '
                        f'enabled="true" clickable="false" bounds="{bounds}"/></node>')
                device = Fake([tree(body=body)])
                clock = Clock()
                with patch("android_proxy_e2e.time", clock), self.assertRaises(RuntimeError):
                    device.wait_scroll_control("hidden", page="连接", content_description="switch_network",
                                               container_class="android.widget.ScrollView", direction="down", timeout=3)

    def test_disabled_descendant_cannot_borrow_enabled_parent(self):
        def body(enabled):
            return ('<node class="android.widget.Button" clickable="true" enabled="true" bounds="[0,60][320,200]">'
                    '<node class="android.widget.TextView" text="saved" content-desc="switch_network" '
                    f'enabled="{enabled}" clickable="false" bounds="[-20,100][120,140]"/></node>')
        device, position = self.run_scroll(
            [tree(body=body("false")), tree(body=body("true"))],
            page="连接", content_description="switch_network",
            container_class="android.widget.ScrollView", direction="down")
        self.assertEqual(device.commands, [])
        self.assertEqual(position, (60, 120))
        self.assertEqual(Emulator.parse_bounds("[-5,-2][10,20]"), (-5, -2, 10, 20))
        self.assertIsNone(Emulator.parse_bounds("[-5,-2][-5,20]"))

    def test_tab_retries_only_after_observed_wrong_page(self):
        device = Fake([tree(), tree(), tree(), tree(page="设备")])
        clock = Clock()
        with patch("android_proxy_e2e.time", clock):
            device.select_primary_tab(1, "设备")
        self.assertEqual(device.commands, ["input tap 40 610"] * 2)


class DelegatedNavigationTests(unittest.TestCase):
    @staticmethod
    def tree(body, page="安全"):
        return ET.fromstring(
            f'<hierarchy><node text="{page}" content-desc="m1_subtitle" bounds="[0,0][320,40]"/>'
            '<node text="核对并批准" enabled="true" clickable="true" bounds="[0,80][320,110]"/>'
            '<node class="android.webkit.WebView" bounds="[0,320][320,560]">'
            + body + '</node></hierarchy>')

    @staticmethod
    def fixture(snapshots):
        from android_enrollment_e2e import Device
        class Fake(Device):
            def __init__(self):
                self.snapshots = list(snapshots)
                self.commands = []

            def ui(self, timeout=20):
                if len(self.snapshots) > 1:
                    return self.snapshots.pop(0)
                return self.snapshots[0]

            def shell(self, *args, **kwargs):
                self.commands.append(args)
                return ""
        return Fake()

    def test_delegated_scrolls_only_inside_selected_webview(self):
        heading = child("入网审批", 330)
        hidden = child("核对并批准", 600)
        visible = child("核对并批准", 430)
        phone = self.fixture([self.tree(visible, page="连接"), self.tree(heading + hidden),
                              self.tree(heading + visible)])
        with patch("android_enrollment_e2e.time", Clock()):
            phone.wait_delegated_control("approve", "核对并批准", tap=True, timeout=3)
        self.assertEqual(phone.commands, [("input", "swipe", 160, 500, 160, 380, 400),
                                           ("input", "tap", 75, 450)])

    def test_delegated_row_must_be_visible_not_a_phantom(self):
        heading = child("入网审批", 330)
        phone = self.fixture([self.tree(heading + child("notice-applicant", 600)),
                              self.tree(heading + child("notice-applicant", 420, clickable="false"))])
        with patch("android_enrollment_e2e.time", Clock()):
            phone.wait_delegated_control("row", "notice-applicant", tap=False, timeout=3)
        self.assertEqual(phone.commands, [("input", "swipe", 160, 500, 160, 380, 400)])

    def test_notice_button_above_pending_row_scrolls_up(self):
        phone = self.fixture([self.tree(child("notice-applicant", 420)),
                              self.tree(child("开启本次连接的入网提醒", 360))])
        with patch("android_enrollment_e2e.time", Clock()):
            phone.wait_delegated_control("notice", "开启本次连接的入网提醒", tap=True, timeout=3, direction="up")
        self.assertEqual(phone.commands, [("input", "swipe", 160, 380, 160, 500, 400),
                                           ("input", "tap", 75, 380)])

    def test_delegated_hidden_disabled_and_ambiguous_cannot_tap(self):
        heading = child("入网审批", 330)
        for body in (child("核对并批准", 600), child("核对并批准", 430, enabled="false"),
                     child("核对并批准", 420) + child("核对并批准", 470)):
            phone = self.fixture([self.tree(heading + body)])
            with patch("android_enrollment_e2e.time", Clock()), self.assertRaises(RuntimeError):
                phone.wait_delegated_control("approve", "核对并批准", tap=True, timeout=3)
            self.assertFalse(any(cmd[:2] == ("input", "tap") for cmd in phone.commands))


if __name__ == "__main__":
    unittest.main()
