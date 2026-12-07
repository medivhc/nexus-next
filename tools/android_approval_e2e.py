#!/usr/bin/env python3
"""Android 上的审批通知实测（M12.3）：手机从通知栏放行、拒绝 agent 的请求。

本机（运行脚本的 Linux）当管理设备 home，手机用应用界面上的加入码加入（同 android_join_e2e.py），
然后在 home 上 `nexus device set-approver phone on`。步骤：

  1. agent（持 --ask term.exec@home）在 home 上执行 `exec home -- echo ok`，挂起等待审批
  2. 手机通知栏出现「ci 想在 home 上 term.exec」，点「放行一次」：agent 输出 ok，通知撤掉
  3. 再来一次，点「拒绝」，在通知里写说明并发送：agent 得到 105 / denied_by_user

用法：tools/android_approval_e2e.py [--serial 127.0.0.1:5555] [--apk target/android/nexus.apk]
      [--home-bin target/debug/nexus]
先运行 tools/build-android.sh 和 cargo build -p nexus-cli。
"""
# covers: R96
import argparse
import json
import os
import re
import shutil
import subprocess
import sys
import time
import xml.etree.ElementTree as ET

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from android_join_e2e import E2E as JoinE2E, ROOT  # noqa: E402


class E2E(JoinE2E):
    def nodes(self):
        """通知栏（或当前界面）上所有带文字的控件：[(text, content-desc, bounds)]。"""
        # 先删掉上一次的结果：dump 失败（界面一直不空闲）时不能读到旧的。
        self.adb("shell", "rm", "-f", "/sdcard/nexus-ui.xml", check=False)
        self.adb("shell", "uiautomator", "dump", "/sdcard/nexus-ui.xml", check=False, timeout=30)
        xml = self.adb("shell", "cat", "/sdcard/nexus-ui.xml", check=False)
        out = []
        try:
            for n in ET.fromstring(xml[xml.find("<"):]).iter("node"):
                out.append((n.get("text") or "", n.get("content-desc") or "", n.get("bounds") or ""))
        except ET.ParseError:
            pass
        return out

    def find(self, nodes, label):
        for text, desc, bounds in nodes:
            if label in (text, desc) or label.upper() == text:
                return bounds
        return None

    def wait_notice(self, title, limit=30):
        deadline = time.time() + limit
        nodes = []
        while time.time() < deadline:
            self.adb("shell", "cmd", "statusbar", "expand-notifications", check=False)
            nodes = self.nodes()
            if any(title in t for t, _, _ in nodes):
                return nodes
            time.sleep(1)
        raise RuntimeError(f"通知栏里等不到「{title}」：{[t for t, _, _ in nodes if t]}\n"
                           + self.adb("logcat", "-d", "-s", "NexusApproval", "nexus", "AndroidRuntime", check=False)[-3000:])

    def notice_gone(self, limit=15):
        """以系统的通知记录为准：应用的审批通知（标签是 <设备>/<单号>）都撤掉了。"""
        deadline = time.time() + limit
        while time.time() < deadline:
            dump = self.adb("shell", "dumpsys", "notification", "--noredact", check=False)
            if not re.search(r"pkg=link\.bewith\.nexus .*tag=home/", dump):
                return True
            time.sleep(1)
        return False

    def check_security_overview(self, title):
        self.adb("shell", "cmd", "statusbar", "collapse", check=False)
        self.tap(self.wait_ui("进入安全设置", lambda v: "tab_4" in v)["tab_4"][1])
        entry = self.wait_ui("Agent 审批与 Vault", lambda v: "m7_agent_vault_open" in v)
        self.tap(entry["m7_agent_vault_open"][1])

        deadline = time.monotonic() + 30
        while time.monotonic() < deadline:
            labels = [text for text, _, _ in self.nodes()]
            if any(title in text for text in labels) and any("本机可见条目：1" in text for text in labels):
                assert any("理由：deploy" in text for text in labels), "真实 Agent 说明缺失"
                assert all("m7-fake-vault-label" not in text and "m7-fake-vault-value" not in text for text in labels)
                assert self.find(self.nodes(), "放行一次") is None, "摘要不得新增裁决入口"
                print("通过  M7 只读页读取真实待审 Agent 请求及 Vault 元数据，未输出条目名或值")
                self.adb("shell", "input", "keyevent", "4")
                return
            time.sleep(1)
        raise RuntimeError("M7 未在同一页面显示真实待审请求和可见 Vault 摘要")

    def join(self):
        """用界面上的短加入码加入，返回之后 home 与手机都在名册里。"""
        self.adb("shell", "cmd", "statusbar", "collapse", check=False)
        has_code = lambda v: bool(v.get("short_code", ("", ""))[0])
        views = self.wait_ui("短加入码", has_code)
        self.home("device", "approve", views["short_code"][0], "--name", "phone")
        self.wait_ui("已加入", lambda v: v.get("title", ("", ""))[0] == "已加入网络", limit=30)

    def agent(self, cred, *args):
        return subprocess.Popen([self.a.home_bin, "--agent", cred, *args], env=self.home_env,
                                stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)

    def run(self):
        failures = []

        def check(what, ok, detail=""):
            print(("通过  " if ok else "失败  ") + what + ("" if ok else f"：{detail}"))
            if not ok:
                failures.append(what)

        self.join()
        self.home("device", "set-approver", "phone", "on")
        self.home("approval", "timeout", "2m")
        cred = json.loads(self.home("agent", "issue", "--label", "ci", "--ttl", "1h", "--ask", "term.exec@home").stdout)["credential"]
        title = "ci 想在 home 上 term.exec"

        if self.a.security_overview:
            self.home("vault", "put", "m7-fake-vault-label", "--value", "m7-fake-vault-value", "--device", "phone")

        # 1. 放行一次
        p = self.agent(cred, "exec", "home", "--reason", "deploy", "--", "echo", "ok")
        if self.a.security_overview:
            self.check_security_overview(title)
            assert p.poll() is None, "只读页不应裁决请求"
        nodes = self.wait_notice(title)
        check("通知里有理由", any("理由：deploy" in t for t, _, _ in nodes), [t for t, _, _ in nodes if t])
        btn = self.find(nodes, "放行一次")
        check("通知上有「放行一次」", btn is not None, [t for t, _, _ in nodes if t])
        if self.a.shot:
            with open(self.a.shot, "wb") as f:
                f.write(subprocess.run(["adb", "-s", self.a.serial, "exec-out", "screencap", "-p"], capture_output=True, timeout=30).stdout)
        if btn:
            self.tap(btn)
        out, err = p.communicate(timeout=60)
        check("放行后 agent 输出 ok", p.returncode == 0 and out == "ok\n", f"{p.returncode} {out!r} {err}")
        check("放行后通知撤掉", self.notice_gone())

        # 2. 拒绝（在通知里写说明）
        p = self.agent(cred, "exec", "home", "--", "echo", "ok")
        nodes = self.wait_notice(title)
        btn = self.find(nodes, "拒绝")
        check("通知上有「拒绝」", btn is not None, [t for t, _, _ in nodes if t])
        if btn:
            # 新通知刚出来时还在动画里，点的位置可能落空：点完要看到按钮让位给输入框（「放行一次」不见了），否则重新读位置再点。
            for _ in range(3):
                time.sleep(1)
                btn = self.find(self.nodes(), "拒绝") or btn
                self.tap(btn)
                time.sleep(1.5)
                if self.find(self.nodes(), "放行一次") is None:
                    break
            self.adb("shell", "input", "text", "run-tests-first")
            nodes = self.nodes()
            send = self.find(nodes, "发送") or self.find(nodes, "Send")
            if send:
                self.tap(send)
            else:
                self.adb("shell", "input", "keyevent", "66")
        out, err = p.communicate(timeout=60)
        last = (err.strip().splitlines() or [""])[-1]
        try:
            e = json.loads(last)
        except ValueError:
            e = {}
        check("拒绝后 agent 得到 105 / denied_by_user", p.returncode == 105 and e.get("error") == "denied_by_user", f"{p.returncode} {err}")
        check("拒绝说明传到 agent", e.get("note") == "run-tests-first", e)
        check("拒绝后通知撤掉", self.notice_gone())
        self.adb("shell", "cmd", "statusbar", "collapse", check=False)
        return failures


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--serial", default="127.0.0.1:5555")
    ap.add_argument("--apk", default=os.path.join(ROOT, "target/android/nexus.apk"))
    ap.add_argument("--home-bin", default=os.path.join(ROOT, "target/debug/nexus"))
    ap.add_argument("--shot", help="把通知栏截图存到这里（.png）")
    ap.add_argument("--security-overview", action="store_true", help="同时验证 M7 的真实只读 Agent 与 Vault 摘要")
    ap.add_argument("--keep", action="store_true", help="结束后不清理（调试用）")
    a = ap.parse_args()
    a.no_rendezvous = False
    a.public_rendezvous = False
    if not shutil.which("adb"):
        print("没有 adb")
        return 1
    e = E2E(a)
    try:
        e.setup()
        failures = e.run()
    finally:
        if not a.keep:
            e.teardown()
    print("全部通过" if not failures else f"{len(failures)} 项失败")
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main())
