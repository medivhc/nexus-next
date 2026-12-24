#!/usr/bin/env python3
"""R166：Android 应用以访客身份打开临时分享链接（AOSP 模拟器）。

宿主机运行真实 `nexus` 常驻程序当开发锚点（`--anchor-dev`，同一端口上是访客页 web/dist 与中继），发布一个
HTTP 服务并创建分享；模拟器经 `adb reverse` 在 localhost 上访问锚点（回环地址是安全上下文，Service Worker 可用）。

用例：
  1. `am start -a android.intent.action.VIEW -d 'nexus://share?page=…#share=…'`（隐式意图，验证 intent-filter）
     → 确认页显示来源站点与“链接即凭据”；先点「取消」，分享次数不变；
  2. 再打开并点「以访客身份打开」→ 应用内 WebView 打开访客页，显示“网页服务分享：web”，顶部横幅“访客 · … · 链接即凭据”；
     访客进程 `link.bewith.nexus:guest` 没有加载 Nexus 核心库；分享次数用掉 1 次；
  3. 撤销后的链接（https 形式的 http 回环链接，显式组件）→ “分享已失效或过期”与“已被撤销”；
  4. 有效期 2 秒的链接过期后 → “分享已失效或过期”与“已过期”；
  5. 不是分享链接 → 说明“这不是 Nexus 分享链接”，不打开网页。

只运行在可丢弃的专用模拟器上：会安装并卸载 Nexus。标注为 PASS(AOSP)，不等同于真机。
用法：python3 tools/android_share_link_e2e.py --serial emulator-5554 --bin target/release/nexus \
      --dist web/dist --apk target/android/nexus-debug.apk
"""
# covers: R166
import argparse
from contextlib import ExitStack
import json
import os
from pathlib import Path
import secrets
import socket
import subprocess
import tempfile
import time
from urllib.parse import quote
import urllib.request

from android_enrollment_e2e import APP, ROOT, Device, stop_process, wait_for


def free_port():
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def run(args, work):
    proof = "r166-share-" + secrets.token_hex(6)
    remote = "/data/local/tmp/" + proof
    device = Device(args.adb, args.serial, remote)
    if device.adb("get-state") != "device":
        raise RuntimeError("没有可用的专用测试模拟器")
    if "package:" in device.shell("pm", "path", APP, check=False):
        raise RuntimeError("拒绝修改已安装 Nexus 的模拟器；请使用干净的 AOSP 模拟器")
    if device.shell("id", "-u") != "0":
        device.adb("root")
        device.adb("wait-for-device")

    port = free_port()
    # 开发锚点只接受 http://localhost（其他明文地址被 `nexus anchor set` 拒绝）；模拟器上的 localhost 经 adb reverse 回到宿主机。
    page = f"http://localhost:{port}"
    data = work / "sharer"
    data.mkdir()
    env = {k: v for k, v in os.environ.items() if k not in ("NEXUS_AGENT", "NEXUS_AGENT_SOCKET")}
    env.update(HOME=str(data), NEXUS_AGENT_SOCKET=str(data / "agent.sock"))

    def nexus(*cmd):
        out = subprocess.run([str(args.bin), "--data-dir", str(data / "data"), *cmd, "--json"], env=env,
                             capture_output=True, text=True, timeout=60)
        if out.returncode != 0:
            raise RuntimeError(f"nexus {' '.join(cmd)} 失败（{out.returncode}）：{out.stdout}{out.stderr}")
        return json.loads(out.stdout)

    def fetch_ok(url):
        try:
            with urllib.request.urlopen(url, timeout=3) as r:
                return r.status == 200
        except OSError:
            return False

    with ExitStack() as stack:
        log = open(work / "daemon.log", "w")
        stack.callback(log.close)
        daemon = subprocess.Popen([
            str(args.bin), "--data-dir", str(data / "data"), "daemon", "--name", "sharer",
            "--anchor-dev", f"127.0.0.1:{port}", "--page-dir", str(args.dist), "--no-discovery",
            "--agent-socket", str(data / "agent.sock"),
        ], env=env, stdout=log, stderr=subprocess.STDOUT)
        stack.callback(stop_process, daemon)
        wait_for("开发锚点提供访客页", lambda: fetch_ok(f"http://127.0.0.1:{port}/"), timeout=60)
        wait_for("常驻程序就绪", lambda: nexus("status").get("name"), timeout=60)
        nexus("init", "--skip-recovery-check", "--name", "sharer")
        nexus("anchor", "set", page)

        site = work / "site"
        site.mkdir()
        (site / "index.html").write_text("<!doctype html><title>r166</title><p>r166 shared site</p>")
        site_port = free_port()
        server = subprocess.Popen(["python3", "-m", "http.server", str(site_port), "--bind", "127.0.0.1",
                                   "--directory", str(site)], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        stack.callback(stop_process, server)
        wait_for("被分享的网站", lambda: fetch_ok(f"http://127.0.0.1:{site_port}/"), timeout=20)
        nexus("publish", "web", "--port", str(site_port), "--proto", "http")

        good = nexus("share", "create", "--service", "web", "--ttl", "1h", "--max-uses", "3")
        revoked = nexus("share", "create", "--service", "web", "--ttl", "1h")
        nexus("share", "revoke", revoked["id"])
        expired = nexus("share", "create", "--service", "web", "--ttl", "2s")
        for created in (good, revoked, expired):
            assert created["url"].startswith(page + "/#share="), created["url"]

        def uses(share_id):
            return next(s["uses"] for s in nexus("share", "ls")["shares"] if s["id"] == share_id)

        device.shell("mkdir", "-p", remote)
        stack.callback(device.shell, "rm", "-rf", remote, check=False)
        device.adb("install", "-g", args.apk, timeout=180)
        stack.callback(device.adb, "uninstall", APP, check=False)
        device.adb("reverse", f"tcp:{port}", f"tcp:{port}")
        stack.callback(device.adb, "reverse", "--remove", f"tcp:{port}", check=False)
        device.shell("input", "keyevent", "KEYCODE_WAKEUP")
        device.shell("wm", "dismiss-keyguard", check=False)

        def has(text):
            return lambda: any(text in label for label in device.ui_values())

        def view(url, explicit=False):
            device.shell("am", "force-stop", APP, check=False)
            cmd = ["am", "start", "-W", "-a", "android.intent.action.VIEW", "-d", url]
            if explicit:
                cmd += ["-n", f"{APP}/.GuestShareActivity"]
            out = device.shell(*cmd)
            if "Error" in out:
                raise RuntimeError(f"am start 失败：{out}")

        # 1. 隐式 nexus://share 意图 → 确认页；取消不发请求。
        frag = good["url"].split("#", 1)[1]
        app_link = f"nexus://share?page={quote(page + '/', safe='')}#{frag}"
        view(app_link)
        wait_for("确认页：以访客身份打开", has("链接即凭据"), timeout=30)
        assert any(label == f"来源站点：localhost:{port}" for label in device.ui_values()), device.ui_values()
        device.wait_tap("取消", lambda v: v == "r166_cancel", timeout=20)
        time.sleep(2)
        assert uses(good["id"]) == 0, "取消后不应用掉分享次数"
        print("PASS(AOSP) R166 用例 1：nexus://share 意图进入确认页，来源站点与链接即凭据，取消不扣次数")

        # 2. 打开 → 应用内访客页显示分享的服务名。
        view(app_link)
        device.wait_tap("以访客身份打开", lambda v: v == "r166_open", timeout=30)
        try:
            wait_for("访客页显示网页服务分享：web", has("网页服务分享：web"), timeout=90)
        except RuntimeError:
            # 留下证据：界面文字与 WebView 控制台。
            print("界面文字：", device.ui_values(), flush=True)
            print(device.shell("logcat", "-d", "-t", "200", "chromium:I", "*:S", check=False), flush=True)
            raise
        assert any("链接即凭据" in label and "访客" in label for label in device.ui_values()), "顶部访客横幅"
        pid = device.shell("pidof", f"{APP}:guest", check=False).strip()
        assert pid, "访客页应运行在单独的 :guest 进程"
        maps = device.shell("cat", f"/proc/{pid.split()[0]}/maps", check=False)
        assert "libnexus_android" not in maps, "访客进程不得加载 Nexus 核心库"
        wait_for("分享次数用掉 1 次", lambda: uses(good["id"]) == 1, timeout=20)
        print("PASS(AOSP) R166 用例 2：WebView 访客页显示“网页服务分享：web”，:guest 进程未加载核心库，次数 1")

        # 3. 撤销的链接（http 回环链接，显式组件）。
        view(revoked["url"], explicit=True)
        device.wait_tap("以访客身份打开（已撤销）", lambda v: v == "r166_open", timeout=30)
        wait_for("撤销后显示失效", has("分享已失效或过期"), timeout=90)
        wait_for("说明已被撤销", has("已被撤销"), timeout=20)
        print("PASS(AOSP) R166 用例 3：撤销的链接显示“分享已失效或过期”与“已被撤销”")

        # 4. 过期的链接。
        wait_for("短期分享过期", lambda: next(s["expired"] for s in nexus("share", "ls")["shares"]
                                         if s["id"] == expired["id"]), timeout=30)
        view(expired["url"], explicit=True)
        device.wait_tap("以访客身份打开（已过期）", lambda v: v == "r166_open", timeout=30)
        wait_for("过期后显示失效", has("分享已失效或过期"), timeout=90)
        wait_for("说明已过期", has("已过期"), timeout=20)
        print("PASS(AOSP) R166 用例 4：过期的链接显示“分享已失效或过期”与“已过期”")

        # 5. 不是分享链接。
        view(page + "/#enroll=abc", explicit=True)
        wait_for("说明不是分享链接", has("这不是 Nexus 分享链接"), timeout=30)
        assert not any(v == "r166_open" for v in device.ui_values()), "非分享链接不得出现打开按钮"
        print("PASS(AOSP) R166 用例 5：非分享链接被拒绝，没有打开按钮")


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--serial", required=True)
    parser.add_argument("--bin", type=Path, required=True, help="宿主机 nexus 可执行文件")
    parser.add_argument("--dist", type=Path, default=ROOT / "web/dist", help="tools/build-web.sh 构建的访客页")
    parser.add_argument("--apk", type=Path, default=ROOT / "target/android/nexus-debug.apk")
    parser.add_argument("--adb", type=Path, default=Path(os.environ.get("ANDROID_HOME", str(Path.home() / "android-sdk"))) / "platform-tools/adb")
    args = parser.parse_args()
    for key in ("bin", "dist", "apk", "adb"):
        setattr(args, key, getattr(args, key).resolve(strict=True))
    if not (args.dist / "pkg").is_dir():
        raise SystemExit(f"{args.dist} 里没有 WebAssembly（先运行 tools/build-web.sh）")
    with tempfile.TemporaryDirectory(prefix="nexus-android-r166-") as directory:
        run(args, Path(directory))


if __name__ == "__main__":
    main()
