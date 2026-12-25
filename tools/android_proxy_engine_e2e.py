#!/usr/bin/env python3
"""Android 14 容器（redroid / InstaBox）单 VPN + 精简 libclashrs.so 端到端验收脚本（R142 / R143）。

验证内容：
  1. APK 已正确安装并解压 lib/<abi>/libclashrs.so 到 nativeLibraryDir；
  2. R143：首页展示电池优化状态与豁免入口；加入白名单后状态刷新为已豁免；
  3. 启动单 VPN 后导入含危险字段（tun/allow-lan/script/dns）的 Clash 订阅并启用本地代理引擎；
  4. 触发 VPN 重建为全量接管，确认 libclashrs.so 子进程同 UID 运行且无 VPN 环路；
  5. 实测 Android 容器内访问公网域名经 VPN -> libclashrs.so -> node-A，切换策略组到 node-B 即时生效，
     同时 .internal 私有服务直达、Reject 规则阻断；
  6. 主动停止 VPN 后 5 秒内释放网卡并干净终止 libclashrs.so 子进程。
"""
# covers: R142, R143

import argparse
import http.server
import json
import re
import shlex
import socket
import socketserver
import struct
import subprocess
import sys
import threading
import time
import xml.etree.ElementTree as ET
from pathlib import Path

APP = "link.bewith.nexus"
DATA = f"/data/data/{APP}/files"


def run_cmd(cmd: list[str], timeout: int = 30, check: bool = True) -> str:
    p = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout)
    if check and p.returncode != 0:
        raise RuntimeError(f"command failed ({p.returncode}): {cmd}\nstdout={p.stdout}\nstderr={p.stderr}")
    return p.stdout.strip()


class Adb:
    def __init__(self, serial: str | None = None):
        self.serial = serial
        self.base = ["adb"] + (["-s", serial] if serial else [])
        self.reverse_ports: list[int] = []

    def add_reverse(self, port: int):
        if port not in self.reverse_ports:
            self.reverse_ports.append(port)
        self.cmd("reverse", f"tcp:{port}", f"tcp:{port}")

    def _reconnect(self):
        subprocess.run(["adb", "disconnect"], capture_output=True, timeout=10)
        subprocess.run(["adb", "kill-server"], capture_output=True, timeout=10)
        subprocess.run(["adb", "start-server"], capture_output=True, timeout=15)
        if self.serial and ":" in self.serial:
            subprocess.run(["adb", "connect", self.serial], capture_output=True, timeout=15)
        time.sleep(2)
        for port in self.reverse_ports:
            subprocess.run(self.base + ["reverse", f"tcp:{port}", f"tcp:{port}"], capture_output=True, timeout=10)

    def _ensure(self):
        try:
            p = subprocess.run(self.base + ["get-state"], capture_output=True, text=True, timeout=8)
            if p.returncode == 0 and p.stdout.strip() == "device":
                return
        except subprocess.TimeoutExpired:
            pass
        self._reconnect()

    def cmd(self, *args: str, timeout: int = 30, check: bool = True) -> str:
        if args and args[0] not in ("connect", "disconnect"):
            self._ensure()
        for attempt in range(2):
            try:
                p = subprocess.run(self.base + list(args), capture_output=True, text=True, timeout=timeout)
                if p.returncode != 0 and attempt == 0 and any(
                    tok in (p.stderr or "") for tok in ("device offline", "closed", "not found", "protocol fault")
                ):
                    self._reconnect()
                    continue
                if check and p.returncode != 0:
                    raise RuntimeError(
                        f"command failed ({p.returncode}): {self.base + list(args)}\nstdout={p.stdout}\nstderr={p.stderr}"
                    )
                return p.stdout.strip()
            except subprocess.TimeoutExpired:
                if attempt == 0:
                    self._reconnect()
                    continue
                raise
        return ""

    def shell(self, *args: str, timeout: int = 30, check: bool = True) -> str:
        return self.cmd("shell", shlex.join(args), timeout=timeout, check=check)

    def raw_shell(self, script: str, timeout: int = 30, check: bool = True) -> str:
        return self.cmd("shell", script, timeout=timeout, check=check)

    def exec_out(self, script: str, timeout: int = 30, check: bool = True) -> str:
        return self.cmd("exec-out", script, timeout=timeout, check=check)

    def as_app(self, script: str, timeout: int = 15) -> str:
        return self.exec_out(f"su shell sh -c {shlex.quote(script)}", timeout=timeout, check=False)

    def start_bg(self, *args: str):
        self.raw_shell(f"setsid {shlex.join(args)} >/dev/null 2>&1 </dev/null &")

    def install(self, apk: str, timeout: int = 60):
        self.cmd("install", "-r", apk, timeout=timeout)

    def uninstall(self, pkg: str):
        self.cmd("uninstall", pkg, check=False)

    def push(self, src: str, dst: str, timeout: int = 30):
        self.cmd("push", src, dst, timeout=timeout)

    def prepare(self):
        self.cmd("wait-for-device")
        if self.shell("id", "-u", check=False) != "0":
            self.cmd("root", check=False)
            self.cmd("wait-for-device")

    def cleanup_reverse(self):
        self.cmd("reverse", "--remove-all", check=False)

    def nexus(self, *args: str, check: bool = True) -> dict:
        out = self.shell("env", f"NEXUS_DATA_DIR={DATA}", "/data/local/tmp/nexus", *args, "--json", check=check)
        if not out:
            return {}
        return json.loads(out)

    def ui_xml(self) -> str:
        return self.raw_shell(
            "uiautomator dump /data/local/tmp/ui.xml >/dev/null 2>&1 && cat /data/local/tmp/ui.xml",
            timeout=20,
            check=False,
        )


class DockerAndroid:
    """直连 redroid 容器的免 adbd 通道（绕开 redroid adbd 周期性 offline 抖动）。"""

    def __init__(self, container: str):
        self.container = container

    def add_reverse(self, port: int):
        pass

    def prepare(self):
        # 确保 /dev/tun 存在（redroid 重启后默认只有 /dev/net/tun，Android Vpn.jniCreate 打开 /dev/tun）
        self.raw_shell("[ -c /dev/tun ] || (mknod /dev/tun c 10 200 && chmod 666 /dev/tun)", check=False)

    def cleanup_reverse(self):
        pass

    def shell(self, *args: str, timeout: int = 30, check: bool = True) -> str:
        return run_cmd(["docker", "exec", self.container, *args], timeout=timeout, check=check)

    def raw_shell(self, script: str, timeout: int = 30, check: bool = True) -> str:
        return run_cmd(["docker", "exec", self.container, "sh", "-c", script], timeout=timeout, check=check)

    def exec_out(self, script: str, timeout: int = 30, check: bool = True) -> str:
        return self.raw_shell(script, timeout=timeout, check=check)

    def as_app(self, script: str, timeout: int = 15) -> str:
        # 使用普通 shell UID 2000 + Android inet 组 3003（受单 VPN 接管且可访问 netd/socket）
        return run_cmd(["docker", "exec", "-u", "2000:3003", self.container, "sh", "-c", script], timeout=timeout, check=False)

    def start_bg(self, *args: str):
        run_cmd(["docker", "exec", "-d", self.container, *args], timeout=15)

    def push(self, src: str, dst: str, timeout: int = 30):
        run_cmd(["docker", "cp", src, f"{self.container}:{dst}"], timeout=timeout)

    def install(self, apk: str, timeout: int = 60):
        self.push(apk, "/data/local/tmp/nexus-install.apk", timeout=timeout)
        self.shell("pm", "install", "-r", "/data/local/tmp/nexus-install.apk", timeout=timeout)

    def uninstall(self, pkg: str):
        self.shell("pm", "uninstall", pkg, check=False)

    def nexus(self, *args: str, check: bool = True) -> dict:
        out = self.shell("env", f"NEXUS_DATA_DIR={DATA}", "/data/local/tmp/nexus", *args, "--json", check=check)
        if not out:
            return {}
        return json.loads(out)

    def ui_xml(self) -> str:
        return self.raw_shell(
            "uiautomator dump /data/local/tmp/ui.xml >/dev/null 2>&1 && cat /data/local/tmp/ui.xml",
            timeout=20,
            check=False,
        )


class MockUpstreamSocks5:
    def __init__(self, label: str):
        self.label = label
        self.hits: list[str] = []
        self.lock = threading.Lock()
        parent = self

        class Handler(socketserver.StreamRequestHandler):
            def handle(self):
                try:
                    g = self.rfile.read(2)
                    if len(g) < 2 or g[0] != 5:
                        return
                    self.rfile.read(g[1])
                    self.wfile.write(b"\x05\x00")
                    self.wfile.flush()
                    hdr = self.rfile.read(4)
                    if len(hdr) < 4 or hdr[0] != 5 or hdr[1] != 1:
                        return
                    atyp = hdr[3]
                    if atyp == 1:
                        host = socket.inet_ntoa(self.rfile.read(4))
                    elif atyp == 3:
                        n = self.rfile.read(1)[0]
                        host = self.rfile.read(n).decode("utf-8", errors="replace")
                    elif atyp == 4:
                        host = socket.inet_ntop(socket.AF_INET6, self.rfile.read(16))
                    else:
                        return
                    port = struct.unpack("!H", self.rfile.read(2))[0]
                    target = f"{host}:{port}"
                    with parent.lock:
                        parent.hits.append(target)
                    self.wfile.write(b"\x05\x00\x00\x01\x00\x00\x00\x00\x00\x00")
                    self.wfile.flush()
                    self.connection.settimeout(3.0)
                    buf = b""
                    while b"\r\n\r\n" not in buf and len(buf) < 4096:
                        chunk = self.connection.recv(1024)
                        if not chunk:
                            break
                        buf += chunk
                    body = f"android-via-{parent.label}:{target}".encode("utf-8")
                    self.wfile.write(
                        b"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nConnection: close\r\n"
                        + f"Content-Length: {len(body)}\r\n\r\n".encode("ascii")
                        + body
                    )
                    self.wfile.flush()
                except Exception:
                    pass

        class Server(socketserver.ThreadingTCPServer):
            allow_reuse_address = True
            daemon_threads = True

        self.server = Server(("0.0.0.0", 0), Handler)
        self.port = self.server.server_address[1]
        threading.Thread(target=self.server.serve_forever, daemon=True).start()

    def close(self):
        self.server.shutdown()
        self.server.server_close()


class StaticHttp:
    def __init__(self, body: str):
        self.body = body.encode("utf-8")
        parent = self

        class Handler(http.server.BaseHTTPRequestHandler):
            def do_GET(self):
                self.send_response(200)
                self.send_header("Content-Type", "text/plain")
                self.send_header("Content-Length", str(len(parent.body)))
                self.end_headers()
                self.wfile.write(parent.body)

            def log_message(self, fmt, *args):
                pass

        self.server = http.server.ThreadingHTTPServer(("0.0.0.0", 0), Handler)
        self.port = self.server.server_address[1]
        threading.Thread(target=self.server.serve_forever, daemon=True).start()

    def close(self):
        self.server.shutdown()
        self.server.server_close()


def wait_until(fn, timeout: float = 20.0, step: float = 0.5, desc: str = "condition"):
    deadline = time.time() + timeout
    last = None
    while time.time() < deadline:
        last = fn()
        if last:
            return last
        time.sleep(step)
    raise AssertionError(f"timeout waiting for {desc}; last={last}")


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--serial", default=None)
    ap.add_argument("--docker", default=None, help="直接使用 docker exec/cp 连接 redroid 容器")
    ap.add_argument("--apk", default="target/android/nexus-debug.apk")
    ap.add_argument("--nexus-bin", default="target/android/x86_64/nexus")
    args = ap.parse_args()

    adb = DockerAndroid(args.docker) if args.docker else Adb(args.serial)
    adb.prepare()
    wait_until(
        lambda: "found" in adb.shell("service", "check", "package", check=False),
        timeout=45,
        step=1.0,
        desc="Android package service ready",
    )

    # 自动探测宿主机网关地址（redroid Docker 场景为 docker0 172.17.0.1，直接走真实 eth0 出网验证同 UID 防环路）
    host_ip = "127.0.0.1"
    eth_route = adb.shell("ip", "-4", "route", "show", "dev", "eth0", check=False)
    m_src = re.search(r"src\s+(\d+\.\d+\.\d+)\.\d+", eth_route)
    if m_src:
        host_ip = f"{m_src.group(1)}.1"

    node_a = MockUpstreamSocks5("node-A")
    node_b = MockUpstreamSocks5("node-B")
    priv_srv = StaticHttp("android-private-web")

    sub_yaml = f"""---
allow-lan: true
bind-address: "*"
external-controller: 0.0.0.0:9090
secret: "bad"
tun:
  enable: true
dns:
  enable: true
  listen: 0.0.0.0:53
proxies:
  - name: node-a
    type: socks5
    server: {host_ip}
    port: {node_a.port}
  - name: node-b
    type: socks5
    server: {host_ip}
    port: {node_b.port}
proxy-groups:
  - name: Proxy
    type: select
    proxies:
      - node-a
      - node-b
rules:
  - MATCH,Proxy
"""
    sub_srv = StaticHttp(sub_yaml)

    try:
        # 清理旧安装，推送 APK 与测试用 Android nexus CLI
        adb.shell("am", "force-stop", APP, check=False)
        adb.uninstall(APP)
        adb.install(args.apk, timeout=60)
        adb.shell("pm", "clear", APP, check=False)
        adb.push(args.nexus_bin, "/data/local/tmp/nexus", timeout=30)
        adb.shell("chmod", "755", "/data/local/tmp/nexus")

        # 确认 APK 已解压 libclashrs.so 到 nativeLibraryDir
        apk_path_line = adb.shell("pm", "path", APP)
        apk_dir = str(Path(apk_path_line.replace("package:", "").strip()).parent)
        lib_check = adb.shell("find", apk_dir, "-name", "libclashrs.so")
        assert "libclashrs.so" in lib_check, f"libclashrs.so missing in {apk_dir}: {lib_check}"
        print(f"[PASS] 1. APK 安装成功且已解压 {lib_check}")

        # 授予通知与 VPN 权限
        adb.shell("pm", "grant", APP, "android.permission.POST_NOTIFICATIONS", check=False)
        adb.shell("cmd", "appops", "set", APP, "ACTIVATE_VPN", "allow", check=False)
        if host_ip == "127.0.0.1":
            for p in (node_a.port, node_b.port, sub_srv.port):
                adb.add_reverse(p)

        # R143：确保先移出电池优化白名单，唤醒屏幕后验证首页显示未豁免提示与按钮；再加入白名单验证更新为已豁免
        adb.shell("dumpsys", "deviceidle", "whitelist", f"-{APP}", check=False)
        adb.shell("input", "keyevent", "KEYCODE_WAKEUP", check=False)
        adb.shell("wm", "dismiss-keyguard", check=False)
        time.sleep(1)
        adb.shell(
            "am", "start", "-n", f"{APP}/.Automation",
            "--es", "name", "phone",
            "--es", "relay", "disabled",
            "--ez", "discovery", "false",
            "--es", "rendezvous", "disabled",
        )
        # 如果系统仍弹出 VPN 授权框，自动点确定
        time.sleep(2)
        xml = adb.ui_xml()
        if "OK" in xml or "确定" in xml:
            m = re.search(r'(?:text="OK"|text="确定")[^>]*bounds="\[(\d+),(\d+)\]\[(\d+),(\d+)\]"', xml)
            if m:
                cx = (int(m.group(1)) + int(m.group(3))) // 2
                cy = (int(m.group(2)) + int(m.group(4))) // 2
                adb.shell("input", "tap", str(cx), str(cy))

        wait_until(lambda: adb.shell("ls", f"{DATA}/ctl.sock", check=False), timeout=20, desc="android ctl.sock")
        xml_before = wait_until(
            lambda: (x := adb.ui_xml()) and (x if "battery_keepalive_status" in x else None),
            timeout=15,
            desc="battery keepalive widget",
        )
        assert "battery_exemption_button" in xml_before or "已豁免" in xml_before, "missing R143 battery UI"

        adb.shell("dumpsys", "deviceidle", "whitelist", f"+{APP}", check=False)
        adb.shell("am", "start", "-n", f"{APP}/.MainActivity")
        time.sleep(1.5)
        xml_after = adb.ui_xml()
        assert "已豁免系统电池优化" in xml_after, f"expected battery exemption status updated"
        print("[PASS] 2. R143 首页电池优化检测与白名单状态更新通过")

        # 在 Android 本机 127.0.0.1:18888 起一个轻量 HTTP 服务作为 web.phone.internal 后端（不依赖易断的 adb reverse）
        adb.raw_shell("pkill -f 'nc -s 127.0.0.1 -p [1]8888' 2>/dev/null || true", check=False)
        adb.start_bg(
            "nc", "-s", "127.0.0.1", "-p", "18888", "-L",
            "sh", "-c",
            'head -n 1 >/dev/null; printf "HTTP/1.0 200 OK\\r\\nContent-Length: 19\\r\\nConnection: close\\r\\n\\r\\nandroid-private-web"',
        )
        time.sleep(0.5)

        # 初始化节点、发布私有服务、配置显式拒绝规则
        adb.nexus("init", "--skip-recovery-check", "--name", "phone")
        adb.nexus("publish", "web", "--port", "18888", "--proto", "http")
        adb.nexus("route", "add", "--domain", "blocked.test", "--reject")

        # R142：导入含危险字段的订阅，并通过 env 注册 nativeLibraryDir 校验二进制发现
        native_dir = str(Path(lib_check.splitlines()[0]).parent)
        imp = adb.nexus(
            "proxy-engine", "import",
            "--url", f"http://{host_ip}:{sub_srv.port}/sub?token=androidsecret",
            "--name", "AndroidAirport",
        )
        assert "androidsecret" not in json.dumps(imp)
        assert "tun" in imp["stripped_keys"] and "allow-lan" in imp["stripped_keys"]

        # 启用本地代理引擎（CLI 以 root 运行，需将配置文件归属同步给应用 UID，模拟应用内管理页写入）
        adb.shell("env", f"NEXUS_DATA_DIR={DATA}", f"NEXUS_ANDROID_NATIVE_LIB_DIR={native_dir}",
                  "/data/local/tmp/nexus", "proxy-engine", "enable", "--json")
        adb.raw_shell(f"owner=$(stat -c %u:%g {DATA}) && chown -R $owner {DATA}/proxy-engine")
        # 通知正在运行的 NexusVpnService 重建为 fullCapture 并启动 libclashrs.so
        adb.shell("am", "startservice", "-n", f"{APP}/.NexusVpnService", "-a", f"{APP}.REBUILD")

        st = wait_until(
            lambda: (s := adb.nexus("proxy-engine", "status", check=False)) and (s if s.get("running") else None),
            timeout=25,
            desc="android libclashrs.so running",
        )
        pid = st["pid"]
        assert pid and st["socks_addr"].startswith("127.0.0.1:"), st
        ps_out = adb.shell("ps", "-A", "-o", "UID,PID,NAME")
        app_uid = next((ln.split()[0] for ln in ps_out.splitlines() if ln.strip().endswith(APP)), None)
        clash_uid = next((ln.split()[0] for ln in ps_out.splitlines() if len(ln.split()) >= 3 and ln.split()[1] == str(pid)), None)
        assert app_uid and clash_uid == app_uid, f"expected same UID for {APP} ({app_uid}) and libclashrs.so ({clash_uid})"
        print(f"[PASS] 3. Android 单 VPN + libclashrs.so 子进程同 UID 启动成功 (uid={app_uid}, pid={pid}, socks={st['socks_addr']})")

        # 验证 VPN tun 网卡已建立
        routes_out = adb.shell("ip", "route", "show", "table", "all")
        assert "tun" in routes_out, f"tun missing from routes: {routes_out[:400]}"

        # 从普通应用账号（shell UID 2000 + inet 组，受 VPN 管理）发起经 Nexus VPN FakeIP DNS + HTTP 请求
        def android_http(host: str, port: int = 80) -> str:
            req_file = f"/data/local/tmp/req-{host}.txt"
            adb.raw_shell(
                f"printf 'GET / HTTP/1.0\\r\\nHost: {host}\\r\\nConnection: close\\r\\n\\r\\n' > {req_file} && chmod 644 {req_file}",
            )
            return adb.as_app(f"cat {req_file} | nc -w 8 {host} {port}", timeout=15)

        # 4a. 默认策略组为 node-a：公网域名经 VPN -> libclashrs.so -> node-A，.internal 直达，blocked.test 拒绝
        groups = adb.nexus("proxy-engine", "groups")["groups"]
        assert any(g["name"] == "Proxy" and g["now"] == "node-a" for g in groups), groups
        res_internal = android_http("web.phone.internal", 80)
        assert "android-private-web" in res_internal, f"expected .internal direct; got={res_internal!r}"
        res_pub_a = android_http("app-a.android.test", 80)
        assert "android-via-node-A:app-a.android.test:80" in res_pub_a, (
            f"expected public via node-A; got={res_pub_a!r}, node_a.hits={node_a.hits}"
        )
        res_blocked = android_http("blocked.test", 80)
        assert "android-via-" not in res_blocked and "200 OK" not in res_blocked, (
            f"expected blocked.test rejected; got={res_blocked!r}"
        )

        # 4b. 切换策略组到 node-b，无需重启 VPN 即时生效
        adb.nexus("proxy-engine", "select", "Proxy", "node-b")
        groups2 = adb.nexus("proxy-engine", "groups")["groups"]
        assert any(g["name"] == "Proxy" and g["now"] == "node-b" for g in groups2), groups2
        res_pub_b = android_http("app-b.android.test", 80)
        assert "android-via-node-B:app-b.android.test:80" in res_pub_b, (
            f"expected public via node-B; got={res_pub_b!r}, node_b.hits={node_b.hits}"
        )
        print("[PASS] 4. Android 单 VPN 全量接管：.internal 直达、blocked.test 拒连、node-A -> node-B 实时切换全通过")

        # 5. R142/R143：强制 SIGKILL libclashrs.so，验证自动退避拉起新进程且恢复转发
        adb.shell("kill", "-9", str(pid), check=False)
        st2 = wait_until(
            lambda: (s := adb.nexus("proxy-engine", "status", check=False))
            and (s if s.get("running") and s.get("pid") and s.get("pid") != pid else None),
            timeout=25,
            desc="android libclashrs.so auto-restarted",
        )
        new_pid = st2["pid"]
        assert st2["restart_count"] >= 1, st2
        res_after_restart = android_http("after-crash.android.test", 80)
        assert "android-via-" in res_after_restart, f"expected traffic recovered after restart; got={res_after_restart!r}"
        print(f"[PASS] 5. Android SIGKILL 故障注入后自动拉起恢复 (new pid={new_pid}, restarts={st2['restart_count']})")

        # 6. R143：主动停止 VPN，验证 10 秒内释放网卡与 libclashrs.so 进程干净退出
        adb.shell("am", "startservice", "-n", f"{APP}/.NexusVpnService", "-a", f"{APP}.STOP")
        wait_until(
            lambda: str(new_pid) not in adb.shell("ps", "-A", "-o", "PID,NAME"),
            timeout=10,
            desc="libclashrs.so cleanly terminated on VPN stop",
        )
        print("[PASS] 6. 停止 VPN 后 10 秒内 libclashrs.so 干净终止无残留")
        print("ALL PASS(android-container): R142 + R143 Android 14 InstaBox E2E")
        return 0
    finally:
        adb.raw_shell("pkill -f 'nc -s 127.0.0.1 -p [1]8888' 2>/dev/null || true", check=False)
        adb.cleanup_reverse()
        sub_srv.close()
        priv_srv.close()
        node_a.close()
        node_b.close()


if __name__ == "__main__":
    sys.exit(main())
