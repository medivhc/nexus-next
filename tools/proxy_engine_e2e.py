#!/usr/bin/env python3
"""真实精简 clash-rs 本地代理引擎端到端验收脚本（R142 / FP-R142-03）。

验证内容：
  1. 从本地 HTTP 订阅服务拉取含危险字段（tun/allow-lan/script/dns/external-controller）的 Clash YAML，
     验证 URL token 脱敏与危险字段剥离；
  2. 启用托管 clash-rs 子进程，自动将默认公网出站绑定到本机回环 SOCKS5；
  3. 实测经 Nexus 统一入口转发：未命中规则的公网流量经 clash-rs -> node-a，.internal 私有服务直达，
     显式 Reject 与 R107 固定地域规则严格阻断；
  4. 经 Nexus CLI 查询策略组并切换节点 node-a -> node-b，验证新连接立即生效；
  5. SIGKILL 故障注入：宕机窗口内访问本机直连可达目标必须 fail-closed（直连命中计数 = 0），
     同时 .internal 保持可用，随后监督器自动拉起 clash-rs 恢复服务；
  6. 停用引擎后子进程干净退出、默认出站恢复直连。
"""
# covers: R142, R183

import argparse
import http.server
import ipaddress
import json
import os
import signal
import socket
import socketserver
import struct
import subprocess
import sys
import tempfile
import threading
import time
from pathlib import Path


def free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


class CountingHttpServer:
    def __init__(self, body: str):
        self.body = body.encode("utf-8")
        self.hits = 0
        self.lock = threading.Lock()
        parent = self

        class Handler(http.server.BaseHTTPRequestHandler):
            def do_GET(self):
                with parent.lock:
                    parent.hits += 1
                self.send_response(200)
                self.send_header("Content-Type", "text/plain")
                self.send_header("Content-Length", str(len(parent.body)))
                self.end_headers()
                self.wfile.write(parent.body)

            def log_message(self, fmt, *args):
                pass

        self.server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.port = self.server.server_address[1]
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()

    def close(self):
        self.server.shutdown()
        self.server.server_close()


class MockUpstreamSocks5:
    """可控无认证 SOCKS5 上游节点：直接回复可识别的 HTTP 响应，证明流量确实经过该节点。"""

    def __init__(self, label: str):
        self.label = label
        self.targets = []
        self.lock = threading.Lock()
        parent = self

        class Handler(socketserver.StreamRequestHandler):
            def handle(self):
                try:
                    ver_n = self.rfile.read(2)
                    if len(ver_n) < 2 or ver_n[0] != 5:
                        return
                    self.rfile.read(ver_n[1])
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
                        parent.targets.append(target)
                    self.wfile.write(b"\x05\x00\x00\x01\x00\x00\x00\x00\x00\x00")
                    self.wfile.flush()

                    # 读取 HTTP 请求头后直接返回带节点标签的 HTTP 响应
                    self.connection.settimeout(3.0)
                    buf = b""
                    while b"\r\n\r\n" not in buf and len(buf) < 4096:
                        chunk = self.connection.recv(1024)
                        if not chunk:
                            break
                        buf += chunk
                    body = f"via-{parent.label}:{target}".encode("utf-8")
                    resp = (
                        b"HTTP/1.1 200 OK\r\n"
                        b"Content-Type: text/plain\r\n"
                        b"Connection: close\r\n"
                        + f"Content-Length: {len(body)}\r\n\r\n".encode("ascii")
                        + body
                    )
                    self.wfile.write(resp)
                    self.wfile.flush()
                except Exception:
                    pass

        class ReusableTcpServer(socketserver.ThreadingTCPServer):
            allow_reuse_address = True
            daemon_threads = True

        self.server = ReusableTcpServer(("127.0.0.1", 0), Handler)
        self.port = self.server.server_address[1]
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()

    def close(self):
        self.server.shutdown()
        self.server.server_close()


def socks5_http_get(proxy_port: int, host: str, port: int, path: str = "/", timeout: float = 5.0) -> str:
    with socket.create_connection(("127.0.0.1", proxy_port), timeout=timeout) as s:
        s.settimeout(timeout)
        s.sendall(b"\x05\x01\x00")
        greet = s.recv(2)
        if greet != b"\x05\x00":
            raise RuntimeError(f"socks5 greet failed: {greet!r}")
        try:
            ip = ipaddress.ip_address(host)
            addr = bytes([1 if ip.version == 4 else 4]) + ip.packed
        except ValueError:
            host_b = host.encode("utf-8")
            addr = b"\x03" + bytes([len(host_b)]) + host_b
        s.sendall(b"\x05\x01\x00" + addr + struct.pack("!H", port))
        head = s.recv(4)
        if len(head) < 4 or head[1] != 0:
            raise RuntimeError(f"socks5 connect rejected: reply={head[1] if len(head) >= 2 else None}")
        atyp = head[3]
        if atyp == 1:
            s.recv(6)
        elif atyp == 3:
            n = s.recv(1)[0]
            s.recv(n + 2)
        elif atyp == 4:
            s.recv(18)
        http_req = f"GET {path} HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\n\r\n".encode("ascii")
        s.sendall(http_req)
        chunks = []
        while True:
            try:
                data = s.recv(4096)
            except socket.timeout:
                break
            if not data:
                break
            chunks.append(data)
        raw = b"".join(chunks).decode("utf-8", errors="replace")
        if "\r\n\r\n" not in raw:
            raise RuntimeError(f"malformed HTTP response: {raw!r}")
        return raw.split("\r\n\r\n", 1)[1]


def run_cli(nexus_bin: str, data_dir: str, args: list[str], expect_ok: bool = True) -> dict:
    cmd = [nexus_bin, "--data-dir", data_dir] + args
    proc = subprocess.run(cmd, capture_output=True, text=True, timeout=25)
    if expect_ok and proc.returncode != 0:
        raise AssertionError(
            f"CLI failed ({proc.returncode}): {' '.join(cmd)}\nstdout={proc.stdout}\nstderr={proc.stderr}"
        )
    if not expect_ok:
        return {"returncode": proc.returncode, "stdout": proc.stdout, "stderr": proc.stderr}
    return json.loads(proc.stdout)


def wait_until(pred, timeout: float = 12.0, step: float = 0.2, desc: str = "condition"):
    deadline = time.time() + timeout
    last = None
    while time.time() < deadline:
        last = pred()
        if last:
            return last
        time.sleep(step)
    raise AssertionError(f"timeout waiting for {desc}; last={last}")


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--nexus", default="target/debug/nexus")
    parser.add_argument("--clash-rs", default="target/clash-rs/linux-x86_64/clash-rs")
    args = parser.parse_args()

    nexus_bin = str(Path(args.nexus).resolve())
    clash_bin = str(Path(args.clash_rs).resolve())
    if not Path(nexus_bin).is_file():
        print(f"FAIL: nexus binary not found: {nexus_bin}", file=sys.stderr)
        return 2
    if not Path(clash_bin).is_file():
        print(f"FAIL: clash-rs binary not found: {clash_bin}", file=sys.stderr)
        return 2

    node_a = MockUpstreamSocks5("node-A")
    node_b = MockUpstreamSocks5("node-B")
    private_web = CountingHttpServer("private-nexus-service")
    direct_srv = CountingHttpServer("direct-leak-canary")

    sub_yaml = f"""---
mixed-port: 7890
port: 7891
allow-lan: true
bind-address: "*"
external-controller: 0.0.0.0:9090
secret: "weak-airport-secret"
tun:
  enable: true
  stack: system
dns:
  enable: true
  listen: 0.0.0.0:53
script:
  code: "bad"
mode: rule
proxies:
  - name: node-a
    type: socks5
    server: 127.0.0.1
    port: {node_a.port}
  - name: node-b
    type: socks5
    server: 127.0.0.1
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
    sub_srv = CountingHttpServer(sub_yaml)

    tmp = tempfile.TemporaryDirectory(prefix="nexus-proxy-engine-e2e-")
    data_dir = tmp.name
    proxy_port = free_port()
    daemon = None
    try:
        daemon = subprocess.Popen(
            [
                nexus_bin,
                "--data-dir",
                data_dir,
                "daemon",
                "--name",
                "box",
                "--local-only",
                "--proxy",
                f"127.0.0.1:{proxy_port}",
            ],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
        )
        wait_until(
            lambda: Path(data_dir, "ctl.sock").exists(),
            timeout=10.0,
            desc="daemon ctl.sock",
        )

        # 初始化单节点网络、发布私有服务、添加 Reject 与 R107 固定地域规则
        run_cli(nexus_bin, data_dir, ["init", "--skip-recovery-check", "--json"])
        run_cli(
            nexus_bin,
            data_dir,
            ["publish", "web", "--port", str(private_web.port), "--proto", "http", "--json"],
        )
        run_cli(
            nexus_bin,
            data_dir,
            ["route", "add", "--domain", "blocked.test", "--reject", "--json"],
        )
        run_cli(
            nexus_bin,
            data_dir,
            ["exit", "policy", "set", "jp-only", "--region", "JP", "--json"],
        )
        run_cli(
            nexus_bin,
            data_dir,
            ["route", "add", "--domain", "jp-locked.test", "--policy", "jp-only", "--json"],
        )

        # 1. 从本地 HTTP 订阅 URL 拉取并清洗
        imp = run_cli(
            nexus_bin,
            data_dir,
            [
                "proxy-engine",
                "import",
                "--url",
                f"http://127.0.0.1:{sub_srv.port}/sub?token=supersecret",
                "--name",
                "TestAirport",
                "--json",
            ],
        )
        assert "supersecret" not in json.dumps(imp), f"token leaked in import output: {imp}"
        assert "<redacted>" in imp["subscription_url_redacted"], imp
        for key in ("allow-lan", "tun", "dns", "external-controller", "secret", "script"):
            assert key in imp["stripped_keys"], f"expected {key} stripped: {imp}"
        print("[PASS] 1. 订阅拉取、URL 脱敏与危险字段清洗")

        # 2. 启用精简 clash-rs 子进程
        run_cli(nexus_bin, data_dir, ["proxy-engine", "enable", "--binary", clash_bin, "--json"])
        st = wait_until(
            lambda: (s := run_cli(nexus_bin, data_dir, ["proxy-engine", "status", "--json"]))
            and (s if s["running"] else None),
            timeout=12.0,
            desc="clash-rs running",
        )
        pid1 = st["pid"]
        assert pid1 and st["socks_addr"].startswith("127.0.0.1:"), st
        rt_yaml = Path(data_dir, "proxy-engine", "runtime.yaml").read_text("utf-8")
        rt_json = Path(data_dir, "proxy-engine", "runtime.json").read_text("utf-8")
        assert "weak-airport-secret" not in rt_yaml
        assert "allow-lan: false" in rt_yaml
        assert "bind-address: \"127.0.0.1\"" in rt_yaml
        assert "secret" not in rt_json, "controller secret must never appear in runtime.json"
        def_out = run_cli(nexus_bin, data_dir, ["route", "default", "--json"])
        assert def_out["outbound"] == "socks5" and def_out["upstream"] == st["socks_addr"], def_out
        print(f"[PASS] 2. 精简 clash-rs 拉起就绪 (pid={pid1}, socks={st['socks_addr']})")

        # 3. 验证公网走 clash-rs -> node-a、.internal 直达、Reject 与 R107 严格阻断
        resp_pub = socks5_http_get(proxy_port, "app.example.test", 80)
        assert resp_pub == "via-node-A:app.example.test:80", f"unexpected pub resp: {resp_pub!r}"
        resp_int = socks5_http_get(proxy_port, "web.box.internal", 80)
        assert resp_int == "private-nexus-service", f"unexpected internal resp: {resp_int!r}"
        for blocked_host in ("blocked.test", "jp-locked.test"):
            failed = False
            try:
                socks5_http_get(proxy_port, blocked_host, 80)
            except RuntimeError:
                failed = True
            assert failed, f"{blocked_host} should have been blocked"
        print("[PASS] 3. 公网走 clash-rs、.internal 私有服务直达、Reject/R107 严格阻断")

        # 4. 查询策略组并切换节点 node-a -> node-b
        groups = run_cli(nexus_bin, data_dir, ["proxy-engine", "groups", "--json"])["groups"]
        proxy_grp = next((g for g in groups if g["name"] == "Proxy"), None)
        assert proxy_grp and proxy_grp["now"] == "node-a", groups
        # R183：当前实际走的节点（MATCH,Proxy → node-a），与 Android 通知同一来源。
        current = run_cli(nexus_bin, data_dir, ["proxy-engine", "groups", "--json"])["current"]
        assert current and current["chain"] == ["Proxy", "node-a"] and current["node"] == "node-a", current
        run_cli(nexus_bin, data_dir, ["proxy-engine", "select", "Proxy", "node-b", "--json"])
        current = run_cli(nexus_bin, data_dir, ["proxy-engine", "groups", "--json"])["current"]
        assert current and current["node"] == "node-b", f"current node not updated after switch: {current}"
        print("[PASS] 4a. R183 当前节点 node-a -> node-b 随切换更新")
        resp_pub2 = socks5_http_get(proxy_port, "after-switch.example.test", 80)
        assert resp_pub2 == "via-node-B:after-switch.example.test:80", f"switch did not apply: {resp_pub2!r}"
        print("[PASS] 4. 策略组查询与节点切换 node-a -> node-b 立即生效")

        # 5. SIGKILL 故障注入：宕机期间 fail-closed 零直连泄露 + 退避自愈恢复
        os.kill(pid1, signal.SIGKILL)
        direct_hits_before = direct_srv.hits
        blocked_during_crash = False
        try:
            socks5_http_get(proxy_port, "127.0.0.1", direct_srv.port, timeout=2.0)
        except Exception:
            blocked_during_crash = True
        assert blocked_during_crash, "must fail-closed while clash-rs is dead"
        assert direct_srv.hits == direct_hits_before == 0, f"DIRECT LEAK DETECTED: hits={direct_srv.hits}"
        # 私有服务不受代理引擎宕机影响
        assert socks5_http_get(proxy_port, "web.box.internal", 80) == "private-nexus-service"

        st2 = wait_until(
            lambda: (s := run_cli(nexus_bin, data_dir, ["proxy-engine", "status", "--json"]))
            and (s if s["running"] and s["pid"] != pid1 and s["restart_count"] >= 1 else None),
            timeout=12.0,
            desc="clash-rs auto-restart",
        )
        resp_recovered = socks5_http_get(proxy_port, "recovered.example.test", 80)
        assert resp_recovered.startswith("via-node-"), f"unexpected recovered resp: {resp_recovered!r}"
        print(f"[PASS] 5. SIGKILL 故障注入零直连泄露 + 自动重启恢复 (new pid={st2['pid']}, restarts={st2['restart_count']})")

        # 6. 停用引擎：干净杀子进程 + 默认出站恢复直连
        run_cli(nexus_bin, data_dir, ["proxy-engine", "disable", "--json"])
        wait_until(
            lambda: run_cli(nexus_bin, data_dir, ["proxy-engine", "status", "--json"])["state"] == "stopped",
            timeout=8.0,
            desc="clash-rs stopped",
        )
        def_after = wait_until(
            lambda: (d := run_cli(nexus_bin, data_dir, ["route", "default", "--json"]))
            and (d if d["outbound"] == "direct" else None),
            timeout=8.0,
            desc="default outbound restored to direct",
        )
        assert def_after["outbound"] == "direct", def_after
        assert socks5_http_get(proxy_port, "127.0.0.1", direct_srv.port) == "direct-leak-canary"
        print("[PASS] 6. 停用引擎干净清理子进程并恢复默认直连")
        print("ALL PASS(linux-real): R142 local proxy engine E2E with real clash-rs")
        return 0
    finally:
        if daemon is not None:
            daemon.terminate()
            try:
                daemon.wait(timeout=5)
            except subprocess.TimeoutExpired:
                daemon.kill()
        sub_srv.close()
        direct_srv.close()
        private_web.close()
        node_a.close()
        node_b.close()
        tmp.cleanup()


if __name__ == "__main__":
    sys.exit(main())
