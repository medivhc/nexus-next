#!/usr/bin/env python3
"""Observable device enrollment through real CLI daemons and HTTP discovery."""
# covers: R122, R123

import argparse
from contextlib import ExitStack
from http.client import HTTPConnection
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import os
from pathlib import Path
import ssl
import subprocess
import sys
import tempfile
import time
from urllib.parse import urlsplit


def wait_for(label, predicate, seconds=30):
    deadline = time.monotonic() + seconds
    while time.monotonic() < deadline:
        if value := predicate():
            return value
        time.sleep(0.2)
    raise RuntimeError(f"等待超时：{label}")


def stop(process):
    if process.poll() is None:
        process.terminate()
        try:
            process.wait(timeout=10)
        except subprocess.TimeoutExpired:
            process.kill()
            process.wait(timeout=5)


class Network:
    def __init__(self, stack, work, isolated):
        self.owner = []
        self.applicant = []
        self.certificate = None
        if not isolated:
            return
        suffix = f"{os.getpid():x}"
        owner, applicant = f"nxen-{suffix}-a", f"nxen-{suffix}-b"
        left, right = f"nxe{suffix}a", f"nxe{suffix}b"
        for namespace in (owner, applicant):
            subprocess.run(["ip", "netns", "add", namespace], check=True)
            stack.callback(subprocess.run, ["ip", "netns", "del", namespace], check=False)
            subprocess.run(["ip", "-n", namespace, "link", "set", "lo", "up"], check=True)
        self.owner = ["ip", "netns", "exec", owner]
        self.applicant = ["ip", "netns", "exec", applicant]
        subprocess.run(["ip", "link", "add", left, "type", "veth", "peer", "name", right], check=True)
        stack.callback(subprocess.run, ["ip", "link", "del", left], stderr=subprocess.DEVNULL, check=False)
        self.address = "10.193.41.1"
        for link, address, namespace in ((left, self.address, owner), (right, "10.193.41.2", applicant)):
            subprocess.run(["ip", "link", "set", link, "netns", namespace], check=True)
            subprocess.run(["ip", "-n", namespace, "addr", "add", f"{address}/30", "dev", link], check=True)
            subprocess.run(["ip", "-n", namespace, "link", "set", link, "up"], check=True)

        self.certificate = work / "discovery-cert.pem"
        self.key = work / "discovery-key.pem"
        self.ca = work / "discovery-ca.pem"
        ca_key = work / "ca-key.pem"
        csr = work / "discovery.csr"
        attrs = work / "discovery.ext"
        attrs.write_text(f"subjectAltName=IP:{self.address}\nextendedKeyUsage=serverAuth\n")
        for command in (
            ["req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "1", "-subj", "/CN=Nexus Test CA",
             "-keyout", ca_key, "-out", self.ca, "-addext", "basicConstraints=critical,CA:TRUE"],
            ["req", "-new", "-newkey", "rsa:2048", "-nodes", "-subj", "/CN=nexus-enrollment-fixture",
             "-keyout", self.key, "-out", csr],
            ["x509", "-req", "-in", csr, "-CA", self.ca, "-CAkey", ca_key, "-CAcreateserial", "-days", "1",
             "-extfile", attrs, "-out", self.certificate],
        ):
            subprocess.run(["openssl", *command], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, check=True)


def start_http(stack, command, path, scheme, host):
    with path.open("w") as log:
        process = subprocess.Popen(command, stdout=log, stderr=subprocess.DEVNULL)
    stack.callback(stop, process)

    def endpoint():
        if process.poll() is not None:
            raise RuntimeError("发现服务退出")
        value = path.read_text().strip()
        if value:
            address = urlsplit(value)
            if address.scheme == scheme and address.hostname == host and address.port:
                return value
        return None

    return process, wait_for("发现服务开始监听", endpoint)


def provider(stack, binary, work, label, network):
    relay, upstream = start_http(stack, [*network.owner, binary, "--listen", "127.0.0.1:0"],
                                 work / f"{label}.log", "http", "127.0.0.1")
    if network.certificate is None:
        return relay, upstream
    _, endpoint = start_http(stack, [
        *network.owner, sys.executable, Path(__file__).resolve(), "--tls-proxy",
        network.address, str(urlsplit(upstream).port), network.certificate, network.key,
    ], work / f"{label}-tls.log", "https", network.address)
    return relay, endpoint


def serve_tls_proxy(host, upstream, cert, key):
    """Fixture-only TLS frontend. Credentials and bodies are passed without logging."""
    class Proxy(BaseHTTPRequestHandler):
        def do_POST(self):
            if self.path != "/v1/enrollment":
                self.send_error(404)
                return
            size = int(self.headers.get("Content-Length", "0"))
            if not 1 <= size <= 262144:
                self.send_error(413)
                return
            backend = HTTPConnection("127.0.0.1", int(upstream), timeout=5)
            try:
                backend.request("POST", self.path, self.rfile.read(size), {"Content-Type": "application/json"})
                reply = backend.getresponse()
                body = reply.read(1 << 20)
            except OSError:
                self.send_error(503)
                return
            finally:
                backend.close()
            self.send_response(reply.status)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, _format, *_args):
            pass

    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.load_cert_chain(cert, key)
    with ThreadingHTTPServer((host, 0), Proxy) as server:
        server.socket = context.wrap_socket(server.socket, server_side=True)
        print(f"https://{host}:{server.server_port}", flush=True)
        server.serve_forever()


class Node:
    def __init__(self, stack, binary, work, name, network, official=None, owner=False):
        self.stack = stack
        self.directory = work / name
        self.directory.mkdir()
        self.namespace = network.owner if owner else network.applicant
        self.command = [*self.namespace, binary, "--data-dir", self.directory]
        self.environment = os.environ.copy()
        for variable in ("NEXUS_AGENT", "NEXUS_AGENT_SOCKET", "NEXUS_OFFICIAL_DISCOVERY_URL"):
            self.environment.pop(variable, None)
        self.environment["NEXUS_AGENT_SOCKET"] = str(self.directory / "agent.sock")
        if official is not None:
            self.environment["NEXUS_OFFICIAL_DISCOVERY_URL"] = official
        if network.certificate is not None:
            self.environment["SSL_CERT_FILE"] = str(network.ca)
            for variable in ("NO_PROXY", "no_proxy"):
                self.environment[variable] = ",".join(filter(None, (self.environment.get(variable), network.address)))
        self.name = name
        self.start()

    def start(self):
        network_args = ["--relay", "disabled", "--no-discovery"] if self.namespace else ["--local-only"]
        self.process = subprocess.Popen([*self.command, "daemon", "--name", self.name, *network_args],
                                        env=self.environment, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        self.stack.callback(stop, self.process)
        wait_for(f"{self.name} daemon", lambda: self.possible("status"))

    def call(self, *args, input_text=None):
        return subprocess.run([*self.command, *args, "--json"], env=self.environment, input=input_text,
                              text=True, capture_output=True, timeout=25, check=False)

    def possible(self, *args):
        result = self.call(*args)
        return json.loads(result.stdout) if result.returncode == 0 else None

    def run(self, *args, input_text=None):
        result = self.call(*args, input_text=input_text)
        if result.returncode:
            # The arguments or responses may contain a network invitation or other private data.
            error = next((line for line in reversed(result.stderr.splitlines()) if line.startswith("{")), "{}")
            raise RuntimeError(f"{self.name} 的 {args[0]} 返回 {result.returncode}（{json.loads(error).get('error')}）")
        return json.loads(result.stdout)


def verify_request(admin, applicant, mode, *invite_options):
    invitation = admin.run("enroll", "invite", *invite_options)["invitation"]
    offered = applicant.run("enroll", "request", input_text=invitation)["request"]
    candidates = admin.run("enroll", "list")["requests"]
    listed = next((item for item in candidates if item["id"] == offered["id"]), None)
    if listed is None:
        raise RuntimeError("管理员未看到待审申请")
    for field in ("id", "name", "fingerprint", "verification", "provider", "platform", "expires_at"):
        if not offered[field] or offered[field] != listed[field]:
            raise RuntimeError(f"{mode} 的申请与管理员确认信息不一致：{field}")
    if offered["state"] != "pending" or listed["state"] != "pending":
        raise RuntimeError("新申请未处于待审批状态")
    if applicant.run("enroll", "status")["joined"]:
        raise RuntimeError("审批前已加入网络")
    if applicant.call("enroll", "approve", offered["id"]).returncode != 105:
        raise RuntimeError("未授权设备的批准请求未被拒绝")
    replay = applicant.possible("enroll", "status")
    if (replay or {}).get("request", {}).get("id") != offered["id"]:
        raise RuntimeError("重复查询未返回同一个申请")
    return offered["id"]


def run_mode(binary, discovery, work, mode, isolated, record):
    with ExitStack() as stack:
        network = Network(stack, work, isolated)
        relay, endpoint = provider(stack, discovery, work, mode, network)
        admin = Node(stack, binary, work, "owner", network, endpoint if mode == "official" else None, owner=True)
        guest = Node(stack, binary, work, "phone", network)
        admin.run("init", "--name", "owner")
        if mode == "custom":
            admin.run("enroll", "configure", endpoint)
        selected = admin.run("enroll", "provider")
        if selected["source"] != mode or selected["url"] != endpoint:
            raise RuntimeError(f"{mode} 的入口配置有误")

        request_id = verify_request(admin, guest, mode)
        admin.run("enroll", "approve", request_id)
        wait_for("申请获批后自动加入", lambda: guest.run("enroll", "status")["joined"])
        wait_for("获批设备能访问管理员节点", lambda: (guest.possible("status", "owner") or {}).get("online"))
        record("核对双方设备指纹与验证码，拒绝越权审批，获批后自动入网")

        stop(relay)
        stop(guest.process)
        guest.start()
        wait_for("发现服务停机后已授权设备能重连", lambda: (guest.possible("status", "owner") or {}).get("online"))
        if admin.call("enroll", "invite").returncode == 0:
            raise RuntimeError("发现服务停机后，新邀请被误报为成功")
        record("发现服务停机后，原设备仍持有名册并能重连")

        _, replacement = provider(stack, discovery, work, "replacement", network)
        previous = admin.run("status")["node_id"]
        admin.run("enroll", "configure", replacement)
        denied = Node(stack, binary, work, "denied", network)
        request_id = verify_request(admin, denied, mode)
        admin.run("enroll", "reject", request_id)

        def rejected():
            status = denied.run("enroll", "status")
            return not status["joined"] and (status["request"] or {}).get("state") == "rejected"

        wait_for("新入口传递拒绝状态", rejected)
        if admin.run("status")["node_id"] != previous or not guest.run("status", "owner")["online"]:
            raise RuntimeError("更换发现入口意外影响了既有身份或连接")
        record("切换入口保留网络身份和成员，拒绝通过同一协议送达")

        expired = Node(stack, binary, work, "expired", network)
        request_id = verify_request(admin, expired, mode, "--ttl", "10s")

        def expired_pending():
            status = expired.run("enroll", "status")
            return not status["joined"] and (status["request"] or {}).get("state") == "expired"

        wait_for("过期申请显示为到期且未入网", expired_pending)
        if admin.call("enroll", "approve", request_id).returncode == 0:
            raise RuntimeError("过期申请仍可批准")
        record("申请过期后状态可见，审批和入网均关闭")

        admin.run("enroll", "revoke", "phone")
        wait_for("移出名册后禁止继续访问", lambda: not (guest.possible("status", "owner") or {}).get("online"))
        record("撤销原成员后，连接失去访问权")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--nexus", type=Path, default=Path("target/debug/nexus"))
    parser.add_argument("--discovery", type=Path, default=Path("target/debug/nexus-discovery"))
    parser.add_argument("--report", type=Path, default=Path("target/device-enrollment-e2e.json"))
    parser.add_argument("--netns", action="store_true", help="让两个设备分别在 Linux 网络命名空间运行")
    parser.add_argument("--tls-proxy", nargs=4, help=argparse.SUPPRESS)
    args = parser.parse_args()
    if args.tls_proxy:
        serve_tls_proxy(*args.tls_proxy)
        return
    if args.netns and (sys.platform != "linux" or os.geteuid() != 0):
        parser.error("--netns 需要 Linux 和 root 权限")
    binary, discovery = args.nexus.resolve(strict=True), args.discovery.resolve(strict=True)
    evidence = {"environment": "Linux netns with TLS" if args.netns else "local real processes", "modes": {}}
    failures = []
    try:
        for mode in ("official", "custom"):
            with tempfile.TemporaryDirectory(prefix=f"nexus-enroll-{mode}-") as work:
                result = {"status": "FAIL", "checks": []}
                evidence["modes"][mode] = result

                def record(description):
                    result["checks"].append(description)
                    print(f"{mode}: {description}", flush=True)

                try:
                    run_mode(binary, discovery, Path(work), mode, args.netns, record)
                except RuntimeError as error:
                    failures.append(f"{mode}: {error}")
                    print(failures[-1], flush=True)
                else:
                    result["status"] = "PASS"
    finally:
        args.report.parent.mkdir(parents=True, exist_ok=True)
        args.report.write_text(json.dumps(evidence, ensure_ascii=False, indent=2) + "\n")
    if failures:
        raise SystemExit(1)


if __name__ == "__main__":
    main()
