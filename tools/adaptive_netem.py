#!/usr/bin/env python3
"""按实测自适应选路的弱网实测（N5.1，R108）：用网络命名空间和 tc netem 搭三台“机器”。

    laptop ──(直连，可注入延迟)── target
       │                            │
       └──── vps（出口）────────────┘

target 上一个 HTTP 服务（地址 10.9.9.9，laptop 和 vps 各自经自己的链路连它）。laptop 开统一入口，
规则 `route add --cidr 10.9.9.9/32 --adaptive --via vps`。每隔 2 秒经统一入口取一次页面，依次：

1. 出口链路额外加 30 毫秒：一直直连（vps 只被探测）；
2. 直连加 300 毫秒延迟：样本足够、驻留满 30 秒后切到 via:vps；
3. 延迟去掉：再驻留满 30 秒后切回 direct；整个过程切换之间至少隔 30 秒。

每次请求都检查目标 HTTP 服务看到的源地址。需要 root（ip netns、tc）和 Linux。
用法：sudo tools/adaptive_netem.py --bin target/release/nexus
"""
# covers: R108
import argparse
import json
import os
import subprocess
import sys
import tempfile
import time
import uuid
from contextlib import ExitStack
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

TARGET_IP = "10.9.9.9"
DIRECT_PEER = "10.0.1.1"
VPS_PEER = "10.0.2.1"
PEER_PATHS = {DIRECT_PEER: "direct", VPS_PEER: "via:vps"}
DELAY_MS = 300
VPS_DELAY_MS = 30
SERVICE_DELAY_MS = 120


def sh(*args, check=True):
    return subprocess.run(args, check=check, capture_output=True, text=True)


def ns(namespace, *args, check=True):
    return sh("ip", "netns", "exec", namespace, *args, check=check)


def link(a, b, a_ip, b_ip, dev_a, dev_b):
    sh("ip", "link", "add", dev_a, "netns", a, "type", "veth", "peer", dev_b, "netns", b)
    ns(a, "ip", "addr", "add", f"{a_ip}/24", "dev", dev_a)
    ns(b, "ip", "addr", "add", f"{b_ip}/24", "dev", dev_b)
    ns(a, "ip", "link", "set", dev_a, "up")
    ns(b, "ip", "link", "set", dev_b, "up")


def setup(cleanup):
    run_id = uuid.uuid4().hex[:12]
    laptop, vps, target = (f"nx-{run_id}-{name}" for name in ("lap", "vps", "tgt"))
    for namespace in (laptop, vps, target):
        sh("ip", "netns", "add", namespace)
        cleanup.callback(sh, "ip", "netns", "del", namespace, check=False)
        ns(namespace, "ip", "link", "set", "lo", "up")
    link(laptop, target, DIRECT_PEER, "10.0.1.2", "lap-tgt", "tgt-lap")
    link(vps, target, VPS_PEER, "10.0.2.2", "vps-tgt", "tgt-vps")
    link(laptop, vps, "10.0.3.1", "10.0.3.2", "lap-vps", "vps-lap")
    ns(target, "ip", "addr", "add", f"{TARGET_IP}/32", "dev", "lo")
    ns(laptop, "ip", "route", "add", f"{TARGET_IP}/32", "via", "10.0.1.2")
    ns(vps, "ip", "route", "add", f"{TARGET_IP}/32", "via", "10.0.2.2")
    return laptop, vps, target


def stop_process(proc):
    proc.terminate()
    try:
        proc.wait(10)
    except subprocess.TimeoutExpired:
        proc.kill()
        proc.wait()


class Dev:
    def __init__(self, tmp, name, namespace, binary):
        self.name, self.bin = name, binary
        self.namespace = namespace
        self.home = os.path.join(tmp, name)
        self.data = os.path.join(self.home, "data")
        os.makedirs(self.data, exist_ok=True)
        self.proc = None

    def env(self):
        e = dict(os.environ)
        e["HOME"] = self.home
        return e

    def start(self, *extra):
        with open(os.path.join(self.home, "daemon.log"), "ab") as log:
            self.proc = subprocess.Popen(
                ["ip", "netns", "exec", self.namespace, self.bin, "--data-dir", self.data, "daemon", "--name", self.name,
                 "--relay", "disabled", "--no-discovery", "--rendezvous", "disabled", *extra],
                env=self.env(), stdin=subprocess.DEVNULL, stdout=log, stderr=log)

    def run(self, *args, check=True):
        p = subprocess.run(["ip", "netns", "exec", self.namespace, self.bin, "--data-dir", self.data, *args, "--json"],
                           env=self.env(), capture_output=True, text=True, timeout=60)
        if check and p.returncode != 0:
            raise SystemExit(f"{self.name}$ nexus {' '.join(args)} 退出码 {p.returncode}\n{p.stdout}{p.stderr}")
        return json.loads(p.stdout) if p.stdout.strip().startswith("{") else p.stdout

    def stop(self):
        if self.proc:
            stop_process(self.proc)


def wait(what, f, within=60):
    end = time.monotonic() + within
    while True:
        try:
            v = f()
            if v:
                return v
        except Exception:  # noqa: BLE001 - 还没就绪
            pass
        if time.monotonic() > end:
            raise SystemExit(f"等不到：{what}")
        time.sleep(0.5)


class PeerAddressHandler(BaseHTTPRequestHandler):
    def do_GET(self):
        body = self.client_address[0].encode("ascii")
        self.send_response(200)
        self.send_header("Content-Type", "text/plain")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_HEAD(self):
        if self.path != "/health":
            self.send_error(404)
            return
        time.sleep(SERVICE_DELAY_MS / 1000)
        self.send_response(204)
        self.end_headers()


def check_service_health(laptop, vps):
    vps.run("publish", "netns-health", "--host", TARGET_IP, "--port", "8000", "--proto", "http")
    vps.run("service", "health-check", "netns-health", "--http-path", "/health")
    before = laptop.run("service", "health", "vps/netns-health")
    if before["state"] != "unknown" or before["ttfb_ms"] is not None:
        raise SystemExit("服务尚未检查时应保留未知状态")
    measured = laptop.run("service", "health", "vps/netns-health", "--probe")
    if (measured["reachable"] is not True or measured["probe_type"] != "http_head"
            or measured["source"] != "laptop" or (measured["ttfb_ms"] or 0) < SERVICE_DELAY_MS - 5):
        raise SystemExit("跨命名空间健康检查未观测到已配置端点的响应延迟")
    if laptop.run("service", "health", "vps/netns-health") != measured:
        raise SystemExit("只读查询应复用最近一次服务观测")
    print("通过  跨命名空间服务探测记录独立的首字节延迟")


def latest_proxy_flow(laptop):
    report = laptop.run("flow", "decisions", "--limit", "12")
    eligible = [flow for flow in report["flows"] if flow["ingress"] == "socks5"]
    if report["source"] != "observed" or not eligible:
        raise SystemExit("已代理的请求没有实际连接记录")
    return max(eligible, key=lambda flow: flow["flow_id"])


def check_flow_path(laptop, path, previous_id):
    flow = latest_proxy_flow(laptop)
    expected_exit = "vps" if path == "via:vps" else None
    if (flow["flow_id"] <= previous_id or flow["outcome"] != "established" or flow["matched_rule_id"] != 1
            or flow["exit_device"] != expected_exit or flow["path_kind"] != "direct"
            or not flow["policy_version"]):
        raise SystemExit("实际连接的规则或出口与目标端观测不符")
    print("通过  实际连接记录与目标端观测的出口一致")
    return flow["flow_id"]


def check_fixed_exit_failure(laptop, vps, laptop_namespace):
    before = latest_proxy_flow(laptop)
    laptop.run("route", "rm", "1")
    laptop.run("route", "add", "--cidr", f"{TARGET_IP}/32", "--via", "vps")
    vps.run("exit", "off")
    if fetch(laptop_namespace) is not None:
        raise SystemExit("固定出口关闭后仍连接到了目标")
    after = latest_proxy_flow(laptop)
    if (after["flow_id"] <= before["flow_id"] or after["outcome"] not in {"blocked", "failed"}
            or after["exit_device"] != "vps" or not after["error_code"] or after["path_kind"] is not None):
        raise SystemExit("固定出口关闭后的连接缺少失败归因")
    print("通过  固定出口关闭时目标不可达且流记录保留指定出口")


def fetch(namespace):
    p = ns(namespace, "curl", "-s", "-m", "10", "--noproxy", "", "-w", "\n%{http_code} %{time_total}",
           "-x", "socks5h://127.0.0.1:1080", f"http://{TARGET_IP}:8000/", check=False)
    if p.returncode != 0:
        return None
    peer, _, status = p.stdout.rpartition("\n")
    code, _, elapsed = status.partition(" ")
    if code != "200":
        return None
    return peer, float(elapsed)


def main():
    ap = argparse.ArgumentParser()
    mode = ap.add_mutually_exclusive_group(required=True)
    mode.add_argument("--bin")
    mode.add_argument("--serve-peer-address", action="store_true", help=argparse.SUPPRESS)
    ap.add_argument("--product-v1", action="store_true", help="同时验证服务健康和实际流量诊断")
    opt = ap.parse_args()
    if opt.serve_peer_address:
        with ThreadingHTTPServer((TARGET_IP, 8000), PeerAddressHandler) as server:
            server.serve_forever()
        return
    if os.geteuid() != 0:
        sys.exit("要 root（ip netns、tc）：sudo tools/adaptive_netem.py --bin target/release/nexus")
    binary = os.path.abspath(opt.bin)
    with ExitStack() as cleanup:
        tmp = cleanup.enter_context(tempfile.TemporaryDirectory(prefix="nexus-netem-"))
        laptop, exit_node, target = setup(cleanup)
        # 保证撤销直连延迟后确有可测的优势，切换结果不依赖宿主的调度噪声。
        ns(exit_node, "tc", "qdisc", "add", "dev", "vps-tgt", "root", "netem", "delay", f"{VPS_DELAY_MS}ms")
        site = subprocess.Popen(["ip", "netns", "exec", target, sys.executable,
                                 os.path.abspath(__file__), "--serve-peer-address"],
                                stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        cleanup.callback(stop_process, site)
        lap = Dev(tmp, "laptop", laptop, binary)
        vps = Dev(tmp, "vps", exit_node, binary)
        cleanup.callback(lap.stop)
        lap.start("--proxy", "127.0.0.1:1080")
        cleanup.callback(vps.stop)
        vps.start()
        wait("常驻程序", lambda: lap.run("status", check=False) and vps.run("status", check=False))
        lap.run("init", "--skip-recovery-check")
        code = vps.run("join")["code"]
        lap.run("device", "approve", code, "--name", "vps")
        wait("看到 vps 在线", lambda: [d for d in lap.run("ls")["devices"] if d["name"] == "vps" and d["online"]])
        vps.run("exit", "on")
        lap.run("route", "add", "--cidr", f"{TARGET_IP}/32", "--adaptive", "--via", "vps")
        wait("经统一入口取到页面", lambda: fetch(laptop))
        print("── 网络就绪：laptop、vps、target 三个命名空间")
        if opt.product_v1:
            check_service_health(lap, vps)

        timeline = []
        start = time.monotonic()
        checked_flow_id = 0

        def current():
            ps = lap.run("route", "paths")["targets"]
            return next((p for p in ps if p["target"] == f"{TARGET_IP}:8000"), None)

        def phase(name, seconds, delay):
            nonlocal checked_flow_id
            print(f"── {name}（直连额外延迟 {delay} 毫秒，{seconds} 秒）")
            end = time.monotonic() + seconds
            while time.monotonic() < end:
                result = fetch(laptop)
                if result is None:
                    raise SystemExit(f"取页面失败（{name}）")
                peer, took = result
                cur = current()
                selected = cur["current"] if cur else None
                path = PEER_PATHS.get(peer)
                if path is None or path != selected:
                    raise SystemExit(f"路径验证失败（{name}）：目标看到源地址 {peer!r}（{path}），选路报告 {selected}")
                elapsed = time.monotonic() - start
                if not timeline or timeline[-1][1] != path:
                    print(f"   {elapsed:5.1f}s  实际路径 {path}  原因：{cur['reason']}")
                    if opt.product_v1:
                        checked_flow_id = check_flow_path(lap, path, checked_flow_id)
                timeline.append((elapsed, path, took))
                time.sleep(2)

        phase("两边都快", 40, 0)
        if not timeline or any(path != "direct" for _, path, _ in timeline):
            raise SystemExit("两边都快时应当一直直连")
        n1 = len(timeline)
        ns(laptop, "tc", "qdisc", "add", "dev", "lap-tgt", "root", "netem", "delay", f"{DELAY_MS}ms")
        phase("直连变慢", 75, DELAY_MS)
        slow = timeline[n1:]
        if not slow or slow[-1][1] != "via:vps":
            raise SystemExit("直连变慢后应当切到 via:vps")
        n2 = len(timeline)
        ns(laptop, "tc", "qdisc", "del", "dev", "lap-tgt", "root")
        phase("直连恢复", 75, 0)
        if len(timeline) == n2 or timeline[-1][1] != "direct":
            raise SystemExit("直连恢复后应当切回 direct")
        # 切换之间至少隔 30 秒（驻留）。
        switches = [timeline[i][0] for i in range(1, len(timeline)) if timeline[i][1] != timeline[i - 1][1]]
        if len(switches) != 2:
            raise SystemExit(f"应当正好切换两次：{switches}")
        if switches[1] - switches[0] < 28:
            raise SystemExit(f"切换之间应当至少隔 30 秒（允许 2 秒采样误差）：{switches}")
        audit = vps.run("audit")["events"]
        exits = [e for e in audit if e["capability"] == "net.exit" and e["outcome"] == "allow"]
        report = lap.run("route", "paths")
        print(json.dumps(report, ensure_ascii=False, indent=1)[:1500])
        print(f"── 通过：切换时刻 {[round(s, 1) for s in switches]} 秒，vps 出口放行 {len(exits)} 次，"
              f"慢的时候平均 {sum(t for _, _, t in slow) / len(slow):.2f} 秒/次")
        if opt.product_v1:
            check_fixed_exit_failure(lap, vps, laptop)


if __name__ == "__main__":
    main()
