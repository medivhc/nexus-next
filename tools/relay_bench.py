#!/usr/bin/env python3
"""经中继的连接：Nexus 与 EasyTier 同拓扑对比（R186），以及 UDP 转接自动建立（R183、R184）、成员中继准入（R129）、抗随机丢包（R185）的检查。

拓扑：A（手机）—R—B（公网中继 / VPS）—R—C（电脑），三台各在一个网络命名空间，经路由命名空间 R 相连。
R 里的用户态链路仿真（tools/netemu.py，不依赖内核 netem）给每段加单向延迟和丢包，并封掉 A↔C 直连（模拟对称 NAT），
所以 A 到 C 只能经 B。A 的链路再用 tbf 限速（默认 50Mbit/s）。

C 上有回显服务（9200）和一直写数据的服务（9100）。A 上测：
  - echo：每 20 毫秒发 64 字节等回显，统计往返 p50/p90/p99；
  - bulk：下载吞吐；
  - echo_loaded：边下载边测回显（满载时的交互延迟）。

模式：
  easytier       B 是公网节点（UDP 11010），A、C 连它；需要 easytier-core 在 PATH 里（没有时跳过）
  nexus-derp     B 起成员中继（DERP，TCP），A、C 只经它
  nexus-derp     关掉转接（--transit-udp off、transit policy --servers disabled），只走 DERP 中继（基线）
  nexus-transit  B 只有可靠流转接（--transit-udp off，R132），手动 transit connect，A 到中继的 TCP 被拒
  nexus-udp      默认设置（R188：转接服务和 UDP 数据面默认开），手动 transit connect（R183）
  nexus-auto     默认设置，三台都不做任何转接相关操作，等自动转接（R184、R188）

用法：
  tools/relay_bench.py --check                        # R183/R184 检查：自动出现并选用 UDP 转接路径
  tools/relay_bench.py --check-admission              # R129 检查：成员中继只准入名册成员，吊销后重连被拒
  tools/relay_bench.py --check-loss                   # R185 检查：5% 随机丢包时下载不低于不丢包时的一半
  tools/relay_bench.py --modes easytier,nexus-auto --loss 0,0.01,0.05 [--record docs/measurements/x.jsonl]

需要 root、ip、tc、iptables、/dev/net/tun。条件不满足时说明原因并跳过（退出码 0），除非给出 --require。
"""
# covers: R129, R183, R184, R185, R186
import argparse
import json
import os
import shutil
import subprocess
import sys
import tempfile
import time

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
EMU = os.path.join(ROOT, "tools", "netemu.py")
NS = {"R": "rbR", "A": "rbA", "B": "rbB", "C": "rbC"}
# R129 检查里那台「不在名册里」的设备：和手机 A 同一个网络命名空间，自己的数据目录。
NS_EXTRA = {"X": "rbA"}
NET = {"A": "10.90.1", "B": "10.90.2", "C": "10.90.3"}

SERVICE = r"""
import socket, sys, threading
mode, port = sys.argv[1], int(sys.argv[2])
s = socket.socket(); s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
s.bind(("0.0.0.0", port)); s.listen(64)
chunk = b"\0" * 65536
def serve(c):
    c.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
    try:
        if mode == "bulk":
            while True: c.sendall(chunk)
        while True:
            d = c.recv(65536)
            if not d: break
            c.sendall(d)
    except OSError: pass
while True:
    c, _ = s.accept(); threading.Thread(target=serve, args=(c,), daemon=True).start()
"""

CLIENT = r"""
import json, socket, struct, sys, time
mode, secs, host, port = sys.argv[1], float(sys.argv[2]), sys.argv[3], int(sys.argv[4])
socks = int(sys.argv[5]) if len(sys.argv) > 5 else 0
def connect():
    if not socks:
        s = socket.create_connection((host, port), 10)
    else:
        s = socket.create_connection(("127.0.0.1", socks), 10)
        s.sendall(b"\x05\x01\x00"); assert s.recv(2) == b"\x05\x00"
        h = host.encode()
        s.sendall(b"\x05\x01\x00\x03" + bytes([len(h)]) + h + struct.pack(">H", port))
        r = s.recv(10); assert r[1] == 0, r
    s.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
    return s
s = connect()
if mode == "echo":
    rtts = []; end = time.time() + secs; msg = b"x" * 64
    s.settimeout(10)
    while time.time() < end:
        t = time.perf_counter(); s.sendall(msg); got = 0
        while got < len(msg):
            d = s.recv(4096)
            if not d: raise SystemExit("closed")
            got += len(d)
        rtts.append((time.perf_counter() - t) * 1000)
        time.sleep(0.02)
    rtts.sort(); n = len(rtts)
    q = lambda p: round(rtts[min(n - 1, int(n * p))], 1)
    print(json.dumps({"n": n, "p50": q(0.5), "p90": q(0.9), "p99": q(0.99), "max": round(rtts[-1], 1)}))
else:
    total = 0; s.settimeout(1); start = time.time(); end = start + secs
    while time.time() < end:
        try: n = len(s.recv(1 << 16))
        except socket.timeout: continue
        if n == 0: break
        total += n
    print(json.dumps({"mbit": round(total * 8 / (time.time() - start) / 1e6, 2)}))
"""


def sh(*cmd, check=True):
    return subprocess.run(cmd, check=check, capture_output=True, text=True)


def in_ns(node, *cmd):
    return ["ip", "netns", "exec", NS.get(node) or NS_EXTRA[node], *cmd]


class Bench:
    def __init__(self, args):
        self.args = args
        self.tmp = tempfile.mkdtemp(prefix="nexus-rb-")
        self.procs = []
        self.daemons = {}
        self.run = 0
        self.emu_cfg = os.path.join(self.tmp, "emu.json")
        self.script = {}
        for name, code in (("svc", SERVICE), ("client", CLIENT)):
            path = os.path.join(self.tmp, f"{name}.py")
            open(path, "w").write(code)
            self.script[name] = path

    # ------------------------------------------------------------ 拓扑
    def emu(self, loss):
        a = self.args
        cfg = {"links": {NET["A"]: {"delay_ms": a.delay_a, "loss": loss}, NET["B"]: {"delay_ms": 0},
                         NET["C"]: {"delay_ms": a.delay_c}}, "block": [[NET["A"], NET["C"]]]}
        tmp = self.emu_cfg + ".new"
        json.dump(cfg, open(tmp, "w"))
        os.replace(tmp, self.emu_cfg)

    def spawn(self, node, *cmd, env=None, name="p"):
        log = open(os.path.join(self.tmp, f"{node}-{name}-{len(self.procs)}.log"), "w")
        p = subprocess.Popen(in_ns(node, *cmd), stdout=log, stderr=log, env=env)
        self.procs.append(p)
        return p

    def up(self):
        self.down()
        self.run += 1  # 每次测量用新的数据目录（新的网络与身份）
        try:
            open("/proc/sys/net/ipv4/tcp_allowed_congestion_control", "w").write("reno bbr cubic")
        except OSError:
            pass
        r = NS["R"]
        sh("ip", "netns", "add", r)
        sh("ip", "-n", r, "link", "set", "lo", "up")
        for k in ("net.ipv4.ip_forward=1", "net.ipv4.conf.all.rp_filter=0", "net.ipv4.conf.default.rp_filter=0"):
            sh(*in_ns("R", "sysctl", "-qw", k))
        for node in ("A", "B", "C"):
            ns, net = NS[node], NET[node]
            sh("ip", "netns", "add", ns)
            sh("ip", "-n", ns, "link", "set", "lo", "up")
            sh("ip", "link", "add", f"rb{node}r", "type", "veth", "peer", "name", f"rb{node}e")
            sh("ip", "link", "set", f"rb{node}r", "netns", r)
            sh("ip", "link", "set", f"rb{node}e", "netns", ns)
            sh("ip", "-n", r, "addr", "add", f"{net}.1/24", "dev", f"rb{node}r")
            sh("ip", "-n", r, "link", "set", f"rb{node}r", "up")
            sh("ip", "-n", ns, "addr", "add", f"{net}.2/24", "dev", f"rb{node}e")
            sh("ip", "-n", ns, "link", "set", f"rb{node}e", "up")
            sh("ip", "-n", ns, "route", "add", "default", "via", f"{net}.1")
            sh(*in_ns("R", "sysctl", "-qw", f"net.ipv4.conf.rb{node}r.rp_filter=0"))
            sh("ip", "-n", r, "rule", "add", "iif", f"rb{node}r", "lookup", "100")
            if node in ("A", "C"):
                sh(*in_ns(node, "sysctl", "-qw", f"net.ipv4.tcp_congestion_control={self.args.cc}"), check=False)
        self.emu(0.0)
        self.spawn("R", sys.executable, "-u", EMU, "rbemu0", self.emu_cfg, name="emu")
        deadline = time.time() + 5
        while sh("ip", "-n", r, "link", "show", "rbemu0", check=False).returncode != 0:
            if time.time() > deadline:
                raise RuntimeError("链路仿真没有起来")
            time.sleep(0.05)
        sh("ip", "-n", r, "link", "set", "rbemu0", "up")
        sh(*in_ns("R", "sysctl", "-qw", "net.ipv4.conf.rbemu0.rp_filter=0"))
        sh("ip", "-n", r, "route", "add", "default", "dev", "rbemu0", "table", "100")
        if self.args.rate:
            for node, dev in (("A", "rbAe"), ("R", "rbAr")):
                sh(*in_ns(node, "tc", "qdisc", "add", "dev", dev, "root", "tbf", "rate", self.args.rate, "burst", "64kb", "latency", "200ms"))
        self.spawn("C", sys.executable, self.script["svc"], "echo", "9200", name="echo")
        self.spawn("C", sys.executable, self.script["svc"], "bulk", "9100", name="bulk")

    def down(self):
        for p in self.procs:
            try:
                p.kill()
                p.wait(timeout=5)
            except Exception:
                pass
        self.procs = []
        for ns in NS.values():
            for pid in sh("ip", "netns", "pids", ns, check=False).stdout.split():
                try:
                    os.kill(int(pid), 9)
                except (ProcessLookupError, ValueError):
                    pass
            sh("ip", "netns", "del", ns, check=False)

    # ------------------------------------------------------------ Nexus
    def env(self, node):
        d = os.path.join(self.tmp, f"nx{self.run}", node)
        os.makedirs(d, exist_ok=True)
        return dict(os.environ, NEXUS_DATA_DIR=d, NEXUS_AGENT_SOCKET=os.path.join(d, "agent.sock"))

    def nx(self, node, *a):
        r = subprocess.run([self.args.bin, *a, "--json"], env=self.env(node), capture_output=True, text=True, timeout=60)
        if r.returncode:
            raise RuntimeError(f"nexus@{node} {' '.join(a)}：{r.stderr}")
        return json.loads(r.stdout) if r.stdout.strip() else {}

    def daemon(self, node, *extra):
        env = self.env(node)
        sock = os.path.join(env["NEXUS_DATA_DIR"], "ctl.sock")
        p = self.spawn(node, self.args.bin, "daemon", "--name", node.lower(), "--no-discovery", *extra, env=env, name="nexus")
        self.daemons[node] = p
        deadline = time.time() + 15
        while not os.path.exists(sock):
            if time.time() > deadline:
                raise RuntimeError(f"{node} 的常驻程序没有就绪")
            time.sleep(0.05)

    def restart_daemon(self, node, *extra):
        """停掉 node 的常驻程序再用同一数据目录启动，迫使它重新建立连接。"""
        p = self.daemons.pop(node)
        p.kill()
        p.wait(timeout=10)
        sock = os.path.join(self.env(node)["NEXUS_DATA_DIR"], "ctl.sock")
        if os.path.exists(sock):
            os.unlink(sock)
        self.daemon(node, *extra)

    def paths(self):
        return self.nx("A", "path", "c")["devices"][0]["paths"]

    def start_nexus(self, mode):
        relay = f"http://{NET['B']}.2:3340"
        # R188：转接 UDP 数据面默认开在 0.0.0.0:34342，公布地址自动；只有基线和可靠流对照要关掉。
        udp = ["--transit-udp", "off"] if mode in ("nexus-derp", "nexus-transit") else []
        self.daemon("B", "--serve-relay", "--relay-bind", "0.0.0.0:3340", "--relay", relay, *udp)
        time.sleep(1)
        self.daemon("A", "--relay", relay, "--proxy", "127.0.0.1:1080")
        self.daemon("C", "--relay", relay)
        self.nx("B", "init", "--skip-recovery-check", "--name", "b")
        for node in ("A", "C"):
            code = self.nx(node, "join")["code"]
            self.nx("B", "device", "approve", code, "--name", node.lower())
        time.sleep(2)
        self.nx("C", "publish", "echo", "--port", "9200")
        self.nx("C", "publish", "bulk", "--port", "9100")
        if mode == "nexus-derp":
            # 基线：不让任何设备承担转接。
            self.nx("B", "transit", "policy", "--servers", "disabled")
        time.sleep(2)
        if mode in ("nexus-transit", "nexus-udp"):
            self.nx("A", "transit", "connect", "c", "--via", "b")
        if mode == "nexus-transit":
            # 只留可靠流转接：A 到 DERP 中继的 TCP 被拒。
            sh(*in_ns("A", "iptables", "-A", "OUTPUT", "-p", "tcp", "--dport", "3340", "-j", "REJECT"))
        target = ("echo.c.internal", 80, "bulk.c.internal", 80, 1080)
        deadline = time.time() + 60
        while True:
            try:
                self.client("echo", 1, target)
                break
            except Exception:
                if time.time() > deadline:
                    raise
                time.sleep(1)
        return target

    # ------------------------------------------------------------ EasyTier
    def start_easytier(self):
        common = ["--network-name", "bench", "--network-secret", "bench-secret", "--multi-thread", *self.args.et_extra.split()]
        self.spawn("B", "easytier-core", "-i", "10.144.0.2", "-l", "udp://0.0.0.0:11010", "-l", "tcp://0.0.0.0:11010", *common, name="et")
        time.sleep(1)
        self.spawn("A", "easytier-core", "-i", "10.144.0.1", "-p", f"udp://{NET['B']}.2:11010", *common, name="et")
        self.spawn("C", "easytier-core", "-i", "10.144.0.3", "-p", f"udp://{NET['B']}.2:11010", *common, name="et")
        deadline = time.time() + 60
        while subprocess.run(in_ns("A", "ping", "-c1", "-W1", "10.144.0.3"), capture_output=True).returncode:
            if time.time() > deadline:
                raise RuntimeError("EasyTier 没有连通")
        time.sleep(3)
        return ("10.144.0.3", 9200, "10.144.0.3", 9100, 0)

    # ------------------------------------------------------------ 测量
    def client(self, mode, secs, target):
        host, port = (target[0], target[1]) if mode == "echo" else (target[2], target[3])
        args = [sys.executable, self.script["client"], mode, str(secs), host, str(port)]
        if target[4]:
            args.append(str(target[4]))
        r = subprocess.run(in_ns("A", *args), capture_output=True, text=True, timeout=secs + 60)
        if r.returncode:
            raise RuntimeError(r.stderr)
        return json.loads(r.stdout)

    def measure(self, mode, loss):
        out = {"mode": mode + (f" {self.args.et_extra}" if mode == "easytier" and self.args.et_extra else ""), "loss": loss}
        if mode == "easytier":
            out["cc"] = self.args.cc
        self.up()
        try:
            target = self.start_easytier() if mode == "easytier" else self.start_nexus(mode)
            if mode == "nexus-auto":
                t = time.time()
                while time.time() - t < 40 and not any(p["local"] == "transit-udp" for p in self.paths()):
                    time.sleep(1)
                out["auto_secs"] = round(time.time() - t, 1)
            self.emu(loss)
            time.sleep(1)
            secs = self.args.secs
            out["echo"] = self.client("echo", secs, target)
            out["bulk"] = self.client("bulk", secs, target)
            bulk = subprocess.Popen(in_ns("A", sys.executable, self.script["client"], "bulk", str(secs + 4), target[2], str(target[3]),
                                          *([str(target[4])] if target[4] else [])), stdout=subprocess.PIPE, text=True)
            time.sleep(2)
            out["echo_loaded"] = self.client("echo", secs, target)
            out["bulk_loaded"] = json.loads(bulk.communicate(timeout=secs + 60)[0])
            if mode.startswith("nexus"):
                out["paths"] = [(p["local"], p["remote"], round(p["rtt_ms"] or 0), p["rx_bytes"] // 1_000_000) for p in self.paths()]
        finally:
            self.down()
        return out

    def check(self):
        """R183/R184：B 开了 UDP 转接和转接服务，A、C 之间只有中继路径时，不做任何操作也会出现并选用 UDP 转接路径。"""
        self.up()
        try:
            self.start_nexus("nexus-auto")
            t = time.time()
            while time.time() - t < 30:
                ps = self.paths()
                udp = [p for p in ps if p["local"] == "transit-udp"]
                if udp:
                    break
                time.sleep(1)
            else:
                return [f"30 秒内没有出现 UDP 转接路径：{ps}"]
            took = time.time() - t
            print(f"自动建立 UDP 转接用了 {took:.1f} 秒：{udp[0]['remote']}")
            before = udp[0]["rx_bytes"]
            self.client("bulk", 3, ("", 0, "bulk.c.internal", 80, 1080))
            after = next(p for p in self.paths() if p["local"] == "transit-udp")["rx_bytes"]
            print(f"下载 3 秒，UDP 转接路径收到 {(after - before) / 1e6:.1f} MB")
            if after - before < 1_000_000:
                return [f"下载没有走 UDP 转接路径：{self.paths()}"]
            return []
        finally:
            self.down()


    def relay(self, node):
        """本机 `nexus relay ls` 里 B 上的成员中继那一行（没有时 None）。"""
        url = f"http://{NET['B']}.2:3340"
        for r in self.nx(node, "relay", "ls").get("Relays", []):
            if r["url"].rstrip("/") == url:
                return r
        return None

    def wait_relay(self, node, want, secs):
        """等到 node 到 B 中继的 connected 等于 want；返回最后看到的那一行和是否等到。"""
        deadline = time.time() + secs
        while True:
            r = self.relay(node)
            if r is not None and bool(r.get("connected")) == want:
                return r, True
            if time.time() > deadline:
                return r, False
            time.sleep(1)

    def check_admission(self):
        """R129：`--serve-relay` 只准入名册里的设备；名册变化后准入随之变化。只经命令行观察。"""
        self.up()
        failures = []
        try:
            self.start_nexus("nexus-derp")
            for node in ("A", "C"):
                r, ok = self.wait_relay(node, True, 30)
                print(f"成员 {node.lower()} 连上成员中继：{ok}（{r}）")
                if not ok:
                    failures.append(f"成员 {node.lower()} 30 秒内没有连上 B 的成员中继：{r}")
            # 不在名册里的设备：同样指向 B 的中继，但没有入网。
            self.daemon("X", "--relay", f"http://{NET['B']}.2:3340")
            r, ok = self.wait_relay("X", True, 20)
            print(f"非成员连上成员中继：{ok}（{r}）")
            if ok:
                failures.append(f"非成员设备连上了只准入成员的中继：{r}")
            # 名册变化：吊销 c 之后，c 重新连接时被这台中继拒绝。准入在建连时检查，
            # 吊销前已建立的连接不会被主动断开（这里只记录，不算失败）。
            self.nx("B", "device", "revoke", "c")
            time.sleep(5)
            r = self.relay("C")
            print(f"吊销后 5 秒，c 已有的中继连接：{'仍连着' if r and r.get('connected') else '已断开'}")
            self.restart_daemon("C", "--relay", f"http://{NET['B']}.2:3340")
            r, ok = self.wait_relay("C", True, 30)
            print(f"吊销并重启后 c 重新连上成员中继：{ok}（{r}）")
            if ok:
                failures.append(f"吊销 c 后它重新连接仍被成员中继准入：{r}")
            elif "名册" not in str((r or {}).get("last_error")):
                failures.append(f"吊销 c 后它没连上，但没看到名册拒绝的原因：{r}")
            r, ok = self.wait_relay("A", True, 5)
            if not ok:
                failures.append(f"吊销 c 后，仍是成员的 a 不应受影响：{r}")
            return failures
        finally:
            self.down()

    def bulk_under_loss(self, loss):
        """nexus-auto（自动 UDP 转接）在手机链路丢包率 loss 下的下载吞吐（Mbit/s）。"""
        self.up()
        try:
            target = self.start_nexus("nexus-auto")
            t = time.time()
            while time.time() - t < 40 and not any(p["local"] == "transit-udp" for p in self.paths()):
                time.sleep(1)
            self.emu(loss)
            time.sleep(1)
            return self.client("bulk", self.args.secs, target)["mbit"]
        finally:
            self.down()

    def check_loss(self):
        """R185：手机链路 5% 随机丢包时，经中继的下载不比不丢包时成倍下降（不低于一半）。"""
        clean = self.bulk_under_loss(0.0)
        lossy = self.bulk_under_loss(0.05)
        ratio = lossy / clean if clean else 0.0
        print(f"下载：不丢包 {clean} Mbit/s，5% 丢包 {lossy} Mbit/s，比值 {ratio:.2f}"
              f"（NEXUS_BBR_LOSS_THRESH={os.environ.get('NEXUS_BBR_LOSS_THRESH', '默认')}）")
        if clean < 5:
            return [f"不丢包时下载只有 {clean} Mbit/s，环境有问题，无法判断"]
        if ratio < 0.5:
            return [f"5% 随机丢包让下载降到不丢包时的 {ratio:.0%}（{lossy} / {clean} Mbit/s），成倍降速"]
        return []


def missing_requirements(need_easytier):
    if os.geteuid() != 0:
        return "需要 root（建网络命名空间和限速）"
    for tool in ("ip", "tc", "iptables"):
        if not shutil.which(tool):
            return f"没有 {tool}"
    if not os.path.exists("/dev/net/tun"):
        return "没有 /dev/net/tun"
    if need_easytier and not shutil.which("easytier-core"):
        return "没有 easytier-core（对比 EasyTier 时需要；或从 --modes 去掉 easytier）"
    return None


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--bin", default=os.path.join(ROOT, "target", "release", "nexus"))
    ap.add_argument("--check", action="store_true", help="只做 R183/R184 检查")
    ap.add_argument("--check-admission", action="store_true", help="只做 R129 检查：成员中继只准入名册成员")
    ap.add_argument("--check-loss", action="store_true", help="只做 R185 检查：5%% 随机丢包下下载不成倍降速")
    ap.add_argument("--modes", default="easytier,nexus-derp,nexus-auto")
    ap.add_argument("--loss", default="0,0.01,0.05", help="手机链路丢包率（每个方向），逗号分隔")
    ap.add_argument("--delay-a", type=float, default=20, help="手机–中继单向延迟（毫秒）")
    ap.add_argument("--delay-c", type=float, default=15, help="中继–电脑单向延迟（毫秒）")
    ap.add_argument("--rate", default="50mbit", help="手机链路限速（tbf）；空串不限")
    ap.add_argument("--secs", type=float, default=10)
    ap.add_argument("--cc", default="cubic", help="A、C 内核 TCP 拥塞控制（EasyTier 内层 TCP 用；Windows、Android 默认 CUBIC）")
    ap.add_argument("--et-extra", default="", help="EasyTier 额外参数，例如 --et-extra=--enable-kcp-proxy")
    ap.add_argument("--record", help="把每次结果追加到这个 jsonl 文件")
    ap.add_argument("--require", action="store_true", help="条件不满足时失败而不是跳过")
    args = ap.parse_args()
    modes = [m for m in args.modes.split(",") if m]
    checking = args.check or args.check_admission or args.check_loss
    why = missing_requirements(not checking and "easytier" in modes)
    if why:
        print(f"跳过：{why}")
        return 1 if args.require else 0
    if not os.path.exists(args.bin):
        print(f"没有 {args.bin}（cargo build --release -p nexus-cli）")
        return 1 if args.require else 0
    b = Bench(args)
    try:
        if checking:
            failures = []
            if args.check:
                failures += b.check()
            if args.check_admission:
                failures += b.check_admission()
            if args.check_loss:
                failures += b.check_loss()
            for f in failures:
                print("FAIL", f)
            print("PASS" if not failures else "FAIL")
            return 1 if failures else 0
        for loss in [float(x) for x in args.loss.split(",")]:
            for mode in modes:
                r = b.measure(mode, loss)
                line = json.dumps(r, ensure_ascii=False)
                print(line, flush=True)
                if args.record:
                    with open(args.record, "a") as f:
                        f.write(line + "\n")
        return 0
    finally:
        b.down()
        shutil.rmtree(b.tmp, ignore_errors=True)


if __name__ == "__main__":
    sys.exit(main())
