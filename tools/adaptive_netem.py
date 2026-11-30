#!/usr/bin/env python3
"""按实测自适应选路的弱网实测（N5.1，R108）：用网络命名空间和 tc netem 搭三台“机器”。

    laptop ──(直连，可注入延迟)── target
       │                            │
       └──── vps（出口）────────────┘

target 上一个 HTTP 服务（地址 10.9.9.9，laptop 和 vps 各自经自己的链路连它）。laptop 开统一入口，
规则 `route add --cidr 10.9.9.9/32 --adaptive --via vps`。每隔 2 秒经统一入口取一次页面，依次：

1. 两边都快：一直直连（vps 只被探测）；
2. 直连加 300 毫秒延迟：样本足够、驻留满 30 秒后切到 via:vps；
3. 延迟去掉：再驻留满 30 秒后切回 direct；整个过程切换之间至少隔 30 秒。

需要 root（ip netns、tc）和 Linux。用法：sudo tools/adaptive_netem.py --bin target/release/nexus
"""
import argparse
import json
import os
import shutil
import subprocess
import sys
import tempfile
import time

NS = {"laptop": "nx-lap", "vps": "nx-vps", "target": "nx-tgt"}
TARGET_IP = "10.9.9.9"
DELAY_MS = 300


def sh(*args, check=True):
    return subprocess.run(args, check=check, capture_output=True, text=True)


def ns(name, *args, check=True):
    return sh("ip", "netns", "exec", NS[name], *args, check=check)


def link(a, b, a_ip, b_ip, dev_a, dev_b):
    sh("ip", "link", "add", dev_a, "netns", NS[a], "type", "veth", "peer", dev_b, "netns", NS[b])
    ns(a, "ip", "addr", "add", f"{a_ip}/24", "dev", dev_a)
    ns(b, "ip", "addr", "add", f"{b_ip}/24", "dev", dev_b)
    ns(a, "ip", "link", "set", dev_a, "up")
    ns(b, "ip", "link", "set", dev_b, "up")


def setup():
    teardown()
    for n in NS.values():
        sh("ip", "netns", "add", n)
    for n in NS:
        ns(n, "ip", "link", "set", "lo", "up")
    link("laptop", "target", "10.0.1.1", "10.0.1.2", "lap-tgt", "tgt-lap")
    link("vps", "target", "10.0.2.1", "10.0.2.2", "vps-tgt", "tgt-vps")
    link("laptop", "vps", "10.0.3.1", "10.0.3.2", "lap-vps", "vps-lap")
    ns("target", "ip", "addr", "add", f"{TARGET_IP}/32", "dev", "lo")
    ns("laptop", "ip", "route", "add", f"{TARGET_IP}/32", "via", "10.0.1.2")
    ns("vps", "ip", "route", "add", f"{TARGET_IP}/32", "via", "10.0.2.2")


def teardown():
    for n in NS.values():
        sh("ip", "netns", "del", n, check=False)


def set_delay(ms):
    ns("laptop", "tc", "qdisc", "del", "dev", "lap-tgt", "root", check=False)
    if ms:
        ns("laptop", "tc", "qdisc", "add", "dev", "lap-tgt", "root", "netem", "delay", f"{ms}ms")


class Dev:
    def __init__(self, tmp, name, binary):
        self.name, self.bin = name, binary
        self.home = os.path.join(tmp, name)
        self.data = os.path.join(self.home, "data")
        os.makedirs(self.data, exist_ok=True)
        self.proc = None

    def env(self):
        e = dict(os.environ)
        e["HOME"] = self.home
        return e

    def start(self, *extra):
        log = open(os.path.join(self.home, "daemon.log"), "ab")
        self.proc = subprocess.Popen(
            ["ip", "netns", "exec", NS[self.name], self.bin, "--data-dir", self.data, "daemon", "--name", self.name,
             "--relay", "disabled", "--no-discovery", "--rendezvous", "disabled", *extra],
            env=self.env(), stdin=subprocess.DEVNULL, stdout=log, stderr=log)

    def run(self, *args, check=True):
        p = subprocess.run(["ip", "netns", "exec", NS[self.name], self.bin, "--data-dir", self.data, *args, "--json"],
                           env=self.env(), capture_output=True, text=True, timeout=60)
        if check and p.returncode != 0:
            raise SystemExit(f"{self.name}$ nexus {' '.join(args)} 退出码 {p.returncode}\n{p.stdout}{p.stderr}")
        return json.loads(p.stdout) if p.stdout.strip().startswith("{") else p.stdout

    def stop(self):
        if self.proc:
            self.proc.terminate()
            try:
                self.proc.wait(10)
            except subprocess.TimeoutExpired:
                self.proc.kill()


def wait(what, f, within=60):
    end = time.time() + within
    while True:
        try:
            v = f()
            if v:
                return v
        except Exception:  # noqa: BLE001 - 还没就绪
            pass
        if time.time() > end:
            raise SystemExit(f"等不到：{what}")
        time.sleep(0.5)


def fetch():
    p = ns("laptop", "curl", "-s", "-m", "10", "-o", "/dev/null", "-w", "%{http_code} %{time_total}",
           "-x", "socks5h://127.0.0.1:1080", f"http://{TARGET_IP}:8000/", check=False)
    code, t = (p.stdout.split() + ["0", "0"])[:2]
    return code == "200", float(t)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--bin", required=True)
    opt = ap.parse_args()
    binary = os.path.abspath(opt.bin)
    tmp = tempfile.mkdtemp(prefix="nexus-netem-")
    setup()
    devs = {n: Dev(tmp, n, binary) for n in ("laptop", "vps")}
    site = subprocess.Popen(["ip", "netns", "exec", NS["target"], "python3", "-m", "http.server", "8000", "--bind", TARGET_IP],
                            cwd=tmp, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    try:
        devs["laptop"].start("--proxy", "127.0.0.1:1080")
        devs["vps"].start()
        lap, vps = devs["laptop"], devs["vps"]
        wait("常驻程序", lambda: lap.run("status", check=False) and vps.run("status", check=False))
        lap.run("init")
        code = vps.run("join")["code"]
        lap.run("device", "approve", code, "--name", "vps")
        wait("看到 vps 在线", lambda: [d for d in lap.run("ls")["devices"] if d["name"] == "vps" and d["online"]])
        vps.run("exit", "on")
        lap.run("route", "add", "--cidr", f"{TARGET_IP}/32", "--adaptive", "--via", "vps")
        wait("直连能取到页面", lambda: fetch()[0])
        print("── 网络就绪：laptop、vps、target 三个命名空间")

        timeline = []
        start = time.time()

        def current():
            ps = lap.run("route", "paths")["targets"]
            t = [p for p in ps if p["target"].startswith(TARGET_IP)]
            return t[0] if t else None

        def phase(name, seconds, delay):
            set_delay(delay)
            print(f"── {name}（直连额外延迟 {delay} 毫秒，{seconds} 秒）")
            end = time.time() + seconds
            while time.time() < end:
                ok, took = fetch()
                cur = current()
                path = cur["current"] if cur else None
                if not timeline or timeline[-1][1] != path:
                    print(f"   {time.time() - start:5.1f}s  当前路径 {path}  原因：{cur['reason'] if cur else ''}")
                timeline.append((time.time() - start, path, ok, took))
                if not ok:
                    raise SystemExit(f"取页面失败（{name}）")
                time.sleep(2)

        phase("两边都快", 40, 0)
        assert all(p == "direct" for _, p, _, _ in timeline), "两边都快时应当一直直连"
        n1 = len(timeline)
        phase("直连变慢", 75, DELAY_MS)
        slow = timeline[n1:]
        assert slow[-1][1] == "via:vps", f"直连变慢后应当切到 via:vps：{slow[-1]}"
        n2 = len(timeline)
        phase("直连恢复", 75, 0)
        assert timeline[-1][1] == "direct", f"直连恢复后应当切回 direct：{timeline[-1]}"
        # 切换之间至少隔 30 秒（驻留）。
        switches = [timeline[i][0] for i in range(1, len(timeline)) if timeline[i][1] != timeline[i - 1][1]]
        gaps = [b - a for a, b in zip(switches, switches[1:])]
        assert len(switches) == 2, f"应当正好切换两次：{switches}"
        assert all(g >= 28 for g in gaps), f"切换之间应当至少隔 30 秒：{gaps}"
        audit = vps.run("audit")["events"]
        exits = [e for e in audit if e["capability"] == "net.exit" and e["outcome"] == "allow"]
        report = lap.run("route", "paths")
        print(json.dumps(report, ensure_ascii=False, indent=1)[:1500])
        print(f"── 通过：切换时刻 {[round(s, 1) for s in switches]} 秒，vps 出口放行 {len(exits)} 次，"
              f"慢的时候平均 {sum(t for *_, t in slow) / len(slow):.2f} 秒/次，n2={n2}")
    finally:
        set_delay(0)
        for d in devs.values():
            d.stop()
        site.terminate()
        teardown()
        shutil.rmtree(tmp, ignore_errors=True)


if __name__ == "__main__":
    if os.geteuid() != 0:
        sys.exit("要 root（ip netns、tc）：sudo tools/adaptive_netem.py --bin target/release/nexus")
    main()
