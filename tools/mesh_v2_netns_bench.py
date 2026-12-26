#!/usr/bin/env python3
"""Nexus Mesh v2 (nexus-mesh) vs EasyTier 真 OS L3 TUN + Linux netns 对照压测脚本（R400/R404/R405）。

拓扑：A(10.91.1.2) — R(netemu.py) — B(10.91.2.2, 路由/公网中转) — R — C(10.91.3.2)
封堵 A↔C 直连模拟对称 NAT / 跨网中转，通过真实 OS L3 TUN 网卡直接跑：
  - echo：64B TCP 交互往返 p50 / p99（毫秒）；
  - bulk：C→A 大块 TCP 下载吞吐（Mbit/s）；
  - 丢包档位：默认 0%, 5%, 10%, 15%（可由 --loss 配置）。

输出直接兼容 `tools/bench_vs_easytier_mihomo.py --evaluate`，可在 GitHub Actions Ubuntu runner
或具备 root + /dev/net/tun 的 Linux 主机上产出真实 `PASS(netns)` / `FAIL(netns)` 证据。
"""
# covers: R400 F400-1, F400-2, F400-5
from __future__ import annotations

import argparse
import json
import os
import pathlib
import shutil
import subprocess
import sys
import tempfile
import time

ROOT = pathlib.Path(__file__).resolve().parent.parent
EMU = ROOT / "tools" / "netemu.py"
NS = {"R": "mv2R", "A": "mv2A", "B": "mv2B", "C": "mv2C"}
NET = {"A": "10.91.1", "B": "10.91.2", "C": "10.91.3"}

SERVER_PY = r"""
import socket, sys, threading
mode, port = sys.argv[1], int(sys.argv[2])
s = socket.socket()
s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
s.bind(("0.0.0.0", port))
s.listen(32)
chunk = b"\x5a" * 65536
def serve(c):
    c.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
    try:
        if mode == "bulk":
            while True:
                c.sendall(chunk)
        else:
            while True:
                d = c.recv(65536)
                if not d:
                    break
                c.sendall(d)
    except OSError:
        pass
while True:
    c, _ = s.accept()
    threading.Thread(target=serve, args=(c,), daemon=True).start()
"""

CLIENT_PY = r"""
import json, socket, sys, time
mode, secs, host, port = sys.argv[1], float(sys.argv[2]), sys.argv[3], int(sys.argv[4])
s = socket.create_connection((host, port), 15)
s.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
if mode == "echo":
    rtts = []
    end = time.time() + secs
    msg = b"x" * 64
    s.settimeout(10)
    while time.time() < end:
        t0 = time.perf_counter()
        s.sendall(msg)
        got = 0
        while got < len(msg):
            d = s.recv(4096)
            if not d:
                raise SystemExit("closed")
            got += len(d)
        rtts.append((time.perf_counter() - t0) * 1000.0)
        time.sleep(0.02)
    rtts.sort()
    n = len(rtts)
    q = lambda p: round(rtts[min(n - 1, int(n * p))], 2)
    print(json.dumps({"n": n, "p50": q(0.5), "p99": q(0.99)}))
else:
    total = 0
    s.settimeout(2)
    t0 = time.time()
    end = t0 + secs
    while time.time() < end:
        try:
            n = len(s.recv(65536))
        except socket.timeout:
            continue
        if n == 0:
            break
        total += n
    dt = max(0.01, time.time() - t0)
    print(json.dumps({"mbit": round(total * 8.0 / dt / 1e6, 2)}))
"""


MIGRATION_CLIENT_PY = r"""
import json, pathlib, socket, sys, time
host, port, flag_file, after_s = sys.argv[1], int(sys.argv[2]), pathlib.Path(sys.argv[3]), float(sys.argv[4])
s = socket.create_connection((host, port), 15)
s.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
s.settimeout(5.0)
msg = b"m" * 64

def echo_once():
    s.sendall(msg)
    got = 0
    while got < len(msg):
        d = s.recv(4096)
        if not d:
            raise ConnectionError("eof")
        got += len(d)

tcp_drops = 0
max_gap_ms = 0.0
after_cut_ok = 0
try:
    for _ in range(10):
        echo_once()
        time.sleep(0.02)
    # 通知父进程切断 A<->C 直连链路（模拟 Wi-Fi<->5G / 主路径中断）
    flag_file.write_text("cut", encoding="utf-8")
    cut_at = time.perf_counter()
    last_ok = cut_at
    end = cut_at + after_s
    while time.perf_counter() < end:
        t0 = time.perf_counter()
        echo_once()
        now = time.perf_counter()
        gap_ms = (now - last_ok) * 1000.0
        if gap_ms > max_gap_ms:
            max_gap_ms = gap_ms
        last_ok = now
        after_cut_ok += 1
        time.sleep(0.02)
    if after_cut_ok == 0:
        tcp_drops = 1
except Exception:
    tcp_drops = 1
finally:
    try:
        s.close()
    except OSError:
        pass
print(json.dumps({"recovery_ms": round(max_gap_ms, 2), "tcp_drops": tcp_drops, "after_cut_ok": after_cut_ok}))
"""


def compute_migration_metric(result: dict[str, object]) -> dict[str, object]:
    """将迁移探针输出格式化为 bench_vs_easytier_mihomo.py 门禁指标。"""
    return {
        "value": round(float(result["recovery_ms"]), 2),
        "tcp_drops": int(result["tcp_drops"]),
        "env": "netns",
    }


def sh(*cmd: str, check: bool = True) -> subprocess.CompletedProcess[str]:
    return subprocess.run(cmd, check=check, capture_output=True, text=True)


def in_ns(node: str, *cmd: str) -> list[str]:
    return ["ip", "netns", "exec", NS[node], *cmd]


class NetnsBench:
    def __init__(self, args: argparse.Namespace) -> None:
        self.args = args
        self.tmp = pathlib.Path(tempfile.mkdtemp(prefix="nexus-mv2-bench-"))
        self.procs: list[subprocess.Popen[bytes]] = []
        self.emu_cfg = self.tmp / "emu.json"
        self.srv_py = self.tmp / "srv.py"
        self.cli_py = self.tmp / "cli.py"
        self.mig_py = self.tmp / "mig.py"
        self.srv_py.write_text(SERVER_PY, encoding="utf-8")
        self.cli_py.write_text(CLIENT_PY, encoding="utf-8")
        self.mig_py.write_text(MIGRATION_CLIENT_PY, encoding="utf-8")

    def spawn(self, node: str, *cmd: str, name: str = "p") -> subprocess.Popen[bytes]:
        log = (self.tmp / f"{node}-{name}-{len(self.procs)}.log").open("wb")
        p = subprocess.Popen(in_ns(node, *cmd), stdout=log, stderr=log)
        self.procs.append(p)
        return p

    def write_emu(self, loss: float, block_ac: bool = True) -> None:
        cfg: dict[str, object] = {
            "links": {
                NET["A"]: {"delay_ms": self.args.delay_a, "loss": loss},
                NET["B"]: {"delay_ms": 0, "loss": 0.0},
                NET["C"]: {"delay_ms": self.args.delay_c, "loss": 0.0},
            },
            "block": [[NET["A"], NET["C"]]] if block_ac else [],
        }
        tmp = self.tmp / "emu.json.tmp"
        tmp.write_text(json.dumps(cfg), encoding="utf-8")
        tmp.replace(self.emu_cfg)

    def up(self) -> None:
        self.down()
        sh("ip", "netns", "add", NS["R"])
        sh("ip", "-n", NS["R"], "link", "set", "lo", "up")
        for k in ("net.ipv4.ip_forward=1", "net.ipv4.conf.all.rp_filter=0", "net.ipv4.conf.default.rp_filter=0"):
            sh(*in_ns("R", "sysctl", "-qw", k))
        for node in ("A", "B", "C"):
            ns, net = NS[node], NET[node]
            sh("ip", "netns", "add", ns)
            sh("ip", "-n", ns, "link", "set", "lo", "up")
            sh("ip", "link", "add", f"mv2{node}r", "type", "veth", "peer", "name", f"mv2{node}e")
            sh("ip", "link", "set", f"mv2{node}r", "netns", NS["R"])
            sh("ip", "link", "set", f"mv2{node}e", "netns", ns)
            sh("ip", "-n", NS["R"], "addr", "add", f"{net}.1/24", "dev", f"mv2{node}r")
            sh("ip", "-n", NS["R"], "link", "set", f"mv2{node}r", "up")
            sh("ip", "-n", ns, "addr", "add", f"{net}.2/24", "dev", f"mv2{node}e")
            sh("ip", "-n", ns, "link", "set", f"mv2{node}e", "up")
            sh("ip", "-n", ns, "route", "add", "default", "via", f"{net}.1")
            if node == "A" and self.args.rate_mbit > 0:
                sh(*in_ns("A", "tc", "qdisc", "add", "dev", "mv2Ae", "root", "tbf",
                          "rate", f"{self.args.rate_mbit}mbit", "burst", "64kb", "latency", "50ms"))
        self.write_emu(0.0)
        self.spawn("R", sys.executable, str(EMU), "emu0", str(self.emu_cfg), name="netemu")
        for _ in range(40):
            if sh("ip", "-n", NS["R"], "link", "show", "emu0", check=False).returncode == 0:
                break
            time.sleep(0.05)
        sh("ip", "-n", NS["R"], "link", "set", "emu0", "up")
        sh("ip", "-n", NS["R"], "route", "add", "10.91.0.0/16", "dev", "emu0", "table", "200")
        for node in ("A", "B", "C"):
            sh("ip", "-n", NS["R"], "rule", "add", "iif", f"mv2{node}r", "lookup", "200")

        self.spawn("C", sys.executable, str(self.srv_py), "echo", "9200", name="echo-srv")
        self.spawn("C", sys.executable, str(self.srv_py), "bulk", "9100", name="bulk-srv")

    def down(self) -> None:
        for p in self.procs:
            try:
                p.terminate()
                p.wait(timeout=2)
            except Exception:
                try:
                    p.kill()
                except Exception:
                    pass
        self.procs.clear()
        for ns in NS.values():
            sh("ip", "netns", "del", ns, check=False)

    def wait_ping(self, node: str, target_ip: str, timeout_s: float = 20.0) -> None:
        deadline = time.time() + timeout_s
        while time.time() < deadline:
            r = sh(*in_ns(node, "ping", "-c", "1", "-W", "1", target_ip), check=False)
            if r.returncode == 0:
                return
            time.sleep(0.25)
        raise RuntimeError(f"{node} cannot ping {target_ip} within {timeout_s}s")

    def measure(self, target_ip: str, secs: float) -> dict[str, float]:
        r_echo = sh(*in_ns("A", sys.executable, str(self.cli_py), "echo", str(secs), target_ip, "9200"))
        r_bulk = sh(*in_ns("A", sys.executable, str(self.cli_py), "bulk", str(secs), target_ip, "9100"))
        echo = json.loads(r_echo.stdout)
        bulk = json.loads(r_bulk.stdout)
        return {"echo_p50_ms": echo["p50"], "echo_p99_ms": echo["p99"], "bulk_mbit": bulk["mbit"]}

    def run_nexus_mesh_v2(self, losses: list[float]) -> list[dict[str, float]]:
        self.up()
        bin_path = str(self.args.nexus_mesh_bin)
        st_a = self.tmp / "st_a.json"
        st_c = self.tmp / "st_c.json"
        self.spawn("B", bin_path, "--insecure-isolated-lab", "--network", "bench", "--node", "bob", "--listen", "0.0.0.0:34400",
                   "--members", "alice,bob,charlie", "--peer", "alice=relay", "--peer", "charlie=relay",
                   "--no-tun", "--public-backbone", "--fec", "auto", name="nx-B")
        time.sleep(0.3)
        self.spawn("A", bin_path, "--insecure-isolated-lab", "--network", "bench", "--node", "alice", "--listen", "0.0.0.0:34400",
                   "--members", "alice,bob,charlie", "--peer", f"bob={NET['B']}.2:34400",
                   "--tun", "nm0", "--fec", "auto", "--status-file", str(st_a), name="nx-A")
        self.spawn("C", bin_path, "--insecure-isolated-lab", "--network", "bench", "--node", "charlie", "--listen", "0.0.0.0:34400",
                   "--members", "alice,bob,charlie", "--peer", f"bob={NET['B']}.2:34400",
                   "--tun", "nm0", "--fec", "auto", "--status-file", str(st_c), name="nx-C")

        deadline = time.time() + 15.0
        vip_c = None
        while time.time() < deadline:
            if st_c.is_file():
                try:
                    vip_c = json.loads(st_c.read_text(encoding="utf-8"))["virtual_ipv4"]
                    break
                except Exception:
                    pass
            time.sleep(0.2)
        if not vip_c:
            raise RuntimeError("nexus-mesh C did not write status file")
        self.wait_ping("A", vip_c, 20.0)

        # 读取真实多线程守护进程上报的 OSPF 多跳收敛耗时（毫秒）
        conv_samples: list[float] = []
        for sf in (st_a, st_c):
            if sf.is_file():
                try:
                    val = json.loads(sf.read_text(encoding="utf-8")).get("ospf_convergence_ms")
                    if isinstance(val, (int, float)) and val > 0:
                        conv_samples.append(float(val))
                except Exception:
                    pass
        ospf_conv_ms = max(conv_samples) if conv_samples else None

        rows = []
        for loss in losses:
            self.write_emu(loss)
            time.sleep(1.5)
            m = self.measure(vip_c, self.args.secs)
            m["loss"] = loss
            m["mode"] = "nexus-mesh-v2"
            rows.append(m)
        self.down()
        return rows, ospf_conv_ms

    def run_easytier(self, losses: list[float]) -> list[dict[str, float]]:
        self.up()
        et = str(self.args.easytier_bin)
        self.spawn("B", et, "--network-name", "bench", "--network-secret", "bench123",
                   "-l", "udp://0.0.0.0:11010", "--ipv4", "10.126.126.2", name="et-B")
        time.sleep(0.5)
        self.spawn("A", et, "--network-name", "bench", "--network-secret", "bench123",
                   "-p", f"udp://{NET['B']}.2:11010", "--ipv4", "10.126.126.1", name="et-A")
        self.spawn("C", et, "--network-name", "bench", "--network-secret", "bench123",
                   "-p", f"udp://{NET['B']}.2:11010", "--ipv4", "10.126.126.3", name="et-C")
        self.wait_ping("A", "10.126.126.3", 20.0)

        rows = []
        for loss in losses:
            self.write_emu(loss)
            time.sleep(1.5)
            m = self.measure("10.126.126.3", self.args.secs)
            m["loss"] = loss
            m["mode"] = "easytier"
            rows.append(m)
        self.down()
        return rows


    def run_migration_netns(self) -> dict[str, object]:
        """R402 / F402-1：在活跃 OS L3 TUN TCP 长连接期间动态切断 A<->C 直连，实测恢复耗时与断流数。"""
        self.up()
        try:
            self.write_emu(0.0, block_ac=False)
            bin_path = str(self.args.nexus_mesh_bin)
            st_c = self.tmp / "mig_st_c.json"
            self.spawn(
                "B", bin_path, "--insecure-isolated-lab", "--network", "bench-mig", "--node", "bob",
                "--listen", "0.0.0.0:34400", "--members", "alice,bob,charlie",
                "--peer", "alice=relay", "--peer", "charlie=relay",
                "--no-tun", "--public-backbone", "--fec", "auto", name="mig-B",
            )
            time.sleep(0.3)
            self.spawn(
                "A", bin_path, "--insecure-isolated-lab", "--network", "bench-mig", "--node", "alice",
                "--listen", "0.0.0.0:34400", "--members", "alice,bob,charlie",
                "--peer", f"bob={NET['B']}.2:34400", "--peer", f"charlie={NET['C']}.2:34400",
                "--tun", "nm0", "--fec", "auto", name="mig-A",
            )
            self.spawn(
                "C", bin_path, "--insecure-isolated-lab", "--network", "bench-mig", "--node", "charlie",
                "--listen", "0.0.0.0:34400", "--members", "alice,bob,charlie",
                "--peer", f"bob={NET['B']}.2:34400", "--peer", f"alice={NET['A']}.2:34400",
                "--tun", "nm0", "--fec", "auto", "--status-file", str(st_c), name="mig-C",
            )
            deadline = time.time() + 15.0
            vip_c = None
            while time.time() < deadline:
                if st_c.is_file():
                    try:
                        vip_c = json.loads(st_c.read_text(encoding="utf-8"))["virtual_ipv4"]
                        break
                    except Exception:
                        pass
                time.sleep(0.2)
            if not vip_c:
                raise RuntimeError("migration test: nexus-mesh C did not write status file")
            self.wait_ping("A", vip_c, 20.0)

            flag = self.tmp / "cut.flag"
            proc = subprocess.Popen(
                in_ns("A", sys.executable, str(self.mig_py), vip_c, "9200", str(flag), "4.0"),
                stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
            )
            cut_deadline = time.time() + 10.0
            while time.time() < cut_deadline and proc.poll() is None:
                if flag.is_file():
                    self.write_emu(0.0, block_ac=True)
                    break
                time.sleep(0.02)
            out, err = proc.communicate(timeout=15)
            if proc.returncode != 0:
                raise RuntimeError(f"migration probe failed: {err.strip()}")
            return json.loads(out.strip())
        finally:
            self.down()


def main() -> int:
    parser = argparse.ArgumentParser(description="Nexus Mesh v2 vs EasyTier Linux netns L3 TUN benchmark")
    parser.add_argument("--nexus-mesh-bin", type=pathlib.Path, default=ROOT / "target/release/nexus-mesh")
    parser.add_argument("--easytier-bin", type=pathlib.Path, default=pathlib.Path(shutil.which("easytier-core") or "easytier-core"))
    parser.add_argument("--loss", default="0,0.05,0.10,0.15")
    parser.add_argument("--secs", type=float, default=8.0)
    parser.add_argument("--delay-a", type=float, default=20.0)
    parser.add_argument("--delay-c", type=float, default=15.0)
    parser.add_argument("--rate-mbit", type=int, default=50)
    parser.add_argument("--skip-migration", action="store_true")
    parser.add_argument("--out", type=pathlib.Path, default=ROOT / "target/mesh-v2-netns-measurements.json")
    parser.add_argument("--require", action="store_true")
    args = parser.parse_args()

    missing = []
    if hasattr(os, "geteuid") and os.geteuid() != 0:
        missing.append("root")
    if not pathlib.Path("/dev/net/tun").exists():
        missing.append("/dev/net/tun")
    if not args.nexus_mesh_bin.is_file():
        missing.append(str(args.nexus_mesh_bin))
    if not (args.easytier_bin.is_file() or shutil.which(str(args.easytier_bin))):
        missing.append("easytier-core")
    if missing:
        print(f"BLOCKED({', '.join(missing)})", file=sys.stderr)
        return 1 if args.require else 0

    losses = [float(x) for x in args.loss.split(",") if x.strip()]
    bench = NetnsBench(args)
    mig_raw: dict[str, object] | None = None
    try:
        nx_rows, ospf_conv_ms = bench.run_nexus_mesh_v2(losses)
        et_rows = bench.run_easytier(losses)
        if not args.skip_migration:
            mig_raw = bench.run_migration_netns()
    finally:
        bench.down()

    by_nx = {r["loss"]: r for r in nx_rows}
    by_et = {r["loss"]: r for r in et_rows}
    loss_points = [l for l in losses if l >= 0.05]
    tp_ratios = [by_nx[l]["bulk_mbit"] / max(0.01, by_et[l]["bulk_mbit"]) for l in loss_points]
    p99_ratios = [by_nx[l]["echo_p99_ms"] / max(0.01, by_et[l]["echo_p99_ms"]) for l in loss_points]

    metrics: dict[str, dict[str, object]] = {
        "mesh_loss_throughput_ratio": {"value": round(min(tp_ratios), 4), "env": "netns"},
        "mesh_loss_p99_ratio": {"value": round(max(p99_ratios), 4), "env": "netns"},
    }
    if ospf_conv_ms is not None:
        metrics["mesh_ospf_convergence_ms"] = {"value": round(ospf_conv_ms, 2), "env": "netns"}
    if mig_raw is not None:
        metrics["mesh_migration_recovery_ms"] = compute_migration_metric(mig_raw)

    raw_bundle: dict[str, object] = {"nexus_mesh_v2": nx_rows, "easytier": et_rows}
    if mig_raw is not None:
        raw_bundle["migration"] = mig_raw

    bundle = {
        "env": "netns",
        "raw": raw_bundle,
        "metrics": metrics,
    }
    args.out.parent.mkdir(parents=True, exist_ok=True)
    args.out.write_text(json.dumps(bundle, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    print(json.dumps(bundle, ensure_ascii=False, indent=2))
    return 0


if __name__ == "__main__":
    sys.exit(main())
