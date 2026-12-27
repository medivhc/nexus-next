#!/usr/bin/env python3
"""Nexus Mesh v2 复杂 NAT 打洞对比与 Leaf 空闲 TLS 握手测量脚本（Track C1，R403 / R409）。

说明：
- 在 Linux netns 中构造可控 NAT 场景（`cone_cone` / `restricted_cone` / `symmetric_cone` /
  `symmetric_symmetric`），通过监测中转节点 B 网卡字节增量判断 A<->C 是否真正建立直连。
- 在 Leaf/UltraSave 空闲窗口内通过原始套接字统计 TLS ClientHello（0x16 0x03 .. 0x01）次数，
  输出可直接交给 `tools/bench_vs_easytier_mihomo.py --evaluate` 判定的 JSON。
- 缺少 root、`/dev/net/tun`、`iptables` 或被测二进制时严格输出 `BLOCKED(...)`，绝不伪造 PASS。
"""
# covers: R403 F403-1, F403-2
# covers: R409 F409-1
from __future__ import annotations

import argparse
import json
import os
import pathlib
import shutil
import socket
import struct
import subprocess
import sys
import tempfile
import time

ROOT = pathlib.Path(__file__).resolve().parent.parent
NAT_SCENARIOS = ("cone_cone", "restricted_cone", "symmetric_cone", "symmetric_symmetric")
NS = {"W": "c1W", "NA": "c1NA", "NC": "c1NC", "A": "c1A", "B": "c1B", "C": "c1C"}
WAN_NET = "198.51.100"
WAN_IP = {"B": f"{WAN_NET}.2", "NA": f"{WAN_NET}.10", "NC": f"{WAN_NET}.20"}
LAN_NET = {"A": "10.92.1", "C": "10.92.3"}


def detect_direct_by_relay_bytes(payload_bytes: int, relay_delta_bytes: int) -> bool:
    """若中转节点 B 在大数据传输期间转发字节远小于载荷，则判定为直连打洞成功。"""
    if payload_bytes <= 0:
        return False
    return relay_delta_bytes < (payload_bytes * 0.25)


def is_tls_client_hello(tcp_payload: bytes) -> bool:
    """判断 TCP 载荷首部是否为 TLS Handshake ClientHello 记录。"""
    return (
        len(tcp_payload) >= 6
        and tcp_payload[0] == 0x16
        and tcp_payload[1] == 0x03
        and tcp_payload[2] in (0x00, 0x01, 0x02, 0x03, 0x04)
        and tcp_payload[5] == 0x01
    )


def compute_nat_delta_metric(
    nx_results: dict[str, bool], et_results: dict[str, bool]
) -> dict[str, object]:
    """计算 `mesh_nat_punch_rate_delta`（nexus - easytier，单位 pct_pt）。"""
    scenarios = sorted(set(nx_results.keys()) & set(et_results.keys()))
    if not scenarios:
        raise ValueError("no overlapping NAT scenarios to compare")
    nx_pct = 100.0 * sum(1 for s in scenarios if nx_results[s]) / len(scenarios)
    et_pct = 100.0 * sum(1 for s in scenarios if et_results[s]) / len(scenarios)
    delta = round(nx_pct - et_pct, 2)
    return {
        "value": delta,
        "nexus_pct": round(nx_pct, 2),
        "easytier_pct": round(et_pct, 2),
        "scenarios": {s: {"nexus": nx_results[s], "easytier": et_results[s]} for s in scenarios},
        "env": "netns",
    }


def compute_idle_tls_metric(observed_client_hello: int, window_secs: float) -> dict[str, object]:
    """计算 `mobile_idle_tls_handshakes_per_hour`（R409）。"""
    if window_secs <= 0:
        raise ValueError("window_secs must be positive")
    rate_per_hour = round(observed_client_hello * (3600.0 / window_secs), 4)
    return {
        "value": rate_per_hour,
        "observed_client_hello": int(observed_client_hello),
        "window_secs": float(window_secs),
        "env": "netns",
    }


def sh(*cmd: str, check: bool = True) -> subprocess.CompletedProcess[str]:
    return subprocess.run(cmd, check=check, capture_output=True, text=True)


def in_ns(node: str, *cmd: str) -> list[str]:
    return ["ip", "netns", "exec", NS[node], *cmd]


def read_iface_bytes(node: str, iface: str) -> int:
    out = sh(*in_ns(node, "cat", f"/sys/class/net/{iface}/statistics/rx_bytes")).stdout.strip()
    out_tx = sh(*in_ns(node, "cat", f"/sys/class/net/{iface}/statistics/tx_bytes")).stdout.strip()
    return int(out) + int(out_tx)


def count_tls_client_hello_on_iface(node: str, iface: str, duration_s: float) -> tuple[int, int]:
    """在指定 netns 接口上抓取 TCP 载荷并统计 TLS ClientHello 次数与总抓包数（无需 tcpdump）。"""
    script = f"""
import json, socket, struct, time
s = socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.ntohs(0x0003))
s.bind(({iface!r}, 0))
s.settimeout(0.25)
end = time.monotonic() + {duration_s!r}
count = 0
total_pkts = 0
while time.monotonic() < end:
    try:
        frame = s.recv(65535)
    except socket.timeout:
        continue
    total_pkts += 1
    if len(frame) < 54:
        continue
    eth_type = struct.unpack('!H', frame[12:14])[0]
    if eth_type != 0x0800:
        continue
    ip_off = 14
    ihl = (frame[ip_off] & 0x0F) * 4
    proto = frame[ip_off + 9]
    if proto != 6:
        continue
    tcp_off = ip_off + ihl
    if len(frame) < tcp_off + 20:
        continue
    doff = ((frame[tcp_off + 12] >> 4) & 0x0F) * 4
    payload = frame[tcp_off + doff:]
    if len(payload) >= 6 and payload[0] == 0x16 and payload[1] == 0x03 and payload[5] == 0x01:
        count += 1
s.close()
print(json.dumps({{"client_hello": count, "total_packets": total_pkts}}))
"""
    proc = sh(*in_ns(node, sys.executable, "-c", script))
    data = json.loads(proc.stdout.strip() or "{}")
    return int(data.get("client_hello", 0)), int(data.get("total_packets", 0))


def _configure_nat_box(nat_node: str, wan_if: str, lan_if: str, lan_host_ip: str, mode: str) -> None:
    """在独立 NAT 网关命名空间上配置标准 RFC 3489 语义（full_cone / restricted_cone / symmetric）。"""
    sh(*in_ns(nat_node, "iptables", "-t", "nat", "-F"))
    sh(*in_ns(nat_node, "iptables", "-F", "FORWARD"))
    sh(*in_ns(nat_node, "iptables", "-P", "FORWARD", "DROP"))
    sh(*in_ns(nat_node, "iptables", "-A", "FORWARD", "-m", "conntrack", "--ctstate", "ESTABLISHED,RELATED", "-j", "ACCEPT"))
    sh(*in_ns(nat_node, "iptables", "-A", "FORWARD", "-i", lan_if, "-o", wan_if, "-j", "ACCEPT"))

    if mode == "full_cone":
        sh(*in_ns(nat_node, "iptables", "-t", "nat", "-A", "POSTROUTING", "-o", wan_if, "-j", "MASQUERADE"))
        sh(*in_ns(nat_node, "iptables", "-t", "nat", "-A", "PREROUTING", "-i", wan_if, "-p", "udp", "-j", "DNAT", "--to-destination", lan_host_ip))
        sh(*in_ns(nat_node, "iptables", "-A", "FORWARD", "-i", wan_if, "-o", lan_if, "-p", "udp", "-j", "ACCEPT"))
    elif mode == "restricted_cone":
        # 端口保持映射 + 严格状态过滤：仅允许双向打洞建立的 conntrack 回流
        sh(*in_ns(nat_node, "iptables", "-t", "nat", "-A", "POSTROUTING", "-o", wan_if, "-j", "MASQUERADE"))
    elif mode == "symmetric":
        # 对不同目标随机化外网源端口 + 严格状态过滤
        sh(*in_ns(nat_node, "iptables", "-t", "nat", "-A", "POSTROUTING", "-o", wan_if, "-j", "MASQUERADE", "--random-fully"))
    else:
        raise ValueError(f"unknown NAT mode: {mode}")


def setup_nat_scenario(scenario: str) -> None:
    """在两个独立 NAT 网关（c1NA / c1NC）上配置对等的 RFC 3489 NAT 组合。"""
    modes = {
        "cone_cone": ("full_cone", "full_cone"),
        "restricted_cone": ("restricted_cone", "restricted_cone"),
        "symmetric_cone": ("symmetric", "full_cone"),
        "symmetric_symmetric": ("symmetric", "symmetric"),
    }
    if scenario not in modes:
        raise ValueError(f"unknown NAT scenario: {scenario}")
    mode_a, mode_c = modes[scenario]
    _configure_nat_box("NA", "c1NAe", "c1NAl", f"{LAN_NET['A']}.2", mode_a)
    _configure_nat_box("NC", "c1NCe", "c1NCl", f"{LAN_NET['C']}.2", mode_c)


def main() -> int:
    parser = argparse.ArgumentParser(description="Nexus Mesh v2 NAT punch & Leaf idle TLS bench")
    parser.add_argument("--nexus-mesh-bin", type=pathlib.Path, default=ROOT / "target/release/nexus-mesh")
    parser.add_argument("--easytier-bin", type=pathlib.Path, default=pathlib.Path(shutil.which("easytier-core") or "easytier-core"))
    parser.add_argument("--idle-secs", type=float, default=60.0)
    parser.add_argument("--out", type=pathlib.Path, default=ROOT / "target/mesh-v2-nat-idle-measurements.json")
    parser.add_argument("--require", action="store_true")
    args = parser.parse_args()

    missing = []
    if hasattr(os, "geteuid") and os.geteuid() != 0:
        missing.append("root")
    if not pathlib.Path("/dev/net/tun").exists():
        missing.append("/dev/net/tun")
    if not shutil.which("iptables"):
        missing.append("iptables")
    if not args.nexus_mesh_bin.is_file():
        missing.append(str(args.nexus_mesh_bin))
    if not (args.easytier_bin.is_file() or shutil.which(str(args.easytier_bin))):
        missing.append("easytier-core")
    if missing:
        print(f"BLOCKED({', '.join(missing)})", file=sys.stderr)
        return 1 if args.require else 0

    tmp = pathlib.Path(tempfile.mkdtemp(prefix="nexus-c1-"))
    procs: list[subprocess.Popen[bytes]] = []

    def cleanup() -> None:
        for p in procs:
            try:
                p.terminate()
                p.wait(timeout=2)
            except Exception:
                try:
                    p.kill()
                except Exception:
                    pass
        procs.clear()
        for ns in NS.values():
            sh("ip", "netns", "del", ns, check=False)

    def net_up() -> None:
        cleanup()
        # 1. 公网交换域 c1W（Linux bridge 连接公网中继 B 以及独立 NAT 网关 NA / NC）
        sh("ip", "netns", "add", NS["W"])
        sh("ip", "-n", NS["W"], "link", "set", "lo", "up")
        sh("ip", "-n", NS["W"], "link", "add", "br0", "type", "bridge")
        sh("ip", "-n", NS["W"], "link", "set", "br0", "up")

        for wan_node in ("B", "NA", "NC"):
            ns = NS[wan_node]
            sh("ip", "netns", "add", ns)
            sh("ip", "-n", ns, "link", "set", "lo", "up")
            w_if = f"c1{wan_node}w"
            e_if = f"c1{wan_node}e"
            sh("ip", "link", "add", w_if, "type", "veth", "peer", "name", e_if)
            sh("ip", "link", "set", w_if, "netns", NS["W"])
            sh("ip", "link", "set", e_if, "netns", ns)
            sh("ip", "-n", NS["W"], "link", "set", w_if, "master", "br0")
            sh("ip", "-n", NS["W"], "link", "set", w_if, "up")
            sh("ip", "-n", ns, "addr", "add", f"{WAN_IP[wan_node]}/24", "dev", e_if)
            sh("ip", "-n", ns, "link", "set", e_if, "up")

        # 2. 两个独立 NAT 后的私网主机 A (10.92.1.2) 和 C (10.92.3.2)
        for host, nat_node in (("A", "NA"), ("C", "NC")):
            for k in ("net.ipv4.ip_forward=1", "net.ipv4.conf.all.rp_filter=0", "net.ipv4.conf.default.rp_filter=0"):
                sh(*in_ns(nat_node, "sysctl", "-qw", k))
            ns_h = NS[host]
            sh("ip", "netns", "add", ns_h)
            sh("ip", "-n", ns_h, "link", "set", "lo", "up")
            lan_if = f"c1{nat_node}l"
            h_if = f"c1{host}e"
            net = LAN_NET[host]
            sh("ip", "link", "add", lan_if, "type", "veth", "peer", "name", h_if)
            sh("ip", "link", "set", lan_if, "netns", NS[nat_node])
            sh("ip", "link", "set", h_if, "netns", ns_h)
            sh("ip", "-n", NS[nat_node], "addr", "add", f"{net}.1/24", "dev", lan_if)
            sh("ip", "-n", NS[nat_node], "link", "set", lan_if, "up")
            sh("ip", "-n", ns_h, "addr", "add", f"{net}.2/24", "dev", h_if)
            sh("ip", "-n", ns_h, "link", "set", h_if, "up")
            sh("ip", "-n", ns_h, "route", "add", "default", "via", f"{net}.1")

    def spawn(node: str, *cmd: str, name: str = "p") -> subprocess.Popen[bytes]:
        log = (tmp / f"{node}-{name}-{len(procs)}.log").open("wb")
        p = subprocess.Popen(in_ns(node, *cmd), stdout=log, stderr=log)
        procs.append(p)
        return p

    def wait_ping(node: str, target_ip: str, timeout_s: float = 20.0) -> bool:
        deadline = time.time() + timeout_s
        while time.time() < deadline:
            r = sh(*in_ns(node, "ping", "-c", "1", "-W", "1", target_ip), check=False)
            if r.returncode == 0:
                return True
            time.sleep(0.25)
        return False

    def probe_idle_tls() -> dict[str, object]:
        net_up()
        setup_nat_scenario("restricted_cone")
        try:
            nx = str(args.nexus_mesh_bin)
            spawn(
                "B", nx, "--insecure-isolated-lab", "--network", "c1-idle", "--node", "bob",
                "--listen", "0.0.0.0:34500", "--members", "alice,bob",
                "--peer", "alice=relay", "--no-tun", "--public-backbone", name="idle-B",
            )
            time.sleep(0.4)
            spawn(
                "A", nx, "--insecure-isolated-lab", "--network", "c1-idle", "--node", "alice",
                "--listen", "0.0.0.0:34500", "--members", "alice,bob",
                "--peer", f"bob={WAN_IP['B']}:34500", "--no-tun", "--role", "leaf", name="idle-A",
            )
            # Warmup handshake settles before entering idle observation window
            time.sleep(3.0)
            observed, total_pkts = count_tls_client_hello_on_iface("A", "c1Ae", args.idle_secs)
            m = compute_idle_tls_metric(observed, args.idle_secs)
            m["total_packets_seen"] = total_pkts
            return m
        finally:
            cleanup()

    def probe_direct_transfer(target_ip: str, payload_bytes: int = 1048576) -> dict[str, object]:
        if not wait_ping("A", target_ip, 20.0):
            return {
                "direct": False,
                "transfer_ok": False,
                "relay_delta_bytes": 0,
                "reason": "unreachable",
            }
        # Allow punch/path optimization briefly after first reachability
        time.sleep(3.0)
        srv_code = (
            "import socket, struct; s=socket.socket(); s.setsockopt(1,2,1); s.bind(('0.0.0.0',9300)); "
            "s.listen(1); s.settimeout(20); c,_=s.accept(); c.settimeout(20); "
            "total=0\n"
            f"while total < {payload_bytes}:\n"
            "    d=c.recv(65536)\n"
            "    if not d: break\n"
            "    total += len(d)\n"
            "c.sendall(struct.pack('!Q', total)); c.close(); s.close()"
        )
        srv = subprocess.Popen(in_ns("C", sys.executable, "-c", srv_code))
        time.sleep(0.2)
        before = read_iface_bytes("B", "c1Be")
        cli_code = (
            f"import os, socket, struct; data=os.urandom({payload_bytes}); "
            f"s=socket.create_connection(({target_ip!r},9300),10); s.settimeout(20); "
            "s.sendall(data); ack=s.recv(8); s.close(); "
            "got=struct.unpack('!Q', ack)[0] if len(ack)==8 else 0; "
            "print(got)"
        )
        r = sh(*in_ns("A", sys.executable, "-c", cli_code), check=False)
        try:
            srv.wait(timeout=5)
        except Exception:
            srv.terminate()
            srv.wait(timeout=3)
        after = read_iface_bytes("B", "c1Be")
        relay_delta = max(0, after - before)
        acked = int((r.stdout or "0").strip() or "0") if r.returncode == 0 else 0
        if r.returncode != 0 or acked < payload_bytes:
            return {
                "direct": False,
                "transfer_ok": False,
                "acked_bytes": acked,
                "relay_delta_bytes": relay_delta,
                "reason": "transfer_failed",
            }
        is_direct = detect_direct_by_relay_bytes(payload_bytes, relay_delta)
        return {
            "direct": is_direct,
            "transfer_ok": True,
            "acked_bytes": acked,
            "relay_delta_bytes": relay_delta,
            "reason": "direct" if is_direct else "relayed",
        }

    nx_results: dict[str, bool] = {}
    et_results: dict[str, bool] = {}
    details: dict[str, dict[str, object]] = {}
    try:
        for sc in NAT_SCENARIOS:
            # nexus-mesh (bootstrap-only via B, identical peer knowledge to EasyTier)
            net_up()
            setup_nat_scenario(sc)
            nx = str(args.nexus_mesh_bin)
            st_c = tmp / f"nx-{sc}-c.json"
            spawn(
                "B", nx, "--insecure-isolated-lab", "--network", f"c1-{sc}", "--node", "bob",
                "--listen", "0.0.0.0:34500", "--members", "alice,bob,charlie",
                "--peer", "alice=relay", "--peer", "charlie=relay",
                "--no-tun", "--public-backbone", name=f"nxB-{sc}",
            )
            time.sleep(0.3)
            spawn(
                "A", nx, "--insecure-isolated-lab", "--network", f"c1-{sc}", "--node", "alice",
                "--listen", "0.0.0.0:34500", "--members", "alice,bob,charlie",
                "--peer", f"bob={WAN_IP['B']}:34500", "--peer", "charlie=relay",
                "--trusted-endpoint-introducer", "bob",
                "--tun", "nm0", name=f"nxA-{sc}",
            )
            spawn(
                "C", nx, "--insecure-isolated-lab", "--network", f"c1-{sc}", "--node", "charlie",
                "--listen", "0.0.0.0:34500", "--members", "alice,bob,charlie",
                "--peer", f"bob={WAN_IP['B']}:34500", "--peer", "alice=relay",
                "--trusted-endpoint-introducer", "bob",
                "--tun", "nm0", "--status-file", str(st_c), name=f"nxC-{sc}",
            )
            vip_c = None
            deadline = time.time() + 15.0
            while time.time() < deadline:
                if st_c.is_file():
                    try:
                        vip_c = json.loads(st_c.read_text(encoding="utf-8"))["virtual_ipv4"]
                        break
                    except Exception:
                        pass
                time.sleep(0.2)
            nx_det = probe_direct_transfer(vip_c) if vip_c else {
                "direct": False, "transfer_ok": False, "relay_delta_bytes": 0, "reason": "no_status"
            }
            nx_results[sc] = bool(nx_det["direct"])
            cleanup()

            # easytier (bootstrap-only via B)
            net_up()
            setup_nat_scenario(sc)
            et = str(args.easytier_bin)
            spawn("B", et, "--network-name", f"c1-{sc}", "--network-secret", "bench123",
                  "-l", "udp://0.0.0.0:11010", "--ipv4", "10.127.127.2", name=f"etB-{sc}")
            time.sleep(0.5)
            spawn("A", et, "--network-name", f"c1-{sc}", "--network-secret", "bench123",
                  "-p", f"udp://{WAN_IP['B']}:11010", "--ipv4", "10.127.127.1", name=f"etA-{sc}")
            spawn("C", et, "--network-name", f"c1-{sc}", "--network-secret", "bench123",
                  "-p", f"udp://{WAN_IP['B']}:11010", "--ipv4", "10.127.127.3", name=f"etC-{sc}")
            et_det = probe_direct_transfer("10.127.127.3")
            et_results[sc] = bool(et_det["direct"])
            details[sc] = {"nexus": nx_det, "easytier": et_det}
            cleanup()

        idle_metric = probe_idle_tls()
    finally:
        cleanup()

    bundle = {
        "env": "netns",
        "details": details,
        "metrics": {
            "mesh_nat_punch_rate_delta": compute_nat_delta_metric(nx_results, et_results),
            "mobile_idle_tls_handshakes_per_hour": idle_metric,
        },
    }
    args.out.parent.mkdir(parents=True, exist_ok=True)
    args.out.write_text(json.dumps(bundle, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    print(json.dumps(bundle, ensure_ascii=False, indent=2))
    return 0


if __name__ == "__main__":
    sys.exit(main())
