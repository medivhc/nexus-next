#!/usr/bin/env python3
"""M7.0：两台不在同一网络的机器上走一遍 docs/real-network-check.md。

用户没有第二台设备，所以用 GitHub 的两个 runner（Linux 和 macOS，各在自己的网络里，UDP 不受限）
当两台设备，用的是默认的公共中继和地址发现，和真实用户一样。两边经同一次工作流运行的 artifact 交换加入码：

  member（被加入的设备）: start → join（写出加入码）→ serve（等管理设备做完）
  admin（管理设备）     : start → init → approve（读加入码）→ 测量 → 写报告

每个角色的每一步是一次单独的调用，工作流在步骤之间上传、下载 artifact。
常驻程序在 start 里后台启动，之后的步骤沿用同一个数据目录。

用法：
  tools/real_network_check.py --bin target/release/nexus --dir <工作目录> member start|join|serve
  tools/real_network_check.py --bin target/release/nexus --dir <工作目录> admin start|approve --code-file F --report R
"""
# covers: R22, R23, R27, R57, R86
import argparse
import json
import os
import platform
import shutil
import socket
import struct
import subprocess
import sys
import time

MEMBER = "member"


def log(msg):
    print(f"── {msg}", flush=True)


class Node:
    def __init__(self, binary, workdir):
        self.bin = os.path.abspath(binary)
        self.home = os.path.abspath(workdir)
        self.data = os.path.join(self.home, "data")
        os.makedirs(self.data, exist_ok=True)

    def env(self):
        e = dict(os.environ)
        e.update(HOME=self.home, NEXUS_DATA_DIR=self.data)
        e.pop("NEXUS_AGENT", None)
        return e

    def run(self, *args, json_out=True, check=True, timeout=120):
        argv = [self.bin, *args] + (["--json"] if json_out else [])
        t0 = time.monotonic()
        p = subprocess.run(argv, env=self.env(), cwd=self.home, capture_output=True, text=True, timeout=timeout)
        dt = time.monotonic() - t0
        if check and p.returncode != 0:
            raise SystemExit(f"$ nexus {' '.join(args)} 退出码 {p.returncode}（{dt:.1f} 秒）\n{p.stdout}{p.stderr}\n{self.log()}")
        if json_out and p.returncode == 0:
            return json.loads(p.stdout), dt
        return p, dt

    def log(self, tail=6000):
        try:
            with open(os.path.join(self.home, "daemon.log"), errors="replace") as f:
                return "=== daemon.log ===\n" + f.read()[-tail:]
        except OSError:
            return ""

    def start(self, name):
        logf = open(os.path.join(self.home, "daemon.log"), "ab")
        subprocess.Popen([self.bin, "daemon", "--name", name], env=self.env(), cwd=self.home,
                         stdin=subprocess.DEVNULL, stdout=logf, stderr=logf, start_new_session=True)
        wait("常驻程序起来", lambda: self.run("status", json_out=False, check=False)[0].returncode == 0, within=60)
        log(f"{name}：常驻程序已启动（{platform.system()} {platform.machine()}）")


def wait(what, fn, within=60, every=1.0):
    deadline = time.monotonic() + within
    last = None
    while time.monotonic() < deadline:
        try:
            last = fn()
            if last:
                return last
        except Exception as e:  # noqa: BLE001 — 记下最后一次的错误
            last = e
        time.sleep(every)
    raise SystemExit(f"等不到：{what}（最后一次：{last!r}）")


# ---------------------------------------------------------------- NAT

STUN_SERVERS = [("stun.l.google.com", 19302), ("stun.cloudflare.com", 3478), ("stun1.l.google.com", 19302)]


def stun_mapped(sock, host, port):
    """一次 STUN Binding：返回本机在对方看来的 (ip, port)，失败返回 None。"""
    tid = os.urandom(12)
    try:
        sock.sendto(b"\x00\x01\x00\x00\x21\x12\xa4\x42" + tid, (host, port))
        data, _ = sock.recvfrom(1024)
    except OSError:
        return None
    i = 20
    while i + 4 <= len(data):
        t, n = struct.unpack(">HH", data[i:i + 4])
        v = data[i + 4:i + 4 + n]
        if t == 0x20 and n >= 8 and v[1] == 1:  # XOR-MAPPED-ADDRESS，IPv4
            mport = struct.unpack(">H", v[2:4])[0] ^ 0x2112
            ip = bytes(b ^ m for b, m in zip(v[4:8], b"\x21\x12\xa4\x42"))
            return socket.inet_ntoa(ip), mport
        i += 4 + n + (-n % 4)
    return None


def nat_probe():
    """同一个 UDP 端口问几个 STUN 服务：映射出的端口都一样是「与目标无关的映射」，能打洞；不一样是对称 NAT。"""
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.settimeout(3)
    sock.bind(("0.0.0.0", 0))
    seen = {}
    for host, port in STUN_SERVERS:
        seen[f"{host}:{port}"] = stun_mapped(sock, host, port)
    got = [m for m in seen.values() if m]
    if not got:
        kind = "udp_blocked"
    elif len({m[1] for m in got}) == 1:
        kind = "endpoint_independent" if len(got) > 1 else "unknown_single_reply"
    else:
        kind = "symmetric"
    return {"local_port": sock.getsockname()[1], "mapped": {k: (f"{v[0]}:{v[1]}" if v else None) for k, v in seen.items()},
            "mapping": kind}


def punch(args):
    """不经 nexus 的打洞对照：自己的映射地址写进 --out，等对方的出现在 --peer-file，然后互发 30 秒。

    在后台运行，期间每 5 秒问一次 STUN 让映射不过期；工作流在中间的步骤里上传、下载这两个文件。"""
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.settimeout(1)
    sock.bind(("0.0.0.0", 0))
    mine = stun_mapped(sock, *STUN_SERVERS[0])
    with open(args.out, "w") as f:
        json.dump({"addr": f"{mine[0]}:{mine[1]}" if mine else None}, f)
    result = {"mine": mine and f"{mine[0]}:{mine[1]}", "peer": None, "sent": 0, "received": 0, "first_rx_s": None}
    deadline = time.monotonic() + 900
    while not os.path.exists(args.peer_file) and time.monotonic() < deadline:
        stun_mapped(sock, *STUN_SERVERS[0])
        time.sleep(5)
    if os.path.exists(args.peer_file):
        with open(args.peer_file) as f:
            peer = json.load(f).get("addr")
        result["peer"] = peer
        if peer:
            host, port = peer.rsplit(":", 1)
            t0 = time.monotonic()
            while time.monotonic() - t0 < 30:
                sock.sendto(b"nexus-punch", (host, int(port)))
                result["sent"] += 1
                try:
                    while True:
                        data, src = sock.recvfrom(1024)
                        if data == b"nexus-punch":
                            result["received"] += 1
                            if result["first_rx_s"] is None:
                                result["first_rx_s"] = round(time.monotonic() - t0, 2)
                except OSError:
                    pass
    with open(args.report, "w") as f:
        json.dump(result, f)
    log(f"打洞对照：{result}")


# ---------------------------------------------------------------- member

def member(node, step, args):
    if step == "start":
        node.start(MEMBER)
    elif step == "join":
        v, dt = node.run("join")
        out = {"code": v["code"], "short_code": v.get("short_code"), "short_code_error": v.get("short_code_error"),
               "member_os": platform.platform(), "member_nat": nat_probe()}
        log(f"member 的 NAT：{out['member_nat']}")
        with open(args.code_file, "w") as f:
            json.dump(out, f)
        log(f"加入码已写出（{dt:.1f} 秒）；短码：{'有' if out['short_code'] else '没有，' + str(out['short_code_error'])}")
    elif step == "serve":
        # 先等被批准，再等管理设备做完（工作流在 admin 那边上传 done 后写出 --done-file）。
        wait("被管理设备批准", lambda: [d for d in node.run("ls")[0]["devices"] if not d["self"]], within=900, every=2)
        log("已加入网络")
        wait("管理设备做完", lambda: os.path.exists(args.done_file), within=1800, every=5)
        log("管理设备已做完")
        print(node.log(3000))


# ---------------------------------------------------------------- admin

def status(node):
    v, _ = node.run("status", MEMBER, check=False)
    return v if isinstance(v, dict) else None


def paths(node):
    v, _ = node.run("path", MEMBER)
    for d in v["devices"]:
        return d["paths"]
    return []


def exec_ok(node, marker):
    p, dt = node.run("exec", MEMBER, "--", "echo", marker, json_out=False, check=False, timeout=60)
    return (p.returncode == 0 and p.stdout.strip() == marker), dt


def admin(node, step, args):
    if step == "start":
        node.start("admin")
        return
    report = {"started_utc": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()), "admin_os": platform.platform(),
              "admin_nat": nat_probe()}
    log(f"admin 的 NAT：{report['admin_nat']}")
    t_begin = time.monotonic()
    node.run("init", "--skip-recovery-check")
    report["init_s"] = round(time.monotonic() - t_begin, 2)
    log(f"init：{report['init_s']} 秒")

    with open(args.code_file) as f:
        codes = json.load(f)
    report["short_code_given"] = bool(codes.get("short_code"))
    report["member_os"] = codes.get("member_os")
    report["member_nat"] = codes.get("member_nat")
    approved = False
    if codes.get("short_code"):
        t0 = time.monotonic()
        p, _ = node.run("device", "approve", codes["short_code"], "--name", MEMBER, json_out=False, check=False, timeout=180)
        report["approve_short"] = {"ok": p.returncode == 0, "secs": round(time.monotonic() - t0, 2),
                                   "error": None if p.returncode == 0 else (p.stdout + p.stderr).strip()[-500:]}
        approved = p.returncode == 0
        log(f"短码批准：{report['approve_short']}")
    if not approved:
        t0 = time.monotonic()
        p, _ = node.run("device", "approve", codes["code"], "--name", MEMBER, json_out=False, check=False, timeout=180)
        report["approve_long"] = {"ok": p.returncode == 0, "secs": round(time.monotonic() - t0, 2),
                                  "error": None if p.returncode == 0 else (p.stdout + p.stderr).strip()[-500:]}
        log(f"长码批准：{report['approve_long']}")
        if p.returncode != 0:
            finish(report, args, node)
            raise SystemExit("批准失败")

    wait("对方在线", lambda: (status(node) or {}).get("online"), within=120)
    ok, dt = wait("第一次 exec 成功", lambda: (lambda r: r if r[0] else None)(exec_ok(node, "hello")), within=120)
    report["onboarding_s"] = round(time.monotonic() - t_begin, 2)
    report["first_exec_s"] = round(dt, 2)
    log(f"从 init 到第一次 exec 成功：{report['onboarding_s']} 秒")

    st = status(node)
    report["status_initial"] = {k: st.get(k) for k in ("online", "path", "rtt_ms", "version")}
    report["paths_initial"] = paths(node)
    log(f"刚连上：{report['status_initial']}")

    samples = []
    for _ in range(5):
        _, dt = exec_ok(node, "x")
        samples.append(round(dt * 1000))
    report["exec_ms"] = samples

    # 第 8 步：等 1 分钟，看是否从中继升级为直连。
    time.sleep(60)
    st = status(node)
    report["status_after_60s"] = {k: st.get(k) for k in ("online", "path", "rtt_ms")}
    report["paths_after_60s"] = paths(node)
    log(f"1 分钟后：{report['status_after_60s']}")

    # 第 9 步的替代：runner 不能断网，只在本机挡住 UDP 30 秒（直连全断，只剩经中继的 TCP），
    # 看连接是否转到中继、exec 照常，放开后回到直连。只在 Linux 上能用 iptables。
    if args.block_udp and shutil.which("iptables"):
        rules = [["OUTPUT", "-p", "udp", "!", "-d", "127.0.0.0/8", "-j", "DROP"],
                 ["INPUT", "-p", "udp", "!", "-s", "127.0.0.0/8", "-j", "DROP"]]
        for r in rules:
            subprocess.run(["sudo", "iptables", "-I", *r], check=True)
        t0 = time.monotonic()
        try:
            relay = wait("挡住 UDP 后转到中继", lambda: (status(node) or {}).get("path") == "relay" or None, within=40)
            report["udp_blocked"] = {"switched_to_relay_s": round(time.monotonic() - t0, 2) if relay else None}
            ok, dt = exec_ok(node, "via-relay")
            report["udp_blocked"]["exec_ok"] = ok
            report["udp_blocked"]["exec_ms"] = round(dt * 1000)
            report["udp_blocked"]["status"] = {k: status(node).get(k) for k in ("path", "rtt_ms")}
            time.sleep(max(0, 30 - (time.monotonic() - t0)))
        except SystemExit as e:
            report["udp_blocked"] = {"error": str(e)}
        finally:
            for r in rules:
                subprocess.run(["sudo", "iptables", "-D", *r], check=False)
        t1 = time.monotonic()
        try:
            wait("放开 UDP 后回到直连", lambda: (status(node) or {}).get("path") == "direct" or None, within=90)
            report["udp_restored_direct_s"] = round(time.monotonic() - t1, 2)
        except SystemExit:
            report["udp_restored_direct_s"] = None
        log(f"挡住 UDP：{report.get('udp_blocked')}；放开后回到直连：{report.get('udp_restored_direct_s')} 秒")

    finish(report, args, node)


def finish(report, args, node):
    with open(args.report, "w") as f:
        json.dump(report, f, ensure_ascii=False, indent=2)
    print(json.dumps(report, ensure_ascii=False, indent=2))
    print(node.log(4000))


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--bin", required=True)
    ap.add_argument("--dir", required=True)
    ap.add_argument("role", choices=["admin", "member", "punch"])
    ap.add_argument("step")
    ap.add_argument("--code-file", default="join-code.json")
    ap.add_argument("--done-file", default="admin-done")
    ap.add_argument("--report", default="report.json")
    ap.add_argument("--block-udp", action="store_true")
    ap.add_argument("--out")
    ap.add_argument("--peer-file")
    args = ap.parse_args()
    if args.role == "punch":
        punch(args)
        return
    node = Node(args.bin, args.dir)
    (admin if args.role == "admin" else member)(node, args.step, args)


if __name__ == "__main__":
    main()
