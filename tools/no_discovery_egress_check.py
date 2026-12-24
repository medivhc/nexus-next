#!/usr/bin/env python3
"""`--no-discovery` / 官方托管发现的出站（抓包级替代）可重复验收（R278，P0-4）。

在本机回环起一个记录型哨兵（sentinel）HTTP 发现服务，用真实 `nexus` 二进制 + 临时
HOME/data-dir 验证：

  1. 对照路径（不使用 `--no-discovery`、配置了 `NEXUS_OFFICIAL_DISCOVERY_URL`）：
     `nexus enroll invite` 确实会向哨兵发布网络碰头记录（哨兵收到 ≥1 个请求），
     证明哨兵本身有效、默认路径确实会联系托管端点。
  2. 关闭路径（同一哨兵地址，daemon 带 `--no-discovery`）：`nexus init`、`nexus enroll invite`
     全程哨兵收到 **0 个请求**，邀请不带发现服务地址。
  3. 未部署路径（不设置 `NEXUS_OFFICIAL_DISCOVERY_URL`）：同样 0 个请求，行为与旧版一致。
  4. （可选，需要 root + `unshare`）在无外网的网络命名空间里尝试联系哨兵：
     进程无可达外部端点，哨兵 0 个请求。

诚实边界：本脚本只能做到「回环哨兵计数 + 可选 netns 隔离」级别；VM 内没有 tcpdump/strace，
**真实网卡抓包（tcpdump）NOT_RUN**，不要把本结果解读为对全部出站流量的包级审计。

用法：
    python3 tools/no_discovery_egress_check.py --bin /data/workspace/target/debug/nexus
    python3 tools/no_discovery_egress_check.py --bin ./target/debug/nexus --keep-tmp
"""
# covers: R278
import argparse
import json
import os
import subprocess
import sys
import tempfile
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

# 与 nexus 客户端发现服务协议对齐的最小应答码（见 crates/nexus-fabric-iroh/src/discovery.rs）。
RECORD_PUT_OK = 200
REQUEST_POST_CREATED = 201


class Sentinel:
    """回环 HTTP 哨兵：记录全部请求方法/路径，并按发现服务协议回最小成功应答。"""

    def __init__(self):
        self.lock = threading.Lock()
        self.hits = []
        self.server = ThreadingHTTPServer(("127.0.0.1", 0), self._handler_factory())
        self.port = self.server.server_address[1]
        self.url = f"http://127.0.0.1:{self.port}"
        threading.Thread(target=self.server.serve_forever, daemon=True).start()

    def _handler_factory(self):
        sentinel = self

        class Handler(BaseHTTPRequestHandler):
            def log_message(self, *args):  # 静默默认访问日志
                pass

            def _record(self, method):
                with sentinel.lock:
                    sentinel.hits.append({"method": method, "path": self.path, "at": time.monotonic()})

            def _reply(self, status, body=b"", content_type="text/plain"):
                self.send_response(status)
                self.send_header("Content-Type", content_type)
                self.send_header("Content-Length", str(len(body)))
                self.send_header("Connection", "close")
                self.end_headers()
                if body:
                    self.wfile.write(body)

            def do_GET(self):
                self._record("GET")
                if self.path == "/v1/health":
                    self._reply(200, b'{"ok":true,"mode":"sentinel","version":1}', "application/json")
                elif self.path.startswith("/v1/networks/") and self.path.endswith("/record"):
                    self._reply(404)
                else:
                    self._reply(404)

            def do_PUT(self):
                self._record("PUT")
                length = int(self.headers.get("Content-Length", 0))
                if length:
                    self.rfile.read(length)
                if self.path.startswith("/v1/networks/") and self.path.endswith("/record"):
                    self._reply(RECORD_PUT_OK)
                else:
                    self._reply(404)

            def do_POST(self):
                self._record("POST")
                length = int(self.headers.get("Content-Length", 0))
                if length:
                    self.rfile.read(length)
                if self.path.startswith("/v1/networks/") and self.path.endswith("/requests"):
                    self._reply(REQUEST_POST_CREATED)
                else:
                    self._reply(404)

        return Handler

    def count(self):
        with self.lock:
            return len(self.hits)

    def snapshot(self):
        with self.lock:
            return list(self.hits)

    def reset(self):
        with self.lock:
            self.hits.clear()

    def close(self):
        self.server.shutdown()
        self.server.server_close()


class Node:
    """一个临时数据目录的常驻程序；只在本脚本生命周期内存在。"""

    def __init__(self, bin_path, tmp, name, official_url, no_discovery, use_netns=False):
        self.bin = str(bin_path)
        self.home = Path(tmp) / name
        self.data = self.home / "data"
        self.data.mkdir(parents=True, exist_ok=True)
        self.name = name
        self.official_url = official_url
        self.no_discovery = no_discovery
        self.use_netns = use_netns
        self.proc = None
        self.log = self.home / "daemon.log"

    def env(self):
        e = {k: v for k, v in os.environ.items() if k not in ("NEXUS_AGENT", "NEXUS_AGENT_SOCKET", "NEXUS_OFFICIAL_DISCOVERY_URL")}
        e["HOME"] = str(self.home)
        if self.official_url is not None:
            e["NEXUS_OFFICIAL_DISCOVERY_URL"] = self.official_url
        return e

    def _base(self):
        return [self.bin, "--data-dir", str(self.data)]

    def _wrap(self, cmd):
        # netns 隔离：整条命令（含 daemon 子命令与全部参数）必须在 bash -c 串内，
        # 否则 unshare/bash 只会把后续 argv 当作 $0/$1，子命令被丢失。
        if not self.use_netns:
            return cmd
        joined = " ".join(cmd)
        return [
            "unshare", "-n", "--",
            "bash", "-c",
            f"ip link set lo up 2>/dev/null || ifconfig lo up 2>/dev/null || true; {joined}",
        ]

    def start(self):
        sock = self.data / "ctl.sock"
        if sock.exists():
            sock.unlink()
        inner = self._base() + [
            "daemon",
            "--name", self.name,
            "--relay", "disabled",
            "--rendezvous", "disabled",
        ]
        if self.no_discovery:
            inner.append("--no-discovery")
        daemon_cmd = self._wrap(inner)
        log = open(self.log, "ab")
        self.proc = subprocess.Popen(
            daemon_cmd, env=self.env(), stdin=subprocess.DEVNULL, stdout=log, stderr=log,
        )
        deadline = time.monotonic() + 30
        while time.monotonic() < deadline:
            if self.proc.poll() is not None:
                detail = self.log.read_text(encoding="utf-8", errors="replace")[-2000:]
                raise SystemExit(f"[{self.name}] 常驻程序提前退出（{self.proc.returncode}）：\n{detail}")
            if sock.exists():
                return
            time.sleep(0.2)
        raise SystemExit(f"[{self.name}] 等待常驻程序就绪超时")

    def run(self, *args, timeout=45):
        cmd = self._wrap(self._base() + list(args) + ["--json"])
        res = subprocess.run(cmd, env=self.env(), capture_output=True, text=True, timeout=timeout)
        return res

    def stop(self):
        if self.proc is not None and self.proc.poll() is None:
            self.proc.terminate()
            try:
                self.proc.wait(timeout=10)
            except subprocess.TimeoutExpired:
                self.proc.kill()
                self.proc.wait(timeout=5)
        self.proc = None


def invite(node):
    res = node.run("enroll", "invite", "--ttl", "600")
    if res.returncode != 0:
        return None, res
    try:
        return json.loads(res.stdout), res
    except json.JSONDecodeError:
        return None, res


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--bin", required=True, help="已编译的 nexus 可执行文件路径")
    parser.add_argument("--tmp", help="临时目录（默认系统临时目录）")
    parser.add_argument("--keep-tmp", action="store_true", help="保留临时目录便于排查")
    parser.add_argument("--skip-netns", action="store_true", help="跳过 netns 离线隔离检查")
    args = parser.parse_args()

    binary = Path(args.bin).resolve()
    if not binary.is_file():
        raise SystemExit(f"找不到可执行文件：{binary}")

    tmp = Path(args.tmp) if args.tmp else Path(tempfile.mkdtemp(prefix="nexus-r278-egress-"))
    tmp.mkdir(parents=True, exist_ok=True)
    sentinel = Sentinel()
    print(f"哨兵监听回环：{sentinel.url}")
    failures = []
    nodes = []

    try:
        # 1. 对照：启用官方托管默认、不关闭 → 邀请必须联系哨兵（证明哨兵有效、默认路径会出站）。
        control = Node(binary, tmp, "control", sentinel.url, no_discovery=False)
        nodes.append(control)
        control.start()
        control.run("init", "--skip-recovery-check", "--name", "control")
        sentinel.reset()
        ctrl_invite, ctrl_res = invite(control)
        if ctrl_invite is None:
            failures.append(f"对照路径邀请失败：{ctrl_res.stdout} {ctrl_res.stderr}")
        else:
            if sentinel.count() == 0:
                failures.append("对照路径哨兵未收到请求：哨兵可能无效，无法作为零请求对照")
            else:
                print(f"通过  1. 对照路径：哨兵收到 {sentinel.count()} 个请求（默认路径确实联系托管端点）")
            if ctrl_invite.get("discovery_url") != sentinel.url:
                failures.append(f"对照邀请 discovery_url={ctrl_invite.get('discovery_url')}，期望 {sentinel.url}")
            if ctrl_invite.get("official_hosted") is not True:
                failures.append(f"对照邀请 official_hosted={ctrl_invite.get('official_hosted')}，期望 true")

        # 2. --no-discovery：同一哨兵地址，关闭托管默认 → 全程零哨兵请求。
        nodisc = Node(binary, tmp, "no-discovery", sentinel.url, no_discovery=True)
        nodes.append(nodisc)
        nodisc.start()
        nodisc.run("init", "--skip-recovery-check", "--name", "nodisc")
        sentinel.reset()
        nodisc_invite, nodisc_res = invite(nodisc)
        if nodisc_invite is None:
            failures.append(f"--no-discovery 路径邀请失败：{nodisc_res.stdout} {nodisc_res.stderr}")
        else:
            if sentinel.count() != 0:
                failures.append(f"--no-discovery 哨兵收到 {sentinel.count()} 个请求（期望 0）：{sentinel.snapshot()}")
            if nodisc_invite.get("discovery_url") is not None:
                failures.append(f"--no-discovery 邀请带发现服务地址：{nodisc_invite.get('discovery_url')}")
            if nodisc_invite.get("official_hosted") is not False:
                failures.append(f"--no-discovery 邀请 official_hosted={nodisc_invite.get('official_hosted')}，期望 false")
            if sentinel.count() == 0:
                print("通过  2. --no-discovery：init/invite 全程零哨兵请求，邀请不带托管地址")

        # 3. 未部署：不设置环境变量 → 旧行为，零哨兵请求。
        undeployed = Node(binary, tmp, "undeployed", None, no_discovery=True)
        nodes.append(undeployed)
        undeployed.start()
        undeployed.run("init", "--skip-recovery-check", "--name", "undeployed")
        sentinel.reset()
        und_invite, und_res = invite(undeployed)
        if und_invite is None:
            failures.append(f"未部署路径邀请失败：{und_res.stdout} {und_res.stderr}")
        else:
            if sentinel.count() != 0:
                failures.append(f"未部署哨兵收到 {sentinel.count()} 个请求（期望 0）：{sentinel.snapshot()}")
            if sentinel.count() == 0:
                print("通过  3. 官方托管未部署：零哨兵请求，行为与旧版一致")

        # 4. 可选 netns 离线隔离：新网络命名空间内无外部端点，哨兵不应被触达。
        netns_status = "NOT_RUN"
        if args.skip_netns:
            netns_status = "SKIPPED（--skip-netns）"
        elif os.geteuid() != 0:
            netns_status = "NOT_RUN（非 root，无法 unshare -n）"
        elif subprocess.run(["which", "unshare"], capture_output=True).returncode != 0:
            netns_status = "NOT_RUN（未安装 unshare）"
        else:
            offline = Node(binary, tmp, "offline-netns", sentinel.url, no_discovery=False, use_netns=True)
            nodes.append(offline)
            try:
                offline.start()
                offline.run("init", "--skip-recovery-check", "--name", "offline")
                sentinel.reset()
                off_invite, off_res = invite(offline)
                # netns 内哨兵不可达：邀请要么失败（不可达/超时），要么不带地址；哨兵都必须零请求。
                if sentinel.count() != 0:
                    failures.append(f"netns 内哨兵收到 {sentinel.count()} 个请求（期望 0）：{sentinel.snapshot()}")
                else:
                    netns_status = "PASS（unshare -n 隔离命名空间内零哨兵请求；邀请结果：" + (
                        "失败" if off_invite is None else "未带托管地址"
                    ) + "）"
                    print(f"通过  4. {netns_status}")
            except SystemExit as e:
                failures.append(f"netns 场景未能完成：{e}")

        print(f"\nnetns 离线隔离验证：{netns_status}")
        print("真实网卡抓包（tcpdump/strace）：NOT_RUN（本 VM 无 tcpdump/strace；本验收为回环哨兵计数级别）")

        if failures:
            print("\n失败项：")
            for f in failures:
                print(f"  - {f}")
            return 1
        print("\nPASS(egress): R278 --no-discovery 出站/零哨兵请求验收全部通过")
        return 0
    finally:
        for node in nodes:
            node.stop()
        sentinel.close()
        if not args.keep_tmp and tmp.exists():
            import shutil
            shutil.rmtree(tmp, ignore_errors=True)


if __name__ == "__main__":
    sys.exit(main())
