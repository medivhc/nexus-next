#!/usr/bin/env python3
"""设备审批入网与官方兼容/自建发现服务的 Linux 网络命名空间实机端到端验收（R122、R123）。

在隔离的 Linux netns 拓扑（通过独立 hub 命名空间网桥互联）中验证真实 `nexus` 二进制与 iroh 传输：
  - disc-hosted（10.77.0.20:8080）：`nexus discovery serve --mode hosted`（官方兼容协议模式）
  - disc-self  （10.77.0.21:8080）：`nexus discovery serve --mode self-hosted`（用户自建模式）
  - admin      （10.77.0.10）：网络创建与管理员节点
  - dev-a      （10.77.0.11）：获批入网、重启续连、发现服务宕机缓存续连、迁移后保持连通
  - dev-b      （10.77.0.12）：先被拒绝，随后在迁移到自建发现服务后重新申请获批，最后被撤销并 fail-closed
  - dev-exp    （10.77.0.13）：验证过期邀请拦截、以及与同端口 `/pkarr/*` R62 短加入码兼容共存

需要 root（`ip netns`）与 Linux。
用法：sudo python3 tools/enrollment_netns_e2e.py --bin /var/tmp/nexus-target/debug/nexus
"""
# covers: R122, R123
import argparse
from contextlib import ExitStack
import json
import os
import subprocess
import sys
import tempfile
import time
import uuid

HOSTED_IP = "10.77.0.20"
SELF_IP = "10.77.0.21"
HOSTED_URL = f"http://{HOSTED_IP}:8080"
SELF_URL = f"http://{SELF_IP}:8080"


def sh(*args, check=True, timeout=60):
    res = subprocess.run(args, capture_output=True, text=True, timeout=timeout)
    if check and res.returncode != 0:
        raise SystemExit(f"命令失败（{res.returncode}）：{' '.join(map(str, args))}\n{res.stdout}{res.stderr}")
    return res


def ns(namespace, *args, check=True, timeout=60):
    return sh("ip", "netns", "exec", namespace, *args, check=check, timeout=timeout)


def stop_process(proc):
    if proc is None or proc.poll() is not None:
        return
    proc.terminate()
    try:
        proc.wait(timeout=10)
    except subprocess.TimeoutExpired:
        proc.kill()
        proc.wait(timeout=5)


def wait(what, pred, within=45.0, interval=0.3):
    end = time.monotonic() + within
    last_err = None
    while True:
        try:
            v = pred()
            if v:
                return v
        except Exception as e:  # noqa: BLE001
            last_err = e
        if time.monotonic() > end:
            raise SystemExit(f"超时未就绪：{what}（最后错误：{last_err}）")
        time.sleep(interval)


def ns_http(namespace, method, url, body=None):
    script = (
        "import json, sys, urllib.request, urllib.error\n"
        "method, url = sys.argv[1], sys.argv[2]\n"
        "data = sys.argv[3].encode() if len(sys.argv) > 3 else None\n"
        "req = urllib.request.Request(url, data=data, method=method)\n"
        "try:\n"
        "    with urllib.request.urlopen(req, timeout=5) as r:\n"
        "        print(json.dumps({'status': r.status, 'body': r.read().decode('utf-8', 'replace')}))\n"
        "except urllib.error.HTTPError as e:\n"
        "    print(json.dumps({'status': e.code, 'body': e.read().decode('utf-8', 'replace')}))\n"
    )
    cmd = ["python3", "-c", script, method, url]
    if body is not None:
        cmd.append(body)
    res = ns(namespace, *cmd, check=True, timeout=15)
    return json.loads(res.stdout)


def setup_topology(stack):
    run_id = uuid.uuid4().hex[:8]
    hub = f"nx-{run_id}-hub"
    sh("ip", "netns", "add", hub)
    stack.callback(sh, "ip", "netns", "del", hub, check=False)
    ns(hub, "ip", "link", "set", "lo", "up")
    ns(hub, "ip", "link", "add", "br0", "type", "bridge")
    ns(hub, "ip", "link", "set", "br0", "up")

    specs = [
        ("admin", "10.77.0.10", "adm"),
        ("dev-a", "10.77.0.11", "deva"),
        ("dev-b", "10.77.0.12", "devb"),
        ("dev-exp", "10.77.0.13", "dexp"),
        ("disc-hosted", HOSTED_IP, "dh"),
        ("disc-self", SELF_IP, "ds"),
    ]
    namespaces = {}
    for name, ip, tag in specs:
        n = f"nx-{run_id}-{tag}"
        sh("ip", "netns", "add", n)
        stack.callback(sh, "ip", "netns", "del", n, check=False)
        ns(n, "ip", "link", "set", "lo", "up")
        sh("ip", "link", "add", f"v-{tag}", "netns", n, "type", "veth", "peer", f"h-{tag}", "netns", hub)
        ns(n, "ip", "addr", "add", f"{ip}/24", "dev", f"v-{tag}")
        ns(n, "ip", "link", "set", f"v-{tag}", "up")
        ns(hub, "ip", "link", "set", f"h-{tag}", "master", "br0")
        ns(hub, "ip", "link", "set", f"h-{tag}", "up")
        namespaces[name] = n
    return namespaces


class Node:
    def __init__(self, tmp, name, namespace, binary):
        self.name = name
        self.namespace = namespace
        self.bin = binary
        self.home = os.path.join(tmp, name)
        self.data = os.path.join(self.home, "data")
        os.makedirs(self.data, exist_ok=True)
        self.proc = None
        self.log_path = os.path.join(self.home, "daemon.log")

    def env(self):
        e = {k: v for k, v in os.environ.items() if k not in ("NEXUS_AGENT", "NEXUS_AGENT_SOCKET")}
        e["HOME"] = self.home
        return e

    def start(self, *extra, rendezvous="disabled"):
        if self.proc is not None and self.proc.poll() is None:
            raise RuntimeError(f"{self.name} 已在运行")
        sock = os.path.join(self.data, "ctl.sock")
        if os.path.exists(sock):
            os.unlink(sock)
        log = open(self.log_path, "ab")
        self.proc = subprocess.Popen(
            [
                "ip", "netns", "exec", self.namespace,
                self.bin, "--data-dir", self.data, "daemon",
                "--name", self.name,
                "--relay", "disabled",
                "--no-discovery",
                "--rendezvous", rendezvous,
                # 命名空间里的自建发现服务是非回环的明文 http 地址，要显式授权（R128）。
                *(["--insecure-relay"] if rendezvous.startswith("http://") else []),
                *extra,
            ],
            env=self.env(),
            stdin=subprocess.DEVNULL,
            stdout=log,
            stderr=log,
        )
        log.close()

        def ready():
            if self.proc.poll() is not None:
                detail = open(self.log_path, encoding="utf-8", errors="replace").read()[-2000:]
                raise SystemExit(f"{self.name} 常驻程序提前退出（{self.proc.returncode}）：\n{detail}")
            return os.path.exists(sock)

        wait(f"{self.name} 常驻程序就绪", ready, within=30)

    def stop(self):
        stop_process(self.proc)
        self.proc = None

    def run_raw(self, *args, timeout=45):
        return subprocess.run(
            ["ip", "netns", "exec", self.namespace, self.bin, "--data-dir", self.data, *args, "--json"],
            env=self.env(),
            capture_output=True,
            text=True,
            timeout=timeout,
        )

    def run(self, *args, timeout=45):
        p = self.run_raw(*args, timeout=timeout)
        if p.returncode != 0:
            raise SystemExit(
                f"{self.name}$ nexus {' '.join(args)} 失败（退出码 {p.returncode}）\nSTDOUT: {p.stdout}\nSTDERR: {p.stderr}"
            )
        return json.loads(p.stdout) if p.stdout.strip().startswith("{") else p.stdout

    def exec_peer(self, peer, *cmd, check=True, timeout=45):
        p = subprocess.run(
            ["ip", "netns", "exec", self.namespace, self.bin, "--data-dir", self.data, "exec", peer, "--", *cmd],
            env=self.env(),
            capture_output=True,
            text=True,
            timeout=timeout,
        )
        if check and p.returncode != 0:
            raise SystemExit(
                f"{self.name}$ nexus exec {peer} -- {' '.join(cmd)} 失败（退出码 {p.returncode}）\n"
                f"STDOUT: {p.stdout}\nSTDERR: {p.stderr}"
            )
        return p


def start_discovery(stack, tmp, name, namespace, binary, mode):
    log_path = os.path.join(tmp, f"{name}.log")
    log = open(log_path, "wb")
    proc = subprocess.Popen(
        [
            "ip", "netns", "exec", namespace,
            binary, "discovery", "serve", "--listen", "0.0.0.0:8080", "--mode", mode,
        ],
        stdin=subprocess.DEVNULL,
        stdout=log,
        stderr=log,
    )
    log.close()
    stack.callback(stop_process, proc)
    return proc


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--bin", required=True, help="已编译的 nexus 可执行文件路径")
    args = parser.parse_args()
    binary = os.path.abspath(args.bin)
    if not os.path.isfile(binary):
        raise SystemExit(f"找不到可执行文件：{binary}")

    with ExitStack() as stack:
        tmp = stack.enter_context(tempfile.TemporaryDirectory(prefix="nexus-enroll-netns-"))
        namespaces = setup_topology(stack)

        # 1. 启动 hosted 与 self-hosted 两台独立发现服务，验证健康检查、防枚举与 /pkarr/* 兼容
        disc_hosted = start_discovery(stack, tmp, "disc-hosted", namespaces["disc-hosted"], binary, "hosted")
        start_discovery(stack, tmp, "disc-self", namespaces["disc-self"], binary, "self-hosted")

        wait(
            "hosted 发现服务监听",
            lambda: ns_http(namespaces["admin"], "GET", f"{HOSTED_URL}/v1/health")["status"] == 200,
            within=20,
        )
        wait(
            "self-hosted 发现服务监听",
            lambda: ns_http(namespaces["admin"], "GET", f"{SELF_URL}/v1/health")["status"] == 200,
            within=20,
        )
        h_hosted = json.loads(ns_http(namespaces["admin"], "GET", f"{HOSTED_URL}/v1/health")["body"])
        h_self = json.loads(ns_http(namespaces["admin"], "GET", f"{SELF_URL}/v1/health")["body"])
        assert h_hosted["ok"] is True and h_hosted["mode"] == "hosted", h_hosted
        assert h_self["ok"] is True and h_self["mode"] == "self-hosted", h_self

        # 防枚举：/v1/networks 返回 404；未鉴权拉取队列返回 401
        for url in (HOSTED_URL, SELF_URL):
            assert ns_http(namespaces["admin"], "GET", f"{url}/v1/networks")["status"] == 404
            assert ns_http(namespaces["admin"], "GET", f"{url}/v1/networks/{'0' * 64}/requests")["status"] == 401
        # /pkarr/* 兼容路由已挂载至签名校验碰头服务（非法 z32 公钥返回 400；真实签名短码见步骤 10）
        bad_pkarr = ns_http(namespaces["admin"], "PUT", f"{HOSTED_URL}/pkarr/invalid-key", "bad")
        assert bad_pkarr["status"] == 400, bad_pkarr
        print("通过  1. 双发现服务（hosted/self-hosted）健康检查、防枚举与 /pkarr/* 兼容")

        # 2. 启动 4 台隔离节点
        admin = Node(tmp, "admin", namespaces["admin"], binary)
        dev_a = Node(tmp, "dev-a", namespaces["dev-a"], binary)
        dev_b = Node(tmp, "dev-b", namespaces["dev-b"], binary)
        dev_exp = Node(tmp, "dev-exp", namespaces["dev-exp"], binary)
        for node in (admin, dev_a, dev_b, dev_exp):
            stack.callback(node.stop)
        admin.start()
        dev_a.start()
        dev_b.start()
        dev_exp.start(rendezvous=f"{SELF_URL}/pkarr")

        # 3. 建网、检查默认官方发现未部署、配置 hosted 发现、生成标准邀请与 60s 短有效期邀请
        admin.run("init", "--skip-recovery-check", "--name", "admin")
        initial_disc = admin.run("discovery", "status")
        assert initial_disc["official_default_deployed"] is False, initial_disc
        assert initial_disc["discovery_url"] is None, initial_disc

        short_invite = admin.run("enroll", "invite", "--ttl", "60", "--discovery", HOSTED_URL)
        invite = admin.run("enroll", "invite", "--discovery", HOSTED_URL)
        network_id = invite["network_id"]
        assert invite["invite"].startswith("nxi1-"), invite
        assert invite["discovery_url"] == HOSTED_URL, invite
        print("通过  2. 建网并生成签名邀请（含默认官方未部署状态与 60s 过期测试邀请）")

        # 4. dev-a 重复提交申请幂等 + SAS/指纹核对 + 审批自动入网 + 双向实测执行
        req_a1 = dev_a.run("enroll", "request", invite["invite"], "--name", "dev-a", "--platform", "linux")
        req_a2 = dev_a.run("enroll", "request", invite["invite"], "--name", "dev-a", "--platform", "linux")
        rec_a = req_a1["record"]
        assert rec_a["status"] == "pending", rec_a
        assert req_a2["record"]["request_id"] == rec_a["request_id"], (req_a1, req_a2)
        assert req_a2["record"]["challenge_sas"] == rec_a["challenge_sas"], (req_a1, req_a2)

        listed = admin.run("enroll", "list")
        pending_a = [r for r in listed["records"] if r["request_id"] == rec_a["request_id"]]
        assert len(pending_a) == 1, listed
        assert pending_a[0]["challenge_sas"] == rec_a["challenge_sas"]
        assert pending_a[0]["fingerprint"] == rec_a["fingerprint"]
        assert pending_a[0]["platform"] == "linux"
        assert pending_a[0]["provider_url"] == HOSTED_URL

        approved_a = admin.run("enroll", "approve", rec_a["request_id"])
        assert approved_a["record"]["status"] == "approved" and approved_a["delivered"] is True, approved_a

        # 重放审批必须失败（106 InvalidState）
        replay = admin.run_raw("enroll", "approve", rec_a["request_id"])
        assert replay.returncode == 106, (replay.returncode, replay.stdout, replay.stderr)

        status_a = dev_a.run("enroll", "status", "--wait", "--timeout", "20")
        assert status_a["joined"] is True and status_a["record"]["status"] == "approved", status_a

        out1 = dev_a.exec_peer("admin", "echo", "netns-a-to-admin").stdout.strip()
        out2 = admin.exec_peer("dev-a", "echo", "netns-admin-to-a").stdout.strip()
        assert out1 == "netns-a-to-admin" and out2 == "netns-admin-to-a", (out1, out2)
        print("通过  3. dev-a 申请幂等、SAS/指纹一致、审批自动入网、防重放拦截与双向跨 netns 执行")

        # 5. dev-a 重启后无需重新审批即可续连
        dev_a.stop()
        dev_a.start()
        out3 = dev_a.exec_peer("admin", "echo", "netns-after-restart").stdout.strip()
        assert out3 == "netns-after-restart", out3
        print("通过  4. dev-a 重启后无需重新审批直接续连")

        # 6. dev-b 申请并被拒绝，无法获得访问权限
        req_b1 = dev_b.run("enroll", "request", invite["invite"], "--name", "dev-b", "--platform", "linux")
        req_b1_id = req_b1["record"]["request_id"]
        admin.run("enroll", "list")
        rej_b = admin.run("enroll", "reject", req_b1_id, "--reason", "未核对指纹")
        assert rej_b["record"]["status"] == "rejected" and rej_b["delivered"] is True, rej_b
        st_b = dev_b.run("enroll", "status")
        assert st_b["joined"] is False and st_b["record"]["status"] == "rejected", st_b
        assert st_b["record"]["reason"] == "未核对指纹", st_b
        denied_b = dev_b.exec_peer("admin", "echo", "must-fail", check=False)
        assert denied_b.returncode != 0, (denied_b.returncode, denied_b.stdout)
        print("通过  5. dev-b 被拒绝后正确回显原因且无任何访问权限")

        # 7. 发现服务宕机：dev-a 在线及重启后仍依靠缓存授权续连
        stop_process(disc_hosted)
        out4 = dev_a.exec_peer("admin", "echo", "netns-outage-live").stdout.strip()
        assert out4 == "netns-outage-live", out4
        dev_a.stop()
        dev_a.start()
        out5 = dev_a.exec_peer("admin", "echo", "netns-outage-restart").stdout.strip()
        assert out5 == "netns-outage-restart", out5
        print("通过  6. 发现服务宕机期间 dev-a 在线与重启后均依靠本地缓存授权续连")

        # 8. 发现服务迁移（hosted -> self-hosted）：network_id 不变，老设备不停服，新设备通过自建入网
        mig = admin.run("discovery", "migrate", SELF_URL)
        assert mig["discovery_url"] == SELF_URL and mig["pinned_ca_sha256"] is None, mig
        assert mig["published"] is True, mig
        invite_self = admin.run("enroll", "invite")
        assert invite_self["network_id"] == network_id, (invite_self["network_id"], network_id)
        assert invite_self["discovery_url"] == SELF_URL, invite_self

        # dev-a 在迁移后无需重申即可继续通信
        out6 = dev_a.exec_peer("admin", "echo", "netns-after-migrate").stdout.strip()
        assert out6 == "netns-after-migrate", out6

        # dev-b 使用迁移后的自建发现邀请重新申请并获批入网
        req_b2 = dev_b.run("enroll", "request", invite_self["invite"], "--name", "dev-b", "--platform", "linux")
        assert req_b2["record"]["provider_url"] == SELF_URL, req_b2
        admin.run("enroll", "list")
        admin.run("enroll", "approve", req_b2["record"]["request_id"])
        st_b2 = dev_b.run("enroll", "status", "--wait", "--timeout", "20")
        assert st_b2["joined"] is True and st_b2["record"]["status"] == "approved", st_b2
        out7 = dev_b.exec_peer("admin", "echo", "netns-b-via-self-hosted").stdout.strip()
        assert out7 == "netns-b-via-self-hosted", out7
        print("通过  7. 发现服务迁移至 self-hosted：network_id 不变、dev-a 不断联、dev-b 经新服务入网")

        # 9. 撤销 dev-b：必须 fail-closed（返回 105）并同步记录到队列与审计日志
        rev = admin.run("enroll", "revoke", "dev-b", "--reason", "设备下线")
        assert rev["name"] == "dev-b" and rev["roster_version"] >= 2, rev

        def dev_b_denied():
            p = dev_b.exec_peer("admin", "echo", "after-revoke", check=False)
            return p.returncode == 105

        wait("dev-b 撤销后 fail-closed（105）", dev_b_denied, within=20, interval=0.5)
        final_list = admin.run("enroll", "list")
        revoked_b = [r for r in final_list["records"] if r["request_id"] == req_b2["record"]["request_id"]]
        assert len(revoked_b) == 1 and revoked_b[0]["status"] == "revoked", final_list
        actions = {a["action"] for a in final_list["audit"]}
        for expected in ("requested", "approved", "rejected", "provider_migrated", "revoked"):
            assert expected in actions, (expected, actions)
        print("通过  8. dev-b 撤销后 fail-closed（105）且入网队列与审计日志覆盖全生命周期")

        # 10. 真实挂钟邀请过期验证 + R62 短加入码同端口兼容验证
        remaining_s = (short_invite["expires_at_ms"] / 1000.0) - time.time() + 1.5
        if remaining_s > 0:
            print(f"等待 {remaining_s:.1f}s 验证 60s 邀请真实挂钟过期...", flush=True)
            time.sleep(remaining_s)
        expired = dev_exp.run_raw("enroll", "request", short_invite["invite"], "--name", "dev-exp", "--platform", "linux")
        assert expired.returncode == 106, (expired.returncode, expired.stdout, expired.stderr)
        print("通过  9. 真实挂钟 60s 过期邀请被严格拦截（106）")

        # 验证 dev-exp 通过同一 self-hosted 服务上的 /pkarr 端点完成既有 R62 短码入网（不破坏 R62/R63）
        admin.stop()
        admin.start(rendezvous=f"{SELF_URL}/pkarr")
        join_info = dev_exp.run("join")
        short_code = join_info.get("short_code")
        assert short_code and "-" in short_code, join_info
        admin.run("device", "approve", short_code, "--name", "dev-exp")
        wait(
            "dev-exp 经同端口 /pkarr 短码入网并可执行",
            lambda: dev_exp.exec_peer("admin", "echo", "r62-compat", check=False).stdout.strip() == "r62-compat",
            within=25,
            interval=0.5,
        )
        print("通过 10. 既有 R62 短加入码经同一发现服务 `/pkarr/*` 路由回归通过")

    print("PASS(netns): R122/R123 Linux 网络命名空间端到端验收全部通过")
    return 0


if __name__ == "__main__":
    sys.exit(main())
