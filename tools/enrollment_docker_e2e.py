#!/usr/bin/env python3
"""设备审批入网与自建发现服务的 Docker 容器隔离端到端验收（R122、R123）。

在独立 Docker 网桥网络中启动完全隔离的容器：
  - disc-1 / disc-2：运行 `nexus discovery serve --listen 0.0.0.0:8080 --mode self-hosted`
  - admin          ：网络创建与管理员容器
  - joiner         ：待审批入网设备容器

验证：compose 配置校验、发现服务健康/防枚举、建网、邀请、幂等申请、SAS/指纹核对、审批入网、
防重放、跨容器 exec、容器重启续连、发现容器停机期间缓存授权续连、跨发现容器迁移、撤销 fail-closed。

用法：python3 tools/enrollment_docker_e2e.py --bin /var/tmp/nexus-target/debug/nexus [--image ubuntu:24.04]
"""
# covers: R122, R123
import argparse
from contextlib import ExitStack
import json
import os
from pathlib import Path
import subprocess
import sys
import time
import uuid

ROOT = Path(__file__).resolve().parent.parent


def sh(*args, check=True, timeout=120):
    res = subprocess.run(args, capture_output=True, text=True, timeout=timeout)
    if check and res.returncode != 0:
        raise SystemExit(
            f"命令失败（{res.returncode}）：{' '.join(map(str, args))}\nSTDOUT: {res.stdout}\nSTDERR: {res.stderr}"
        )
    return res


def wait(what, pred, within=45.0, interval=0.4):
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


def container_ip(name, network):
    out = sh(
        "docker", "inspect", "-f",
        f"{{{{(index .NetworkSettings.Networks \"{network}\").IPAddress}}}}",
        name,
    ).stdout.strip()
    if not out:
        raise RuntimeError(f"容器 {name} 尚未分配 IP")
    return out


def d_nexus_raw(container, *args, timeout=45):
    return subprocess.run(
        ["docker", "exec", container, "/usr/local/bin/nexus", "--data-dir", "/var/lib/nexus", *args, "--json"],
        capture_output=True,
        text=True,
        timeout=timeout,
    )


def d_nexus(container, *args, timeout=45):
    p = d_nexus_raw(container, *args, timeout=timeout)
    if p.returncode != 0:
        raise SystemExit(
            f"{container}$ nexus {' '.join(args)} 失败（{p.returncode}）\nSTDOUT: {p.stdout}\nSTDERR: {p.stderr}"
        )
    return json.loads(p.stdout) if p.stdout.strip().startswith("{") else p.stdout


def d_exec_peer(container, peer, *cmd, check=True, timeout=45):
    p = subprocess.run(
        ["docker", "exec", container, "/usr/local/bin/nexus", "--data-dir", "/var/lib/nexus", "exec", peer, "--", *cmd],
        capture_output=True,
        text=True,
        timeout=timeout,
    )
    if check and p.returncode != 0:
        raise SystemExit(
            f"{container}$ nexus exec {peer} -- {' '.join(cmd)} 失败（{p.returncode}）\nSTDOUT: {p.stdout}\nSTDERR: {p.stderr}"
        )
    return p


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--bin", required=True, help="与容器 glibc 匹配的 nexus 可执行文件路径")
    parser.add_argument("--image", default="ubuntu:24.04", help="用于运行隔离容器的轻量基础镜像")
    args = parser.parse_args()
    binary = os.path.abspath(args.bin)
    if not os.path.isfile(binary):
        raise SystemExit(f"找不到可执行文件：{binary}")

    # 校验 deploy/discovery/docker-compose.yml（若宿主装有 docker compose 插件）
    compose_check = sh("docker", "compose", "version", check=False)
    if compose_check.returncode == 0:
        sh("docker", "compose", "-f", str(ROOT / "deploy/discovery/docker-compose.yml"), "config", "-q")
        print("通过  0. deploy/discovery/docker-compose.yml 配置语法校验通过")
    else:
        print("提示  宿主未安装 docker compose 插件，跳过 compose 校验，继续容器实测")

    run_id = uuid.uuid4().hex[:8]
    network = f"nexus-enroll-net-{run_id}"
    disc1 = f"nexus-disc1-{run_id}"
    disc2 = f"nexus-disc2-{run_id}"
    admin = f"nexus-admin-{run_id}"
    joiner = f"nexus-joiner-{run_id}"

    with ExitStack() as stack:
        sh("docker", "network", "create", network)
        stack.callback(sh, "docker", "network", "rm", network, check=False)

        def start_container(name, *cmd):
            sh(
                "docker", "run", "-d",
                "--name", name,
                "--network", network,
                "-v", f"{binary}:/usr/local/bin/nexus:ro",
                args.image,
                *cmd,
            )
            stack.callback(sh, "docker", "rm", "-f", name, check=False)

        start_container(disc1, "/usr/local/bin/nexus", "discovery", "serve", "--listen", "0.0.0.0:8080", "--mode", "self-hosted")
        start_container(disc2, "/usr/local/bin/nexus", "discovery", "serve", "--listen", "0.0.0.0:8080", "--mode", "self-hosted")
        start_container(
            admin, "/usr/local/bin/nexus", "--data-dir", "/var/lib/nexus",
            "daemon", "--name", "admin", "--relay", "disabled", "--no-discovery", "--rendezvous", "disabled",
        )
        start_container(
            joiner, "/usr/local/bin/nexus", "--data-dir", "/var/lib/nexus",
            "daemon", "--name", "joiner", "--relay", "disabled", "--no-discovery", "--rendezvous", "disabled",
        )

        disc1_url = f"http://{container_ip(disc1, network)}:8080"
        disc2_url = f"http://{container_ip(disc2, network)}:8080"

        for cname in (admin, joiner):
            wait(
                f"容器 {cname} 控制套接字就绪",
                lambda c=cname: sh("docker", "exec", c, "test", "-S", "/var/lib/nexus/ctl.sock", check=False).returncode == 0,
                within=30,
            )

        # 用宿主机直接探活两个容器的发现服务端口（容器桥接地址对宿主直达）
        import urllib.error
        import urllib.request

        def http_get(url):
            try:
                with urllib.request.urlopen(url, timeout=5) as r:
                    return r.status, r.read().decode("utf-8", "replace")
            except urllib.error.HTTPError as e:
                return e.code, e.read().decode("utf-8", "replace")

        wait("disc-1 /v1/health", lambda: http_get(f"{disc1_url}/v1/health")[0] == 200, within=20)
        wait("disc-2 /v1/health", lambda: http_get(f"{disc2_url}/v1/health")[0] == 200, within=20)
        assert http_get(f"{disc1_url}/v1/networks")[0] == 404
        assert http_get(f"{disc1_url}/v1/networks/{'0' * 64}/requests")[0] == 401
        print("通过  1. 双隔离发现容器（self-hosted）健康检查与防枚举通过")

        # 建网 + 生成邀请 + 幂等申请 + 审批入网 + 防重放 + 双向 exec
        d_nexus(admin, "init", "--name", "admin")
        inv = d_nexus(admin, "enroll", "invite", "--discovery", disc1_url)
        net_id = inv["network_id"]
        r1 = d_nexus(joiner, "enroll", "request", inv["invite"], "--name", "joiner", "--platform", "linux")
        r2 = d_nexus(joiner, "enroll", "request", inv["invite"], "--name", "joiner", "--platform", "linux")
        req_id = r1["record"]["request_id"]
        assert r2["record"]["request_id"] == req_id and r2["record"]["challenge_sas"] == r1["record"]["challenge_sas"]

        listed = d_nexus(admin, "enroll", "list")
        match = [x for x in listed["records"] if x["request_id"] == req_id]
        assert len(match) == 1 and match[0]["challenge_sas"] == r1["record"]["challenge_sas"]
        assert match[0]["fingerprint"] == r1["record"]["fingerprint"]

        d_nexus(admin, "enroll", "approve", req_id)
        replay = d_nexus_raw(admin, "enroll", "approve", req_id)
        assert replay.returncode == 106, (replay.returncode, replay.stdout, replay.stderr)

        st = d_nexus(joiner, "enroll", "status", "--wait", "--timeout", "20")
        assert st["joined"] is True and st["record"]["status"] == "approved", st
        assert d_exec_peer(joiner, "admin", "echo", "docker-j2a").stdout.strip() == "docker-j2a"
        assert d_exec_peer(admin, "joiner", "echo", "docker-a2j").stdout.strip() == "docker-a2j"
        print("通过  2. 容器间建网、幂等申请、审批自动入网、防重放与双向执行通过")

        # 容器重启续连（无需重新审批）
        sh("docker", "restart", joiner)
        wait(
            "joiner 重启后控制套接字就绪",
            lambda: sh("docker", "exec", joiner, "test", "-S", "/var/lib/nexus/ctl.sock", check=False).returncode == 0,
            within=30,
        )
        assert d_exec_peer(joiner, "admin", "echo", "docker-after-restart").stdout.strip() == "docker-after-restart"
        print("通过  3. joiner 容器重启后无需重申直接续连")

        # 停止 disc-1 容器，验证缓存授权持续有效
        sh("docker", "stop", disc1)
        assert d_exec_peer(joiner, "admin", "echo", "docker-disc-down").stdout.strip() == "docker-disc-down"
        print("通过  4. 发现容器停机期间 joiner 凭本地缓存授权持续通信")

        # 迁移到 disc-2：network_id 不变，joiner 不断联
        mig = d_nexus(admin, "discovery", "migrate", disc2_url)
        assert mig["discovery_url"] == disc2_url and mig["published"] is True, mig
        inv2 = d_nexus(admin, "enroll", "invite")
        assert inv2["network_id"] == net_id and inv2["discovery_url"] == disc2_url, inv2
        assert d_exec_peer(joiner, "admin", "echo", "docker-after-migrate").stdout.strip() == "docker-after-migrate"
        print("通过  5. 跨发现容器迁移后 network_id 不变且现有设备不断联")

        # 撤销 joiner：必须 fail-closed（105）
        rev = d_nexus(admin, "enroll", "revoke", "joiner", "--reason", "容器退役")
        assert rev["name"] == "joiner" and rev["roster_version"] >= 2, rev
        wait(
            "joiner 撤销后 fail-closed（105）",
            lambda: d_exec_peer(joiner, "admin", "echo", "denied", check=False).returncode == 105,
            within=20,
            interval=0.5,
        )
        final_list = d_nexus(admin, "enroll", "list")
        rev_rec = [x for x in final_list["records"] if x["request_id"] == req_id]
        assert len(rev_rec) == 1 and rev_rec[0]["status"] == "revoked", final_list
        print("通过  6. joiner 撤销后 fail-closed（105）且入网记录同步标记为 revoked")

    print("PASS(container): R122/R123 Docker 容器隔离端到端验收全部通过")
    return 0


if __name__ == "__main__":
    sys.exit(main())
