#!/usr/bin/env python3
"""Observable device enrollment through real CLI daemons and HTTP discovery."""
# covers: R122, R123

import argparse
from contextlib import ExitStack
import json
import os
from pathlib import Path
import subprocess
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


def provider(stack, binary, work, label):
    path = work / f"{label}.log"
    with path.open("w") as log:
        process = subprocess.Popen([binary, "--listen", "127.0.0.1:0"], stdout=log, stderr=subprocess.DEVNULL)
    stack.callback(stop, process)

    def endpoint():
        if process.poll() is not None:
            raise RuntimeError("发现服务退出")
        value = path.read_text().strip()
        if value:
            address = urlsplit(value)
            if address.scheme == "http" and address.hostname == "127.0.0.1" and address.port:
                return value
        return None

    return process, wait_for("发现服务开始监听", endpoint)


class Node:
    def __init__(self, stack, binary, work, name, official=None):
        self.stack = stack
        self.directory = work / name
        self.directory.mkdir()
        self.command = [binary, "--data-dir", self.directory]
        self.environment = os.environ.copy()
        for variable in ("NEXUS_AGENT", "NEXUS_AGENT_SOCKET", "NEXUS_OFFICIAL_DISCOVERY_URL"):
            self.environment.pop(variable, None)
        self.environment["NEXUS_AGENT_SOCKET"] = str(self.directory / "agent.sock")
        if official is not None:
            self.environment["NEXUS_OFFICIAL_DISCOVERY_URL"] = official
        self.name = name
        self.start()

    def start(self):
        self.process = subprocess.Popen([*self.command, "daemon", "--name", self.name, "--local-only"],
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


def run_mode(binary, discovery, work, mode, record):
    with ExitStack() as stack:
        relay, endpoint = provider(stack, discovery, work, mode)
        admin = Node(stack, binary, work, "owner", endpoint if mode == "official" else None)
        guest = Node(stack, binary, work, "phone")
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

        _, replacement = provider(stack, discovery, work, "replacement")
        previous = admin.run("status")["node_id"]
        admin.run("enroll", "configure", replacement)
        denied = Node(stack, binary, work, "denied")
        request_id = verify_request(admin, denied, mode)
        admin.run("enroll", "reject", request_id)

        def rejected():
            status = denied.run("enroll", "status")
            return not status["joined"] and (status["request"] or {}).get("state") == "rejected"

        wait_for("新入口传递拒绝状态", rejected)
        if admin.run("status")["node_id"] != previous or not guest.run("status", "owner")["online"]:
            raise RuntimeError("更换发现入口意外影响了既有身份或连接")
        record("切换入口保留网络身份和成员，拒绝通过同一协议送达")

        expired = Node(stack, binary, work, "expired")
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
    args = parser.parse_args()
    binary, discovery = args.nexus.resolve(strict=True), args.discovery.resolve(strict=True)
    evidence = {"environment": "local real processes", "modes": {}}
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
                    run_mode(binary, discovery, Path(work), mode, record)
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
