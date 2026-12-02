#!/usr/bin/env python3
"""Verify remote policy against two independent Linux service network namespaces.

Build `nexus` and the `nexus-fabric-iroh` example `local_relay`, then run this
script with `--bin` and `--relay-bin`. Requires Linux, iproute2, util-linux,
/dev/net/tun, and either unprivileged user namespaces or a capable root user.
All nodes, listeners, routes, and test traffic stay inside a private network namespace.
"""
# covers: R124, R125
import argparse
from contextlib import ExitStack
import json
import os
from pathlib import Path
import secrets
import select
from socketserver import StreamRequestHandler
import subprocess
import sys
import tempfile
import threading
import time

from android_enrollment_e2e import command, host_fixture, stop_process, wait_for
from android_proxy_fixtures import EchoTcp, EchoUdp, Socks5, TcpServer, UdpServer, read_exact, socks_address


TARGET = "managed"
SERVICES = ("worker-a.service", "worker-b.service")
HOST = "127.0.0.1"
DESTINATION = "198.51.100.5"
PROTOCOLS = ("tcp", "udp")
PARENT_NETNS_ENV = "NEXUS_LINUX_E2E_PARENT_NETNS"
PROBE_WORKER = """
from contextlib import ExitStack
import json
import socket
import sys

address = (sys.argv[1], int(sys.argv[2]))
with ExitStack() as stack:
    sessions = {}
    for line in sys.stdin:
        protocol, session, token = json.loads(line)
        try:
            key = (protocol, session)
            if key not in sessions:
                if protocol == "tcp":
                    sock = stack.enter_context(socket.create_connection(address, timeout=3))
                    reader = stack.enter_context(sock.makefile("rb"))
                else:
                    sock = stack.enter_context(socket.socket(socket.AF_INET, socket.SOCK_DGRAM))
                    sock.settimeout(3)
                    sock.connect(address)
                    reader = None
                sessions[key] = (sock, reader)
            sock, reader = sessions[key]
            if reader is not None:
                sock.sendall(token.encode() + b"\\n")
                reply = reader.readline(256).rstrip(b"\\n")
            else:
                sock.send(token.encode())
                reply = sock.recv(256)
            print(json.dumps({"reply": reply.decode()}), flush=True)
        except OSError as error:
            print(json.dumps({"error": type(error).__name__}), flush=True)
"""


class PersistentSocks5(Socks5):
    """Echo multiple TCP messages so policy changes can be tested on an existing flow."""

    def handle(self):
        self.request.settimeout(30)
        try:
            version, count = read_exact(self.rfile, 2)
            if version != 5 or 0 not in read_exact(self.rfile, count):
                return
            self.wfile.write(b"\x05\x00")
            _, method, _ = read_exact(self.rfile, 3)
            _, host, port = socks_address(self.rfile)
            if method == 1:
                self.reply(0)
                while line := self.rfile.readline(256):
                    data = line.rstrip(b"\n")
                    self.server.record("socks-tcp", (host, port), data)
                    self.wfile.write(b"socks-tcp:" + data + b"\n")
            elif method == 3:
                self.associate()
        except (EOFError, OSError, ValueError):
            return


def start_server(stack, server_type, bind, handler, events):
    server = stack.enter_context(server_type(bind, handler))
    server.record = lambda *event: events.append(event)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    stack.callback(server.shutdown)
    return server.server_address[1]


def start_process(stack, args, **kwargs):
    process = stack.enter_context(subprocess.Popen(args, **kwargs))
    stack.callback(stop_process, process)
    return process


class DelayedHttp(StreamRequestHandler):
    def handle(self):
        request = self.rfile.readline(256)
        for line in self.rfile:
            if line == b"\r\n":
                break
        self.server.record(request)
        time.sleep(self.server.delay)
        self.wfile.write(b"HTTP/1.1 204 No Content\r\nConnection: close\r\n\r\n")


def verify_probe_timings(stack, admin, target):
    observed = []
    for name, delay in (("fast", 0), ("delayed", 0.4)):
        requests = []
        server = stack.enter_context(TcpServer((HOST, 0), DelayedHttp))
        server.delay = delay
        server.record = requests.append
        threading.Thread(target=server.serve_forever, daemon=True).start()
        stack.callback(server.shutdown)
        target("publish", name, "--port", str(server.server_address[1]), "--proto", "http")
        target("service", "health-check", name, "--http-path", "/health")
        services = admin("manage", "state", TARGET, "--view", "services")["state"]["services"]["services"]
        assert any(service["service"] == name and service["ttfb_ms"] is None for service in services), services
        assert not requests, "reading service state caused a probe"
        sample = admin("manage", "probe", TARGET, name)["probe"]
        assert sample["reachable"] and sample["source"] == TARGET, sample
        assert 0 <= sample["connect_ms"] <= sample["ttfb_ms"], sample
        assert requests == [b"HEAD /health HTTP/1.1\r\n"], requests
        observed.append(sample["ttfb_ms"])
    assert observed[1] >= 380 and observed[1] - observed[0] >= 250, observed
    print(f"PASS(Linux netns): remote HTTP TTFB fast={observed[0]}ms delayed={observed[1]}ms", flush=True)


def verify_traffic_counters(stack, args, work, admin, target):
    payload = secrets.token_bytes(64 * 1024)

    class ServicePayload(StreamRequestHandler):
        def handle(self):
            self.wfile.write(payload)

    server = stack.enter_context(TcpServer((HOST, 0), ServicePayload))
    threading.Thread(target=server.serve_forever, daemon=True).start()
    stack.callback(server.shutdown)
    target("publish", "counted-transfer", "--port", str(server.server_address[1]))

    def counter():
        state = admin("manage", "state", TARGET, "--view", "traffic")["state"]["traffic"]
        measured = [row for row in state["counters"] if row["sent_bytes"] is not None]
        assert len(measured) == 1 and measured[0]["scope"] == "current_transport_paths", state
        return measured[0]

    before = counter()
    received = subprocess.run(
        [str(args.bin), "--data-dir", str(work / "admin"), "connect", f"{TARGET}/counted-transfer"],
        input=b"", check=True, capture_output=True, timeout=20,
    )
    assert received.stdout == payload, len(received.stdout)
    time.sleep(0.15)
    after = counter()
    assert after["peer"] == before["peer"], (before, after)
    assert after["sent_bytes"] - before["sent_bytes"] >= len(payload), (before, after)
    assert after["sample_interval_ms"] and after["sent_bytes_per_sec"] > 0, after
    print(f"PASS(Linux netns): {len(payload)} application bytes accounted for on the target's peer paths", flush=True)


def read_line(process):
    if not select.select([process.stdout], [], [], 10)[0]:
        raise RuntimeError(f"no response from fixture process {process.pid}")
    result = process.stdout.readline()
    if not result:
        raise RuntimeError(f"fixture process {process.pid} closed its output")
    return result


def service_namespace(stack):
    holder = start_process(
        stack,
        ["unshare", "--net", "--", "sh", "-ec", "ip link set lo up; echo ready; exec sleep infinity"],
        stdout=subprocess.PIPE, text=True,
    )
    assert read_line(holder).strip() == "ready"
    return Path(f"/proc/{holder.pid}/ns/net")


class Probe:
    def __init__(self, stack, namespace, echo_port):
        self.address = (DESTINATION, echo_port)
        self.process = start_process(
            stack, ["nsenter", f"--net={namespace}", "--", sys.executable, "-u", "-c",
                    PROBE_WORKER, DESTINATION, str(echo_port)],
            stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True,
        )

    def verify(self, protocol, session, expected, events):
        token = secrets.token_hex(12)
        self.process.stdin.write(json.dumps([protocol, session, token]) + "\n")
        self.process.stdin.flush()
        result = json.loads(read_line(self.process))
        detail = (protocol, session, expected, result)
        wanted = []
        if expected is None:
            if protocol == "tcp":
                assert result == {"reply": ""} or result.get("error") in (
                    "BrokenPipeError", "ConnectionRefusedError", "ConnectionResetError",
                ), detail
            else:
                assert result.get("error") in ("TimeoutError", "ConnectionRefusedError"), detail
        else:
            prefix = "direct" if expected == "direct" else "socks"
            assert result == {"reply": f"{prefix}-{protocol}:{token}"}, detail
            wanted.append((expected, f"{prefix}-{protocol}", None if expected == "direct" else self.address))
        captures = [
            (egress, kind, address)
            for egress, records in events.items()
            for kind, address, data in list(records)
            if data == token.encode()
        ]
        assert captures == wanted, (detail, captures)


def target_cli(data, binary):
    base = [str(binary), "--data-dir", str(data)]

    def call(*args):
        return json.loads(command(*base, *args, "--json", timeout=45))

    return base, call


def publish(admin, policy, routes, revision, work, label, closes_flows=False):
    config = {**policy, "app_routes": [
        {"selector": {"linux_service": service}, "action": {"route": outbound}}
        for service, outbound in zip(SERVICES, routes, strict=True)
    ]}
    candidate = work / f"{label}.json"
    candidate.write_text(json.dumps(config), encoding="utf-8")
    preview = admin("manage", "preview", TARGET, str(candidate), "--expected-revision", str(revision))
    assert preview["preview"]["activation"] == "hot_update", preview
    assert preview["preview"]["closes_disallowed_flows"] is closes_flows, preview
    receipt_file = work / f"{label}-preview.json"
    receipt_file.write_text(json.dumps(preview), encoding="utf-8")
    receipt = admin("manage", "apply", TARGET, str(candidate), "--preview", str(receipt_file))["operation"]
    assert receipt["status"] == "applied" and receipt["active_revision"] == revision + 1, receipt
    return receipt


def verify_pair(probes, session, egresses, events):
    for probe, egress in zip(probes, egresses, strict=True):
        for protocol in PROTOCOLS:
            probe.verify(protocol, session, egress, events)


def tunnel_ifindex(namespace):
    links = command("nsenter", f"--net={namespace}", "--", "ip", "-j", "link", "show", "nexus-managed")
    return json.loads(links)[0]["ifindex"]


def run(args, work):
    for key in ("NEXUS_AGENT", "NEXUS_AGENT_SOCKET"):
        os.environ.pop(key, None)
    command("ip", "link", "set", "lo", "up")
    command("ip", "addr", "add", f"{DESTINATION}/32", "dev", "lo")
    with ExitStack() as stack:
        namespaces = [service_namespace(stack) for _ in SERVICES]
        assert len({namespace.stat().st_ino for namespace in namespaces}) == len(SERVICES)
        events = {"first": [], "second": [], "direct": []}
        socks = [
            {"Socks5": f"{HOST}:{start_server(stack, TcpServer, (HOST, 0), PersistentSocks5, events[egress])}"}
            for egress in ("first", "second")
        ]
        echo = start_server(stack, TcpServer, (DESTINATION, 0), EchoTcp, events["direct"])
        start_server(stack, UdpServer, (DESTINATION, echo), EchoUdp, events["direct"])
        relay, discovery, admin, _ = host_fixture(stack, args, work, "nexus-linux-remote")
        base, target = target_cli(work / TARGET, args.bin)
        bindings = []
        for unit, ns in zip(SERVICES, namespaces, strict=True):
            bindings.extend(["--managed-service", f"{unit}={ns}"])
        with (work / f"{TARGET}.log").open("w", encoding="utf-8") as log:
            daemon = start_process(
                stack, [*base, "daemon", "--name", TARGET, "--relay", relay, "--no-discovery",
                        "--rendezvous", "disabled", *bindings],
                stdout=log, stderr=log,
            )

        def daemon_ready():
            if daemon.poll() is not None:
                raise SystemExit(f"{TARGET} daemon exited with {daemon.returncode}")
            return (work / TARGET / "ctl.sock").is_socket()

        wait_for(f"{TARGET} daemon control socket", daemon_ready, timeout=20)
        tun_devices = [tunnel_ifindex(ns) for ns in namespaces]
        probes = [Probe(stack, ns, echo) for ns in namespaces]
        invite = admin("enroll", "invite", "--discovery", discovery)
        pending = target("enroll", "request", invite["invite"], "--name", TARGET, "--platform", "linux")
        admin("enroll", "approve", pending["record"]["request_id"])
        assert target("enroll", "status", "--wait", "--timeout", "30")["joined"]
        wait_for(f"{TARGET} is online", lambda: admin("status", TARGET).get("online"), timeout=45)

        manager = [str(args.bin), "--data-dir", str(work / "admin"), "manage"]
        denied = subprocess.run([*manager, "capabilities", TARGET, "--json"],
                                capture_output=True, text=True, timeout=45)
        assert denied.returncode == 105, (denied.returncode, denied.stderr)
        target("manage", "grant", "admin", "--scope", "read-state", "--scope", "read-diagnostics",
               "--scope", "read-policy", "--scope", "write-policy", "--scope", "probe")
        features = admin("manage", "capabilities", TARGET)["capabilities"]
        capability = features["app_routing"]
        assert features["platform"] == "linux", features
        assert capability["selectors"] == ["linux_service"] and capability["readiness"] == "ready", capability
        assert capability["tcp"] and capability["udp"], capability
        verify_probe_timings(stack, admin, target)
        verify_traffic_counters(stack, args, work, admin, target)
        apps = admin("manage", "state", TARGET, "--view", "applications")["state"]["applications"]["apps"]
        assert {app["selector"]["linux_service"] for app in apps if app["visible_or_managed"]} == set(SERVICES), apps

        verify_pair(probes, "baseline", ("direct", "direct"), events)
        snapshot = admin("manage", "policy", TARGET)["policy"]
        config = snapshot["config"]
        first = publish(admin, config, socks, snapshot["active_revision"], work, "initial")
        verify_pair(probes, "initial", ("first", "second"), events)
        flow_page = admin("manage", "state", TARGET, "--view", "flows")["state"]["flows"]
        cursor = flow_page["next_cursor"]
        swapped = publish(admin, config, socks[::-1], first["active_revision"], work, "swap")
        verify_pair(probes, "initial", ("first", "second"), events)
        verify_pair(probes, "swapped", ("second", "first"), events)
        incremental = admin("manage", "state", TARGET, "--view", "flows", "--cursor", cursor)["state"]["flows"]
        assert not incremental["gap"] and incremental["flows"], incremental
        previous_ids = {flow["flow_id"] for flow in flow_page["flows"]}
        assert previous_ids.isdisjoint(flow["flow_id"] for flow in incremental["flows"]), incremental
        rejected = publish(admin, config, ("Reject", socks[0]), swapped["active_revision"], work, "reject",
                           closes_flows=True)
        verify_pair(probes, "initial", (None, "second"), events)
        verify_pair(probes, "swapped", (None, "first"), events)
        verify_pair(probes, "after-reject", (None, "first"), events)

        assert [tunnel_ifindex(ns) for ns in namespaces] == tun_devices, "policy publication replaced a TUN device"
        flows = admin("manage", "state", TARGET, "--view", "flows")["state"]["flows"]["flows"]
        observed = {(flow["app_id"], flow["protocol"]) for flow in flows if flow["ingress"] == "tun"}
        assert observed >= {(service, protocol) for service in SERVICES for protocol in PROTOCOLS}, flows
        canceled = {(flow["app_id"], flow["protocol"]) for flow in flows if flow["error_code"] == "policy_changed"}
        assert canceled == {(SERVICES[0], protocol) for protocol in PROTOCOLS}, flows
        log = admin("manage", "events", TARGET)["events"]
        assert all(any(item["operation_id"] == receipt["operation_id"] and
                       item["active_revision"] == receipt["active_revision"] for item in log["items"])
                   for receipt in (first, swapped, rejected)), log
        target("manage", "revoke", "admin")
        denied = subprocess.run([*manager, "events", TARGET, "--json"],
                                capture_output=True, text=True, timeout=45)
        assert denied.returncode == 105, (denied.returncode, denied.stderr)
        stop_process(daemon)
        assert daemon.returncode == 0, f"{TARGET} daemon exited with {daemon.returncode}"
    print("PASS(Linux netns): two managed services, TCP/UDP egress, live swap, selective rejection, and revocation")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--bin", required=True, type=Path)
    parser.add_argument("--relay-bin", required=True, type=Path)
    args = parser.parse_args()
    args.bin = args.bin.resolve(strict=True)
    args.relay_bin = args.relay_bin.resolve(strict=True)
    args.relay_host = HOST
    current = os.readlink("/proc/self/ns/net")
    parent = os.environ.pop(PARENT_NETNS_ENV, None)
    if parent is None:
        user_namespace = [] if os.geteuid() == 0 else ["--user", "--map-root-user"]
        env = {**os.environ, PARENT_NETNS_ENV: current}
        os.execvpe("unshare", ["unshare", *user_namespace, "--net", "--", sys.executable,
                               str(Path(__file__).resolve()), *sys.argv[1:]], env)
    if current == parent:
        raise RuntimeError("the fixture must run in a private network namespace")
    with tempfile.TemporaryDirectory(prefix="nexus-linux-remote-") as scratch:
        work = Path(scratch)
        try:
            run(args, work)
        except (Exception, SystemExit):
            for log in sorted(work.glob("*.log")):
                print(f"\n{log.name}\n{log.read_text(encoding='utf-8', errors='replace')[:16000]}", file=sys.stderr)
            raise


if __name__ == "__main__":
    main()
