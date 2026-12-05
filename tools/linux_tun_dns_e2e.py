#!/usr/bin/env python3
"""Verify DNS policy through actual Linux TUN sockets in a disposable namespace."""
# covers: R105, R121, R155

import argparse
import contextlib
from pathlib import Path
import os
import secrets
import socket
import struct
import subprocess
import tempfile
import time


def skip_name(wire, offset):
    while wire[offset]:
        length = wire[offset]
        if length & 0xc0 == 0xc0:
            return offset + 2
        assert length <= 63, "invalid DNS label"
        offset += 1 + length
    return offset + 1


def dns_udp(name, rrtype, *, with_record=False):
    transaction = secrets.randbits(16)
    question = b"".join(bytes([len(part)]) + part.encode("ascii") for part in name.split(".")) + b"\0"
    wire = struct.pack("!6H", transaction, 0x0100, 1, 0, 0, 0) + question + struct.pack("!2H", rrtype, 1)
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as stream:
        stream.settimeout(5)
        stream.connect(("198.18.0.2", 53))
        stream.send(wire)
        peer = stream.recv(4096)
    returned, flags, _, count, _, _ = struct.unpack("!6H", peer[:12])
    assert returned == transaction and flags & 0x8000, "not a response to the original DNS query"
    if not with_record:
        return flags & 0xF, count
    assert flags & 0xF == 0 and count == 1, "override must provide one answer"
    answer = skip_name(peer, 12) + 4
    fields = skip_name(peer, answer)
    response_type, response_class, ttl, size = struct.unpack("!HHIH", peer[fields:fields + 10])
    assert response_type == rrtype and response_class == 1
    address = socket.inet_ntop(socket.AF_INET if rrtype == 1 else socket.AF_INET6, peer[fields + 10:fields + 10 + size])
    return address, ttl


def stop(process):
    process.terminate()
    try:
        process.wait(timeout=5)
    except subprocess.TimeoutExpired:
        process.kill()
        process.wait(timeout=5)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--bin", required=True, type=Path)
    args = parser.parse_args()
    # Even root must run in a separate netns. Do not change the user's resolver or routes.
    if os.stat("/proc/self/ns/net").st_ino == os.stat("/proc/1/ns/net").st_ino:
        parser.error("requires a disposable unshare --net namespace")
    socket_path = "/tmp/no-nexus-fixture-dbus"
    env = {k: v for k, v in os.environ.items() if not k.startswith("NEXUS_")}
    env["DBUS_SYSTEM_BUS_ADDRESS"] = "unix:path=" + socket_path
    subprocess.run(["ip", "link", "set", "lo", "up"], check=True, env=env)
    with tempfile.TemporaryDirectory(prefix="nexus-tun-dns-") as work, contextlib.ExitStack() as done:
        base = [str(args.bin.resolve(strict=True)), "--data-dir", work]
        log = done.enter_context(tempfile.TemporaryFile(mode="w+"))
        node = subprocess.Popen([*base, "daemon", "--local-only", "--name", "dns-fixture", "--tun", "nx-dns-test"],
                                env=env, stdout=log, stderr=log)
        done.callback(stop, node)
        deadline = time.monotonic() + 25
        while not (Path(work) / "ctl.sock").is_socket():
            if node.poll() is not None or time.monotonic() >= deadline:
                log.seek(0)
                raise RuntimeError("TUN fixture did not start: " + log.read()[-2048:])
            time.sleep(0.2)

        def cli(*command):
            result = subprocess.run([*base, *command, "--json"], capture_output=True, text=True, env=env, timeout=10)
            assert result.returncode == 0, result.stderr

        assert dns_udp("web.unknown-device.internal", 1) == (3, 0)
        cli("dns", "add", "--id", "fixture-rule", "--domain-exact", "tracker.example.test", "--block")
        for rrtype in (1, 28):
            assert dns_udp("tracker.example.test", rrtype) == (3, 0)
        cli("dns", "rm", "fixture-rule")
        cli("dns", "add", "--id", "fixture-rule", "--domain-exact", "tracker.example.test", "--nodata")
        for rrtype in (1, 28):
            assert dns_udp("tracker.example.test", rrtype) == (0, 0)
        cli("dns", "add", "--id", "fixture-rewrite", "--domain-exact", "demo.example.test", "--override", "2001:db8::10", "--ttl", "45")
        assert dns_udp("demo.example.test", 28, with_record=True) == ("2001:db8::10", 45)
        assert dns_udp("demo.example.test", 1) == (0, 0), "do not turn an IPv6 answer into an A record"
        assert dns_udp("web.unknown-device.internal", 1) == (3, 0)
    print("PASS(linux TUN): actual A/AAAA observe NXDOMAIN, NODATA and exact AAAA override with TTL")


if __name__ == "__main__":
    main()
