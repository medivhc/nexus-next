#!/usr/bin/env python3
"""Booted Android fixture: confirm the cross-compiled clash-rs executable, not VPN/TUN."""
import argparse
import asyncio
import json
from pathlib import Path
import shlex
import socket
import struct
import tempfile
import uuid

from unified_clash_single_engine_e2e import Datagram, close, read_addr

HOST = "127.0.0.1"
ALIAS = "10.0.2.2"  # Android Emulator maps this to the runner's loopback.
PAYLOAD = b"nexus-android-fixed"


def address(port):
    return b"\x01" + socket.inet_aton(ALIAS) + struct.pack("!H", port)


async def tagged_upstream(tag, destination, hits):
    async def session(reader, writer):
        udp = None
        try:
            assert await reader.readexactly(1) == b"\x05"
            n_methods = (await reader.readexactly(1))[0]
            assert 0 in await reader.readexactly(n_methods)
            writer.write(b"\x05\x00")
            await writer.drain()
            version, command, reserved = await reader.readexactly(3)
            assert (version, reserved) == (5, 0)
            target = await read_addr(reader)
            if command == 1:
                assert target == (ALIAS, destination), target
                writer.write(b"\x05\x00\x00" + address(destination))
                await writer.drain()
                assert await reader.readexactly(len(PAYLOAD)) == PAYLOAD
                hits[tag, "tcp"] = hits.get((tag, "tcp"), 0) + 1
                writer.write(tag.encode() + PAYLOAD)
                await writer.drain()
            elif command == 3:
                header = bytes(3) + address(destination)

                def receive(transport, packet, peer):
                    assert packet == header + PAYLOAD, packet
                    hits[tag, "udp"] = hits.get((tag, "udp"), 0) + 1
                    transport.sendto(header + tag.encode() + PAYLOAD, peer)

                udp, _ = await asyncio.get_running_loop().create_datagram_endpoint(
                    lambda: Datagram(receive), local_addr=(HOST, 0)
                )
                associate = address(udp.get_extra_info("sockname")[1])
                writer.write(b"\x05\x00\x00" + associate)
                await writer.drain()
                await reader.read()
            else:
                raise AssertionError(f"unexpected command: {command}")
        except (asyncio.IncompleteReadError, OSError):
            pass
        finally:
            if udp is not None:
                udp.close()
            await close(writer)

    return await asyncio.start_server(session, HOST, 0)


async def verify(args):
    direct = {"tcp": 0, "udp": 0}
    hits = {}
    # The branch workflow runs on a fresh, single-use emulator.
    listeners = {"A": 27181, "B": 27182, "MISSING": 27183}
    remote = f"/data/local/tmp/nexus-engine-{uuid.uuid4().hex}"
    pid = None

    async def adb(*command, expect=0, deadline=20):
        process = await asyncio.create_subprocess_exec(
            "adb", "-s", args.serial, *command,
            stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.PIPE,
        )
        try:
            out, err = await asyncio.wait_for(process.communicate(), deadline)
        except TimeoutError:
            process.kill()
            await process.wait()
            raise
        stdout, stderr = out.decode(errors="replace").strip(), err.decode(errors="replace").strip()
        assert process.returncode == expect, (command, process.returncode, stdout, stderr)
        return stdout

    async def mark_direct_tcp(reader, writer):
        direct["tcp"] += 1
        try:
            if await reader.readexactly(len(PAYLOAD)) == PAYLOAD:
                writer.write(b"D" + PAYLOAD)
                await writer.drain()
        except (OSError, asyncio.IncompleteReadError):
            pass
        finally:
            await close(writer)

    def mark_direct_udp(transport, packet, peer):
        direct["udp"] += 1
        transport.sendto(b"D" + packet, peer)

    target = await asyncio.start_server(mark_direct_tcp, HOST, 0)
    destination = target.sockets[0].getsockname()[1]
    sentinel, _ = await asyncio.get_running_loop().create_datagram_endpoint(
        lambda: Datagram(mark_direct_udp), local_addr=(HOST, destination)
    )
    upstreams = {tag: await tagged_upstream(tag, destination, hits) for tag in ("A", "B")}

    def upstream_port(tag):
        return upstreams[tag].sockets[0].getsockname()[1]

    with tempfile.TemporaryDirectory(prefix="android-engine-") as directory:
        config = Path(directory) / "config.yaml"
        config.write_text(json.dumps({
            "mode": "direct",  # An unintended fallback would hit the direct sentinel.
            "allow-lan": False, "dns": {"enable": False}, "tun": {"enable": False},
            "proxies": [{"name": t, "type": "socks5", "server": ALIAS,
                         "port": upstream_port(t), "udp": True} for t in upstreams],
            "listeners": [{"name": f"nexus-{t}", "type": "socks", "listen": HOST,
                           "port": port, "udp": True, "fixed-outbound": t}
                          for t, port in listeners.items()],
        }))
        try:
            assert await adb("shell", "getprop", "ro.product.cpu.abi") == "x86_64"
            await adb("shell", "mkdir", "-m", "700", remote)
            for local, name in [(args.engine, "engine"), (args.probe, "probe"), (config, "config.yaml")]:
                await adb("push", str(local), f"{remote}/{name}")
            await adb("shell", "chmod", "700", f"{remote}/engine", f"{remote}/probe")
            assert await adb("shell", f"{remote}/engine", "--nexus-fixed-outbound-v1") == "nexus-fixed-outbound-v1"
            # sys.boot_completed may precede guest network readiness. Require
            # real echo from both sentinels before starting the engine.
            for proto in ("tcp", "udp"):
                for attempt in range(16):
                    try:
                        assert await adb("shell", f"{remote}/probe", f"direct-{proto}", "1", ALIAS,
                                         str(destination), deadline=5) == "D"
                        break
                    except (AssertionError, TimeoutError):
                        if attempt == 15:
                            print(f"Guest {proto} sentinel did not respond; host hit counts: {direct}", flush=True)
                            for subcommand in ("address", "route", "rule"):
                                try:
                                    print(await adb("shell", "ip", subcommand, deadline=5), flush=True)
                                except (AssertionError, TimeoutError) as exc:
                                    print(f"Guest ip {subcommand}: {exc}", flush=True)
                            raise
                        await asyncio.sleep(1)
            assert all(v > 0 for v in direct.values()), direct
            baseline = dict(direct)
            start = f"cd {shlex.quote(remote)} && (./engine --strict-config -d . -f config.yaml </dev/null >engine.log 2>&1 & echo $!)"
            pid = int(await adb("shell", start))

            async def is_ready():
                try:
                    return (await adb("shell", "cat", f"/proc/{pid}/comm")) == "engine"
                except AssertionError:
                    return False

            for _ in range(20):
                if await is_ready():
                    try:
                        await adb("shell", f"{remote}/probe", "tcp", str(listeners["A"]), ALIAS, str(destination))
                        break
                    except AssertionError:
                        pass
                await asyncio.sleep(0.2)
            else:
                raise AssertionError("Android engine did not become ready")
            assert hits.pop(("A", "tcp"), 0) == 1, hits

            async def probe(tag, proto, expected=None, code=0):
                out = await adb("shell", f"{remote}/probe", proto, str(listeners[tag]),
                                ALIAS, str(destination), expect=code)
                assert out == (expected or ""), (tag, proto, out)

            await asyncio.gather(*(probe(tag, proto, tag) for tag in ("A", "B") for proto in ("tcp", "udp")))
            assert hits == {(tag, proto): 1 for tag in ("A", "B") for proto in ("tcp", "udp")}, hits
            # An unknown fixed outlet closes before SOCKS negotiation.
            # A known outlet that later dies instead fails after a command.
            before_missing = hits.copy()
            await asyncio.gather(*(probe("MISSING", proto, code=2) for proto in ("tcp", "udp")))
            assert hits == before_missing and direct == baseline, (hits, direct)
            upstreams["A"].close()
            await upstreams["A"].wait_closed()
            await asyncio.gather(*(probe("A", proto, code=3) for proto in ("tcp", "udp")),
                                 *(probe("B", proto, "B") for proto in ("tcp", "udp")))
            assert direct == baseline, direct
            assert await is_ready(), "the same engine must still serve B"
            await adb("shell", "kill", "-TERM", str(pid))
            pid = None
            for _ in range(20):
                closed = []
                for tag in ("A", "B"):
                    try:
                        await probe(tag, "tcp", code=2)
                        closed.append(tag)
                    except AssertionError:
                        pass
                if len(closed) == 2:
                    break
                await asyncio.sleep(0.2)
            else:
                raise AssertionError("stopping the one Android PID did not remove both listeners")
            assert direct == baseline, direct
            print("PASS Android x86_64 engine: tagged TCP/UDP on one PID, isolated outlet loss, no direct fallback")
            print("Scope: Android engine ABI on emulator only; not Nexus/VpnService/TUN validation.")
        except BaseException:
            try:
                print(await adb("shell", "tail", "-80", f"{remote}/engine.log"))
            except AssertionError:
                pass
            raise
        finally:
            if pid is not None:
                await adb("shell", f"kill -TERM {pid} 2>/dev/null || true")
            await adb("shell", "rm", "-r", "-f", remote)
            sentinel.close()
            for server in [target, *upstreams.values()]:
                server.close()
                await server.wait_closed()


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--serial", required=True)
    parser.add_argument("--engine", required=True, type=Path)
    parser.add_argument("--probe", required=True, type=Path)
    asyncio.run(verify(parser.parse_args()))
