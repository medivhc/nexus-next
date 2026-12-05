#!/usr/bin/env python3
"""Run a single patched clash-rs against isolated TCP/UDP SOCKS5 fixtures."""
import argparse
import asyncio as aio
import json
from pathlib import Path
import socket
import struct
import tempfile


ADDRESS = "127.0.0.1"
PAYLOAD = b"nexus-fixed-outbound"
DENIAL_ERRORS = (OSError, TimeoutError, aio.IncompleteReadError)


def addr(port):
    return b"\x01" + socket.inet_aton(ADDRESS) + struct.pack("!H", port)


async def read_addr(reader):
    kind = (await reader.readexactly(1))[0]
    if kind == 1:
        name = socket.inet_ntoa(await reader.readexactly(4))
    elif kind == 4:
        name = socket.inet_ntop(socket.AF_INET6, await reader.readexactly(16))
    elif kind == 3:
        length = (await reader.readexactly(1))[0]
        name = (await reader.readexactly(length)).decode()
    else:
        raise AssertionError(f"unexpected SOCKS address type {kind}")
    return name, int.from_bytes(await reader.readexactly(2), "big")


async def close(writer):
    writer.close()
    try:
        await writer.wait_closed()
    except OSError:
        pass


class Datagram(aio.DatagramProtocol):
    def __init__(self, callback):
        self.callback = callback

    def connection_made(self, transport):
        self.transport = transport

    def datagram_received(self, data, peer):
        self.callback(self.transport, data, peer)


async def mock_socks(tag, destination_port, evidence):
    loop = aio.get_running_loop()

    async def session(reader, writer):
        udp = None
        try:
            assert await reader.readexactly(1) == b"\x05"
            count = (await reader.readexactly(1))[0]
            assert 0 in await reader.readexactly(count)
            writer.write(b"\x05\x00")
            await writer.drain()
            version, command, reserved = await reader.readexactly(3)
            assert (version, reserved) == (5, 0)
            target = await read_addr(reader)
            if command == 1:
                assert target == (ADDRESS, destination_port), target
                writer.write(b"\x05\x00\x00" + addr(destination_port))
                await writer.drain()
                assert await reader.readexactly(len(PAYLOAD)) == PAYLOAD
                evidence[tag, "tcp"] = evidence.get((tag, "tcp"), 0) + 1
                writer.write(tag.encode() + PAYLOAD)
                await writer.drain()
                await reader.read()
            elif command == 3:
                header = b"\x00\x00\x00" + addr(destination_port)

                def udp_reply(transport, packet, peer):
                    evidence[tag, "udp"] = evidence.get((tag, "udp"), 0) + 1
                    if packet == header + PAYLOAD:
                        transport.sendto(header + tag.encode() + PAYLOAD, peer)

                udp, _ = await loop.create_datagram_endpoint(
                    lambda: Datagram(udp_reply), local_addr=(ADDRESS, 0)
                )
                writer.write(b"\x05\x00\x00" + addr(udp.get_extra_info("sockname")[1]))
                await writer.drain()
                await reader.read()
            else:
                raise AssertionError(f"unexpected SOCKS command {command}")
        except (aio.IncompleteReadError, OSError):
            pass
        finally:
            if udp is not None:
                udp.close()
            await close(writer)

    return await aio.start_server(session, ADDRESS, 0)


async def negotiate(port, command, target):
    reader, writer = await aio.open_connection(ADDRESS, port)
    try:
        writer.write(b"\x05\x01\x00")
        await writer.drain()
        if await reader.readexactly(2) != b"\x05\x00":
            raise ConnectionError("SOCKS greeting rejected")
        writer.write(bytes([5, command, 0]) + addr(target))
        await writer.drain()
        version, result, reserved = await reader.readexactly(3)
        if version != 5 or reserved != 0:
            raise AssertionError("invalid SOCKS reply")
        if result:
            raise ConnectionError(f"SOCKS command rejected ({result})")
        bound = await read_addr(reader)
        return reader, writer, bound
    except BaseException:
        await close(writer)
        raise


async def request(port, network, target):
    cmd = 1 if network == "tcp" else 3
    reader, writer, bound = await negotiate(port, cmd, target if cmd == 1 else 0)
    try:
        if cmd == 1:
            writer.write(PAYLOAD)
            await writer.drain()
            return await reader.readexactly(len(PAYLOAD) + 1)
        assert bound[0] == ADDRESS, bound
        loop = aio.get_running_loop()
        reply = loop.create_future()
        header = b"\x00\x00\x00" + addr(target)

        def received(_, packet, peer):
            if not reply.done():
                if peer != bound or not packet.startswith(header):
                    reply.set_exception(AssertionError("wrong SOCKS UDP source or destination"))
                else:
                    reply.set_result(packet[len(header):])

        udp, _ = await loop.create_datagram_endpoint(
            lambda: Datagram(received), local_addr=(ADDRESS, 0)
        )
        try:
            udp.sendto(header + PAYLOAD, bound)
            return await reply
        finally:
            udp.close()
    finally:
        await close(writer)


def unique_ports(count):
    sockets = []
    try:
        for _ in range(count):
            s = socket.socket()
            sockets.append(s)
            s.bind((ADDRESS, 0))
        return [s.getsockname()[1] for s in sockets]
    finally:
        for s in sockets:
            s.close()


async def verify(binary):
    direct = {"tcp": 0, "udp": 0}
    evidence = {}

    async def direct_tcp(reader, writer):
        direct["tcp"] += 1
        try:
            await reader.readexactly(len(PAYLOAD))
            writer.write(b"D" + PAYLOAD)
            await writer.drain()
        except (OSError, aio.IncompleteReadError):
            pass
        finally:
            await close(writer)

    def direct_udp(transport, packet, peer):
        direct["udp"] += 1
        transport.sendto(b"D" + packet, peer)

    target = await aio.start_server(direct_tcp, ADDRESS, 0)
    destination = target.sockets[0].getsockname()[1]
    sentinel, _ = await aio.get_running_loop().create_datagram_endpoint(
        lambda: Datagram(direct_udp), local_addr=(ADDRESS, destination)
    )
    upstream_a = await mock_socks("A", destination, evidence)
    upstream_b = await mock_socks("B", destination, evidence)
    addresses = [s.sockets[0].getsockname()[1] for s in (upstream_a, upstream_b)]
    listeners = dict(zip(("A", "B", "MISSING", "TCP-ONLY"), unique_ports(4)))

    def proxy(name, port, udp=True):
        return {"name": name, "type": "socks5", "server": ADDRESS, "port": port, "udp": udp}

    config = {
        "mode": "direct",  # Stock behavior would hit the direct sentinel.
        "allow-lan": False,
        "dns": {"enable": False},
        "tun": {"enable": False},
        "proxies": [proxy("A", addresses[0]), proxy("B", addresses[1]),
                    proxy("TCP-ONLY", addresses[0], False)],
        "listeners": [{"name": f"nexus-{name}", "type": "socks", "listen": ADDRESS,
                       "port": port, "udp": True, "fixed-outbound": name}
                      for name, port in listeners.items()],
    }
    try:
        with tempfile.TemporaryDirectory(prefix="clash-single-engine-") as d:
            work = Path(d)
            # JSON is a YAML subset and uses no third-party Python packages.
            (work / "config.yaml").write_text(json.dumps(config), encoding="utf-8")
            with (work / "clash.log").open("wb") as log:
                engine = await aio.create_subprocess_exec(
                    str(binary), "-d", d, "-f", str(work / "config.yaml"),
                    stdout=log, stderr=aio.subprocess.STDOUT,
                )
                try:
                    for _ in range(100):
                        if engine.returncode is not None:
                            raise AssertionError("single clash-rs process exited during startup")
                        try:
                            _, writer = await aio.open_connection(ADDRESS, listeners["A"])
                            await close(writer)
                            _, writer = await aio.open_connection(ADDRESS, listeners["B"])
                            await close(writer)
                            break
                        except OSError:
                            await aio.sleep(0.1)
                    else:
                        raise TimeoutError("single clash-rs did not expose both listeners")

                    async def tagged(name, protocol):
                        observed = await aio.wait_for(request(listeners[name], protocol, destination), 4)
                        assert observed == name.encode() + PAYLOAD, (name, protocol, observed)

                    async def denied(name, protocol):
                        try:
                            actual = await aio.wait_for(request(listeners[name], protocol, destination), 1.5)
                        except DENIAL_ERRORS:
                            return
                        raise AssertionError(f"{name}/{protocol} unexpectedly returned {actual!r}")

                    await aio.gather(*(tagged(name, proto) for name in ("A", "B")
                                       for proto in ("tcp", "udp")))
                    assert all(evidence.get((name, proto)) == 1 for name in ("A", "B")
                               for proto in ("tcp", "udp")), evidence
                    await aio.gather(denied("MISSING", "tcp"), denied("MISSING", "udp"),
                                     denied("TCP-ONLY", "udp"))

                    upstream_a.close()
                    await upstream_a.wait_closed()
                    await aio.gather(denied("A", "tcp"), denied("A", "udp"),
                                     tagged("B", "tcp"), tagged("B", "udp"))
                    assert not any(direct.values()), direct
                    assert engine.returncode is None
                    print("PASS single clash-rs: same destination TCP+UDP per outlet, failure closed")
                except BaseException:
                    print((work / "clash.log").read_text(encoding="utf-8", errors="replace")[-5000:])
                    raise
                finally:
                    if engine.returncode is None:
                        engine.terminate()
                        try:
                            await aio.wait_for(engine.wait(), 4)
                        except TimeoutError:
                            engine.kill()
                            await engine.wait()
    finally:
        sentinel.close()
        for server in (target, upstream_a, upstream_b):
            server.close()
            await server.wait_closed()


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--clash", required=True, type=Path, help="patched clash-rs executable")
    args = p.parse_args()
    aio.run(verify(args.clash.resolve(strict=True)))


if __name__ == "__main__":
    main()
