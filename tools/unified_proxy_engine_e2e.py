#!/usr/bin/env python3
"""Real clash-rs processes with local fake upstreams; never reads a subscription."""
# covers: R100, R107, R142

import argparse
from concurrent.futures import ThreadPoolExecutor
from contextlib import ExitStack
from pathlib import Path
import socket
import subprocess
import tempfile

from prepare_unified_outlets import prepare_bundle
from run_unified_outlets import start_bundle
from proxy_engine_e2e import CountingHttpServer, MockUpstreamSocks5, free_port, run_cli, socks5_http_get, wait_until


def stop(process):
    if process.poll() is None:
        process.terminate()
        try:
            process.wait(timeout=5)
        except subprocess.TimeoutExpired:
            process.kill()
            process.wait(timeout=5)


def available(port):
    try:
        with socket.create_connection(("127.0.0.1", port), timeout=0.5) as stream:
            stream.sendall(b"\x05\x01\x00")
            return stream.recv(2) == b"\x05\x00"
    except OSError:
        return False


def main():
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("--nexus", default="target/debug/nexus")
    cli.add_argument("--clash-rs", default="target/clash-rs/linux-x86_64/clash-rs")
    args = cli.parse_args()
    nexus = str(Path(args.nexus).resolve(strict=True))
    clash = str(Path(args.clash_rs).resolve(strict=True))
    with ExitStack() as done:
        root = Path(done.enter_context(tempfile.TemporaryDirectory(prefix="nexus-unified-e2e-")))
        logs = done.enter_context(tempfile.TemporaryFile())
        upstreams = {region: MockUpstreamSocks5(region) for region in ("jp", "us")}
        for upstream in upstreams.values():
            done.callback(upstream.close)
        direct = CountingHttpServer("must-not-reach-direct")
        done.callback(direct.close)

        def launch(command):
            process = subprocess.Popen(command, stdin=subprocess.DEVNULL, stdout=logs, stderr=logs)
            done.callback(stop, process)
            return process

        listeners = {region: free_port() for region in upstreams}
        while len(set(listeners.values())) != len(listeners):
            listeners = {region: free_port() for region in upstreams}
        outlets = [{"group": k.upper(), "listen_port": listeners[k], "host": "127.0.0.1", "port": fixture.port}
                   for k, fixture in upstreams.items()]
        rules = ["DOMAIN,jp.test,JP", "DOMAIN,us.test,US", "IP-CIDR,127.0.0.1/32,JP,no-resolve", "MATCH,REJECT"]
        for wrong in (
            {**outlets[1], "listen_port": outlets[0]["listen_port"]},
            {**outlets[1], "port": outlets[0]["listen_port"]},
            {**outlets[1], "listeners": ["0.0.0.0:1080"]},
        ):
            try:
                prepare_bundle({"rules": rules, "outlets": [outlets[0], wrong]}, root)
            except ValueError:
                assert not list(root.iterdir()), "invalid manifests must leave no partial generation"
            else:
                raise AssertionError("unsafe outlet inventory was accepted")
        # An unrelated loopback listener must not be accepted as a child endpoint.
        occupied = done.enter_context(socket.socket())
        occupied.bind(("127.0.0.1", 0))
        occupied.listen()
        collision = [{"group": outlets[0]["group"], "host": "127.0.0.1", "port": upstreams["jp"].port,
                      "listen_port": occupied.getsockname()[1]}, outlets[1]]
        try:
            with start_bundle(clash, nexus, {"rules": rules, "outlets": collision}, root):
                raise AssertionError("foreign listening socket was accepted")
        except RuntimeError:
            assert not list(root.iterdir()), "failed startup must clean up the staged bundle"
        try:
            with start_bundle(clash, nexus, {"rules": ["MATCH,NOT-DECLARED"], "outlets": outlets}, root):
                raise AssertionError("uncompiled routing plan started any outlets")
        except RuntimeError as error:
            assert "Nexus rejected" in str(error), str(error)
            assert not list(root.iterdir()), "rejected routing plan left a partial generation"
        plan, running = done.enter_context(start_bundle(clash, nexus, {"rules": rules, "outlets": outlets}, root))
        engines = {group.lower(): child for group, child in running.items()}

        data = root / "node"
        ingress = free_port()
        launch([nexus, "--data-dir", str(data), "daemon", "--local-only", "--name", "box", "--proxy", f"127.0.0.1:{ingress}"])
        wait_until(lambda: available(ingress), desc="Nexus local SOCKS5")
        enabled = run_cli(nexus, str(data), ["route", "enable-unified", str(plan), "--json"])
        assert enabled["active"]
        with ThreadPoolExecutor(max_workers=2) as pool:
            requests = {k: pool.submit(socks5_http_get, ingress, f"{k}.test", 80) for k in listeners}
            for region, request in requests.items():
                assert request.result(timeout=10) == f"via-{region}:{region}.test:80"

        # This destination is confirmed to take the fixed path before we kill its engine.
        assert socks5_http_get(ingress, "127.0.0.1", direct.port) == f"via-jp:127.0.0.1:{direct.port}"
        stop(engines["jp"])
        try:
            socks5_http_get(ingress, "127.0.0.1", direct.port)
        except RuntimeError as error:
            if "connect rejected: reply=" not in str(error):
                raise
        else:
            raise AssertionError("a dead fixed outlet must reject the connection")
        assert direct.hits == 0
        assert socks5_http_get(ingress, "us.test", 80) == "via-us:us.test:80"
        print("PASS(linux-real): two isolated clash-rs listeners; concurrent dispatch and dead-outlet fail-closed")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
