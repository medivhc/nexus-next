#!/usr/bin/env python3
"""Isolated Nexus TCP integration; no product settings or subscriptions."""
import argparse
from concurrent.futures import ThreadPoolExecutor
from contextlib import ExitStack
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from prepare_unified_outlets import prepare_bundle
from proxy_engine_e2e import CountingHttpServer, MockUpstreamSocks5, run_cli, socks5_http_get, wait_until
from run_unified_outlets import owned_listener, socks_ready, stop
from unified_clash_single_engine_e2e import unique_ports


def require_fixed_outbound(binary, env):
    probe = subprocess.run([binary, "--nexus-fixed-outbound-v1"], capture_output=True,
                           text=True, env=env, timeout=5, check=False)
    if probe.returncode or probe.stdout.strip() != "nexus-fixed-outbound-v1":
        raise RuntimeError("engine does not declare fixed-outbound-v1")


def generate(inventory, root):
    generation = prepare_bundle(inventory, root)
    config = {
        "allow-lan": False, "mode": "rule", "log-level": "warning",
        "tun": {"enable": False}, "dns": {"enable": False},
        "rules": ["MATCH,REJECT"], "proxies": [], "listeners": [],
    }
    for row in inventory["outlets"]:
        group = row["group"]
        config["proxies"].append({"name": group, "type": "socks5", "server": row["host"],
                                  "port": row["port"], "udp": True})
        config["listeners"].append({"name": f"nexus-{group}", "type": "socks",
                                     "listen": "127.0.0.1", "port": row["listen_port"],
                                     "udp": True, "fixed-outbound": group})
    path = generation / "single.yaml"
    with os.fdopen(os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600), "w") as output:
        json.dump(config, output)
    return generation / "routes.json", path


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--nexus", type=Path, required=True)
    parser.add_argument("--clash", type=Path, required=True)
    args = parser.parse_args()
    nexus, clash = (str(p.resolve(strict=True)) for p in (args.nexus, args.clash))
    with ExitStack() as done:
        root = Path(done.enter_context(tempfile.TemporaryDirectory(prefix="nexus-one-engine-")))
        data = str(root / "node")
        env = {"HOME": str(root), "PATH": os.defpath, "LANG": "C.UTF-8"}
        direct = CountingHttpServer("original-direct")
        done.callback(direct.close)
        closure, upstream_ports = {}, {}
        for k in ("A", "B"):
            upstream = MockUpstreamSocks5(k)
            closure[k] = done.enter_context(ExitStack())
            closure[k].callback(upstream.close)
            upstream_ports[k] = upstream.port

        def launch(command, label):
            path = root / f"{label}.log"
            with path.open("wb") as sink:
                child = subprocess.Popen(command, stdin=subprocess.DEVNULL,
                                         stdout=sink, stderr=sink, env=env)
            done.callback(stop, child)
            return child

        ingress, a_port, b_port = unique_ports(3)
        ports = {"A": a_port, "B": b_port}
        launch([nexus, "--data-dir", data, "daemon", "--local-only",
                "--name", "fixture", "--proxy", f"127.0.0.1:{ingress}"], "nexus")
        wait_until(lambda: socks_ready(ingress), desc="Nexus SOCKS greeting")

        def route(*args):
            return run_cli(nexus, data, ["route", *map(str, args), "--json"])

        def fetch(host):
            return socks5_http_get(ingress, host, direct.port)

        def denied(host):
            try:
                response = fetch(host)
            except (ConnectionError, TimeoutError):
                return
            except RuntimeError as error:
                if str(error).startswith(("socks5 connect rejected:", "malformed HTTP response:")):
                    # SOCKS CONNECT may succeed before the engine can dial.
                    return
                raise
            raise AssertionError(f"failed outlet returned {response!r}")

        try:
            assert route("unified-status")["active"] is False
            assert fetch("127.0.0.1") == "original-direct"
            baseline_hits = direct.hits
            assert baseline_hits == 1
            plan, config = generate({
                "rules": ["DOMAIN,b.test,B", "IP-CIDR,127.0.0.1/32,A,no-resolve", "MATCH,REJECT"],
                "outlets": [{"group": k, "host": "127.0.0.1", "port": upstream_ports[k],
                             "listen_port": ports[k]} for k in ports],
            }, root)
            preview = route("preview-unified", plan)
            assert preview["dry_run"] is True and preview["active"] is False
            assert preview["outbound_verified"] is False
            assert len(preview["rules"]) == 2, preview
            for rule, name in zip(preview["rules"], ("B", "A")):
                assert f"127.0.0.1:{ports[name]}" in json.dumps(rule), rule
            assert route("unified-status")["active"] is False
            try:
                require_fixed_outbound("/usr/bin/true", env)
            except RuntimeError:
                assert route("unified-status")["active"] is False
                assert not any(socks_ready(port) for port in ports.values())
            else:
                raise AssertionError("non-capable executable accepted")
            require_fixed_outbound(clash, env)
            engine = launch([clash, "--strict-config", "-d", str(config.parent), "-f", str(config)], "clash")
            wait_until(lambda: engine.poll() is None and all(
                owned_listener(engine.pid, port) and socks_ready(port) for port in ports.values()
            ), desc="both listeners belong to one compatible clash-rs process")
            assert route("enable-unified", plan)["active"] is True
            with ThreadPoolExecutor(max_workers=2) as pool:
                a = pool.submit(fetch, "127.0.0.1")
                b = pool.submit(fetch, "b.test")
                assert a.result(timeout=10) == f"via-A:127.0.0.1:{direct.port}"
                assert b.result(timeout=10) == f"via-B:b.test:{direct.port}"
            closure["A"].close()
            denied("127.0.0.1")
            assert fetch("b.test") == f"via-B:b.test:{direct.port}"
            assert direct.hits == baseline_hits
            assert engine.poll() is None
            stop(engine)
            denied("127.0.0.1")
            denied("b.test")
            assert direct.hits == baseline_hits
            assert route("unified-status")["active"] is True
            assert route("disable-unified")["active"] is False
            assert fetch("127.0.0.1") == "original-direct"
            assert direct.hits == baseline_hits + 1
            print("PASS: Nexus TCP preview/enable, one PID, dual outlet isolation, fail closed and explicit disable")
        except BaseException:
            for log in root.glob("*.log"):
                print(log.name, log.read_text(errors="replace")[-3000:], file=sys.stderr)
            raise


if __name__ == "__main__":
    main()
