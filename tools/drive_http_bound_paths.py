#!/usr/bin/env python3
"""Experimental Linux HTTP egress binding test, not Nexus delivery implementation.
Run as root in an isolated test VM: python3 tools/drive_http_bound_paths.py
No DNS, proxy, TLS, external peers or changes to host routing. Owned transient netns.
"""
import concurrent.futures
import hashlib
import http.client
import json
import os
import random
import socket
import subprocess
import sys
import time
import uuid
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

BODY = random.Random(261).randbytes(256 * 1024)
HASH = hashlib.sha256(BODY).hexdigest()
ROUTES = (("nx-a", "192.0.2.2"), ("nx-b", "198.51.100.2"))
PORT = 18881

def run(*args):
    return subprocess.check_output(args, text=True, stderr=subprocess.STDOUT, timeout=20)

class Origin(BaseHTTPRequestHandler):
    def do_GET(self):
        if self.path not in ("/content", "/stalled"):
            self.send_error(404)
            return
        if os.environ.get("NEXUS_BOUND_ORIGIN_LOG"):
            # One append per accepted request; shared host filesystem, not network traffic.
            with open(os.environ["NEXUS_BOUND_ORIGIN_LOG"], "a", encoding="utf-8") as log:
                log.write(json.dumps({"endpoint":self.connection.getsockname()[0], "path":self.path}) + "\n")
        self.send_response(200)
        self.send_header("Content-Length", str(len(BODY)))
        self.end_headers()
        self.wfile.flush()
        if self.path == "/stalled":
            time.sleep(5)
        try:
            self.wfile.write(BODY)
        except (BrokenPipeError, ConnectionResetError):
            pass
    def log_message(self, *_):
        pass

def get(interface, endpoint, allowed):
    if (interface, endpoint) not in allowed:
        raise PermissionError("path not allowed")
    # Explicit test fixture numeric destination; no DNS/proxy/redirect code.
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as conn:
        conn.settimeout(4)
        conn.setsockopt(socket.SOL_SOCKET, socket.SO_BINDTODEVICE, interface.encode() + b"\0")
        actual = conn.getsockopt(socket.SOL_SOCKET, socket.SO_BINDTODEVICE, 16).rstrip(b"\0").decode()
        assert actual == interface
        conn.connect((endpoint, PORT))
        conn.sendall(b"GET /content HTTP/1.1\r\nHost: fixture\r\nConnection: close\r\n\r\n")
        with http.client.HTTPResponse(conn) as response:
            response.begin()
            assert response.status == 200
            data = response.read(len(BODY) + 1)
        assert len(data) == len(BODY) and hashlib.sha256(data).hexdigest() == HASH

def counters():
    out = {}
    for dev, _ in ROUTES:
        info = json.loads(run("ip", "-j", "-s", "link", "show", "dev", dev))[0]
        stats = info.get("stats64", info.get("stats"))
        out[dev] = stats["rx"]["bytes"]
    return out

def measured(paths, allowed):
    before = counters()
    start = time.monotonic()
    with concurrent.futures.ThreadPoolExecutor(max_workers=2) as pool:
        futures = [pool.submit(get, dev, endpoint, allowed) for dev, endpoint in paths]
        for f in futures:
            f.result(timeout=10)
    after = counters()
    delta = {k: after[k] - v for k, v in before.items()}
    chosen = {p[0] for p in paths}
    for dev, _ in ROUTES:
        assert delta[dev] >= len(BODY) if dev in chosen else delta[dev] < len(BODY) // 10, delta
    print(json.dumps({"selected": sorted(chosen), "rx_interface_bytes": delta,
                      "sha256": HASH, "elapsed_seconds": time.monotonic()-start}), flush=True)

def client():
    allowed = frozenset(ROUTES)
    for path in ROUTES:
        measured([path], allowed)
    measured(ROUTES, allowed)
    before = counters()
    try:
        get(*ROUTES[1], frozenset([ROUTES[0]]))
        raise AssertionError("disallowed path opened")
    except PermissionError:
        pass
    try:
        # A stale authorized interface disappears: bind must fail, no default fallback.
        get("nx-missing", ROUTES[0][1], frozenset([("nx-missing", ROUTES[0][1])]))
        raise AssertionError("absent interface accepted")
    except OSError as exc:
        print("Expected missing interface bind failure:", exc, flush=True)
    after = counters()
    assert all(after[k] - v < len(BODY) // 10 for k,v in before.items()), (before, after)
    print("PASS: two explicitly bound paths, bytes on selected interfaces, authorization and stale bind fail closed", flush=True)

def rust_client(binary):
    import tempfile
    with tempfile.NamedTemporaryFile(prefix="nx-http-expected-") as expected:
        expected.write(BODY)
        expected.flush()
        for case, selected in (("a", {"nx-a"}), ("b", {"nx-b"}),
                               ("parallel", {"nx-a", "nx-b"}), ("deny", set())):
            before = counters()
            start = time.monotonic()
            env = dict(os.environ, NEXUS_HTTP_BOUND_CASE=case, NEXUS_HTTP_BOUND_EXPECTED=expected.name)
            result = subprocess.run([binary, "bound_http_namespace_fixture", "--ignored", "--nocapture"],
                                    env=env, check=True, capture_output=True, text=True, timeout=20)
            assert "running 1 test" in result.stdout and f"PASS Rust HTTP bound connector {case}" in result.stdout, result.stdout
            print(result.stdout, flush=True)
            after = counters()
            delta = {k: after[k] - v for k, v in before.items()}
            for dev, _ in ROUTES:
                assert delta[dev] >= len(BODY) if dev in selected else delta[dev] < len(BODY) // 10, delta
            print(json.dumps({"rust_case": case, "selected": sorted(selected), "rx_interface_bytes": delta,
                              "sha256": HASH, "elapsed_seconds": time.monotonic()-start}), flush=True)
    print("PASS: Rust verified HTTP content on explicitly bound paths; denied and stale paths fail closed", flush=True)

def directory_client(binary, cli):
    import tempfile
    from pathlib import Path
    from drive_delivery_two_nodes import Node
    with tempfile.TemporaryDirectory(prefix="nx-dir-") as root:
        root = Path(root)
        expected = root / "payload"
        expected.write_bytes(BODY)
        node = Node(Path(cli), root / "node", "bound-dir-fixture")
        with node.daemon("loopback"):
            node.cli("init", "--name", node.name, "--skip-recovery-check")
            node.cli("drive", "create", "bound-dir")
            node.cli("drive", "mkdir", "bound-dir:/empty")
            node.cli("drive", "put", "bound-dir:/nested/keep", stdin=b"keep")
            node.cli("drive", "put", "bound-dir:/change", stdin=b"old")
            pin1 = node.cli("drive", "commit", "bound-dir", "-m", "baseline")["commit"]
            node.cli("drive", "put", "bound-dir:/change", stdin=BODY)
            pin2 = node.cli("drive", "commit", "bound-dir", "-m", "pinned payload")["commit"]
            content = node.cli("drive", "ls", "bound-dir:/change", "--at", pin2)["entries"][0]["content"]
            node.cli("drive", "put", "bound-dir:/change", stdin=b"uncommitted")
            shared = os.environ.get("NEXUS_BOUND_SHARED") == "1"
            log_path = os.environ.get("NEXUS_BOUND_ORIGIN_LOG")
            cases = ("shared_healthy_serial", "shared_healthy_hedge", "shared_serial", "shared_hedge", "deny") if shared else ("serial", "hedge", "healthy", "deny")
            for case in cases:
                log_before = os.path.getsize(log_path) if log_path else 0
                before = counters()
                env = dict(os.environ, NEXUS_DIRECTORY_BOUND_CASE=case,
                           NEXUS_DIRECTORY_DATA=str(node.root/"data"), NEXUS_DIRECTORY_DEST=str(root/case),
                           NEXUS_DIRECTORY_PIN1=pin1, NEXUS_DIRECTORY_PIN2=pin2,
                           NEXUS_DIRECTORY_CONTENT=content, NEXUS_HTTP_BOUND_EXPECTED=str(expected))
                res = subprocess.run([binary, "bound_directory_delivery_fixture", "--ignored", "--nocapture"],
                                     check=True, capture_output=True, text=True, timeout=35, env=env)
                assert "running 1 test" in res.stdout and f"PASS Rust pinned directory {case} elapsed=" in res.stdout, res.stdout
                print(res.stdout, flush=True)
                elapsed_line = next(line for line in res.stdout.splitlines() if line.startswith(f"PASS Rust pinned directory {case} elapsed="))
                elapsed = float(elapsed_line.rsplit("=",1)[1])
                if case in ("shared_healthy_serial","shared_healthy_hedge"):
                    assert elapsed > 3.0, "healthy transfer must exceed hedge idle timer"
                after = counters()
                delta = {k: after[k] - v for k,v in before.items()}
                selected = {"serial":"nx-a", "hedge":"nx-b", "healthy":"nx-a",
                            "shared_healthy_serial":"nx-a", "shared_healthy_hedge":"nx-a",
                            "shared_serial":"nx-a"}.get(case)
                if case == "shared_hedge":
                    # Both bodies contend on the common limiter: do not assert
                    # a winning path or an improvement on this topology.
                    assert all(delta[dev] > len(BODY)//10 for dev,_ in ROUTES), delta
                    assert max(delta.values()) >= len(BODY), delta
                else:
                    for dev,_ in ROUTES:
                        assert delta[dev] >= len(BODY) if dev == selected else delta[dev] < len(BODY)//10, delta
                requests = []
                if log_path:
                    with open(log_path, encoding="utf-8") as log:
                        log.seek(log_before)
                        requests = [json.loads(line) for line in log if line.strip()]
                    expected_requests = {
                        "shared_healthy_serial": [{"endpoint":ROUTES[0][1],"path":"/content"}],
                        "shared_healthy_hedge": [{"endpoint":ROUTES[0][1],"path":"/content"}],
                        "shared_serial": [{"endpoint":ROUTES[0][1],"path":"/stalled"}],
                        "shared_hedge": [{"endpoint":ROUTES[0][1],"path":"/stalled"},{"endpoint":ROUTES[1][1],"path":"/content"}],
                        "deny": [],
                    }[case]
                    assert requests == expected_requests, requests
                print(json.dumps({"directory_case":case,"rx_interface_bytes":delta,
                                  "sha256":HASH,"pin":pin2,"elapsed_seconds":elapsed,"requests":requests if log_path else None}), flush=True)
                # Allow canceled stalled origin handler to finish before taking
                # the next baseline interface counter. No inter-trial overlap.
                if case in ("hedge", "shared_hedge"):
                    time.sleep(5)
    print("PASS: pinned directory " + ("shared bottleneck" if shared else "serial/hedge/healthy/deny") + ", reuse and atomic publish", flush=True)

def main(rust_binary=None, cli_binary=None, shared=False):
    if os.geteuid() != 0:
        raise SystemExit("root and CAP_NET_ADMIN required in isolated Linux test VM")
    tag = uuid.uuid4().hex[:8]
    a, b, router = "nxc"+tag, "nxs"+tag, "nxr"+tag
    import tempfile
    origin_log = tempfile.NamedTemporaryFile(prefix="nx-shared-origin-") if shared else None
    created = []
    origin = None
    try:
        for name in ((a,b,router) if shared else (a,b)):
            run("ip", "netns", "add", name)
            created.append(name)
            run("ip", "-n", name, "link", "set", "lo", "up")
        for i, (base, dev) in enumerate((("192.0.2", "nx-a"), ("198.51.100", "nx-b"))):
            va, vb = "na"+tag+str(i), "nb"+tag+str(i)
            # Create both endpoints directly in owned namespaces, not host.
            peer_ns = router if shared else b
            run("ip", "-n", a, "link", "add", va, "type", "veth", "peer", "name", vb, "netns", peer_ns)
            for ns, old, new, host in ((a,va,dev,1), (peer_ns,vb,"srv-"+str(i),254 if shared else 2)):
                run("ip", "-n", ns, "link", "set", old, "name", new)
                run("ip", "-n", ns, "addr", "add", f"{base}.{host}/24", "dev", new)
                run("ip", "-n", ns, "link", "set", new, "up")
            if shared:
                run("ip", "-n", a, "route", "add", f"{base}.2/32", "via", f"{base}.254", "dev", dev)
                run("ip", "-n", b, "addr", "add", f"{base}.2/32", "dev", "lo")
        if shared:
            # Both client interfaces converge at a router, then one server link.
            run("ip", "-n", router, "link", "add", "common", "type", "veth", "peer", "name", "origin", "netns", b)
            for ns,dev,host in ((router,"common",1),(b,"origin",2)):
                run("ip", "-n", ns, "addr", "add", f"203.0.113.{host}/24", "dev",dev)
                run("ip", "-n", ns, "link", "set",dev,"up")
            run("ip","netns","exec",router,"sysctl","-w","net.ipv4.ip_forward=1")
            for base in ("192.0.2","198.51.100"):
                run("ip","-n",router,"route","add",f"{base}.2/32","via","203.0.113.2","dev","common")
                run("ip","-n",b,"route","add",f"{base}.1/32","via","203.0.113.1","dev","origin")
            run("ip","netns","exec",b,"tc","qdisc","add","dev","origin","root",
                "tbf","rate","512kbit","burst","8kb","latency","500ms")
        origin_env = dict(os.environ)
        if shared:
            origin_env.update(NEXUS_BOUND_SHARED="1", NEXUS_BOUND_ORIGIN_LOG=origin_log.name)
        origin = subprocess.Popen(["ip","netns","exec",b,sys.executable,os.path.abspath(__file__),"--server"],
                                  stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, env=origin_env)
        import select
        assert select.select([origin.stdout], [], [], 8)[0], "origin timeout"
        assert origin.stdout.readline().strip() == "READY", "origin failed"
        args = ["ip","netns","exec",a,sys.executable,os.path.abspath(__file__)]
        args.extend(["--rust-client", rust_binary] if rust_binary else ["--client"])
        if not shared:
            subprocess.run(args, check=True, timeout=100)
        if cli_binary:
            # Shape the isolated server egress on each distinct veth.
            if not shared:
                for i in range(2):
                    run("ip","netns","exec",b,"tc","qdisc","add","dev",f"srv-{i}","root",
                        "tbf","rate","10mbit","burst","32kb","latency","100ms")
                print("Directory fixture: two distinct veth egress limits 10mbit/s; stalled origin first body 5s", flush=True)
            else:
                print("Directory fixture: two numeric origin endpoints share one isolated server egress 512kbit/s; stall 5s", flush=True)
            subprocess.run(["ip","netns","exec",a,sys.executable,os.path.abspath(__file__),
                            "--directory-client",rust_binary,cli_binary], check=True, timeout=180, env=origin_env)
            if shared:
                stats = run("ip","netns","exec",b,"tc","-s","qdisc","show","dev","origin")
                print("Shared origin limiter statistics:\n" + stats, flush=True)
                assert "tbf" in stats and "overlimits" in stats, stats
    finally:
        if origin is not None:
            origin.terminate()
            try:
                origin.wait(timeout=3)
            except subprocess.TimeoutExpired:
                origin.kill()
                origin.wait()
        cleanup_errors = []
        for name in reversed(created):
            try:
                run("ip", "netns", "del", name)
            except (subprocess.SubprocessError, OSError) as exc:
                cleanup_errors.append(f"{name}: {exc}")
        try:
            existing = {line.split()[0] for line in run("ip", "netns", "list").splitlines() if line.split()}
            remaining = existing.intersection(created)
            if remaining:
                cleanup_errors.append(f"owned namespaces remain: {sorted(remaining)}")
        except (subprocess.SubprocessError, OSError) as exc:
            cleanup_errors.append(f"cleanup verification failed: {exc}")
        if origin_log:
            origin_log.close()
        if cleanup_errors:
            raise RuntimeError("; ".join(cleanup_errors))
        print("PASS: all owned network namespaces removed and absent", flush=True)

if __name__ == "__main__":
    if sys.argv[1:] == ["--server"]:
        with ThreadingHTTPServer(("0.0.0.0", PORT), Origin) as server:
            print("READY", flush=True)
            server.serve_forever()
    elif sys.argv[1:] == ["--client"]:
        client()
    elif len(sys.argv) == 3 and sys.argv[1] == "--rust-client":
        rust_client(sys.argv[2])
    elif len(sys.argv) == 3 and sys.argv[1] == "--rust-bin":
        main(os.path.abspath(sys.argv[2]))
    elif len(sys.argv) == 4 and sys.argv[1] == "--directory-client":
        directory_client(sys.argv[2], sys.argv[3])
    elif len(sys.argv) == 4 and sys.argv[1] == "--directory-bin":
        main(os.path.abspath(sys.argv[2]), os.path.abspath(sys.argv[3]))
        main(os.path.abspath(sys.argv[2]), os.path.abspath(sys.argv[3]), shared=True)
    elif not sys.argv[1:]:
        main()
    else:
        raise SystemExit("unexpected arguments")
