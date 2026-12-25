#!/usr/bin/env python3
"""Two real Nexus daemons, temporary identities, and a counted synthetic HTTP source.

On authorized Linux hosts A (producer) and B (receiver), with direct IP/ports already
reachable and binaries built from the same revision:

  A: mkdir -m 700 "$HOME/nexus-test-handoff"
  A: python3 tools/drive_delivery_two_nodes.py --bin ./nexus produce \
       --listen A_PRIVATE_IP:33721 --join-file "$HOME/nexus-test-handoff/receiver.code"
  B: mkdir -m 700 "$HOME/nexus-test-handoff"
  B: python3 tools/drive_delivery_two_nodes.py --bin ./nexus receive \
       --fixture http://A_PRIVATE_IP:33721 --join-file "$HOME/nexus-test-handoff/receiver.code"

While running, privately copy B's newly created code file to the specified A path.
Use only a dedicated new path. Stop A with Ctrl-C when B reports. Do not expose the
fixture publicly: access is unencrypted and contains synthetic data only. No files
or data directories are shared by Nexus itself. No relay/network settings are changed.
Alternatively, produce --plan-file FILE (without --listen) and use
receive --plan-file FILE (without --fixture). Copy the producer's plan JSON
privately to the receiver in addition to copying the join code back. The plan
contains snapshot identifiers, not contents. In this mode the synthetic HTTP
fixture is receiver-local; only the Workspace transfer uses the cross-host link.
Use --network default on BOTH sides only if permitted to use public Nexus discovery
and relays; both commands default to direct, with no public discovery or rendezvous.

Same-machine control (not a cross-machine result):
  python3 tools/drive_delivery_two_nodes.py --bin ./nexus local
"""

import argparse
from contextlib import contextmanager
import hashlib
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import os
from pathlib import Path
import subprocess
import tempfile
import threading
import time
import urllib.error
import urllib.request

WORKSPACE = "delivery-check"
KEEP = b"synthetic stable" * 32768
OLD = b"synthetic version one" * 32768
NEW = b"synthetic version two" * 32768
BAD = b"X" * len(NEW)


def check(condition, message):
    if not condition:
        raise RuntimeError(message)


def stamp(commit):
    # Different boot namespaces suggest separate environments, but only an
    # operator who controls placement can confirm these are different machines.
    boot = Path("/proc/sys/kernel/random/boot_id").read_bytes().strip()
    return hashlib.sha256(commit.encode() + b":" + boot).hexdigest()[:16]


def until(label, action, seconds=60):
    deadline = time.monotonic() + seconds
    last = None
    while time.monotonic() < deadline:
        try:
            last = action()
            if last:
                return last
        except (OSError, RuntimeError) as error:
            last = error
        time.sleep(0.25)
    raise RuntimeError(f"{label} timed out: {last!r}")


class Node:
    def __init__(self, binary, root, name):
        self.root = root
        self.name = name
        self.prefix = [str(binary), "--data-dir", str(root / "data")]
        # Do not use the user's identity, client agent, or production sockets.
        self.env = {k: v for k, v in os.environ.items() if not k.startswith("NEXUS_")}
        self.env.update(HOME=str(root), NEXUS_AGENT_SOCKET=str(root / "agent.sock"))
        (root / "data").mkdir(parents=True)

    def cli(self, *args, stdin=None, budget=35):
        p = subprocess.run(
            [*self.prefix, *args, "--json"], input=stdin, capture_output=True,
            timeout=budget, cwd=self.root, env=self.env,
        )
        if p.returncode:
            label = "device approve" if args[:2] == ("device", "approve") else " ".join(args[:2])
            # Do not print the approval command or potentially echoed temporary join material.
            detail = "" if label == "device approve" else f": {p.stderr.decode(errors='replace').strip()}"
            raise RuntimeError(f"{self.name} nexus {label} exited {p.returncode}{detail}")
        return json.loads(p.stdout)

    @contextmanager
    def daemon(self, network, rendezvous=None, relay_only=None, proxy_from_env=False, daemon_args=()):
        policy = {
            "loopback": ["--local-only"],
            "direct": ["--relay", "disabled", "--no-discovery", "--rendezvous", "disabled"],
            "default": [],
        }[network]
        if relay_only:
            policy.extend(["--relay-only", "--relay", relay_only])
        if proxy_from_env:
            policy.extend(["--egress-proxy", "env"])
        if rendezvous:
            policy.extend(["--rendezvous", rendezvous])
        with (self.root / "daemon.log").open("wb") as log:
            child = subprocess.Popen(
                [*self.prefix, "daemon", "--name", self.name, *policy, *daemon_args],
                stdin=subprocess.DEVNULL, stdout=log, stderr=log, cwd=self.root, env=self.env,
            )
            try:
                until(f"{self.name} daemon", lambda: child.poll() is None and self.cli("status", budget=5))
                yield self
            finally:
                stop(child)


def stop(child):
    if child.poll() is None:
        child.terminate()
        try:
            child.wait(timeout=10)
        except subprocess.TimeoutExpired:
            child.kill()
            child.wait(timeout=5)


class Fixture(ThreadingHTTPServer):
    def __init__(self, address, plan):
        self.plan = plan
        self.requests = []
        self.guard = threading.Lock()
        super().__init__(address, Handler)


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *_args):
        pass

    def do_GET(self):
        fixture = self.server
        content_type = "application/json"
        if self.path == "/plan":
            data = json.dumps(fixture.plan).encode()
        elif self.path == "/trace":
            with fixture.guard:
                data = json.dumps(fixture.requests).encode()
        else:
            with fixture.guard:
                fixture.requests.append(self.path)
            content_type = "application/octet-stream"
            data = {"/keep": KEEP, "/old": OLD, "/bad": BAD}.get(self.path)
            if data is None:
                self.send_error(404)
                return
        self.send_response(200)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)


@contextmanager
def serve(address, plan):
    with Fixture(address, plan) as fixture:
        listener = threading.Thread(target=fixture.serve_forever, daemon=True)
        listener.start()
        try:
            yield fixture.server_address[1]
        finally:
            fixture.shutdown()
            listener.join(timeout=5)


def build_plan(node):
    ws = WORKSPACE
    node.cli("init", "--name", node.name, "--skip-recovery-check")
    node.cli("drive", "serve", "on")
    node.cli("drive", "create", ws)
    node.cli("drive", "mkdir", f"{ws}:/empty")
    node.cli("drive", "put", f"{ws}:/nested/keep.bin", stdin=KEEP)
    node.cli("drive", "put", f"{ws}:/change.bin", "--exec", stdin=OLD)
    pin1 = node.cli("drive", "commit", ws, "-m", "synthetic v1")["commit"]
    node.cli("drive", "put", f"{ws}:/change.bin", "--exec", stdin=NEW)
    pin2 = node.cli("drive", "commit", ws, "-m", "synthetic v2")["commit"]
    node.cli("drive", "put", f"{ws}:/change.bin", stdin=b"not committed")
    check(pin1 != pin2, "commits should differ")
    return {"pins": [pin1, pin2], "producer_boot_marker": stamp(pin1), "workspace": ws}


def write_code(path, code):
    # The mode and exclusive creation prevent reuse or accidental overwrite.
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, "w") as f:
        f.write(code + "\n")


def approve(node, code):
    node.cli("device", "approve", code, "--name", "delivery-recv", budget=90)


def fetch(base, suffix):
    # Do not inherit proxy settings. The evidence should be from the fixture.
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    with opener.open(base + suffix, timeout=5) as r:
        return json.load(r)


def receiver(node, base, mode, report):
    plan = until("producer HTTP fixture /plan", lambda: fetch(base, "/plan"), seconds=100)
    pin1, pin2 = plan["pins"]
    check(plan["workspace"] == WORKSPACE, "unexpected fixture workspace")
    dest = node.root / "out"
    sources = node.root / "sources.json"
    remote = f"{WORKSPACE}:/"

    def sync():
        result = node.cli("drive", "sync", WORKSPACE)
        if result.get("head") != pin2:
            raise RuntimeError(f"Drive sync not at expected head: {result}")
        return result

    state = until("Nexus enrollment / remote Drive sync", sync, seconds=100)
    own_marker = stamp(pin1)
    distinct_boot = own_marker != plan["producer_boot_marker"]
    if mode == "two-host-candidate":
        check(distinct_boot, "roles have same kernel boot marker; use local mode or different hosts")

    def key(pin, rel):
        return node.cli("drive", "ls", remote + rel, "--at", pin)["entries"][0]["content"]

    def http(route, content):
        return {"kind": "http", "locator": f"{base}/{route}", "content": content}

    keep_hash = key(pin1, "nested/keep.bin")
    old_hash = key(pin1, "change.bin")
    new_hash = key(pin2, "change.bin")

    def local_bytes():
        return node.cli("drive", "where", remote)["local_bytes"]

    def deliver(pin, baseline=None):
        args = ["drive", "deliver", remote, str(dest), "--at", pin, "--sources", str(sources)]
        if baseline:
            args.extend(["--from", baseline])
        start = time.monotonic()
        outcome = node.cli(*args)
        outcome["wall_seconds"] = round(time.monotonic() - start, 6)
        return outcome

    def assert_tree(expected):
        actual = {str(p.relative_to(dest)) for p in dest.rglob("*")}
        check(actual == {"change.bin", "nested", "nested/keep.bin", "empty"}, f"bad tree: {actual}")
        check((dest / "change.bin").read_bytes() == expected, "changed file incorrect")
        check((dest / "nested/keep.bin").read_bytes() == KEEP, "stable file incorrect")
        check((dest / "change.bin").stat().st_mode & 0o111, "execute bit absent")
        check((dest / "empty").is_dir(), "empty directory absent")

    check(fetch(base, "/trace") == [], "fixture already used; start fresh producers")
    before = local_bytes()
    sources.write_text(json.dumps({"nested/keep.bin": [http("keep", keep_hash)]}))
    first = deliver(pin1)
    assert_tree(OLD)
    check(first["transferred"] == ["change.bin", "nested/keep.bin"] and first["reused"] == [], first)
    check(first["transferred_bytes"] == len(OLD) + len(KEEP), first)
    check(fetch(base, "/trace") == ["/keep"], "unexpected first HTTP requests")
    before_second = local_bytes()
    sources.write_text(json.dumps({
        "nested/keep.bin": [http("keep", keep_hash)],
        "change.bin": [http("wrong-identity", old_hash), http("bad", new_hash), {
            "kind": "workspace", "locator": f"{remote}change.bin@{pin2}", "content": new_hash,
        }, http("should-not-reach-http", new_hash)],
    }))
    second = deliver(pin2, pin1)
    after = local_bytes()
    assert_tree(NEW)
    check(second["transferred"] == ["change.bin"] and second["reused"] == ["nested/keep.bin"], second)
    check(second["transferred_bytes"] == len(NEW), second)
    trace = fetch(base, "/trace")
    check(trace == ["/keep", "/bad"], f"unexpected HTTP requests: {trace}")
    check(after > before_second, "the correct changed bytes were not proven to come from remote Workspace")
    (dest / "change.bin").write_bytes(b"local edit")
    try:
        deliver(pin1, pin2)
    except RuntimeError:
        check((dest / "change.bin").read_bytes() == b"local edit", "local edit was overwritten")
    else:
        raise RuntimeError("expected refusal to replace a locally edited directory")
    result = {
        "mode": mode,
        "different_kernel_boot_markers": distinct_boot,
        "topology_note": "Verify separate machine placement independently of boot markers.",
        "sync": state, "first": first, "incremental_bad_http_then_workspace": second,
        "http_data_requests": trace, "receiver_snapshot_local_bytes": [before, before_second, after],
        "local_edit_preserved": True,
        "http_fixture": "receiver-loopback" if base.startswith("http://127.0.0.1:") else "producer-endpoint",
        "timing_note": "Wall times only; this flow does not race or aggregate sources.",
    }
    encoded = json.dumps(result, ensure_ascii=False, indent=2)
    print(encoded, flush=True)
    if report:
        with report.open("x") as f:
            f.write(encoded + "\n")


def address(value):
    host, port = value.rsplit(":", 1)
    return host, int(port)


def main():
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("--bin", required=True, type=Path)
    sub = p.add_subparsers(dest="mode", required=True)
    local = sub.add_parser("local")
    local.add_argument("--report", type=Path)
    prod = sub.add_parser("produce")
    pf = prod.add_mutually_exclusive_group(required=True)
    pf.add_argument("--listen", type=address)
    pf.add_argument("--plan-file", type=Path)
    recv = sub.add_parser("receive")
    rf = recv.add_mutually_exclusive_group(required=True)
    rf.add_argument("--fixture")
    rf.add_argument("--plan-file", type=Path)
    recv.add_argument("--report", type=Path)
    for role in (prod, recv):
        role.add_argument("--join-file", required=True, type=Path)
        role.add_argument("--network", choices=("direct", "default"), default="direct")
        role.add_argument("--relay-only", metavar="URL", help="Use only this relay (requires --network default)")
        role.add_argument("--proxy-from-env", action="store_true", help="Use the existing outbound proxy (requires --network default)")
    args = p.parse_args()
    if args.mode != "local" and args.network != "default" and (args.relay_only or args.proxy_from_env):
        p.error("--relay-only and --proxy-from-env require --network default")
    binary = args.bin.resolve(strict=True)

    with tempfile.TemporaryDirectory(prefix="nxdeliver-") as root:
        root = Path(root)
        if args.mode == "local":
            producer = Node(binary, root / "producer", "delivery-prod")
            consumer = Node(binary, root / "receiver", "delivery-recv")
            with producer.daemon("loopback"), consumer.daemon("loopback"):
                plan = build_plan(producer)
                approve(producer, consumer.cli("join", budget=90)["code"])
                with serve(("127.0.0.1", 0), plan) as port:
                    receiver(consumer, f"http://127.0.0.1:{port}", "same-host-two-daemons", args.report)
        elif args.mode == "produce":
            check(not args.join_file.exists(), "choose a new private join-file location")
            producer = Node(binary, root / "producer", "delivery-prod")
            with producer.daemon(args.network, relay_only=args.relay_only, proxy_from_env=args.proxy_from_env):
                plan = build_plan(producer)
                if args.plan_file:
                    write_code(args.plan_file, json.dumps(plan))
                print("Waiting for temporary receiver approval file", flush=True)
                code = until("receiver approval file", lambda: args.join_file.read_text().strip(), seconds=300)
                approve(producer, code)
                def hold():
                    try:
                        threading.Event().wait(600)
                    except KeyboardInterrupt:
                        pass
                if args.plan_file:
                    print("Producer approved the receiver; HTTP fixture is receiver-local.", flush=True)
                    hold()
                else:
                    with serve(args.listen, plan) as port:
                        print(f"Producer fixture ready on {args.listen[0]}:{port}; stop after receiver finishes.", flush=True)
                        hold()
        else:
            consumer = Node(binary, root / "receiver", "delivery-recv")
            with consumer.daemon(args.network, relay_only=args.relay_only, proxy_from_env=args.proxy_from_env):
                write_code(args.join_file, consumer.cli("join", budget=90)["code"])
                print("Temporary join code written. Copy the file privately to the producer now.", flush=True)
                if args.plan_file:
                    plan = until("producer plan file", lambda: json.loads(args.plan_file.read_text()), seconds=100)
                    with serve(("127.0.0.1", 0), plan) as port:
                        receiver(consumer, f"http://127.0.0.1:{port}", "two-host-candidate", args.report)
                else:
                    receiver(consumer, args.fixture.rstrip("/"), "two-host-candidate", args.report)


if __name__ == "__main__":
    main()
