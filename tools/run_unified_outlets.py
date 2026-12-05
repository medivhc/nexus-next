#!/usr/bin/env python3
"""Start a reviewed static fixed-outlet bundle on Linux; never activate Nexus routing."""
# covers: R100, R107, R142

import argparse
from contextlib import ExitStack, contextmanager
import json
import os
from pathlib import Path
import signal
import socket
import subprocess
import tempfile
import time

from prepare_unified_outlets import prepare_bundle, read_inventory


def stop(process):
    if process.poll() is None:
        process.terminate()
        try:
            process.wait(timeout=5)
        except subprocess.TimeoutExpired:
            process.kill()
            process.wait(timeout=5)


def owned_listener(pid, port):
    # /proc/net/tcp lists the namespace, not only the process. Also insist the
    # listening inode belongs to the child, not a different SOCKS server.
    proc = Path(f"/proc/{pid}")
    try:
        expected = f"0100007F:{port:04X}"
        owned = set()
        for fd in (proc / "fd").iterdir():
            try:
                owned.add(os.readlink(fd))
            except FileNotFoundError:
                continue
        for row in (proc / "net/tcp").read_text(encoding="ascii").splitlines()[1:]:
            fields = row.split()
            if len(fields) >= 10 and fields[1] == expected and fields[3] == "0A" and f"socket:[{fields[9]}]" in owned:
                return True
    except OSError:
        return False
    return False


def socks_ready(port):
    try:
        with socket.create_connection(("127.0.0.1", port), timeout=0.25) as stream:
            stream.sendall(b"\x05\x01\x00")
            return stream.recv(2, socket.MSG_WAITALL) == b"\x05\x00"
    except OSError:
        return False


@contextmanager
def start_bundle(binary, nexus, inventory, parent):
    binary = Path(binary).resolve(strict=True)
    nexus = Path(nexus).resolve(strict=True)
    with tempfile.TemporaryDirectory(prefix="nexus-outlet-session-", dir=parent) as workspace, ExitStack() as lifecycle:
        generation = prepare_bundle(inventory, workspace)
        plan = generation / "routes.json"
        env = {"HOME": workspace, "PATH": os.defpath, "LANG": "C.UTF-8"}
        try:
            probe = subprocess.run([str(nexus), "--data-dir", workspace, "route", "preview-unified", str(plan), "--json"],
                                   env=env, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
                                   text=True, timeout=15, check=False)
            preview = json.loads(probe.stdout) if probe.returncode == 0 else {}
        except (ValueError, subprocess.TimeoutExpired):
            preview = {}
        if not isinstance(preview, dict) or preview.get("dry_run") is not True or preview.get("active") is not False:
            raise RuntimeError("Nexus rejected this static routing plan")
        processes = {}
        for outlet in inventory["outlets"]:
            group = outlet["group"]
            directory = generation / group
            child = subprocess.Popen([str(binary), "-d", str(directory), "-f", str(directory / "fixed.yaml")],
                                     env=env, stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
            lifecycle.callback(stop, child)
            processes[group] = child
        deadline = time.monotonic() + 12
        while time.monotonic() < deadline:
            if any(child.poll() is not None for child in processes.values()):
                raise RuntimeError("a fixed outlet exited before startup")
            if all(owned_listener(processes[item["group"]].pid, item["listen_port"]) and socks_ready(item["listen_port"])
                   and owned_listener(processes[item["group"]].pid, item["listen_port"]) for item in inventory["outlets"]):
                break
            time.sleep(0.1)
        else:
            raise RuntimeError("cannot verify ownership and response of each loopback listener")
        yield generation / "routes.json", processes


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--clash-rs", type=Path, required=True)
    parser.add_argument("--nexus", type=Path, required=True)
    parser.add_argument("inventory", type=Path)
    parser.add_argument("private_directory", type=Path)
    args = parser.parse_args()
    stopping = False

    def request_stop(_signal, _frame):
        nonlocal stopping
        stopping = True

    signal.signal(signal.SIGTERM, request_stop)
    signal.signal(signal.SIGINT, request_stop)
    try:
        with start_bundle(args.clash_rs, args.nexus, read_inventory(args.inventory), args.private_directory) as (plan, processes):
            if not stopping:
                print(json.dumps({"listeners_ready": True, "plan": str(plan), "routes_activated": False}), flush=True)
            # A later outage stays isolated; do not stop another healthy outlet
            # or modify the activated policy on the user's behalf.
            while not stopping and any(p.poll() is None for p in processes.values()):
                time.sleep(0.25)
    except (OSError, ValueError, RuntimeError, RecursionError) as error:
        parser.exit(1, f"Cannot prepare the fixed outlets ({type(error).__name__}); check the private directory, binary, inventory and ports.\n")


if __name__ == "__main__":
    main()
