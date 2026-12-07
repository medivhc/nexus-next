#!/usr/bin/env python3
"""Prepare fixed, isolated clash-rs outlets from a trusted static SOCKS5 inventory."""
# covers: R100, R107, R142

import argparse
from ipaddress import ip_address
import json
import os
from pathlib import Path
import re
import shutil
import tempfile


def strict_object(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("duplicate JSON key")
        result[key] = value
    return result


def port(value):
    if type(value) is not int or not 1 <= value <= 65535:
        raise ValueError("invalid TCP port")
    return value


def prepare_bundle(inventory, destination_parent):
    """Create a new private generation; never load external providers or activate routes."""
    if type(inventory) is not dict or set(inventory) != {"rules", "outlets"}:
        raise ValueError("expected rules and outlets only")
    rules, outlets = inventory["rules"], inventory["outlets"]
    if type(rules) is not list or not 1 <= len(rules) <= 4096 or any(
        type(rule) is not str or not rule.strip() or len(rule) > 4096 for rule in rules
    ):
        raise ValueError("invalid static rule list")
    if type(outlets) is not list or not 1 <= len(outlets) <= 32:
        raise ValueError("expected 1–32 fixed outlets")
    groups = {}
    all_ports = set()
    for item in outlets:
        if type(item) is not dict or set(item) != {"group", "listen_port", "host", "port"}:
            raise ValueError("expected group, listen_port, host and port only")
        group = item["group"]
        if type(group) is not str or not re.fullmatch(r"[A-Za-z0-9_-]{1,64}", group):
            raise ValueError("invalid outlet group")
        if group.upper() in ("DIRECT", "REJECT", "REJECT-DROP", "PASS", "GLOBAL") or group in groups:
            raise ValueError("reserved or duplicate outlet group")
        listen = port(item["listen_port"])
        if listen in all_ports:
            raise ValueError("listen ports must be distinct")
        all_ports.add(listen)
        try:
            if type(item["host"]) is not str or "%" in item["host"]:
                raise ValueError()
            host = ip_address(item["host"])
            if host.is_unspecified or host.is_multicast or getattr(host, "ipv4_mapped", None) is not None:
                raise ValueError()
        except ValueError:
            raise ValueError("upstream must be a usable literal IP") from None
        groups[group] = (listen, host, port(item["port"]))
    if any(host.is_loopback and upstream in all_ports for _, host, upstream in groups.values()):
        raise ValueError("an outlet cannot use any generated listener as its upstream")

    generation = Path(tempfile.mkdtemp(prefix="nexus-fixed-", dir=destination_parent))
    try:
        def write_private(path, value):
            with os.fdopen(os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600), "w", encoding="utf-8") as stream:
                json.dump(value, stream, ensure_ascii=False)
                stream.write("\n")

        plan = {"rules": rules, "fixed_socks5": []}
        for group, (listen, host, upstream) in groups.items():
            endpoint = generation / group
            endpoint.mkdir(mode=0o700)
            write_private(endpoint / "fixed.yaml", {
                "socks-port": listen, "allow-lan": False, "bind-address": "127.0.0.1",
                "mode": "rule", "log-level": "warning",
                "tun": {"enable": False}, "dns": {"enable": False},
                "proxies": [{"name": "nexus-fixed", "type": "socks5", "server": str(host), "port": upstream}],
                "rules": ["MATCH,nexus-fixed"],
            })
            plan["fixed_socks5"].append({"group": group, "address": f"127.0.0.1:{listen}"})
        write_private(generation / "routes.json", plan)
    except Exception:
        shutil.rmtree(generation)
        raise
    return generation


def read_inventory(path):
    with path.open("rb") as stream:
        contents = stream.read(1024 * 1024 + 1)
    if len(contents) > 1024 * 1024:
        raise ValueError("inventory exceeds 1 MiB")
    return json.loads(contents.decode("utf-8"), object_pairs_hook=strict_object)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("inventory", type=Path)
    parser.add_argument("destination_parent", type=Path)
    args = parser.parse_args()
    try:
        print(prepare_bundle(read_inventory(args.inventory), args.destination_parent))
    except (ValueError, OSError, RecursionError):
        parser.exit(1, "Could not prepare fixed outlets: check the static inventory and private output directory.\n")


if __name__ == "__main__":
    main()
