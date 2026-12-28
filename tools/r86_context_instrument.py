#!/usr/bin/env python3
"""Diagnostic only: preserve original checks, add bounded snapshots."""
import pathlib, sys
src, dst = map(pathlib.Path, sys.argv[1:])
s = src.read_text()
def replace(old, new):
    global s
    assert s.count(old) == 1, old
    s = s.replace(old, new)
replace("class Net:", """def diag_snapshot(n, phase):
    def pick(x):
        if isinstance(x, list):
            return [pick(e) for e in x[:16]]
        if isinstance(x, dict):
            keys = {"devices", "paths", "interfaces", "ifaces", "name", "local", "remote",
                    "kind", "metered", "setting", "auto_metered", "addrs", "rx_bytes",
                    "tx_bytes", "rtt_us", "lost_packets", "selected", "generation"}
            return {k: pick(v) for k, v in x.items() if k in keys}
        if isinstance(x, (bool, int, float)) or x is None:
            return x
        if isinstance(x, str):
            # Expose fixture addresses/interface names only.
            if x.startswith(("10.81.", "http://10.81.", "m1", "m2", "127.", "relay", "direct")) or x in {"laptop","home","auto","on","off","?"}:
                return x[:100]
        return "<redacted>"
    snap = {"phase": phase, "mono": time.monotonic(), "nodes": {}}
    for node, peer in (("laptop","home"), ("home","laptop")):
        out = {}
        for name, args in (("ifaces", ("iface",)), ("paths", ("path", peer))):
            try: out[name] = pick(n.cli(node, *args))
            except Exception as e: out[name] = {"error_type": type(e).__name__}
        snap["nodes"][node] = out
    snap["kernel"] = {}
    for node in ("laptop","home"):
        stats = {}
        for link, (_, va, vb) in n.links.items():
            dev = va if node=="laptop" else vb
            try:
                rows = json.loads(sh("ip","netns","exec",n.ns[node],"tc","-j","-s","qdisc","show","dev",dev).stdout)
                stats[link] = [{k: v for k,v in row.items() if k in {"kind","bytes","packets","drops","overlimits","requeues","backlog","qlen"}} for row in rows[:8]]
            except Exception as e: stats[link] = {"error_type":type(e).__name__}
        snap["kernel"][node] = stats
    print("R86_CONTEXT_SNAPSHOT " + json.dumps(snap, sort_keys=True), flush=True)

def diag_log_counts(n):
    for node in ("laptop", "home"):
        path = os.path.join(n.tmp,node,"daemon.log")
        counts = {"missed":0, "holepunch":0, "set_status":0, "set_status_failed":0, "missing_local":0}
        try:
            with open(path,errors="replace") as f:
                for line in f:
                    for k, needle in (("missed","missed a PathEvent"),("holepunch","triggering holepunch"),
                                      ("set_status","path::set_status"),("set_status_failed","set_status failed"),
                                      ("missing_local","some local addresses have no path")):
                        counts[k] += int(needle in line)
        except OSError:
            counts["unavailable"] = True
        print("R86_CONTEXT_LOG_COUNTS " + json.dumps({"node":node,"counts":counts}), flush=True)

class Net:""")
replace('            time.sleep(2)\n            mbit2, via_relay2 = fetch_relay', '            diag_snapshot(n,"udp-restored")\n            time.sleep(2)\n            mbit2, via_relay2 = fetch_relay')
replace('            time.sleep(7)  # 传输在下一次检查连接时（5 秒内）按新的设置调度', '            time.sleep(7)  # 传输在下一次检查连接时（5 秒内）按新的设置调度\n            diag_snapshot(n,"metered-on")')
replace('            time.sleep(7)\n            # 和实测的', '            time.sleep(7)\n            diag_snapshot(n,"metered-auto")\n            # 和实测的')
replace('    finally:\n        n.teardown()', '    finally:\n        try: diag_log_counts(n)\n        finally: n.teardown()')
compile(s,str(dst),"exec")
dst.write_text(s)
