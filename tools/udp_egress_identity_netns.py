#!/usr/bin/env python3
"""Opt-in R102 synthetic TUN -> Nexus overlay -> exit -> UDP sink netns diagnostic.

No production network, no real payload capture, no acceptance gate changes.
The source emits sideband fixture ordinals, the sink emits counts only.
"""
import argparse
import json
import os
from pathlib import Path
import secrets
import signal
import select
import shutil
import subprocess
import sys

from multipath_check import Net

DEST = "198.51.100.2"
PORT = 38554
SOURCE = r"""
import json,socket,sys,time
n=int(sys.argv[3])
mode=sys.argv[4]
payload=b"equal"*40
with socket.socket(socket.AF_INET,socket.SOCK_DGRAM) as s:
    s.settimeout(3)
    s.connect((sys.argv[1],int(sys.argv[2])))
    assert s.send(b"warm") == 4
    assert s.recv(64)==b"W"
    # New independent kernel send call per ordinal. Payload unchanged.
    replies={"equal":0,"distinct":0,"marker":0,"unknown":0}
    stamps=[]
    for ordinal in range(1,n+1):
        data = payload if mode!="distinct" else b"d"+bytes([ordinal])*199
        stamps.append(time.monotonic_ns())
        assert s.send(data)==len(data)
        if mode=="slow" and ordinal==1:
            assert s.recv(64)==b"E"
            replies["equal"]+=1
            time.sleep(0.20)
    assert s.send(b"marker")==6
    deadline=time.monotonic()+2
    while time.monotonic()<deadline:
        s.settimeout(max(0.001,deadline-time.monotonic()))
        try: data=s.recv(64)
        except TimeoutError: break
        replies["equal" if data==b"E" else "distinct" if data==b"D" else "marker" if data==b"M" else "unknown"]+=1
    print(json.dumps({"source_ordinals":list(range(1,n+1)),"send_gap_ns":[b-a for a,b in zip(stamps,stamps[1:])],"replies":replies}),flush=True)
"""
SINK = r"""
import json,socket,sys,time
payload=b"equal"*40
s=socket.socket(socket.AF_INET,socket.SOCK_DGRAM)
s.bind((sys.argv[1],int(sys.argv[2])))
s.settimeout(10)
counts={"warm":0,"equal":0,"distinct1":0,"distinct2":0,"marker":0,"unknown":0}
peers=set()
print("ready",flush=True)
deadline=time.monotonic()+10
while time.monotonic()<deadline:
    s.settimeout(max(0.001,deadline-time.monotonic()))
    try: data,peer=s.recvfrom(2048)
    except TimeoutError: break
    peers.add(peer)
    key,reply=(("warm",b"W") if data==b"warm" else
               ("equal",b"E") if data==payload else
               ("distinct1",b"D") if data==b"d"+bytes([1])*199 else
               ("distinct2",b"D") if data==b"d"+bytes([2])*199 else
               ("marker",b"M") if data==b"marker" else ("unknown",b"?"))
    counts[key]+=1
    s.sendto(reply,peer)
    if key=="marker": deadline=min(deadline,time.monotonic()+1)
print(json.dumps({"egress_counts":counts,"egress_socket_count":len(peers)}),flush=True)
"""


def checked(*args, timeout=15):
    # Never copy arbitrary command stdout/stderr into diagnostic receipts.
    return subprocess.run([str(a) for a in args], check=True, capture_output=True,
                          text=True, timeout=timeout).stdout


def line(proc):
    if not select.select([proc.stdout], [], [], 15)[0]:
        raise RuntimeError("fixture output deadline")
    value = proc.stdout.readline()
    if not value:
        raise RuntimeError("fixture closed without receipt")
    return value


def stop(proc):
    if proc.poll() is None:
        proc.terminate()
        try:
            proc.wait(timeout=3)
        except subprocess.TimeoutExpired:
            proc.kill()
            proc.wait(timeout=3)


def names():
    return {line.split()[0] for line in checked("ip", "netns", "list").splitlines() if line.split()}


def audit_count(net, exit_bin):
    original=net.bin
    try:
        net.bin=exit_bin
        return sum(e.get("capability")=="net.exit" and e.get("outcome")=="allow"
                   for e in net.cli("home","audit")["events"])
    finally:
        net.bin=original


def diagnostic_count(net, port):
    # Count only this case's unique target in the fresh exit journal.
    # Values are cumulative. A final event repeats the total; never sum.
    file=Path(net.tmp)/"home"/"diag.jsonl"
    if file.with_name("diag.1.jsonl").exists() or not file.is_file():
        raise RuntimeError("diagnostic journal missing or rotated")
    values=[]
    for raw in file.read_text().splitlines():
        obj=json.loads(raw)
        if obj.get("kind")=="exit.udp_dedup" and obj.get("target")==f"{DEST}:{port}":
            value=obj.get("suppressed")
            if type(value) is not int or value<1:
                raise RuntimeError("bad suppression record")
            values.append(value)
    if values != sorted(values):
        raise RuntimeError("multiple/reset suppression counters")
    return {"events":len(values),"max_observed_suppressed":max(values,default=0),
            "final_counter_not_required":True}


def case(net, sink_ns, exit_bin, count, injection, port, mode):
    sink=subprocess.Popen(["ip","netns","exec",sink_ns,sys.executable,"-u","-c",SINK,DEST,str(port)],
                          stdout=subprocess.PIPE,stderr=subprocess.DEVNULL,text=True)
    net.procs.append(sink)
    try:
        if line(sink).strip()!="ready":
            raise RuntimeError("sink readiness missing")
        before=audit_count(net,exit_bin)
        source=json.loads(checked("ip","netns","exec",net.ns["laptop"],sys.executable,
                                  "-u","-c",SOURCE,DEST,str(port),str(count),mode,timeout=15))
        receiver=json.loads(line(sink))
        if sink.wait(timeout=3)!=0:
            raise RuntimeError("sink failed")
        after=audit_count(net,exit_bin)
        counts=receiver["egress_counts"]
        received=counts["equal"]+counts["distinct1"]+counts["distinct2"]
        dedup=diagnostic_count(net,port)
        gaps=source["send_gap_ns"]
        verified=(source["source_ordinals"]==list(range(1,count+1)) and
                  counts["warm"]==counts["marker"]==1 and counts["unknown"]==0 and
                  receiver["egress_socket_count"]==1 and after>before and
                  source["replies"]["marker"]==1 and source["replies"]["unknown"]==0 and
                  len(gaps)==count-1 and all(type(g) is int and g>=0 for g in gaps))
        if mode=="distinct":
            verified &= counts["distinct1"]==counts["distinct2"]==1 and counts["equal"]==0 and source["replies"]["distinct"]==2 and dedup["max_observed_suppressed"]==0
        elif mode=="slow":
            verified &= counts["equal"]==source["replies"]["equal"]==2 and gaps[0]>=200_000_000 and dedup["max_observed_suppressed"]==0
        elif count==2:
            verified &= gaps[0]<100_000_000
        # Always expose observed counts, even if controls reveal duplicate
        # warmup/marker packets or a different reverse-path problem.
        print(json.dumps({"case":injection,"source_ordinals":source["source_ordinals"],
                          "egress_counts":counts,"source_replies":source["replies"],
                          "source_send_gap_ns":gaps,"exit_dedup":dedup,
                          "egress_socket_count":receiver["egress_socket_count"],
                          "authorized_exit":after>before,
                          "egress_count_deficit":max(0,count-received),
                          "extra_egress":max(0,received-count),
                          "status":"OBSERVED" if verified else "INCOMPLETE_CONTROLS"},
                         sort_keys=True),flush=True)
        if not verified:
            raise RuntimeError("incomplete counted path / control evidence")
    finally:
        stop(sink)


def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("--bin",required=True,type=Path,help="exit binary")
    p.add_argument("--client-bin",type=Path,help="optional different-version client binary")
    p.add_argument("--relay-bin",required=True,type=Path)
    p.add_argument("--inject-duplicate",action="store_true",
                   help="optional netem duplicate 100%% on isolated client links; not a packet-level receipt")
    args=p.parse_args()
    if os.geteuid()!=0 or not Path("/dev/net/tun").exists() or not shutil.which("ip"):
        p.error("requires Linux root, iproute2 and /dev/net/tun; never silently skips")
    if args.inject_duplicate and not shutil.which("tc"):
        p.error("optional fault requires tc")
    exit_bin=str(args.bin.resolve(strict=True))
    client_bin=str((args.client_bin or args.bin).resolve(strict=True))
    args.bin=exit_bin
    args.relay_bin=str(args.relay_bin.resolve(strict=True))
    # Existing Net lifecycle expects these arguments. No network impairment in baseline.
    args.r57_diagnostic=False
    args.rate1=args.rate2=args.delay_ms=args.delay2_ms=0
    args.keep=False
    args.daemon_arg=[]
    for key in list(os.environ):
        if key.startswith("NEXUS_"):
            del os.environ[key]
    os.environ.pop("PYTHONOPTIMIZE",None)
    os.environ["NO_PROXY"]="*"
    os.environ["no_proxy"]="*"
    os.environ["DBUS_SYSTEM_BUS_ADDRESS"]="unix:path=/tmp/no-nexus-fixture-dbus"
    net=Net(args)
    # Random names, never open or delete an existing namespace; only fixture links.
    tag=secrets.token_hex(4)
    net.ns={"laptop":"udpa"+tag,"home":"udpb"+tag}
    net.links={"link1":("10.81.1","u1a"+tag,"u1b"+tag),
               "link2":("10.81.2","u2a"+tag,"u2b"+tag)}
    sink_ns="udps"+tag
    sink_host="usa"+tag
    sink_peer="usb"+tag
    owned=[]
    reserved=set(net.ns.values())|{sink_ns}
    if reserved & names():
        shutil.rmtree(net.tmp)
        raise RuntimeError("random namespace collision")
    phase="setup"
    try:
        # Create both ends of every veth inside the newly owned namespaces.
        # Never leave a root-namespace interface if setup fails midway.
        for ns in (*net.ns.values(),sink_ns):
            checked("ip","netns","add",ns)
            owned.append(ns)
            checked("ip","-n",ns,"link","set","lo","up")
        for _,(subnet,va,vb) in net.links.items():
            checked("ip","link","add",va,"netns",net.ns["laptop"],
                    "type","veth","peer","name",vb,"netns",net.ns["home"])
            for node,iface,host in (("laptop",va,1),("home",vb,2)):
                checked("ip","-n",net.ns[node],"addr","add",f"{subnet}.{host}/24","dev",iface)
                checked("ip","-n",net.ns[node],"link","set",iface,"up")
        # At creation place both interfaces directly in owned disposable namespaces.
        checked("ip","link","add",sink_host,"netns",net.ns["home"],
                "type","veth","peer","name",sink_peer,"netns",sink_ns)
        checked("ip","-n",net.ns["home"],"addr","add","198.51.100.1/30","dev",sink_host)
        checked("ip","-n",sink_ns,"addr","add",DEST+"/30","dev",sink_peer)
        for ns,iface in ((net.ns["home"],sink_host),(sink_ns,sink_peer)):
            checked("ip","-n",ns,"link","set",iface,"up")
        net.start_relay()
        net.start("home")
        net.cli("home","init","--skip-recovery-check","--name","home")
        net.cli("home","exit","on")
        net.bin=client_bin
        args.daemon_arg=["--tun","nxudpfixture"]
        net.start("laptop")
        code=net.cli("laptop","join")["code"]
        net.bin=exit_bin
        net.cli("home","device","approve",code,"--name","laptop")
        net.bin=client_bin
        phase="route_and_overlay"
        # Explicit IP route sends only the synthetic target to TUN. Laptop has
        # no physical link to the sink, and no default route.
        net.cli("laptop","exit","policy","set","fixture-home","--fixed","home")
        net.cli("laptop","route","add","--cidr",DEST+"/32","--policy","fixture-home")
        checked("ip","-n",net.ns["laptop"],"route","add",DEST+"/32","dev","nxudpfixture")
        path=json.loads(checked("ip","-n",net.ns["laptop"],"-j","route","get",DEST))
        if path[0].get("dev")!="nxudpfixture":
            raise RuntimeError("fixture route not TUN")
        # Warm actual connection and prove two usable direct paths are available.
        checked(net.bin,"--data-dir",str(Path(net.tmp)/"laptop"),"exec","home","--","echo",
                "synthetic-overlay",timeout=30)
        links,_=net.wait_links(2,20)
        if links!=["link1","link2"]:
            raise RuntimeError("two-path setup not verified")
        phase="distinct_equal"
        case(net,sink_ns,exit_bin,2,"distinct_payload_control",PORT,"distinct")
        case(net,sink_ns,exit_bin,2,"same_payload_after_ack_control",PORT+1,"slow")
        case(net,sink_ns,exit_bin,2,"distinct_equal_two_paths",PORT+2,"fast")
        if args.inject_duplicate:
            phase="injected_link_duplication"
            # Fault is in disposable links. This records configuration, not
            # exact duplicate ciphertext observation; no production pcap.
            for _,va,_ in net.links.values():
                checked("ip","netns","exec",net.ns["laptop"],"tc","qdisc","add",
                        "dev",va,"root","netem","duplicate","100%")
            case(net,sink_ns,exit_bin,1,"single_ingress_link_duplicate_configured",PORT+3,"fast")
        else:
            print(json.dumps({"case":"single_ingress_link_duplicate","status":"NOT_RUN"}),flush=True)
    except Exception as exc:
        print(json.dumps({"status":"INCOMPLETE","phase":phase,"error_type":type(exc).__name__}),flush=True)
        return 1
    finally:
        # Stop tracked processes, then only delete namespaces we actually
        # created. No broad kill or deletion of unrelated namespaces.
        for proc in reversed(net.procs):
            stop(proc)
        cleanup_errors=[]
        for ns in reversed(owned):
            try:
                if checked("ip","netns","pids",ns).strip():
                    cleanup_errors.append(ns)
                    continue
                checked("ip","netns","del",ns)
            except (OSError,subprocess.SubprocessError):
                cleanup_errors.append(ns)
        shutil.rmtree(net.tmp)
        clean=not cleanup_errors and not (set(owned)&names())
        print(json.dumps({"cleanup_verified":clean}),flush=True)
        if not clean:
            raise RuntimeError("fixture cleanup incomplete")
    return 0


if __name__=="__main__":
    def interrupted(signum, frame):
        raise RuntimeError("fixture interrupted")
    signal.signal(signal.SIGTERM,interrupted)
    sys.exit(main())
