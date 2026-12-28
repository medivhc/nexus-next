#!/usr/bin/env python3
"""Bounded diagnostic: exact Linux remote-management fixture, no assertion changes."""
import collections
import json
import os
from pathlib import Path
import subprocess
import threading
import time
import linux_remote_management_e2e as fixture

real_popen = subprocess.Popen
real_host = fixture.host_fixture
allowed = {"init","publish","service","enroll","status","manage","connect"}
subcommands = {"health-check","invite","approve","capabilities","state","probe","policy","preview","apply","events"}
def phase(args):
    if not isinstance(args,(tuple,list)):
        return "other"
    try:
        i=args.index("--data-dir")+2
        cmd=args[i]
        if cmd not in allowed:return "other"
        sub=args[i+1] if len(args)>i+1 and args[i+1] in subcommands else ""
        return cmd+("."+sub if sub else "")
    except (ValueError,IndexError):
        return "other"

# Linux proc tables are namespace-scoped, not process-scoped. Retain only
# inodes observed in the owned daemon's FD table. Never read/emit endpoint
# addresses, Unix paths, inode numbers, or unrelated process descriptors.
TABLES = {
    "tcp":(9,3), "tcp6":(9,3), "udp":(9,3), "udp6":(9,3),
    "raw":(9,None), "raw6":(9,None), "unix":(6,5),
    "netlink":(9,None), "packet":(8,None),
}
TCP_STATES = {"01":"established","02":"syn_sent","03":"syn_recv",
              "04":"fin_wait1","05":"fin_wait2","06":"time_wait",
              "07":"close","08":"close_wait","09":"last_ack","0A":"listen",
              "0B":"closing","0C":"new_syn_recv"}
UNIX_STATES = {"01":"unconnected","02":"connecting","03":"connected","04":"disconnecting"}
UDP_STATES = {"01":"connected","07":"unconnected"}
def socket_types(proc, owned):
    by_inode={}
    # Read only inode/state fields from each table; no endpoints copied/logged.
    for name,(inode_col,state_col) in TABLES.items():
        try:
            with (proc/"net"/name).open() as lines:
                next(lines,None)
                for line in lines:
                    fields=line.split()
                    if len(fields)<=inode_col:continue
                    inode=fields[inode_col]
                    if inode not in owned:continue
                    state=fields[state_col] if state_col is not None else None
                    states=TCP_STATES if name.startswith("tcp") else UDP_STATES if name.startswith("udp") else UNIX_STATES if name=="unix" else {}
                    label=name+("."+states.get(state,"other") if state is not None else "")
                    by_inode[inode]=label
        except FileNotFoundError:continue
    return collections.Counter({}) if not owned else collections.Counter(
        label for inode,n in owned.items() for label in [by_inode.get(inode,"unmapped")] for _ in range(n))

def sample(pid):
    proc=Path("/proc")/str(pid)
    limit=next(l.split()[3:5] for l in (proc/"limits").read_text().splitlines() if l.startswith("Max open files"))
    counts=collections.Counter()
    sockets=collections.Counter()
    for fd in (proc/"fd").iterdir():
        try:target=os.readlink(fd)
        except FileNotFoundError:continue
        if target.startswith("socket:[") and target.endswith("]"):
            kind="socket";sockets[target[8:-1]]+=1
        elif target.startswith("pipe:"):kind="pipe"
        elif target.startswith("anon_inode:"):kind="anon_inode"
        elif target.startswith("/dev/"):kind="device"
        else:kind="file_or_other"
        counts[kind]+=1
    subtypes=socket_types(proc,sockets)
    assert sum(subtypes.values())==counts["socket"]
    return {"limit":limit,"total":sum(counts.values()),"classes":dict(sorted(counts.items())),
            "socket_types":dict(sorted(subtypes.items()))}

def self_test():
    import socket
    from contextlib import ExitStack
    pid=os.getpid()
    before=sample(pid)["classes"].get("socket",0)
    with ExitStack() as stack:
        tcp=stack.enter_context(socket.socket(socket.AF_INET,socket.SOCK_STREAM))
        tcp.bind(("127.0.0.1",0));tcp.listen()
        client=stack.enter_context(socket.create_connection(tcp.getsockname(),timeout=2))
        accepted,_=tcp.accept();stack.enter_context(accepted)
        udp=stack.enter_context(socket.socket(socket.AF_INET,socket.SOCK_DGRAM))
        udp.bind(("127.0.0.1",0))
        left,right=socket.socketpair();stack.enter_context(left);stack.enter_context(right)
        row=sample(pid); types=row["socket_types"]
        assert row["classes"]["socket"]==before+6,row["classes"]
        assert types.get("tcp.listen",0)>=1 and types.get("tcp.established",0)>=2,types
        assert types.get("udp.unconnected",0)>=1 and types.get("unix.connected",0)>=2,types
    after=sample(pid)["classes"].get("socket",0)
    assert before==after
    print("NX_FD_SUBTYPE_SELF_TEST_PASS",flush=True)

def host(stack,*args,**kwargs):
    owned=[]
    done=threading.Event()
    current=["startup"]
    def watch(p):
        last=None
        peak=0
        n=0
        while not done.is_set() and p.poll() is None:
            try:
                row=sample(p.pid)
                signature=(current[0],row["total"],tuple(row["classes"].items()),tuple(row["socket_types"].items()))
                if signature!=last and n<300:
                    print("NX_FD_SAMPLE "+json.dumps({"phase":current[0],**row}),flush=True)
                    last=signature;n+=1
                peak=max(peak,row["total"])
            except (FileNotFoundError, ProcessLookupError):break
            except PermissionError:
                print("NX_FD_SAMPLE denied",flush=True);break
            done.wait(.1)
        print("NX_FD_END "+json.dumps({"peak":peak,"samples":n}),flush=True)
    def popen(cmd,*a,**kw):
        cmd=list(cmd) if isinstance(cmd,(tuple,list)) else cmd
        if isinstance(cmd,list) and "daemon" in cmd and "--name" in cmd and cmd[cmd.index("--name")+1]=="admin":
            p=real_popen(cmd,*a,**kw)
            owned.append(p)
            thread=threading.Thread(target=watch,args=(p,),daemon=True);thread.start()
            def stop():
                done.set();thread.join(timeout=2)
            stack.callback(stop)
            return p
        if isinstance(cmd,list) and "--data-dir" in cmd:
            d=Path(cmd[cmd.index("--data-dir")+1])
            if d.name=="admin":
                current[0]=phase(cmd)
        return real_popen(cmd,*a,**kw)
    subprocess.Popen=popen
    try:
        result=real_host(stack,*args,**kwargs)
    finally:
        subprocess.Popen=real_popen
    admin=result[2]
    def call(*cmd):
        current[0]=phase(["nexus","--data-dir","admin",*cmd])
        try:return admin(*cmd)
        finally:
            if owned and owned[0].poll() is None:
                try:print("NX_FD_COMMAND "+json.dumps({"phase":current[0],**sample(owned[0].pid)}),flush=True)
                except (FileNotFoundError,ProcessLookupError,PermissionError):pass
            current[0]="between_commands"
    return result[:2]+(call,)+result[3:]

if "--self-test" in __import__("sys").argv:
    self_test(); raise SystemExit(0)

fixture.host_fixture=host
if "--idle-control" in __import__("sys").argv:
    import argparse
    import tempfile
    from contextlib import ExitStack
    import sys
    p=argparse.ArgumentParser();p.add_argument("--idle-control",action="store_true")
    p.add_argument("--bin",type=Path,required=True);p.add_argument("--relay-bin",type=Path,required=True)
    opts=p.parse_args();opts.bin=opts.bin.resolve(strict=True);opts.relay_bin=opts.relay_bin.resolve(strict=True)
    opts.relay_host="127.0.0.1"
    parent=os.environ.pop("NX_FD_PARENT_NETNS",None)
    assert parent and os.readlink("/proc/self/ns/net")!=parent,"private netns required"
    subprocess.run(["ip","link","set","lo","up"],check=True)
    print("NX_FD_SCENARIO idle_control",flush=True)
    with tempfile.TemporaryDirectory(prefix="nexus-fd-idle-") as tmp, ExitStack() as stack:
        _,_,admin,_=host(stack,opts,Path(tmp),"nexus-fd-idle")
        admin("status"); time.sleep(10); admin("status")
    print("NX_FD_IDLE_CONTROL_COMPLETE",flush=True)
    raise SystemExit(0)
print("NX_FD_SCENARIO original_strict",flush=True)
# The existing fixture re-execs itself through unshare; re-enter this wrapper.
fixture.__file__=__file__
fixture.main()
