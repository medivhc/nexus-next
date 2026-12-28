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

def sample(pid):
    proc=Path("/proc")/str(pid)
    limit=next(l.split()[3:5] for l in (proc/"limits").read_text().splitlines() if l.startswith("Max open files"))
    counts=collections.Counter()
    for fd in (proc/"fd").iterdir():
        try:target=os.readlink(fd)
        except FileNotFoundError:continue
        if target.startswith("socket:"):kind="socket"
        elif target.startswith("pipe:"):kind="pipe"
        elif target.startswith("anon_inode:"):kind="anon_inode"
        elif target.startswith("/dev/"):kind="device"
        else:kind="file_or_other"
        counts[kind]+=1
    return {"limit":limit,"total":sum(counts.values()),"classes":dict(sorted(counts.items()))}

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
                signature=(current[0],row["total"],tuple(row["classes"].items()))
                if signature!=last and n<300:
                    print("NX_FD_SAMPLE "+json.dumps({"phase":current[0],**row}),flush=True)
                    last=signature;n+=1
                peak=max(peak,row["total"])
            except (FileNotFoundError, ProcessLookupError):break
            except PermissionError:
                print("NX_FD_SAMPLE denied",flush=True);break
            done.wait(.05)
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
    return result[:2]+(call,)+result[3:]

fixture.host_fixture=host
# The existing fixture re-execs itself through unshare; re-enter this wrapper.
fixture.__file__=__file__
fixture.main()
