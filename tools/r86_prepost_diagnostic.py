#!/usr/bin/env python3
"""Branch-only R86 diagnostic; no gate or production alteration; every trial retained."""
import json
import math
from pathlib import Path
import os
import subprocess
import sys
import tempfile

COMMITS = {"pre":"fc165f9b24474b4a204fe3a3cbd609932930de57","post":"dbb1984f518b4000b6ceedd4fc2181c64b0690c7"}
ORDER = ("pre","post","post","pre","pre","post")
THRESHOLD = 3.0

def run(argv, cwd, timeout):
    try:
        p = subprocess.run(argv, cwd=cwd, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                           timeout=timeout, check=False)
        return p.returncode, p.stdout
    except subprocess.TimeoutExpired:
        return 124, b""
    except OSError:
        return 125, b""

def num(v):
    return v if type(v) in (int,float) and math.isfinite(v) and 0 <= v <= 1e9 else None

def metrics(path):
    try:
        m = json.loads(path.read_text())
        rel = m["relay"]
        f = m["failover"]
        if type(f) is not list or len(f) != 2 or type(rel["alive"]) is not bool:
            return None
        result = {"cut_max_pause_s":num(rel["cut_max_pause_s"]),"alive":rel["alive"],
                  "relay_mbit":num(rel["relay_mbit"]),"direct_back_s":num(rel["direct_back_s"]),
                  "after_mbit":num(rel["after_mbit"]),"after_relay_share":num(rel["after_relay_share"]),
                  "link_pause_s":[num(x["max_pause_s"]) for x in f]}
        if any(v is None for k,v in result.items() if k!="link_pause_s") or any(v is None for v in result["link_pause_s"]):
            return None
        return result
    except (OSError,ValueError,TypeError,KeyError):
        return None

def namespace_snapshot(root):
    rc, raw = run(["sudo","ip","netns","list"],root,10)
    if rc != 0: return None
    return sorted(line.split()[0] for line in raw.splitlines() if line.split())

def main():
    root=Path.cwd().resolve()
    temp=Path(os.environ["RUNNER_TEMP"])
    report=temp/"r86-prepost-evidence.json"
    with tempfile.TemporaryDirectory(prefix="r86-prepost-",dir=temp) as work:
        work=Path(work)
        report_data={"schema":1,"diagnostic_only":True,"reuse_authorized":False,
                     "threshold_s":THRESHOLD,"builds":{},"vendor":{"status":"NOT_RUN"},
                     "trials":[{"index":i+1,"side":side,"source":COMMITS[side],"status":"NOT_RUN"} for i,side in enumerate(ORDER)]}
        def save():
            report.write_text(json.dumps(report_data,sort_keys=True,indent=2)+"\n")
        save()
        dirs={}
        try:
            for side, commit in COMMITS.items():
                checkout=work/side
                rc,_=run(["git","worktree","add","--detach",str(checkout),commit],root,90)
                if rc != 0:
                    report_data["builds"][side]={"status":"FAIL","checkout_exit":rc}
                    save(); continue
                dirs[side]=checkout
                rc,actual=run(["git","rev-parse","HEAD"],checkout,10)
                if rc != 0 or actual.decode("ascii",errors="replace").strip()!=commit:
                    report_data["builds"][side]={"status":"FAIL","checkout_identity":False}
                    save(); continue
                # Independent source and target directories, shared registry only.
                env=dict(os.environ)
                for k in ("CARGO_TARGET_DIR","RUSTC_WRAPPER","RUSTC_WORKSPACE_WRAPPER"): env.pop(k,None)
                env["CARGO_INCREMENTAL"]="0"
                try:
                    a=subprocess.run(["cargo","build","--locked","--release","-p","nexus-cli","--bin","nexus"],cwd=checkout,env=env,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL,timeout=2400).returncode
                    b=subprocess.run(["cargo","build","--locked","--release","-p","nexus-fabric-iroh","--example","local_relay"],cwd=checkout,env=env,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL,timeout=1200).returncode if a==0 else None
                except subprocess.TimeoutExpired:
                    a,b=124,None
                passed=a==0 and b==0 and (checkout/"target/release/nexus").is_file() and (checkout/"target/release/examples/local_relay").is_file()
                report_data["builds"][side]={"status":"PASS" if passed else "FAIL","cli_exit":a,"relay_exit":b}
                save()
            if "post" in dirs:
                # Same script used by proposed mandatory gate. An actual zero-match
                # command is not required merely to validate this shell guard.
                rc,_=run(["bash",str(root/"tools/ci_vendor_noq_regression.sh")],dirs["post"],900)
                report_data["vendor"]={"status":"PASS" if rc==0 else "FAIL","exit":rc}
                save()
            for row in report_data["trials"]:
                side=row["side"]
                if report_data["builds"].get(side,{}).get("status")!="PASS": continue
                checkout=dirs[side]
                before_ns=namespace_snapshot(root)
                if before_ns is None:
                    row.update(status="FAIL",cleanup_verified=False); save(); break
                rec=work/("trial-"+str(row["index"])+".json")
                rc,_=run(["sudo","timeout","--signal=TERM","--kill-after=10s","570s","python3","-u",str(checkout/"tools/multipath_check.py"),
                         "--bin",str(checkout/"target/release/nexus"),
                         "--relay-bin",str(checkout/"target/release/examples/local_relay"),
                         "--require","--delay-ms","20","--only","failover,redundancy,relay",
                         "--record",str(rec)],checkout,600)
                evidence=metrics(rec)
                after_ns=namespace_snapshot(root)
                clean=after_ns is not None and before_ns==after_ns
                passed=rc==0 and clean and evidence is not None and evidence["alive"] and evidence["cut_max_pause_s"]<=THRESHOLD
                row.update(status="PASS" if passed else "FAIL",exit=rc,metrics=evidence,cleanup_verified=clean)
                print(json.dumps(row,sort_keys=True),flush=True)
                save()
                # A timed-out or contaminated fixture cannot be followed by a comparable trial.
                if rc in (124,125,137) or not clean: break
        finally:
            for checkout in dirs.values():
                run(["git","worktree","remove","--force",str(checkout)],root,90)
            save()
        print("vendor="+report_data["vendor"]["status"],flush=True)
        return 0 if report_data["vendor"]["status"]=="PASS" and all(x["status"]=="PASS" for x in report_data["trials"]) else 1
if __name__=="__main__":
    sys.exit(main())
