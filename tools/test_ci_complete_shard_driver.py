#!/usr/bin/env python3
"""Offline receipt contract tests using authenticated historical inputs; no fresh execution claim."""
import copy, json, os, sys, tempfile
from pathlib import Path
import ci_complete_shard_driver as d

def bad(fn):
    try:fn()
    except ValueError:return
    raise AssertionError("tampered evidence accepted")

def tests(ref):
    # R27 expects Cargo-created target/tmp to exist before a direct test run.
    with tempfile.TemporaryDirectory() as directory:
        root=Path(directory).resolve()
        (root/"target/debug/deps").mkdir(parents=True)
        scratch=d.prepare_target_tmp(root)
        (scratch/"onboarding.json").write_text("{}")
        assert (scratch/"onboarding.json").read_text()=="{}"
        try:d.prepare_target_tmp(root)
        except FileExistsError:pass
        else:raise AssertionError("nonempty target tmp accepted")
    for group in d.GROUP.values():
        rows=ref[group]["rows"];ident=ref[group]["identity"]
        actual=d.verify_rows(rows,rows,group,"traditional",ident)
        assert len(actual)==(4 if group=="l2-sim-a" else 5)
        shared=copy.deepcopy(rows)
        for i,row in enumerate(shared):
            if (group=="l2-sim-a" and i==0) or (group=="l3-real-b" and i in (0,1)):
                is_build=(group=="l3-real-b" and i==0)
                row["actual_argv"]=[]
                row["source_mode"]="shared-prebuild-validation" if is_build else "shared-execution"
                inv={x["executable"]:x for x in row["inventory"]}
                row["actual_invocations"]=[{"argv":[exe,*inv[exe]["args"],"--format","pretty"],"cwd":inv[exe]["cwd"]} for exe in row.get("execution_order",[])]
                if not is_build:
                    row["helper_before_after"]=next(e["sha256"] for e in row["artifacts"] if e["target"]["name"]=="nexus" and e["target"]["kind"]==["bin"])
        assert len(d.verify_rows(shared,rows,group,"consumer",ident))==(2 if group=="l2-sim-a" else 3)
        changed=copy.deepcopy(shared);changed.pop()
        bad(lambda:d.verify_rows(changed,rows,group,"consumer",ident))
        changed=copy.deepcopy(shared);i=0 if group=="l2-sim-a" else 1
        changed[i]["actual_invocations"].pop()
        bad(lambda:d.verify_rows(changed,rows,group,"consumer",ident))
        changed=copy.deepcopy(shared);changed[i]["execution_order"].reverse()
        bad(lambda:d.verify_rows(changed,rows,group,"consumer",ident))
        changed=copy.deepcopy(shared);changed[i]["helper_before_after"]="0"*64
        bad(lambda:d.verify_rows(changed,rows,group,"consumer",ident))
        if group=="l3-real-b":
            changed=copy.deepcopy(shared);changed[-1]["worker_proofs"].pop()
            bad(lambda:d.verify_rows(changed,rows,group,"consumer",ident))
            changed=copy.deepcopy(shared);changed[-2]["artifacts"][0]["sha256"]="0"*64
            bad(lambda:d.verify_rows(changed,rows,group,"consumer",ident))
    print("COMPLETE_SHARD_RECEIPT_CONTRACT_PASS")

if __name__=="__main__":
    tests(d.plan.load(Path(sys.argv[1])))
