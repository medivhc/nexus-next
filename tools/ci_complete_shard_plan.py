#!/usr/bin/env python3
"""Produce a bounded complete-shard experiment plan from pinned authentic receipts.
No artifact admission, execution, or PASS reuse. Runtime driver still required.
"""
import argparse, hashlib, json, zipfile
from pathlib import Path
import ci_shard_artifact_map as m

CAP=192*1024**2
REFS={
    "l2-sim-a":(18016171545,"39a1133dfaf6cf17f4fa43ee46e21adc1f3dbd642d538153318bdef0bd4816fe","l2-sim-a.json"),
    "l3-real-b":(18015578668,"a8b03f8c7f43ed0f28c1cac76eb7d616978475005f7858cafd97e5d44e027dc7","l3-real-b.json"),
}
def need(ok,msg):
    if not ok: raise ValueError(msg)
def load(refdir):
    vals={}
    for group,(aid,sha,member) in REFS.items():
        p=refdir/(str(aid)+".zip")
        need(p.stat().st_size<1024**2 and hashlib.sha256(p.read_bytes()).hexdigest()==sha,"foreign historical receipt")
        with zipfile.ZipFile(p) as z:
            need(z.namelist()==[member] and z.getinfo(member).file_size<4*1024**2,"unexpected historical ZIP members")
            v=json.loads(z.read(member))
        need(v["group"]==group and v["run_id"]=="52207830536" and v["attempt"]==1,"foreign historical run")
        vals[group]=v
    return vals
def plan(vals,source):
    a,b=(vals[k] for k in REFS)
    need(a["identity"]==b["identity"] and a["metadata"]==b["metadata"],"historical identity drift")
    root=a["identity"]["root"]
    groups={v["group"]:v["rows"] for v in vals.values()}
    validated=m.validate({"identity":a["identity"],"metadata":a["metadata"],"groups":groups},source)
    need(validated["common_target_count"]==20 and not validated["incompatible_targets"] and validated["helper_equal"],"historical common target mismatch")
    union={}; membership={}
    for g,idx in [("l2-sim-a",0),("l3-real-b",1)]:
        row=groups[g][idx]
        need(row["inventory_comparison"]["equal"],"historical inventory failed")
        arts={e["executable"]:m.artifact(e,root) for e in row["artifacts"]}
        tests={i["executable"] for i in row["inventory"]}
        need(len(row["execution_order"])==len(tests) and set(row["execution_order"])==tests,"bad order")
        for k,v in arts.items():
            need(k not in union or union[k]==v,"conflicting path binding")
            union[k]=v;membership.setdefault(k,[]).append(g)
    need(len(union)==25 and len([x for x in union.values() if x["target"]["kind"]==["test"]])==24,"union target drift")
    parts=[]
    for path,e in sorted(union.items(),key=lambda x:(-x[1]["size"],x[0])):
        entry={"executable":path,"bytes":e["size"],"sha256":e["sha256"],"package_id":e["package_id"],"target":e["target"],"profile":e["profile"],"features":e["features"],"lanes":membership[path]}
        need(e["size"]<=CAP,"oversize executable")
        for part in parts:
            if part["raw_bytes"]+entry["bytes"]<=CAP:
                part["entries"].append(entry);part["raw_bytes"]+=entry["bytes"];break
        else: parts.append({"raw_bytes":entry["bytes"],"entries":[entry]})
    need(len(parts)==7,"unexpected partition count")
    steps={}
    for g,rows in groups.items():
        steps[g]=[]
        for idx,row in enumerate(rows):
            kind=m.STEPS[g][idx][2]
            entries=[m.artifact(e,root) for e in row["artifacts"]]
            fresh=sum(v=="ok" for i in row["inventory"] for v in i["results"].values())
            ignored=sum(v=="ignored" for i in row["inventory"] for v in i["results"].values())
            steps[g].append({"name":row["name"],"argv":row["argv"],"kind":kind,
                "planned_action":"shared-validate-prebuild" if g=="l3-real-b" and idx==0 else
                    "shared-fresh-execute" if (g,idx) in [("l2-sim-a",0),("l3-real-b",1)] else "retain-original-fresh",
                "execution_order":row.get("execution_order",[]),"fresh":fresh,"ignored":ignored,
                "helpers":[{"sha256":e["sha256"],"size":e["size"]} for e in entries if e["target"]["name"]=="nexus" and e["target"]["kind"]==["bin"]],
                "worker_proofs":row.get("worker_proofs",[]),"historical_elapsed_s":row["elapsed_s"],"historical_prep_s":row.get("prep_elapsed_s")})
    need(sum(x["fresh"] for ys in steps.values() for x in ys)==152,"fresh count drift")
    need(sum(x["ignored"] for ys in steps.values() for x in ys)==19,"ignored count drift")
    need(len({x["sha256"] for step in steps["l3-real-b"] for x in step["helpers"]})==3,"three distinct helper identities required")
    need(len(steps["l3-real-b"][-1]["worker_proofs"])==6,"missing worker proofs")
    return {"diagnostic_only":True,"reuse_authorized":False,"actual_run":False,"whole_shard_supported":False,
        "reference_run":52207830536,"reference_identity":a["identity"],"partitions":parts,
        "union_raw_bytes":sum(p["raw_bytes"] for p in parts),"steps":steps}
def main():
    p=argparse.ArgumentParser();p.add_argument("refs",type=Path);p.add_argument("--tools",type=Path,required=True);a=p.parse_args()
    print(m.canonical(plan(load(a.refs),{k:(a.tools/k).read_bytes() for k in m.SOURCE})))
if __name__=="__main__":main()
