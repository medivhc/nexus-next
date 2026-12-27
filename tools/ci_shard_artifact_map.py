#!/usr/bin/env python3
"""Offline evidence shape verifier for original L2-sim-a / L3-real-b.
Not an authenticated collector, executor, artifact admission or PASS cache.
"""
import argparse
import hashlib
import json
import re
from pathlib import Path, PurePosixPath

HEAD = "62f1e9d79a62b9baf6c6ca7f6ec7ef68f0a68bfd"
TREE = "0a37d402376dd7e1376503d152110bc753e49c6c"
SOURCE = {"ci.sh":"6b175892c9dddfb6921e9723bad2073ccdc4bda3",
          "ci_shards.py":"aa16f8499ab180e12cbe7863f67c2606660ebff0"}
SIM = ["scenarios","agent","anchor","proxy","fullnode","drive_sync","drive_prefetch","recover","mcp","session_restart","open","vault","web_service","network_runtime","n6_http_rewrite","web_approval","exit_policy"]
REAL = ["terminal","ssh","anchor","proxy","fullnode","drive_sync","drive_prefetch","recover","mcp","session_restart","open","vault","web_service","network_runtime","n6_http_rewrite","web_approval","exit_policy"]
def flags(names):
    return [x for n in names for x in ("--test",n)]
def test(names, *opts):
    return ["cargo","test",*opts,*flags(names)]
STEPS = {
    "l2-sim-a": [
        ("L2 仿真场景 A",test(SIM,"--quiet")+["--","sim"],"tests"),
        ("L2 运行时网络（出口 UDP、DNS）",test(["network_runtime","n3_dns_runtime"],"--quiet","-p","nexus-testkit"),"local_network_tests"),
    ],
    "l3-real-b": [
        ("准备 l3-real-b 完整节点二进制",test(REAL,"--no-run","--quiet"),"prebuild"),
        ("L3 真实场景 B",test(REAL,"--quiet")+["--","real"],"tests"),
        ("Workspace 目录增量交付",test(["drive_delivery"],"--locked","--quiet","-p","nexus-cli"),"tests"),
        ("L3 real worker 二进制校验",["cargo","build","--locked","--quiet","-p","nexus-cli","--bin","nexus"],"worker_build"),
        ("R261 真实本机 worker 回执",["python3","tools/job_worker_e2e.py","--bin","target/debug/nexus"],"worker"),
    ],
}
WORKER = {
 "PASS: real local worker success, failed exit, renewed long task, lost heartbeat, no duplicate, restart",
 "PASS: metadata pages traverse oversized local/remote lists in order, remote pages isolate owners",
 "PASS: oversized legacy list rejected, remote ownership filter preserved, task status intact",
 "PASS: real remote owner replacement, same-key isolation, revoked queued job quarantined, new owner result",
 "PASS: default direct queue accepts 32 max-size inputs without opt-in",
 "PASS: explicit CLI quota threshold after restart, retained same-key retry, accepted max-size settlement, no eviction",
}
ENV={"CARGO_PROFILE_DEV_DEBUG":"0","CARGO_INCREMENTAL":"0","CARGO_TERM_COLOR":"never"}
def need(ok, msg):
    if not ok: raise ValueError(msg)
def digest(b):
    return hashlib.sha1(b"blob "+str(len(b)).encode()+b"\0"+b).hexdigest()
def sha(v):
    return isinstance(v,str) and re.fullmatch("[0-9a-f]{64}",v) is not None
def canonical(v):
    return json.dumps(v,sort_keys=True,separators=(",",":"),allow_nan=False)
def scoped(path,root):
    return (isinstance(path,str) and path.startswith(root+"/") and
            str(PurePosixPath(path))==path and ".." not in PurePosixPath(path).parts)
def unique(xs, key):
    by={}
    for x in xs:
        k=key(x)
        need(k not in by,"duplicate evidence identity")
        by[k]=x
    return by
def targets(meta, argv, root):
    packages=unique(meta["packages"],lambda p:p["id"])
    members=meta["workspace_members"]
    defaults=meta["workspace_default_members"]
    need(len(set(members))==len(members) and len(set(defaults))==len(defaults)
         and set(members)==set(packages) and set(defaults)<=set(members)
         and defaults,"incomplete workspace metadata")
    picks=[argv[i+1] for i,v in enumerate(argv[:-1]) if v=="--test"]
    ps=[argv[i+1] for i,v in enumerate(argv[:-1]) if v=="-p"]
    selected=[p for p in packages.values() if p["name"] in ps] if ps else [packages[p] for p in defaults]
    need(not ps or sorted(p["name"] for p in selected)==sorted(ps),"ambiguous package selector")
    out={}
    for p in selected:
        need(scoped(p["manifest_path"],root) and p["manifest_path"].endswith("/Cargo.toml"),"foreign manifest")
        for t in p["targets"]:
            if t["kind"]!=["test"] or t["name"] not in picks: continue
            key=(p["id"],t["name"])
            need(key not in out and not t.get("required-features") and scoped(t["src_path"],root),"ambiguous or gated target")
            out[key]=(p["manifest_path"],t)
    need({k[1] for k in out}==set(picks),"missing selected target")
    return out
def artifact(e, root):
    need(e["reason"]=="compiler-artifact" and scoped(e["executable"],root+"/target"),"unsafe executable path")
    need(scoped(e["manifest_path"],root) and scoped(e["target"]["src_path"],root),"foreign source")
    need(type(e["profile"]["test"]) is bool and isinstance(e["profile"],dict)
         and isinstance(e["features"],list) and all(isinstance(f,str) for f in e["features"])
         and sorted(set(e["features"]))==e["features"],"invalid Cargo identity")
    need(sha(e["sha256"]) and type(e["size"]) is int and e["size"]>0,"missing binary digest")
    need(isinstance(e["runtime_libraries"],dict) and all(k.startswith("/") and sha(v) for k,v in e["runtime_libraries"].items()),"missing library digests")
    return {k:e[k] for k in ("package_id","manifest_path","target","profile","features","executable","sha256","size","runtime_libraries")}
def validate(doc, sources):
    need({k:digest(v) for k,v in sources.items()}==SOURCE,"reviewed source drift")
    i=doc["identity"]
    need(i["head"]==HEAD and i["tree"]==TREE and i["os"]=="Linux" and i["arch"]=="X64"
         and i["environment"]==ENV and sha(i["lock_sha256"]),"unsupported source/platform/profile")
    for k in ("root","rustc","cargo","image","libc"):
        need(isinstance(i[k],str) and i[k],"missing identity")
    root=i["root"]
    need(root.startswith("/") and str(PurePosixPath(root))==root and ".." not in PurePosixPath(root).parts,"unsafe root")
    need(i["nonroot_sudo"] is True and i["ci_pr_mode"]=="0","unsupported fixture mode")
    need(set(doc["groups"])==set(STEPS),"missing group")
    evidence={}
    for g, specs in STEPS.items():
        rows=doc["groups"][g]
        need(len(rows)==len(specs),"missing/reordered step")
        for row,(name,argv,kind) in zip(rows,specs):
            need(row["name"]==name and row["argv"]==argv and type(row["status"]) is int and row["status"]==0 and row["identity"]==i,"step drift/failure")
            if kind=="worker":
                need(not row["artifacts"] and not row["inventory"] and
                     len(row["worker_proofs"])==len(WORKER) and set(row["worker_proofs"])==WORKER,"worker evidence missing")
                continue
            expected=targets(doc["metadata"],argv,root) if kind!="worker_build" else {}
            tests={}
            helpers=[]
            by=unique(row["artifacts"],lambda e:e["executable"])
            for e in by.values():
                a=artifact(e,root)
                t=e["target"]
                if t["kind"]==["test"] and e["profile"]["test"]:
                    k=(e["package_id"],t["name"])
                    need(k in expected and k not in tests and (e["manifest_path"],t)==expected[k],"foreign/ambiguous test artifact")
                    tests[k]=a
                elif t["kind"]==["bin"] and t["name"]=="nexus" and not e["profile"]["test"]:
                    need(e["executable"]==root+"/target/debug/nexus"
                         and e["manifest_path"]==root+"/crates/nexus-cli/Cargo.toml"
                         and e["package_id"] in doc["metadata"]["workspace_members"]
                         and any(p["id"]==e["package_id"] and p["name"]=="nexus-cli"
                                 and p["manifest_path"]==e["manifest_path"] and t in p["targets"]
                                 for p in doc["metadata"]["packages"]),"foreign helper")
                    helpers.append(a)
                else:
                    raise ValueError("unsupported executable artifact")
            need(set(tests)==set(expected),"missing Cargo-selected target")
            need(len(helpers)<=1 and (kind!="worker_build" or len(helpers)==1),"missing/ambiguous helper")
            inv=unique(row["inventory"],lambda x:x["executable"])
            if kind in ("prebuild","worker_build"):
                need(not inv,"build step unexpectedly executed")
            else:
                need(set(inv)=={e["executable"] for e in tests.values()},"missing target execution")
                for e in tests.values():
                    r=inv[e["executable"]]
                    all_names=r["listed"]; ignored=r["ignored"]; actual=r["results"]
                    need(isinstance(all_names,list) and len(set(all_names))==len(all_names)
                         and all(isinstance(v,str) and v for v in all_names) and
                         len(set(ignored))==len(ignored) and set(ignored)<=set(all_names),"ambiguous inventory")
                    if "--" in argv:
                        need(all(argv[-1] in n for n in all_names),"wrong filter")
                    need(actual=={n:("ignored" if n in ignored else "ok") for n in all_names}
                         and r["summary"]==[len(all_names)-len(ignored),len(ignored)],"missing fresh results")
                    need(r["cwd"]==str(PurePosixPath(e["manifest_path"]).parent)
                         and r["args"]==(argv[argv.index("--")+1:] if "--" in argv else []),"runtime invocation drift")
            evidence[name]=(tests,helpers)
    pre,preh=evidence["准备 l3-real-b 完整节点二进制"]
    real,realh=evidence["L3 真实场景 B"]
    sim,simh=evidence["L2 仿真场景 A"]
    need(pre==real and preh==realh and len(realh)==1 and len(simh)==1,"real prebuild/test/helper drift")
    need(doc["groups"]["l3-real-b"][1]["helper_capability"]=="cap_net_admin=ep","real capacity missing")
    for group in doc["groups"].values():
        need(any(v=="ok" for r in group for inv in r["inventory"] for v in inv["results"].values()),"no fresh tests in group")
    common=sorted(set(sim)&set(real))
    same=[list(k) for k in common if sim[k]==real[k]]
    return {"diagnostic_only":True,"reuse_authorized":False,"dependency_closure_proven":False,
            "whole_shard_supported":False,"original_steps_mapped":sum(map(len,STEPS.values())),
            "common_target_count":len(common),"byte_and_metadata_equal_targets":same,
            "incompatible_targets":[list(k) for k in common if sim[k]!=real[k]],
            "helper_equal":simh==realh,
            "retained_original_steps":["L2 运行时网络（出口 UDP、DNS）","Workspace 目录增量交付",
            "L3 real worker 二进制校验","R261 真实本机 worker 回执"],
            "note":"Reference rows require independent trusted capture. Even equal binaries do not authorize replay; every test and worker stays fresh."}

def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("evidence",type=Path)
    p.add_argument("--tools",type=Path,default=Path(__file__).resolve().parent)
    a=p.parse_args()
    print(canonical(validate(json.loads(a.evidence.read_text()),{k:(a.tools/k).read_bytes() for k in SOURCE})))
if __name__=="__main__":
    main()
