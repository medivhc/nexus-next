#!/usr/bin/env python3
"""Matched COMPLETE reference shard diagnostic, with fresh original residual commands.
Never a production gate, cache admission, or result reuse.
"""
import argparse, json, os, re, shlex, subprocess, sys, tempfile, time
from pathlib import Path
import ci_complete_shard_plan as plan
import ci_shard_reference as r
import ci_shard_artifact_map as m
import ci_shared_ab as ab

ROOT=r.ROOT
HERE=Path(__file__).resolve()
GROUP={"sim":"l2-sim-a","real":"l3-real-b"}
REF="refs/heads/diagnostic/ci-complete-shard"
REAL_DIAGNOSTIC_REF="refs/heads/diagnostic/ci-complete-shard-real"
REAL_DIAGNOSTIC_PRODUCER="52263777642"
HELPER=str(ROOT/"target/debug/nexus")
def need(x,msg):
    if not x: raise ValueError(msg)

def sources():
    return {k:subprocess.check_output(["git","show",m.HEAD+":tools/"+k],cwd=ROOT) for k in m.SOURCE}
def historical(directory):
    vals=plan.load(directory)
    p=plan.plan(vals,sources())
    return vals,p

def pinned_ref(group,ref):
    return ref[group]["rows"]

def artmap(rows, root=None):
    return r.normalized(rows,root)
def all_union(ref):
    a=artmap(ref["l2-sim-a"]["rows"][0]["artifacts"],ref["l2-sim-a"]["identity"]["root"])
    b=artmap(ref["l3-real-b"]["rows"][1]["artifacts"],ref["l3-real-b"]["identity"]["root"])
    need(all(a[k]==b[k] for k in a.keys()&b.keys()),"common artifact drift")
    return a|b
def metadata():
    return json.loads(r.check(["cargo","metadata","--locked","--no-deps","--format-version=1"]))
def source_identity(ref):
    ident=ref["l2-sim-a"]["identity"]
    ab.strict_identity(ident)
    need(metadata()==ref["l2-sim-a"]["metadata"],"actual workspace metadata mismatch")
    need(not (ROOT/"target").exists(),"metadata did not preserve cold target")
    return ident

def producer_args():
    return r.observe(m.test(list(dict.fromkeys(m.SIM+m.REAL)),"--quiet"),True)
def check_bundle(p,ref,layout):
    need(p["role"]=="producer" and p["attempt"]==1 and p["run_id"]==(REAL_DIAGNOSTIC_PRODUCER if os.environ["GITHUB_REF"]==REAL_DIAGNOSTIC_REF else os.environ["GITHUB_RUN_ID"])
         and p["identity"]==ref["l2-sim-a"]["identity"] and p["metadata"]==ref["l2-sim-a"]["metadata"]
         and p["cargo"]==[producer_args()] and p["diagnostic_only"] and not p["reuse_authorized"],"producer receipt mismatch")
    union=all_union(ref)
    need(artmap(p["artifacts"],p["identity"]["root"])==union and len(p["artifacts"])==25,"union metadata/bytes mismatch")
    need(all(e["fresh"] is False for e in p["artifacts"]),"producer executable not built on cold target")
    need(set(p["partitions"])=={f"part-{n+1}" for n in range(len(layout["partitions"]))},"partition inventory mismatch")
    for i,part in enumerate(layout["partitions"],1):
        k=f"part-{i}";q=p["partitions"][k]
        need(set(q)=={"sha256","bytes","raw_bytes","members"} and m.sha(q["sha256"]) and
             type(q["bytes"]) is int and 0<q["bytes"]<=ab.MAX and q["raw_bytes"]==part["raw_bytes"]
             and q["members"]==[x["executable"] for x in part["entries"]],"producer partition evidence mismatch")
    return union

def produce(refdir,bundle,receipt):
    start=time.monotonic();ref,layout=historical(refdir)
    ident=source_identity(ref); union=all_union(ref)
    events,runs,markers,elapsed=r.call(producer_args())
    need(not runs and not markers,"producer unexpectedly executed tests")
    facts=r.facts(events)
    need(artmap(facts)==union,"union build identity differs; feature-unification eligibility failure")
    bundle.mkdir()
    parts={}
    for i,part in enumerate(layout["partitions"],1):
        k=f"part-{i}"; path=bundle/(k+".tar.gz")
        names=[x["executable"] for x in part["entries"]]
        ab.pack(path,{n:union[n] for n in names})
        parts[k]={"sha256":r.sha(path),"bytes":path.stat().st_size,"raw_bytes":part["raw_bytes"],"members":names}
    p={"role":"producer","attempt":1,"run_id":os.environ["GITHUB_RUN_ID"],"identity":ident,"metadata":ref["l2-sim-a"]["metadata"],
       "artifacts":facts,"cargo":[producer_args()],"partitions":parts,"registry_cache_hit":ab.cache(),"cargo_wall_s":elapsed,
       "wall_s":round(time.monotonic()-start,3),"diagnostic_only":True,"reuse_authorized":False}
    check_bundle(p,ref,layout)
    receipt.write_text(m.canonical(p))

def prepare_target_tmp(root):
    scratch=root/"target/tmp"
    need(scratch.parent.resolve()==scratch.parent and scratch.parent.is_dir(),"unsafe target root")
    scratch.mkdir(exist_ok=False)
    need(scratch.resolve()==scratch and not scratch.is_symlink() and not any(scratch.iterdir()),"unsafe target tmp")
    return scratch

def install(bundle,p,ref,layout):
    union=check_bundle(p,ref,layout)
    need({x.name for x in bundle.iterdir()}==set(p["partitions"]),"unexpected downloaded partition set")
    for k,q in p["partitions"].items():
        dir=bundle/k;path=dir/(k+".tar.gz")
        need({x.name for x in dir.iterdir()}=={k+".tar.gz"},"unexpected downloaded archive members")
        need(q["sha256"]==r.sha(path) and q["bytes"]==path.stat().st_size,"partition transport mismatch")
        ab.unpack(path,{n:union[n] for n in q["members"]})
    for e in union.values():ab.file_check(e)
    # Cargo creates CARGO_TARGET_TMPDIR for integration tests; direct execution must do likewise.
    # R27 writes onboarding.json there without mkdir. Require an empty, plain directory.
    prepare_target_tmp(ROOT)

def no_result_inventory(item):
    return {k:v for k,v in item.items() if k not in ("results","summary")}
def ordercheck(row,reference):
    need(row.get("execution_order",[])==reference.get("execution_order",[]),"execution order drift")
def shared_step(ctx,name,argv,reference,kind,old):
    start=time.monotonic();p=ctx["producer"]
    actual_artifacts=[e for e in p["artifacts"] if e["executable"] in artmap(reference["artifacts"])]
    need(artmap(actual_artifacts)==artmap(reference["artifacts"]),"selected producer slice mismatch")
    for e in actual_artifacts: ab.file_check(m.artifact(e,str(ROOT)))
    row={"name":name,"argv":argv,"status":0,"identity":ctx["identity"],"artifacts":actual_artifacts,"inventory":[],
         "source_mode":"shared-prebuild-validation" if kind=="prebuild" else "shared-execution","actual_argv":[],"actual_invocations":[]}
    if kind=="prebuild":
        need(not old and name=="准备 l3-real-b 完整节点二进制","wrong prebuild replacement")
    else:
        need(kind=="tests","unexpected shared step")
        is_real=ctx["group"]=="l3-real-b"
        helper=next(e for e in actual_artifacts if e["executable"]==HELPER)
        if is_real:
            need(len(old)==1 and artmap(old[0]["artifacts"])==artmap(actual_artifacts),"real prebuild handoff mismatched")
            need("cap_net_admin=ep" in r.check(["getcap",HELPER]),"original setcap not applied")
            row["helper_capability"]="cap_net_admin=ep"
        before={x["executable"]:no_result_inventory(x) for x in reference["inventory"]}
        by={e["executable"]:e for e in actual_artifacts}
        actual=[]
        for exe in reference["execution_order"]:
            exp=before[exe];e=by[exe]
            ab.file_check(m.artifact(e,str(ROOT)));ab.file_check(m.artifact(helper,str(ROOT)))
            need(r.listed(e,exp["args"])==exp,"pre-run exact inventory mismatch")
            runargv=[exe,*exp["args"],"--format","pretty"]
            proc=subprocess.run(runargv,cwd=exp["cwd"],env=os.environ,text=True,stdout=subprocess.PIPE,stderr=subprocess.STDOUT)
            if proc.returncode:
                failure={"diagnostic_only":True,"reuse_authorized":False,"step":name,
                         "group":ctx["group"],"argv":runargv,"cwd":exp["cwd"],
                         "status":proc.returncode,"artifact":e["sha256"],"helper":helper["sha256"],
                         "actual_prior_invocations":list(row["actual_invocations"]),
                         "target_tmp_exists":(ROOT/"target/tmp").is_dir(),
                         "stdout_stderr":proc.stdout}
                Path(os.environ["SHARD_REFERENCE_FAILURE"]).write_text(m.canonical(failure))
                print("COMPLETE_SHARD_FAILED_TARGET",exe,proc.returncode,flush=True)
                raise ValueError("fresh shared test binary failed")
            results={};summary=None
            for line in proc.stdout.splitlines():
                if match:=r.TEST.fullmatch(line):
                    need(match[1] not in results,"duplicate result")
                    results[match[1]]=match[2]
                elif match:=r.SUMMARY.match(line):
                    need(summary is None,"duplicate summary")
                    summary=[int(match[1]),int(match[2])]
            want=next(x for x in reference["inventory"] if x["executable"]==exe)
            need(results==want["results"] and summary==want["summary"],"actual shared result mismatch")
            need(r.listed(e,exp["args"])==exp,"post-run exact inventory mismatch")
            ab.file_check(m.artifact(e,str(ROOT)));ab.file_check(m.artifact(helper,str(ROOT)))
            if is_real:need("cap_net_admin=ep" in r.check(["getcap",HELPER]),"real capability lost")
            actual.append({"exe":exe,"tests":results,"summary":summary})
            row["inventory"].append(dict(exp,results=results,summary=summary))
            row["actual_invocations"].append({"argv":runargv,"cwd":exp["cwd"]})
        row["execution_order"]=[x["exe"] for x in actual]
        ordercheck(row,reference)
        row["helper_before_after"]=helper["sha256"]
    row["elapsed_s"]=round(time.monotonic()-start,3)
    return row

def step(name,argv):
    ctx=json.loads(Path(os.environ["SHARD_REFERENCE_CONTEXT"]).read_text())
    rows=Path(os.environ["SHARD_REFERENCE_ROWS"]);old=[json.loads(s) for s in rows.read_text().splitlines()] if rows.exists() else []
    i=len(old);group=ctx["group"]
    spec=m.STEPS[group][i]
    need([name,argv]==list(spec[:2]),"original step selection changed")
    reference=ctx["reference"][i]
    shared=ctx["role"]=="consumer" and (group=="l2-sim-a" and i==0 or group=="l3-real-b" and i in (0,1))
    if shared:
        row=shared_step(ctx,name,argv,reference,spec[2],old)
        with rows.open("a",encoding="utf-8") as f:f.write(json.dumps(row,ensure_ascii=False)+"\n")
        print("COMPLETE_SHARD_SHARED_STEP",name)
    else:
        r.do_step(name,argv)

def verify_rows(rows,ref_rows,group,role,ident):
    need(len(rows)==len(ref_rows)==len(m.STEPS[group]),"incomplete shard")
    commands=[]
    for i,(row,want,(name,argv,kind)) in enumerate(zip(rows,ref_rows,m.STEPS[group])):
        need(row["name"]==name and row["argv"]==argv and row["status"]==0 and row["identity"]==ident,
             "wrong step receipt")
        need(artmap(row["artifacts"],ident["root"])==artmap(want["artifacts"],ident["root"]),"actual artifact or helper identity drift")
        inv={x["executable"]:x for x in row["inventory"]};refinv={x["executable"]:x for x in want["inventory"]}
        need(len(inv)==len(row["inventory"]) and inv==refinv,"fresh outcome inventory drift")
        ordercheck(row,want)
        if kind=="worker":
            need(sorted(row["worker_proofs"])==sorted(m.WORKER) and len(row["worker_proofs"])==6
                 and row["helper_before_after"]==rows[i-1]["artifacts"][0]["sha256"],"worker helper/proof drift")
        shared=role=="consumer" and (group=="l2-sim-a" and i==0 or group=="l3-real-b" and i in (0,1))
        if shared:
            need(row["actual_argv"]==[] and row["source_mode"]==("shared-prebuild-validation" if kind=="prebuild" else "shared-execution"),"wrong shared invocation")
            expected=[{"argv":[exe,*refinv[exe]["args"],"--format","pretty"],"cwd":refinv[exe]["cwd"]} for exe in want.get("execution_order",[])]
            need(row["actual_invocations"]==expected,"shared command drift")
            if kind=="tests":
                h=next(e for e in want["artifacts"] if e["target"]["name"]=="nexus" and e["target"]["kind"]==["bin"])
                need(row["helper_before_after"]==h["sha256"],"shared helper changed")
        else:
            need("source_mode" not in row and row["actual_argv"]==(argv if kind=="worker" else r.observe(argv)),"residual actual invocation drift")
            if kind in ("tests","local_network_tests"):
                need(artmap(row["before_artifacts"],ident["root"])==artmap(want["before_artifacts"],ident["root"]),"residual prep artifact drift")
                need(row["prep_actual_argv"]==want["prep_actual_argv"] and row["inventory_comparison"]["equal"],"residual prep/inventory drift")
                observed=[{"exe":k,"tests":inv[k]["results"],"summary":inv[k]["summary"]} for k in row["execution_order"]]
                need(r.inventory_check(row["before_inventory"],row["after_inventory"],observed)==row["inventory_comparison"],"residual inventory receipt inconsistent")
                need({x["executable"]:x for x in row["before_inventory"]}=={k:no_result_inventory(v) for k,v in inv.items()},"residual inventory not bound to results")
                if row["prep_actual_argv"] is not None:commands.append(row["prep_actual_argv"])
            if kind!="worker":commands.append(row["actual_argv"])
        if name=="L3 真实场景 B":
            need(row["helper_capability"]=="cap_net_admin=ep" and artmap(rows[i-1]["artifacts"],ident["root"])==artmap(row["artifacts"],ident["root"]),"real helper handoff mismatch")
    return commands

def run(role,lane,refdir,dest,bundle=None,producer_receipt=None):
    start=time.monotonic();ref,layout=historical(refdir); ident=source_identity(ref);group=GROUP[lane];p=None
    if role=="consumer":
        p=json.loads(producer_receipt.read_text()); install(bundle,p,ref,layout)
    else: need(role=="traditional","unknown role")
    script=(ROOT/"tools/ci.sh").read_text()
    need(script.count(r.HOOK)==1 and {k:m.digest((ROOT/"tools"/k).read_bytes()) for k in m.SOURCE}==m.SOURCE,"original hook/source drift")
    script=script.replace(r.HOOK,"run_ci_command() { python3 -B "+shlex.quote(str(HERE))+' command "$@"; }')
    with tempfile.TemporaryDirectory(prefix="nxr-",dir="/tmp") as temp:
        d=Path(temp); context=d/"context.json";rows=d/"rows.jsonl";times=d/"times.jsonl"
        ctx={"role":role,"group":group,"identity":ident,"reference":pinned_ref(group,ref),"producer":p}
        context.write_text(json.dumps(ctx))
        env=dict(os.environ,TMPDIR=temp,NEXUS_CI_GROUP=group,NEXUS_CI_PR_MODE="0",NEXUS_CI_LOG=str(d/"last.log"),
                 NEXUS_CI_TIMINGS=str(times),SHARD_REFERENCE_CONTEXT=str(context),SHARD_REFERENCE_ROWS=str(rows),
                 SHARD_REFERENCE_FAILURE=str(dest.with_suffix(".failure.json")))
        need(subprocess.run(["bash","-c",script,"tools/ci.sh"],cwd=ROOT,env=env).returncode==0,"original shard execution failed")
        got=[json.loads(s) for s in rows.read_text().splitlines()]
        timing=[json.loads(s) for s in times.read_text().splitlines()]
        need(len(timing)==len(got),"original timing receipt missing")
        for x,y in zip(got,timing):
            need(x["name"]==y["name"] and x["argv"]==y["command"] and y["status"]==0,"original timing receipt mismatch")
        cargo=verify_rows(got,pinned_ref(group,ref),group,role,ident)
    need(not r.check(["git","status","--porcelain","--untracked-files=no"]),"tracked source changed")
    receipt={"role":role,"group":group,"identity":ident,"metadata":ref[group]["metadata"],"rows":got,"timings":timing,"cargo":cargo,
             "partitions":p["partitions"] if p else {},"registry_cache_hit":ab.cache(),"wall_s":round(time.monotonic()-start,3),
             "run_id":os.environ["GITHUB_RUN_ID"],"attempt":1,"diagnostic_only":True,"reuse_authorized":False}
    if os.environ["GITHUB_REF"]==REAL_DIAGNOSTIC_REF:
        receipt.update(prior_producer_run_id=REAL_DIAGNOSTIC_PRODUCER,matched_performance=False,production_eligible=False)
    dest.write_text(m.canonical(receipt))

def compare(refdir,producer,sim,real,trad_sim,trad_real):
    ref,layout=historical(refdir);p=json.loads(producer.read_text());check_bundle(p,ref,layout)
    by={}
    for role,lane,path in (("consumer","sim",sim),("consumer","real",real),("traditional","sim",trad_sim),("traditional","real",trad_real)):
        g=GROUP[lane];q=json.loads(path.read_text())
        need(q["role"]==role and q["group"]==g and q["run_id"]==p["run_id"] and q["attempt"]==1 and q["identity"]==p["identity"]
             and q["metadata"]==p["metadata"] and q["registry_cache_hit"]==p["registry_cache_hit"]
             and q["diagnostic_only"] is True and q["reuse_authorized"] is False
             and q["partitions"]==(p["partitions"] if role=="consumer" else {}),"foreign or unmatched receipt")
        need(q["cargo"]==verify_rows(q["rows"],pinned_ref(g,ref),g,role,p["identity"]),"actual cargo inventory drift")
        need(len(q["timings"])==len(q["rows"]),"timing rows missing")
        for x,t in zip(q["rows"],q["timings"]):
            need(x["name"]==t["name"] and x["argv"]==t["command"] and t["status"]==0,"timing row mismatch")
        by[(role,lane)]=q
    stats={}
    for role in ("traditional","consumer"):
        groups={GROUP[lane]:by[role,lane]["rows"] for lane in GROUP}
        proof=m.validate({"identity":p["identity"],"metadata":p["metadata"],"groups":groups},sources())
        fresh=sum(v=="ok" for rows in groups.values() for row in rows for item in row["inventory"] for v in item["results"].values())
        ignored=sum(v=="ignored" for rows in groups.values() for row in rows for item in row["inventory"] for v in item["results"].values())
        need(fresh==152 and ignored==19 and proof["original_steps_mapped"]==7,"incomplete scheme")
        stats[role]={"fresh":fresh,"ignored":ignored,"worker_markers":6,"steps":7,"cargo_compile_test_invocations":sum(len(by[role,lane]["cargo"]) for lane in GROUP),
                     "wall_s":{lane:by[role,lane]["wall_s"] for lane in GROUP}}
    print(m.canonical({"status":"PASS","diagnostic_only":True,"reuse_authorized":False,"whole_shard_supported":False,"production_eligible":False,
                       "full_reference_shard_comparison":True,"scope":"historical two exact original shards; all residual actual fresh",
                       "producer_cargo":1,"producer_wall_s":p["wall_s"],"registry_cache_hit":p["registry_cache_hit"],"partitions":p["partitions"],
                       "stats":stats,"note":"No universal savings claim. Use authenticated job occupancy and dispatch wall including transfers; compiler metadata calls excluded."}))

def main():
    parser=argparse.ArgumentParser(description=__doc__);sub=parser.add_subparsers(dest="mode",required=True)
    s=sub.add_parser("command");s.add_argument("name");s.add_argument("argv",nargs=argparse.REMAINDER)
    s=sub.add_parser("produce");s.add_argument("refs",type=Path);s.add_argument("bundle",type=Path);s.add_argument("receipt",type=Path)
    for name in ("traditional","consume"):
        s=sub.add_parser(name);s.add_argument("lane",choices=tuple(GROUP));s.add_argument("refs",type=Path);s.add_argument("receipt",type=Path)
        if name=="consume":s.add_argument("bundle",type=Path);s.add_argument("producer",type=Path)
    s=sub.add_parser("compare")
    for n in ("refs","producer","sim","real","trad_sim","trad_real"):s.add_argument(n,type=Path)
    a=parser.parse_args()
    need(os.environ["GITHUB_REPOSITORY"]=="medivhc/nexus-next" and os.environ["GITHUB_EVENT_NAME"]=="push"
         and os.environ["GITHUB_REF"] in (REF,REAL_DIAGNOSTIC_REF) and os.environ["GITHUB_RUN_ATTEMPT"]=="1","foreign diagnostic context")
    if os.environ["GITHUB_REF"]==REAL_DIAGNOSTIC_REF:
        need(a.mode=="command" or (a.mode=="consume" and a.lane=="real"),"prior-artifact diagnostic cannot compare or produce")
    if a.mode=="command":step(a.name,a.argv)
    elif a.mode=="produce":produce(a.refs,a.bundle,a.receipt)
    elif a.mode=="traditional":run("traditional",a.lane,a.refs,a.receipt)
    elif a.mode=="consume":run("consumer",a.lane,a.refs,a.receipt,a.bundle,a.producer)
    else:compare(a.refs,a.producer,a.sim,a.real,a.trad_sim,a.trad_real)
if __name__=="__main__":main()
