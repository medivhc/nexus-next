#!/usr/bin/env python3
"""Bounded historical reference artifact transfer; no production gate/reuse."""
import argparse,hashlib,io,json,os,re,subprocess,tarfile,tempfile,time,zipfile
from pathlib import Path
import ci_shard_reference as r
import ci_shard_artifact_map as m
ROOT=r.ROOT
NAMES=("drive_sync","drive_prefetch","recover","mcp","exit_policy","web_approval")
PARTITIONS={"workspace":("drive_sync","drive_prefetch","recover","nexus"),"control":("mcp","exit_policy","web_approval")}
FRESH_PER_ARM=25
REFS={"sim":(18016171545,"39a1133dfaf6cf17f4fa43ee46e21adc1f3dbd642d538153318bdef0bd4816fe","l2-sim-a.json",0),
      "real":(18015578668,"a8b03f8c7f43ed0f28c1cac76eb7d616978475005f7858cafd97e5d44e027dc7","l3-real-b.json",1)}
REF_RUN="52207830536"
REF_HEAD="90cc078dd3ed6494eedcfe2e7faeabb6d5a1cc2d"
MAX=256*1024**2
def need(ok,msg):
    if not ok:raise ValueError(msg)
def selected(row,root):
    rows=[m.artifact(e,root) for e in row["artifacts"] if
          e["target"]["name"] in (*NAMES,"nexus")]
    by={e["target"]["name"]:e for e in rows}
    need(len(rows)==len(by)==len(NAMES)+1 and set(by)==set((*NAMES,"nexus")),"selected multiplicity")
    for name,e in by.items():
        need(e["manifest_path"]==root+"/crates/nexus-cli/Cargo.toml"
             and e["target"]["kind"]==(["bin"] if name=="nexus" else ["test"])
             and e["profile"]["test"]==(name!="nexus"),"selected identity")
        need(e["executable"].startswith(root+"/target/debug/"),"selected path")
    need(by["nexus"]["executable"]==root+"/target/debug/nexus","helper path")
    return by

def refs(directory):
    data={}
    for lane,(aid,dig,filename,index) in REFS.items():
        p=directory/(str(aid)+".zip")
        need(p.stat().st_size<1024**2 and r.sha(p)==dig,"reference ZIP identity")
        with zipfile.ZipFile(p) as z:
            need(z.namelist()==[filename],"unexpected reference members")
            need(z.getinfo(filename).file_size<4*1024**2,"large reference receipt")
            value=json.loads(z.read(filename))
        need(value["run_id"]==REF_RUN and value["attempt"]==1 and value["identity"]["head"]==m.HEAD
             and value["identity"]["tree"]==m.TREE and value["group"]==("l2-sim-a" if lane=="sim" else "l3-real-b"),"foreign reference")
        row=value["rows"][index]
        need(row["name"]==("L2 仿真场景 A" if lane=="sim" else "L3 真实场景 B"),"reference step")
        arts=selected(row,value["identity"]["root"])
        inv={}
        for n in NAMES:
            hit=[i for i in row["inventory"] if i["executable"]==arts[n]["executable"]]
            need(len(hit)==1,"reference inventory ambiguous")
            item=hit[0]
            need(item["args"]==[lane] and not item["ignored"] and
                 item["results"]=={x:"ok" for x in item["listed"]},"reference fresh names")
            inv[n]=item
        need(sum(len(v["listed"]) for v in inv.values())==FRESH_PER_ARM,"reference scope count")
        data[lane]=(value["identity"],arts,inv)
    need(data["sim"][0]==data["real"][0] and data["sim"][1]==data["real"][1],"reference build drift")
    return data
def strict_identity(expected):
    need(r.identity()==expected,"current runner/build identity differs from historical reference")
    need(not any(os.environ.get(k) for k in ("LD_LIBRARY_PATH","LD_PRELOAD","NEXUS_BIN","NEXUS_TEST_BIN","RUST_TEST_THREADS","RUST_TEST_NOCAPTURE")),
         "ambient execution override")
    need(not (ROOT/"target").exists(),"cold target expected")

def rel(e):
    p=Path(e["executable"])
    need(p.is_relative_to(ROOT/"target") and p==p.resolve(),"unsafe member")
    return str(p.relative_to(ROOT))
def file_check(e):
    p=r.safe_file(e["executable"])
    need(r.sha(p)==e["sha256"] and p.stat().st_size==e["size"] and r.libs(p)==e["runtime_libraries"],"selected bytes/library mismatch")
def pack(path,arts):
    with tarfile.open(path,"w:gz",compresslevel=1) as tar:
        for e in arts.values():
            file_check(e);tar.add(e["executable"],arcname=rel(e),recursive=False)
    need(0<path.stat().st_size<=MAX,"bundle too large")
def unpack(path,arts):
    wanted={rel(e):e for e in arts.values()}
    need(0<path.stat().st_size<=MAX,"bundle too large")
    with tarfile.open(path,"r:gz") as tar:
        seen=set()
        for member in tar:
            need(member.name in wanted and member.name not in seen and member.isfile(),"unexpected archive member")
            e=wanted[member.name];need(member.size==e["size"] and member.size>0,"archive size")
            dest=ROOT/member.name
            dest.parent.mkdir(parents=True,exist_ok=True)
            need(dest.parent.resolve()==dest.parent and not dest.exists() and not dest.is_symlink(),"unsafe extraction")
            with tar.extractfile(member) as f,dest.open("xb") as out:
                while chunk:=f.read(1024**2):out.write(chunk)
            dest.chmod(0o755);file_check(e);seen.add(member.name)
        need(seen==set(wanted),"missing archive members")
def produce(refs_dir,bundle,receipt):
    start=time.monotonic()
    data=refs(refs_dir);ident,arts,_=data["sim"];strict_identity(ident)
    args=m.test(list(NAMES),"--quiet")
    actual=r.observe(args,True)
    events,runs,markers,elapsed=r.call(actual)
    need(not runs and not markers,"producer executed tests")
    facts=r.facts(events);selected_rows=selected({"artifacts":facts},str(ROOT))
    need(len(facts)==len(NAMES)+1 and selected_rows==arts,"producer does not match full original reference artifacts")
    for lane in ("sim","real"):
        for n in NAMES:
            need(r.listed(arts[n],[lane])=={k:v for k,v in data[lane][2][n].items() if k not in ("results","summary")},"producer list drift")
    bundle.mkdir()
    partitions={}
    for part,names in PARTITIONS.items():
        path=bundle/(part+".tar.gz")
        pack(path,{n:arts[n] for n in names})
        partitions[part]={"sha256":r.sha(path),"bytes":path.stat().st_size}
    receipt.write_text(m.canonical({"role":"producer","identity":ident,"artifacts":arts,"partitions":partitions,
        "cargo":[actual],"cargo_wall_s":elapsed,"wall_s":round(time.monotonic()-start,3),
        "registry_cache_hit":cache(),"run_id":os.environ["GITHUB_RUN_ID"],"attempt":1}))
def consumer(lane,refs_dir,bundle,producer,receipt):
    start=time.monotonic()
    data=refs(refs_dir);ident,arts,inv=data[lane];strict_identity(ident)
    p=json.loads(producer.read_text())
    need(p["run_id"]==os.environ["GITHUB_RUN_ID"] and p["attempt"]==1 and p["identity"]==ident and p["artifacts"]==arts
         and set(p["partitions"])==set(PARTITIONS)
         and p["cargo"]==[r.observe(m.test(list(NAMES),"--quiet"),True)],"foreign producer")
    need({x.name for x in bundle.iterdir()}=={n+".tar.gz" for n in PARTITIONS},"unexpected partition bundle")
    for part,names in PARTITIONS.items():
        path=bundle/(part+".tar.gz")
        need(p["partitions"][part]=={"sha256":r.sha(path),"bytes":path.stat().st_size},"partition digest mismatch")
        unpack(path,{n:arts[n] for n in names})
    helper=arts["nexus"]["executable"]
    if lane=="real":
        subprocess.run(["sudo","-n","setcap","cap_net_admin+ep",helper],check=True)
        need("cap_net_admin=ep" in r.check(["getcap",helper]),"real cap missing")
    observed={}
    # Keep fresh isolated temp fixtures short as prior original reference.
    with tempfile.TemporaryDirectory(prefix="nxs-",dir="/tmp") as td:
        for n in NAMES:
            e=arts[n];expected=inv[n]
            file_check(e);file_check(arts["nexus"])
            need(r.listed(e,[lane])=={k:v for k,v in expected.items() if k not in ("results","summary")},"consumer inventory mismatch")
            argv=[e["executable"],lane,"--format","pretty"]
            proc=subprocess.run(argv,cwd=expected["cwd"],env=dict(os.environ,TMPDIR=td),text=True,stdout=subprocess.PIPE,stderr=subprocess.STDOUT)
            # Never publish raw fixture stderr/stdout; use only libtest outcomes.
            need(proc.returncode==0,"fresh test execution failed")
            outcomes={};summary=None
            for line in proc.stdout.splitlines():
                if match:=r.TEST.fullmatch(line):
                    need(match[1] not in outcomes,"duplicate result");outcomes[match[1]]=match[2]
                elif match:=r.SUMMARY.match(line):
                    need(summary is None,"duplicate summary");summary=[int(match[1]),int(match[2])]
            need(outcomes==expected["results"] and summary==expected["summary"],"fresh result mismatch")
            file_check(e);file_check(arts["nexus"])
            if lane=="real":need("cap_net_admin=ep" in r.check(["getcap",helper]),"real cap lost")
            observed[n]={"results":outcomes,"summary":summary,"argv":argv,"cwd":expected["cwd"]}
    receipt.write_text(m.canonical({"role":"consumer","lane":lane,"identity":ident,"partitions":p["partitions"],
        "artifacts":arts,"results":observed,"cargo":[],"wall_s":round(time.monotonic()-start,3),"run_id":p["run_id"],"attempt":1}))
def cache():
    v=os.environ.get("SHARED_AB_REGISTRY_CACHE_HIT","")
    need(v in ("true","false"),"missing registry cache observation")
    return v
def traditional(lane,refs_dir,receipt):
    start=time.monotonic()
    data=refs(refs_dir);ident,arts,inv=data[lane];strict_identity(ident)
    base=m.test(list(NAMES),"--quiet")
    commands=[]
    if lane=="real":
        prep=r.observe(base,True)
        events,runs,markers,sec=r.call(prep)
        need(not runs and not markers and len(events)==len(NAMES)+1 and selected({"artifacts":r.facts(events)},str(ROOT))==arts,"traditional prebuild drift")
        commands.append({"argv":prep,"wall_s":sec})
        helper=arts["nexus"]["executable"]
        subprocess.run(["sudo","-n","setcap","cap_net_admin+ep",helper],check=True)
        need("cap_net_admin=ep" in r.check(["getcap",helper]),"traditional capability missing")
    argv=r.observe(base+["--",lane])
    # Match the shared consumer's isolated short-path fixture environment.
    with tempfile.TemporaryDirectory(prefix="nxs-",dir="/tmp") as td:
        old=os.environ.get("TMPDIR");os.environ["TMPDIR"]=td
        try: events,runs,markers,sec=r.call(argv)
        finally:
            if old is None:os.environ.pop("TMPDIR",None)
            else:os.environ["TMPDIR"]=old
    commands.append({"argv":argv,"wall_s":sec})
    need(not markers and len(events)==len(NAMES)+1 and selected({"artifacts":r.facts(events)},str(ROOT))==arts,"traditional artifact drift")
    by={x["exe"]:x for x in runs}
    need(len(by)==len(runs)==len(NAMES),"traditional execution inventory")
    results={}
    for n in NAMES:
        e=arts[n];exp=inv[n];actual=by.pop(e["executable"])
        need(r.listed(e,[lane])=={k:v for k,v in exp.items() if k not in ("results","summary")}
             and actual["tests"]==exp["results"] and actual["summary"]==exp["summary"],"traditional fresh result mismatch")
        file_check(e)
        results[n]={"results":actual["tests"],"summary":actual["summary"],"argv":[e["executable"],lane,"--format","pretty"],"cwd":exp["cwd"]}
    file_check(arts["nexus"])
    if lane=="real":need("cap_net_admin=ep" in r.check(["getcap",arts["nexus"]["executable"]]),"traditional cap lost")
    receipt.write_text(m.canonical({"role":"traditional","lane":lane,"identity":ident,"artifacts":arts,
        "results":results,"cargo":commands,"registry_cache_hit":cache(),"wall_s":round(time.monotonic()-start,3),
        "run_id":os.environ["GITHUB_RUN_ID"],"attempt":1}))
def compare(refs_dir,producer,sim,real,trad_sim,trad_real):
    data=refs(refs_dir);p=json.loads(producer.read_text())
    need(p["run_id"]==os.environ["GITHUB_RUN_ID"] and p["attempt"]==1 and p["role"]=="producer"
         and p["cargo"]==[r.observe(m.test(list(NAMES),"--quiet"),True)] and p["identity"]==data["sim"][0]
         and p["artifacts"]==data["sim"][1],"producer receipt mismatch")
    for lane,path in (("sim",sim),("real",real)):
        c=json.loads(path.read_text());ident,arts,inv=data[lane]
        need(c["run_id"]==p["run_id"] and c["attempt"]==1 and c["role"]=="consumer" and c["lane"]==lane
             and c["identity"]==ident and c["artifacts"]==arts and c["partitions"]==p["partitions"]
             and c["cargo"]==[] and set(c["results"])==set(NAMES),"consumer receipt mismatch")
        for n in NAMES:
            need(c["results"][n]=={"results":inv[n]["results"],"summary":inv[n]["summary"],
                "argv":[arts[n]["executable"],lane,"--format","pretty"],"cwd":inv[n]["cwd"]},"fresh reference mismatch")
    traditional_rows={}
    for lane,path in (("sim",trad_sim),("real",trad_real)):
        t=json.loads(path.read_text());ident,arts,inv=data[lane]
        need(t["run_id"]==p["run_id"] and t["attempt"]==1 and t["role"]=="traditional" and t["lane"]==lane
             and t["identity"]==ident and t["artifacts"]==arts and t["registry_cache_hit"]==p["registry_cache_hit"]
             and set(t["results"])==set(NAMES),"traditional reference mismatch")
        base=m.test(list(NAMES),"--quiet")
        expected=([r.observe(base,True)] if lane=="real" else [])+[r.observe(base+["--",lane])]
        need([q["argv"] for q in t["cargo"]]==expected,"traditional Cargo count/argv")
        for n in NAMES:
            need(t["results"][n]=={"results":inv[n]["results"],"summary":inv[n]["summary"],
                "argv":[arts[n]["executable"],lane,"--format","pretty"],"cwd":inv[n]["cwd"]},"traditional fresh reference mismatch")
        traditional_rows[lane]=t
    shared={lane:json.loads(path.read_text()) for lane,path in (("sim",sim),("real",real))}
    print(m.canonical({"status":"PASS","diagnostic_only":True,"reuse_authorized":False,"whole_shard_supported":False,
        "fresh_per_arm":FRESH_PER_ARM,"shared_target_count":len(NAMES),"producer_cargo":1,"consumer_cargo":0,
        "traditional_cargo":sum(len(t["cargo"]) for t in traditional_rows.values()),
        "registry_cache_hit":p["registry_cache_hit"],"registry_cache_comparable":True,
        "partitions":p["partitions"],"traditional_script_s":{lane:t["wall_s"] for lane,t in traditional_rows.items()},
        "shared_script_s":{"producer":p["wall_s"],**{lane:c["wall_s"] for lane,c in shared.items()}},
        "outside_scope":"all original remaining targets, network, directory, worker retain production execution"}))

def main():
    p=argparse.ArgumentParser();s=p.add_subparsers(dest="mode",required=True)
    a=s.add_parser("produce");a.add_argument("refs",type=Path);a.add_argument("bundle",type=Path);a.add_argument("receipt",type=Path)
    a=s.add_parser("consume");a.add_argument("lane",choices=("sim","real"));a.add_argument("refs",type=Path);a.add_argument("bundle",type=Path);a.add_argument("producer",type=Path);a.add_argument("receipt",type=Path)
    a=s.add_parser("traditional");a.add_argument("lane",choices=("sim","real"));a.add_argument("refs",type=Path);a.add_argument("receipt",type=Path)
    a=s.add_parser("compare");a.add_argument("refs",type=Path);a.add_argument("producer",type=Path);a.add_argument("sim",type=Path);a.add_argument("real",type=Path);a.add_argument("trad_sim",type=Path);a.add_argument("trad_real",type=Path)
    args=p.parse_args()
    need(os.environ["GITHUB_REPOSITORY"]=="medivhc/nexus-next" and os.environ["GITHUB_EVENT_NAME"]=="push"
        and os.environ["GITHUB_REF"]=="refs/heads/diagnostic/ci-shared-ab" and os.environ["GITHUB_RUN_ATTEMPT"]=="1","foreign diagnostic context")
    if args.mode=="produce":produce(args.refs,args.bundle,args.receipt)
    elif args.mode=="consume":consumer(args.lane,args.refs,args.bundle,args.producer,args.receipt)
    elif args.mode=="traditional":traditional(args.lane,args.refs,args.receipt)
    else:compare(args.refs,args.producer,args.sim,args.real,args.trad_sim,args.trad_real)
if __name__=="__main__":main()
