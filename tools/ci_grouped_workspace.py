#!/usr/bin/env python3
"""Diagnostic only: compare independent integration binaries with an opt-in grouped harness."""
import hashlib,json,os,re,subprocess,sys,tempfile,time
from pathlib import Path
from collections import Counter

NAMES={"mcp":["mcp_drive_read_write_commit_and_binary","mcp_drive_sync_merge_history","mcp_lists_all_full_tools","mcp_network_diagnostics_are_read_only","mcp_services_diagnostics_and_agent_least_privilege"],"drive_sync":["agents_need_grants_for_workspaces","agents_on_one_device_keep_their_changes_apart","commits_are_replicated_to_the_storage_device","diverged_heads_are_reported_and_merged","merging_diverged_heads_keeps_empty_directories","other_devices_read_on_demand","two_agents_changing_one_file_get_a_conflict_not_a_lost_update","workspace_discovery_is_read_only_and_distinguishes_unknown"],"vault":["member_keeps_vault_entries_the_recovered_admin_has_not_seen","recovered_admin_collects_vault_entries_from_members","revoking_device_lists_vault_entries_needing_rotation","vault_encrypts_and_syncs_only_to_authorized_devices","vault_enforces_per_entry_agent_grants_and_audits_every_read"]}
PINS={"mcp":"4cb9c6281ac354062368682f8c1e0a8088801c07","drive_sync":"4535ea6170c3e3b871c93be64b15fc93ce9ab851","vault":"00420e05323cf2bbe0f765654065e2b5c571396a"}
RESIDUAL={"network_runtime":"exit_datagram_forwards_udp_rejects_loopback_and_never_falls_back_to_direct","n3_dns_runtime":"tun_dns_applies_override_block_nodata_allowlist_and_records_flows"}
RESIDUAL_PINS={"network_runtime":"78273e62481fbbc48c532f48e0ec08610177b35e","n3_dns_runtime":"c9f355b8aa1fea150fc7f822083e5edcfe0ec3c2"}
GROUP="ci_grouped_workspace"
ROOT=Path.cwd().resolve()
def need(v,msg):
    if not v:raise ValueError(msg)
def digest(f):
    h=hashlib.sha256()
    with open(f,"rb") as inp:
        for b in iter(lambda:inp.read(1024**2),b""):h.update(b)
    return h.hexdigest()
def capture(argv,env=None,cwd=None,timeout=900):
    c=subprocess.run(argv,stdout=subprocess.PIPE,stderr=subprocess.PIPE,text=True,env=env,cwd=cwd,timeout=timeout)
    need(c.returncode==0,"command failed: "+str(argv[0]))
    return c.stdout
def git(*args):return capture(["git",*args]).strip()
def inventory(text):
    rows=[l.removesuffix(": test") for l in text.splitlines() if l.endswith(": test")]
    need(len(rows)==len(set(rows)),"duplicate list")
    # libtest terse list has no non-test output; refuse benchmarks or unknown frames.
    need(all(not l.strip() or l.endswith(": test") or re.fullmatch(r"\d+ tests?, \d+ benchmarks?",l) for l in text.splitlines()),"unexpected list line")
    return set(rows)
def expected(module,lane=None,grouped=False):
    return {(module+"::" if grouped else "")+n+"::"+x for n in NAMES[module] for x in ("sim","real") if lane is None or lane==x}
def outcomes(text,names):
    rows=re.findall(r"(?m)^test ([A-Za-z0-9_:]+) \.\.\. (ok|FAILED|ignored(?:, [^\n]*)?)$",text)
    need(len(rows)==len(names) and set(n for n,_ in rows)==names and all(v=="ok" for _,v in rows),"bad test outcomes")
    summary=re.findall(r"(?m)^test result: ok\. (\d+) passed; (\d+) failed; (\d+) ignored; (\d+) measured; (\d+) filtered out;",text)
    need(len(summary)==1 and tuple(map(int,summary[0][:4]))==(len(names),0,0,0),"bad test summary")
    return {n:"ok" for n,_ in rows}
def artifact_key(row):
    # Cargo can compile a single package/target/profile/features tuple in
    # separate host/target units. Actual output paths distinguish the units.
    # Compare those paths relative to the checkout, not merely target names.
    def relative(p):
        p=Path(p)
        need(p.is_absolute() and p.is_relative_to(ROOT/"target") and ".." not in p.parts,"unsafe Cargo output path")
        return str(p.relative_to(ROOT))
    paths=sorted(relative(p) for p in row["filenames"])
    need(paths and len(paths)==len(set(paths)),"invalid Cargo output list")
    ex=relative(row["executable"]) if row.get("executable") else None
    need(ex is None or ex in paths,"executable outside Cargo output list")
    return json.dumps([row["package_id"],row["target"],row["profile"],sorted(row["features"]),paths,ex],sort_keys=True)
def record_artifact(row,seen,owners):
    key=artifact_key(row)
    if key in seen:
        # Repeated shared notifications are not additional build units.
        # Only identical complete notifications qualify; differing metadata
        # fails closed, and selected executable uniqueness is checked separately.
        need(seen[key]==row,"conflicting duplicate Cargo notification: "+key)
        return key,False
    for p in json.loads(key)[4]:
        need(p not in owners,"multiple Cargo identities own output "+p)
        owners[p]=key
    seen[key]=row
    return key,True
def selftest():
    a=expected("mcp","sim",True)
    need(inventory("\n".join(n+": test" for n in a))==a,"inventory")
    good="\n".join("test "+n+" ... ok" for n in a)+"\ntest result: ok. 5 passed; 0 failed; 0 ignored; 0 measured; 15 filtered out;"
    need(set(outcomes(good,a))==a,"results")
    for bad in [good.replace("... ok","... ignored",1),good+"\n"+good,good.replace("5 passed","4 passed"),good.replace("0 ignored","1 ignored")]:
        try:outcomes(bad,a)
        except ValueError:continue
        raise ValueError("bad outcomes accepted")
    try:inventory("x: test\nx: test")
    except ValueError:pass
    else:raise ValueError("duplicate accepted")
    # Same legacy identity, distinct host/target output evidence; no aliasing.
    row={"package_id":"p","target":{"name":"lib","kind":["lib"]},"profile":{"test":False},"features":[],"filenames":[str(ROOT/"target"/"debug"/"deps"/"libp-aaa.rlib")],"executable":None,"fresh":False}
    twin=dict(row,filenames=[str(ROOT/"target"/"debug"/"deps"/"libp-bbb.rlib")])
    seen={};owners={}
    a,first=record_artifact(row,seen,owners);b,second=record_artifact(twin,seen,owners)
    need(first and second and a!=b and len(seen)==2,"distinct units collapsed")
    need(record_artifact(row,seen,owners)==(a,False),"identical notification not deduplicated")
    for bad in (dict(row,fresh=True),dict(row,features=["different"]),dict(row,filenames=[str(ROOT/"target"/".."/"escape")]),dict(row,filenames=row["filenames"]*2)):
        try:record_artifact(bad,seen,owners)
        except ValueError:continue
        raise ValueError("conflicting or invalid artifact accepted")
    print("GROUPED_WORKSPACE_SELFTEST_PASS")
def filespec(p):
    p=Path(p)
    need(p.is_file() and not p.is_symlink() and p.resolve().is_relative_to(ROOT/"target"),"unsafe artifact")
    return {"path":str(p.relative_to(ROOT)),"sha":digest(p),"bytes":p.stat().st_size}
def libs(p):
    out=capture(["ldd",str(p)])
    rows={}
    for l in out.splitlines():
        l=l.strip()
        if not l:continue
        need("not found" not in l,"missing runtime library")
        m=re.fullmatch(r"(\S+) => (/\S+) \(0x[0-9a-fA-F]+\)",l)
        if m:k,path=m.groups()
        else:
            m=re.fullmatch(r"(/\S+) \(0x[0-9a-fA-F]+\)",l)
            if m:path=m[1];k=Path(path).name
            else:
                need(re.fullmatch(r"linux-vdso\.so\.1 \(0x[0-9a-fA-F]+\)",l),"unknown ldd line")
                continue
        need(k not in rows,"duplicate runtime library")
        rows[k]=digest(path)
    need(rows,"empty libraries")
    return rows
def ident():
    need(git("status","--porcelain","--untracked-files=no")=="","dirty tracked source")
    for name,sha in PINS.items():need(git("rev-parse","HEAD:crates/nexus-cli/tests/"+name+".rs")==sha,"original source changed")
    for name,sha in RESIDUAL_PINS.items():need(git("rev-parse","HEAD:crates/nexus-testkit/tests/"+name+".rs")==sha,"residual source changed")
    return {"head":git("rev-parse","HEAD"),"tree":git("rev-parse","HEAD^{tree}"),
      "lock":digest(ROOT/"Cargo.lock"),"rustc":capture(["rustc","-Vv"]),"cargo":capture(["cargo","-Vv"]),
      "runner_os":os.environ["RUNNER_OS"],"runner_arch":os.environ["RUNNER_ARCH"],"image_os":os.environ["ImageOS"],"image_version":os.environ["ImageVersion"],
      "cpu_count":os.cpu_count(),"registry_cache_hit":os.environ["GROUP_REGISTRY_HIT"],"run_id":os.environ["GITHUB_RUN_ID"],
      "env":{k:os.environ.get(k) for k in ("CARGO_PROFILE_DEV_DEBUG","CARGO_INCREMENTAL","CARGO_TERM_COLOR","NEXUS_SIM_SEED","NEXUS_SIM_SEEDS","RUST_TEST_THREADS","RUSTFLAGS","RUSTC_WRAPPER","LD_PRELOAD","LD_LIBRARY_PATH")}}
def execute(arm,output):
    start=time.monotonic();i=ident()
    need(i["registry_cache_hit"] in ("true","false"),"cache observation missing")
    need(all(not i["env"][k] for k in ("NEXUS_SIM_SEED","NEXUS_SIM_SEEDS","RUST_TEST_THREADS","RUSTFLAGS","RUSTC_WRAPPER","LD_PRELOAD","LD_LIBRARY_PATH")),"ambient execution override")
    need(not (ROOT/"target").exists(),"cold target required")
    grouped=arm=="grouped";targets=[GROUP] if grouped else list(NAMES)
    argv=["cargo","test","--locked","-p","nexus-cli","--features","ci-l2-bundle"]
    for target in targets:argv+=["--test",target]
    argv+=["--no-run","--message-format=json","--timings"]
    begin=time.monotonic();raw=capture(argv,timeout=2700);compile_s=time.monotonic()-begin
    artifacts={};owners={};helpers=[];selected={};all_shared={}
    for line in raw.splitlines():
        row=json.loads(line)
        if row.get("reason")!="compiler-artifact":continue
        t=row["target"];name=t["name"];kind=t["kind"]
        key,first=record_artifact(row,artifacts,owners)
        if not first:
            need(not (row.get("executable") and ((kind==["bin"] and name=="nexus") or (kind==["test"] and name in targets))),"duplicate selected/helper notification: "+key)
            continue
        if row.get("executable") and ((kind==["bin"] and name=="nexus") or (kind==["test"] and name in targets)):
            ex=filespec(row["executable"])
            ex["libs"]=libs(ROOT/ex["path"])
            if kind==["bin"] and name=="nexus":helpers.append(ex)
            if kind==["test"] and name in targets:
                need(name not in selected,"duplicate test executable")
                need(row["profile"]["test"] is True and row["fresh"] is False,"non-fresh selected target")
                selected[name]=dict(ex,profile=row["profile"],features=row["features"])
        if not (kind==["test"] and name in targets):
            # Cargo filenames include ordinary compiled dependency outputs; compare digest/size for shared artifacts.
            all_shared[key]=[filespec(p) for p in sorted(row["filenames"])]
    need(len(helpers)==1 and set(selected)==set(targets),"missing helper/selected artifact")
    helper=helpers[0];h=ROOT/helper["path"]
    combined=set().union(*(expected(n,grouped=True) for n in NAMES))
    if grouped:
        b=ROOT/selected[GROUP]["path"]
        need(inventory(capture([str(b),"--list","--format","terse"]))==combined,"grouped full list drift")
        need(inventory(capture([str(b),"--ignored","--list","--format","terse"]))=={"vault::member_keeps_vault_entries_the_recovered_admin_has_not_seen::real"},"group ignored drift")
    else:
        for n in NAMES:
            b=ROOT/selected[n]["path"]
            need(inventory(capture([str(b),"--list","--format","terse"]))==expected(n),"traditional list drift")
            need(inventory(capture([str(b),"--ignored","--list","--format","terse"]))==({"member_keeps_vault_entries_the_recovered_admin_has_not_seen::real"} if n=="vault" else set()),"traditional ignored drift")
    result={};runs=[]
    for lane in ("sim",):
        for n in NAMES:
            b=ROOT/selected[GROUP if grouped else n]["path"]
            need(digest(b)==selected[GROUP if grouped else n]["sha"] and digest(h)==helper["sha"],"artifact changed before run")
            filters=[n+"::","--skip","::real"] if grouped else [lane]
            cmd=[str(b),*filters]
            with tempfile.TemporaryDirectory(prefix="nxs-",dir="/tmp") as td:
                e=dict(os.environ,TMPDIR=td)
                names=expected(n,lane,grouped)
                need(inventory(capture(cmd+["--list","--format","terse"],env=e,cwd=ROOT/"crates/nexus-cli"))==names,"selected list drift")
                begin=time.monotonic()
                observed=outcomes(capture(cmd+["--format","pretty"],env=e,cwd=ROOT/"crates/nexus-cli"),names)
                sec=time.monotonic()-begin
            result[n+"/"+lane]={k.removeprefix(n+"::") if grouped else k:v for k,v in observed.items()}
            runs.append({"module":n,"lane":lane,"argv":[b.name,*filters,"--format","pretty"],"wall_s":round(sec,3)})
            need(digest(h)==helper["sha"] and digest(b)==selected[GROUP if grouped else n]["sha"],"artifact changed after run")
    # Preserve warm target dependencies and execute the original residual network targets.
    residual_start=time.monotonic()
    ra=["cargo","test","--locked","-p","nexus-testkit","--test","network_runtime","--test","n3_dns_runtime","--no-run","--message-format=json","--timings"]
    raw=capture(ra,timeout=2700)
    residual_compile_s=time.monotonic()-residual_start
    residual={};ra_seen={};ra_owners={}
    for line in raw.splitlines():
        row=json.loads(line)
        if row.get("reason")!="compiler-artifact":continue
        _,first=record_artifact(row,ra_seen,ra_owners)
        t=row["target"];n=t["name"]
        if t["kind"]==["test"] and n in RESIDUAL and row.get("executable"):
            need(first and n not in residual and row["profile"]["test"] and row["fresh"] is False,"duplicate or stale residual test")
            ex=filespec(row["executable"])
            residual[n]=dict(ex,profile=row["profile"],features=row["features"],libs=libs(ROOT/ex["path"]))
    need(set(residual)==set(RESIDUAL),"residual artifact set mismatch")
    residual_results={}
    for n in RESIDUAL:
        spec=residual[n];b=ROOT/spec["path"]; names={RESIDUAL[n]}
        need(digest(b)==spec["sha"],"residual changed before run")
        with tempfile.TemporaryDirectory(prefix="nxs-",dir="/tmp") as td:
            e=dict(os.environ,TMPDIR=td);cwd=ROOT/"crates/nexus-testkit"
            need(inventory(capture([str(b),"--list","--format","terse"],env=e,cwd=cwd))==names,"residual list drift")
            need(not inventory(capture([str(b),"--ignored","--list","--format","terse"],env=e,cwd=cwd)),"residual ignored")
            residual_results[n]=outcomes(capture([str(b),"--format","pretty"],env=e,cwd=cwd),names)
        need(digest(b)==spec["sha"],"residual changed after run")
    residual_wall_s=time.monotonic()-residual_start
    need(ident()==i,"identity/source drift")
    receipt={"arm":arm,"identity":i,"argv":argv,"compile_s":round(compile_s,3),"wall_s":round(time.monotonic()-start,3),
             "helper":helper,"selected":selected,"shared":all_shared,"runs":runs,"results":result,
             "residual_argv":ra,"residual":residual,"residual_results":residual_results,"residual_compile_s":round(residual_compile_s,3),"residual_wall_s":round(residual_wall_s,3),"diagnostic_only":True,"reuse_authorized":False}
    Path(output).write_text(json.dumps(receipt,sort_keys=True))
def compare(a,b,out):
    t,g=[json.loads(Path(p).read_text()) for p in (a,b)]
    need(t["arm"]=="traditional" and g["arm"]=="grouped" and t["identity"]==g["identity"],"unmatched arms")
    need(t["identity"]["head"]==git("rev-parse","HEAD") and t["identity"]["tree"]==git("rev-parse","HEAD^{tree}") and t["identity"]["run_id"]==os.environ["GITHUB_RUN_ID"],"foreign receipt")
    need(t["helper"]==g["helper"] and t["shared"]==g["shared"],"shared artifact mismatch")
    need(set(t["selected"])==set(NAMES) and set(g["selected"])=={GROUP},"missing target evidence")
    for e in t["selected"].values():
        need(e["profile"]==g["selected"][GROUP]["profile"] and e["features"]==g["selected"][GROUP]["features"] and e["libs"]==g["selected"][GROUP]["libs"],"grouped target profile/features/runtime mismatch")
    wanted={n+"/"+lane:{x:"ok" for x in expected(n,lane)} for n in NAMES for lane in ("sim",)}
    need(t["results"]==g["results"]==wanted,"missing fresh result")
    for r in (t,g):
        need(r["diagnostic_only"] is True and r["reuse_authorized"] is False and len(r["runs"])==3,"unexpected run policy")
        need([(x["lane"],x["module"]) for x in r["runs"]]==[(l,n) for l in ("sim",) for n in NAMES],"invocation inventory")
    need(t["residual_argv"]==g["residual_argv"],"residual command drift")
    wanted_residual={n:{x:"ok"} for n,x in RESIDUAL.items()}
    need(t["residual_results"]==g["residual_results"]==wanted_residual,"residual outcomes drift")
    need(t["residual"]==g["residual"],"residual artifact drift")
    summary={"status":"PASS","diagnostic_only":True,"production_eligible":False,"reuse_authorized":False,"fresh_per_arm":20,"selected_fresh_per_arm":18,"residual_fresh_per_arm":2,"cargo_builds_per_arm":2,
             "residual_compile_s":{r["arm"]:r["residual_compile_s"] for r in (t,g)},"residual_wall_s":{r["arm"]:r["residual_wall_s"] for r in (t,g)},
             "selected_binaries":{"traditional":3,"grouped":1},"compile_s":{r["arm"]:r["compile_s"] for r in (t,g)},
             "wall_s":{r["arm"]:r["wall_s"] for r in (t,g)},"selected_bytes":{r["arm"]:sum(x["bytes"] for x in r["selected"].values()) for r in (t,g)}}
    Path(out).write_text(json.dumps(summary,sort_keys=True))
    print(json.dumps(summary,sort_keys=True))
if __name__=="__main__":
    if sys.argv[1:]==["selftest"]:selftest()
    elif len(sys.argv)==3 and sys.argv[1] in ("traditional","grouped"):execute(*sys.argv[1:])
    elif len(sys.argv)==5 and sys.argv[1]=="compare":compare(*sys.argv[2:])
    else:raise SystemExit("invalid mode")
