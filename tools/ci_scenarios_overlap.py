"""Owner-only diagnostic: same-build exact libtest binaries, never gate credit."""
import hashlib,json,os,re,stat,subprocess,sys,time,selectors,signal,tempfile,math
from pathlib import Path

PACKAGES=("nexus-cli",)

BASE="83bd552fa6c58f03ea4842ac53b9c33ec224701d"
BASE_TREE="f4b0c7affae3054d0bc7b12fc2f4d3b21263b7eb"
MAX=512*1024*1024
SHA=r"[0-9a-f]{64}"
TEST=r"test ([A-Za-z0-9_:.<>-]{1,256}) \.\.\. (ok|ignored)(?:, [^\r\n]*)?"
NAME=re.compile(r"[A-Za-z0-9_:.<>-]{1,256}")
MAX_JSON=1024*1024
MAX_OUTPUT=16*1024*1024
def check(ok,msg):
    if not ok: raise ValueError(msg)
def canonical_dir(p):
    check(p.is_absolute() and p.resolve(strict=True)==p and stat.S_ISDIR(p.lstat().st_mode),"unsafe directory")
def safe_file(p,limit=MAX):
    check(p.is_absolute() and p.resolve(strict=True)==p,"noncanonical file")
    z=p.lstat();check(stat.S_ISREG(z.st_mode) and 0<z.st_size<=limit,"unsafe file")
    return z
def digest(p):
    safe_file(p)
    with p.open("rb") as f:return hashlib.file_digest(f,"sha256").hexdigest()
def safe_json(p):
    safe_file(p,MAX_JSON)
    return decode(p.read_text())
def keys(o,expected):
    check(type(o) is dict and set(o)==set(expected.split()),"invalid schema")
def finite(v):
    check(type(v) in (int,float) and math.isfinite(v) and 0<=v<=3600,"invalid duration")
def inventory(v):
    check(type(v) is list and 0<len(v)<=4096 and all(type(x) is str and NAME.fullmatch(x) for x in v),"invalid inventory")
    check(v==sorted(set(v)),"duplicate/unsorted inventory")
def validate_results(v):
    check(type(v) is list and 0<len(v)<=4096 and all(type(x) is list and len(x)==2 and type(x[0]) is str and NAME.fullmatch(x[0]) and x[1] in ("ok","ignored") for x in v),"invalid results")
    inventory([x[0] for x in v])
def unique(pairs):
    d={}
    for k,v in pairs:
        check(k not in d,"duplicate JSON key")
        d[k]=v
    return d
def decode(s):return json.loads(s,object_pairs_hook=unique,parse_constant=lambda _: (_ for _ in ()).throw(ValueError("nonfinite JSON")))
DEADLINE=None
def run(argv,root,env,timeout=900,limit=MAX_OUTPUT):
    if DEADLINE is not None: timeout=min(timeout,DEADLINE-time.monotonic())
    check(timeout>0,"overall budget exhausted")
    t=time.monotonic();cap=bytearray()
    p=subprocess.Popen(argv,cwd=root,env=env,stdout=subprocess.PIPE,stderr=subprocess.STDOUT,start_new_session=True)
    try:
        with selectors.DefaultSelector() as sel:
            os.set_blocking(p.stdout.fileno(),False)
            sel.register(p.stdout,selectors.EVENT_READ)
            while sel.get_map():
                left=timeout-(time.monotonic()-t)
                check(left>0,"child timeout")
                check(sel.select(left),"child timeout")
                chunk=os.read(p.stdout.fileno(),min(65536,limit-len(cap)+1))
                if not chunk:sel.unregister(p.stdout);break
                check(len(cap)+len(chunk)<=limit,"output oversized")
                cap.extend(chunk)
        left=timeout-(time.monotonic()-t);check(left>0,"child timeout")
        rc=p.wait(timeout=left)
        return rc,cap.decode("utf-8",errors="strict"),round(time.monotonic()-t,3)
    finally:
        # A child can close the pipe before exiting or leave descendants.
        try:os.killpg(p.pid,signal.SIGKILL)
        except ProcessLookupError:pass
        p.wait(timeout=5);p.stdout.close()
def parse_list(s):
    rows=[];summaries=[]
    for l in s.splitlines():
        if l.endswith(": test"):rows.append(l[:-6])
        elif l.endswith(": benchmark"):raise ValueError("unexpected benchmark")
        elif l:
            m=re.fullmatch(r"(\d+) tests?, (\d+) benchmarks?",l);check(m is not None,"unexpected list output");summaries.append((int(m.group(1)),int(m.group(2))))
    check(summaries==[(len(rows),0)],"list summary mismatch")
    rows.sort();inventory(rows)
    return rows
def parse_results(s):
    rows=[(m.group(1),m.group(2)) for l in s.splitlines() if (m:=re.fullmatch(TEST,l))]
    summaries=re.findall(r"(?m)^test result: ok\. (\d+) passed; 0 failed; (\d+) ignored; (\d+) measured; (\d+) filtered out;",s)
    check(bool(rows) and len(summaries)==1 and all(m=="0" and f=="0" for _,_,m,f in summaries),"missing or incomplete test result")
    passed,ignored,_,_=summaries[0]
    check(int(passed)==sum(x[1]=="ok" for x in rows) and int(ignored)==sum(x[1]=="ignored" for x in rows),"summary count mismatch")
    rows.sort();validate_results([list(x) for x in rows])
    return rows
NAMES="""node_reports_itself node_identity_is_stable bad_usage_is_a_clear_error init_creates_a_network approved_device_joins only_the_latest_join_code_works only_the_admin_can_approve node_sees_peer_status offline_device_shows_as_offline revoked_device_loses_access missed_roster_update_catches_up time_passes_without_waiting exec_returns_output_and_exit_code exec_streams_stdin exec_passes_arbitrary_bytes_and_large_output exec_honours_cwd_and_env exec_timeout_is_reported exec_output_limit_is_reported exec_errors_are_clear exec_on_the_local_node exec_stops_when_the_caller_leaves concurrent_approvals_keep_both_devices""".split()
def expectation(lane):
    ignored={"sim":{"exec_stops_when_the_caller_leaves"},"real":{"missed_roster_update_catches_up","time_passes_without_waiting"}}[lane]
    rows=[(n+"::"+lane,"ignored" if n in ignored else "ok") for n in NAMES]
    if lane=="sim":rows.append(("sim_is_deterministic_per_seed_and_varies_across_seeds","ok"))
    return sorted(rows)
ALL=sorted(n for phase in ("sim","real") for n,_ in expectation(phase))
def parse_lane_list(log,lane):
    actual=parse_list(log)
    check(actual==[n for n,_ in expectation(lane)],"lane inventory changed")
def lane_results(log,lane):
    rows=sorted((m.group(1),m.group(2)) for line in log.splitlines() if (m:=re.fullmatch(TEST,line)))
    check(rows==expectation(lane),"actual lane status/inventory mismatch")
    summaries=re.findall(r"(?m)^test result: ok\. (\d+) passed; 0 failed; (\d+) ignored; (\d+) measured; (\d+) filtered out;",log)
    expected=(str(sum(s=="ok" for _,s in rows)),str(sum(s=="ignored" for _,s in rows)),"0",str(len(ALL)-len(rows)))
    check(summaries==[expected],"lane summary mismatch")
    return rows
def select_artifacts(raw,root,target):
    found={};finish=[]
    manifest=root/"crates/nexus-cli/Cargo.toml"
    pkgids={"path+"+manifest.parent.as_uri()+"#0.6.13","path+"+manifest.parent.as_uri()+"#nexus-cli@0.6.13"}
    helper=target/"debug/nexus"
    for line in raw.splitlines():
        if not line.startswith("{"):continue
        o=decode(line)
        if o.get("reason")=="build-finished":finish.append(o.get("success"))
        if o.get("reason")!="compiler-artifact" or not o.get("executable"):continue
        t=o.get("target",{});n=t.get("name")
        check(n in ("scenarios","nexus") and n not in found,"unexpected or duplicate executable")
        check(o.get("manifest_path")==str(manifest) and o.get("package_id") in pkgids and t.get("crate_types")==["bin"] and o.get("features")==[],"wrong package/feature identity")
        check(type(o.get("fresh")) is bool and o["fresh"] is False,"selected executable not cold")
        check(t.get("kind")==["test" if n=="scenarios" else "bin"] and o.get("profile",{}).get("test") is (n=="scenarios"),"wrong executable role")
        check(t.get("src_path")==str(manifest.parent/("tests/scenarios.rs" if n=="scenarios" else "src/main.rs")),"wrong source")
        exe=Path(o["executable"]);parts=exe.relative_to(target).parts
        if n=="nexus" and exe==helper:
            canonical_dir(target);canonical_dir(helper.parent)
        else:
            check(len(parts)==6 and parts[:3]==("debug","build","nexus-cli") and re.fullmatch("[0-9a-f]{16}",parts[3]) and parts[4]=="out" and (parts[5]=="nexus" if n=="nexus" else re.fullmatch("scenarios-[0-9a-f]{16}",parts[5])),"unexpected Cargo1.101 executable path")
            for d in (target,target/"debug",target/"debug/build",target/"debug/build/nexus-cli",target/"debug/build/nexus-cli"/parts[3],exe.parent):canonical_dir(d)
        check(safe_file(exe).st_mode&0o111,"unsafe selected executable")
        check(type(o.get("filenames")) is list and len(o["filenames"])<=64 and all(type(v) is str for v in o["filenames"]) and o["filenames"].count(str(exe))==1,"filename mismatch")
        found[n]=exe
    check(set(found)=={"scenarios","nexus"} and finish==[True],"missing/failed build")
    canonical_dir(helper.parent)
    check(safe_file(helper).st_mode & 0o111 and digest(helper)==digest(found["nexus"]),"helper uplift mismatch")
    with found["scenarios"].open("rb") as f:
        needle=os.fsencode(helper);tail=b"";present=False
        while chunk:=f.read(65536):
            combined=tail+chunk
            if needle in combined:present=True;break
            tail=combined[-len(needle):]
    check(present,"embedded helper path not found")
    return found["scenarios"],helper
def cap_read(helper,root,env):
    rc,out,_=run(["/usr/sbin/getcap",str(helper)],root,env,10,65536)
    check(rc==0 and out.strip() in ("",str(helper)+" cap_net_admin=ep"),"unknown capability")
    return bool(out.strip())
def cap_set(helper,root,env,on):
    check(safe_file(helper).st_mode&0o111,"unsafe capability target")
    rc,_,_=run(["/usr/bin/sudo","-n","/usr/sbin/setcap",("cap_net_admin+ep" if on else "-r"),str(helper)],root,env,10,65536)
    check(rc==0 and cap_read(helper,root,env) is on,"capability operation/readback failed")
class PhaseFailure(ValueError):
    def __init__(self,lane,rc):self.lane=lane;self.rc=rc
def phase(test,helper,root,env,lane):
    before=(digest(test),digest(helper));cwd=root/"crates/nexus-cli"
    check(not cap_read(helper,root,env),"unexpected baseline capability")
    rc,out,_=run([str(test),"--list",lane],cwd,env,60);check(rc==0,"list failed");parse_lane_list(out,lane)
    try:
        if lane=="real":cap_set(helper,root,env,True)
        rc,out,wall=run([str(test),"--format","pretty",lane],cwd,env,300)
        if rc!=0:raise PhaseFailure(lane,rc)
        rows=lane_results(out,lane)
        check((digest(test),digest(helper))==before,"artifact changed")
        if lane=="real":check(cap_read(helper,root,env),"real capability was lost")
        return {"lane":lane,"wall_s":wall,"count":len(rows),"passing":sum(v=="ok" for _,v in rows),"ignored":sum(v=="ignored" for _,v in rows),"inventory_sha256":hashlib.sha256(json.dumps(rows,separators=(",",":")).encode()).hexdigest(),"rc":rc,"capability_verified":lane=="real"}
    finally:
        # Root operation only on the same private, reauthenticated helper.
        if lane=="real" and digest(helper)==before[1] and cap_read(helper,root,env):cap_set(helper,root,env,False)
        check(digest(helper)==before[1] and not cap_read(helper,root,env),"helper cleanup failed")
def cargo_env(private,shared,build=True):
    canonical_dir(private)
    for n in ("home","tmp"):(private/n).mkdir(mode=0o700)
    e=dict(PATH="/usr/bin:/bin",HOME=str(private/"home"),TMPDIR=str(private/"tmp"),LANG="C.UTF-8",LC_ALL="C.UTF-8",TZ="UTC")
    if build:
        h=Path(os.environ["HOME"]);canonical_dir(h);canonical_dir(h/".rustup");canonical_dir(h/".cargo/bin")
        e.update(PATH=str(h/".cargo/bin")+":/usr/bin:/bin",RUSTUP_HOME=str(h/".rustup"),CARGO_HOME=str(shared),CARGO_TARGET_DIR=str(private/"target"),CARGO_BUILD_BUILD_DIR=str(private/"target"),CARGO_PROFILE_DEV_DEBUG="0",CARGO_INCREMENTAL="0",CARGO_TERM_COLOR="never",CARGO_NET_OFFLINE="true")
    return e
def failure_probe(root,private,env):
    f=private/"probe.rs";binary=private/"probe"
    f.write_text('#[test]\nfn deliberate_failure(){assert_eq!(1,2,"synthetic diagnostic");}\n')
    rustc=Path(os.environ["HOME"])/".rustup/toolchains/1.101.0-x86_64-unknown-linux-gnu/bin/rustc"
    check(digest(rustc)=="f7e796f38a878f4be6f05a8cea03f77e5eee535c0a0746589d6f93d1a534526b","wrong rustc")
    rc,_,_=run([str(rustc),"--test",str(f),"-o",str(binary)],root,env,60);check(rc==0,"failure probe build failed")
    rc,log,_=run([str(binary),"--format","pretty"],root,env,10);check(rc!=0 and re.search(r"(?m)^test deliberate_failure \.\.\. FAILED$",log) and "test result: FAILED. 0 passed; 1 failed;" in log,"failure probe not detected")
    return True
def receipt(path,data):
    canonical_dir(path.parent);raw=json.dumps(data,sort_keys=True,separators=(",",":"),allow_nan=False)+"\n";check(len(raw)<MAX_JSON,"report too large")
    tmp=path.with_suffix(".tmp");check(not tmp.exists(),"stale report")
    with tmp.open("x") as f:f.write(raw)
    os.replace(tmp,path)
def source_guard(root):
    # Independent runtime guard in addition to workflow guard; no arbitrary host.
    check(os.environ.get("GITHUB_ACTIONS")=="true" and os.environ.get("RUNNER_ENVIRONMENT")=="github-hosted" and os.environ.get("GITHUB_EVENT_NAME")=="push" and os.environ.get("GITHUB_REPOSITORY")=="medivhc/nexus-next","not hosted exact owner context")
    check(os.environ.get("GITHUB_ACTOR")==os.environ.get("GITHUB_TRIGGERING_ACTOR")=="medivhc" and os.environ.get("GITHUB_RUN_ATTEMPT")=="1" and os.environ.get("GITHUB_REF")=="refs/heads/test/ci-scenarios-overlap-20261229","wrong owner branch")
    check(re.fullmatch("[0-9a-f]{40}",os.environ["GITHUB_SHA"]) and re.fullmatch("[0-9]{1,20}",os.environ["GITHUB_RUN_ID"]),"invalid run identity")
    e={"PATH":"/usr/bin:/bin","LANG":"C","HOME":os.environ["HOME"]}
    def git(*a):
        rc,out,_=run(["git",*a],root,e,20,65536);check(rc==0,"git check failed");return out.strip()
    check(git("rev-list","--parents","-n1","HEAD")==os.environ["GITHUB_SHA"]+" "+BASE and git("rev-parse","HEAD^1^{tree}")==BASE_TREE,"parent mismatch")
    check(git("diff-tree","--no-commit-id","--name-only","-r","HEAD").splitlines()==[".github/workflows/ci-scenarios-overlap.yml","tools/ci_scenarios_overlap.py"],"unexpected source paths")
    check(not git("status","--porcelain","--untracked-files=all"),"dirty source")
def main():
    global DEADLINE
    DEADLINE=time.monotonic()+85*60
    root=Path.cwd().resolve();rt=Path(os.environ["RUNNER_TEMP"]);canonical_dir(rt)
    source_guard(root);check(len(sys.argv)==1,"no arguments accepted")
    report=rt/"overlap-receipt.json";check(not report.exists(),"stale receipt")
    result={"schema":1,"diagnostic_only":True,"gate_credit":False,"reuse_authorized":False,"source":BASE,"tree":BASE_TREE,"run":os.environ["GITHUB_RUN_ID"],"owner":os.environ["GITHUB_SHA"],"complete":False,"arms":[]}
    order=[("baseline-sim",["sim"]),("candidate",["sim","real"]),("baseline-real",["real"])]
    try:
        with tempfile.TemporaryDirectory(prefix="nxci-",dir="/tmp") as td:
            parent=Path(td);canonical_dir(parent)
            registry=parent/"cargo-home";registry.mkdir(mode=0o700)
            pre=parent/"prefetch";pre.mkdir(mode=0o700);env=cargo_env(pre,registry)
            # Runtime capability probe on existing hosted fixture, never grant privileges to test process.
            rc,_,_=run(["/usr/bin/sudo","-n","true"],root,env,10);check(rc==0,"required sudo unavailable")
            check(Path("/dev/net/tun").exists(),"required TUN unavailable")
            env.pop("CARGO_NET_OFFLINE")
            rc,_,elapsed=run(["cargo","+1.101.0","fetch","--locked","--target","x86_64-unknown-linux-gnu"],root,env,300);check(rc==0,"dependency prefetch failed")
            result["prefetch_s"]=elapsed
            result["failure_probe"]=failure_probe(root,pre,env)
            receipt(report,result)
            for name,lanes in order:
                with tempfile.TemporaryDirectory(prefix=name+"-",dir=parent) as arm:
                    priv=Path(arm);e=cargo_env(priv,registry);target=priv/"target"
                    check(not target.exists(),"stale target")
                    rc,raw,wall=run(["cargo","+1.101.0","test","--locked","-p","nexus-cli","--test","scenarios","--no-run","--message-format=json"],root,e,1200)
                    check(rc==0,"compile failed")
                    test,helper=select_artifacts(raw,root,target)
                    rc,ls,_=run([str(test),"--list"],root/"crates/nexus-cli",e,60);check(rc==0 and parse_list(ls)==ALL,"full inventory mismatch")
                    row={"arm":name,"build_s":wall,"test_sha256":digest(test),"helper_sha256":digest(helper),"test_bytes":test.stat().st_size,"helper_bytes":helper.stat().st_size,"phases":[]}
                    result["arms"].append(row);receipt(report,result)
                    for lane in lanes:
                        phase_dir=priv/("phase-"+lane);phase_dir.mkdir(mode=0o700)
                        re=cargo_env(phase_dir,registry,False)
                        try:row["phases"].append(phase(test,helper,root,re,lane))
                        except PhaseFailure as ex:
                            row["phases"].append({"lane":ex.lane,"rc":ex.rc,"complete":False});receipt(report,result);raise
                        receipt(report,result)
                check(not Path(arm).exists(),"arm cleanup failed")
            check(result["arms"][0]["phases"][0]["inventory_sha256"]==result["arms"][1]["phases"][0]["inventory_sha256"] and result["arms"][2]["phases"][0]["inventory_sha256"]==result["arms"][1]["phases"][1]["inventory_sha256"],"paired inventory mismatch")
            result["compile_s_baseline"]=result["arms"][0]["build_s"]+result["arms"][2]["build_s"]
            result["compile_s_candidate"]=result["arms"][1]["build_s"]
            result["complete"]=True
        check(not Path(td).exists(),"private cleanup failed");result["cleanup_verified"]=True
        source_guard(root)
    except (ValueError,OSError,subprocess.TimeoutExpired,RuntimeError):
        result["complete"]=False;result["reason"]="diagnostic_failed_closed";result["cleanup_verified"]=bool("td" in locals() and not Path(td).exists());receipt(report,result);return 2
    receipt(report,result);return 0
if __name__=="__main__":raise SystemExit(main())
