#!/usr/bin/env python3
"""Capture fresh reference execution and exact artifact facts; no reuse."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import platform
import re
import shlex
import subprocess
import sys
import tempfile
import time
import ci_shard_artifact_map as m

ROOT=Path.cwd().resolve()
HOOK="source tools/ci_compile_evidence.sh"
HERE=Path(__file__).resolve()
RUN=re.compile(r"^\s*Running tests/\S+ \(([^()]+)\)\s*$")
TEST=re.compile(r"^test (.+?) \.\.\. (ok|FAILED|ignored)(?:[, ].*)?$")
SUMMARY=re.compile(r"^test result: ok\. (\d+) passed; 0 failed; (\d+) ignored;")

def require(ok,msg):
    if not ok: raise RuntimeError(msg)
def check(argv,cwd=ROOT):
    return subprocess.check_output(argv,cwd=cwd,text=True).strip()
def sha(path):
    with path.open("rb") as f: return hashlib.file_digest(f,"sha256").hexdigest()
def strict_env():
    for k,v in m.ENV.items(): require(os.environ.get(k)==v,"profile override")
    require(not any(k.startswith(("CARGO_PROFILE_","CARGO_TARGET_","CARGO_BUILD_","RUSTFLAGS","RUSTC_WRAPPER","RUSTC_WORKSPACE_WRAPPER","CARGO_ENCODED_RUSTFLAGS","RUST_TEST_","NEXUS_SIM_SEED")) and k not in m.ENV for k in os.environ),"unreviewed build/test override")
def identity():
    strict_env()
    require(check(["git","rev-parse","HEAD"])==m.HEAD and check(["git","rev-parse","HEAD^{tree}"])==m.TREE,"wrong source")
    require(not check(["git","status","--porcelain","--untracked-files=all"]),"dirty source")
    require(os.getuid()!=0 and subprocess.run(["sudo","-n","true"]).returncode==0,"original real runner requires sudo")
    return {"head":m.HEAD,"tree":m.TREE,"os":platform.system(),"arch":os.environ["RUNNER_ARCH"],
            "environment":m.ENV,"lock_sha256":sha(ROOT/"Cargo.lock"),"root":str(ROOT),
            "rustc":check(["rustc","-vV"]),"cargo":check(["cargo","-V"]),
            "image":os.environ["ImageOS"]+":"+os.environ["ImageVersion"],"libc":":".join(platform.libc_ver()),
            "nonroot_sudo":True,"ci_pr_mode":"0"}

def parse(lines):
    artifacts=[];runs=[];markers=[];current=None
    for line in lines:
        if line.startswith("{"):
            try: event=json.loads(line)
            except ValueError: continue
            if event.get("reason")=="compiler-artifact" and event.get("executable"):
                artifacts.append(event)
            continue
        if match:=RUN.fullmatch(line):
            current={"exe":str((ROOT/match[1]).resolve()),"tests":{},"summary":None}
            runs.append(current)
        elif match:=TEST.fullmatch(line):
            require(current is not None and match[1] not in current["tests"],"ambiguous test output")
            current["tests"][match[1]]=match[2]
        elif match:=SUMMARY.match(line):
            require(current is not None and current["summary"] is None,"ambiguous summary")
            current["summary"]=[int(match[1]),int(match[2])]
        elif line.startswith("PASS: "): markers.append(line)
    return artifacts,runs,markers

def call(argv):
    start=time.monotonic()
    p=subprocess.run(argv,cwd=ROOT,text=True,stdout=subprocess.PIPE,stderr=subprocess.STDOUT)
    if p.returncode:
        print(p.stdout[-12000:])
        raise RuntimeError("original or compile-only command failed")
    return (*parse(p.stdout.splitlines()),round(time.monotonic()-start,3))

def observe(argv,no_run=False):
    actual=list(argv)
    require(actual[0]=="cargo" and actual[1] in ("build","test") and actual.count("--quiet")==1,
            "unsupported command")
    actual.remove("--quiet")
    if no_run:
        require(actual[1]=="test" and "--no-run" not in actual,"unexpected preparation")
        if "--" in actual: actual=actual[:actual.index("--")]
        actual.append("--no-run")
    pos=actual.index("--") if "--" in actual else len(actual)
    actual.insert(pos,"--message-format=json")
    return actual

def safe_file(path):
    p=Path(path)
    require(p.is_absolute() and p.resolve()==p and p.is_file() and p.is_relative_to(ROOT/"target"),"unsafe artifact path")
    return p

def libs(p):
    out=subprocess.run(["ldd",str(p)],text=True,stdout=subprocess.PIPE,stderr=subprocess.STDOUT)
    require((out.returncode==0 or "not a dynamic executable" in out.stdout) and "not found" not in out.stdout,"ldd failed")
    got={}
    for line in out.stdout.splitlines():
        match=re.search(r"(?:=>\s+|^\s*)(/\S+)\s+\(",line)
        if match:
            lib=Path(match[1]).resolve()
            got[str(lib)]=sha(lib)
        elif not any(mark in line for mark in ("linux-vdso","statically linked","not a dynamic executable")):
            require(not line.strip(),"unknown ldd format")
    return got
def facts(events):
    out=[]
    for row in events:
        p=safe_file(row["executable"])
        require(type(row.get("fresh")) is bool,"missing freshness")
        out.append(dict(row,features=sorted(row["features"]),sha256=sha(p),size=p.stat().st_size,runtime_libraries=libs(p)))
    require(out and len({e["executable"] for e in out})==len(out),"missing/ambiguous artifact event")
    return out
def normalized(rows,root=None):
    return {e["executable"]:m.artifact(e,root or str(ROOT)) for e in rows}
def listed(e,filters):
    p=safe_file(e["executable"]);cwd=Path(e["manifest_path"]).parent
    require(cwd.is_relative_to(ROOT) and cwd.resolve()==cwd,"unsafe test cwd")
    def names(extra):
        lines=check([str(p),*filters,"--list","--format","terse",*extra],cwd).splitlines()
        vals=[x[:-6] for x in lines if x.endswith(": test")]
        require(len(set(vals))==len(vals),"duplicate list")
        require(not any(x.endswith(": benchmark") for x in lines),"unsupported benchmark")
        return sorted(vals)
    return {"executable":str(p),"listed":names([]),"ignored":names(["--ignored"]),"cwd":str(cwd),"args":filters}
def test_inventories(rows,filters):
    return [listed(e,filters) for e in rows if e["target"]["kind"]==["test"] and e["profile"]["test"]]


def hash_json(value):
    return hashlib.sha256(m.canonical(value).encode()).hexdigest()
def inventory_check(before,after,runs):
    """Compare by exact executable, retaining observed order as a separate fact."""
    def index(rows):
        out={}
        for item in rows:
            key=item["executable"]
            require(key not in out,"duplicate executable inventory")
            out[key]=item
        return out
    a,b=index(before),index(after)
    shared=set(a)&set(b)
    mismatches=[]
    for key in sorted(shared):
        if a[key]!=b[key]:
            fields=sorted(k for k in set(a[key])|set(b[key]) if k not in a[key] or k not in b[key] or a[key][k]!=b[key][k])
            mismatches.append({"executable_id":hash_json(key),"different_fields":fields,
                "before_digest":hash_json(a[key]),"after_digest":hash_json(b[key]),
                "before_listed":len(a[key]["listed"]),"after_listed":len(b[key]["listed"]),
                "before_ignored":len(a[key]["ignored"]),"after_ignored":len(b[key]["ignored"])})
    expected_order=[x["executable"] for x in before]
    observed_order=[x["executable"] for x in after]
    equal=a==b
    return {"equal":equal,"order_only":equal and expected_order!=observed_order,
        "before_order":[hash_json(x) for x in expected_order],
        "after_order":[hash_json(x) for x in observed_order],
        "missing":[hash_json(k) for k in sorted(set(a)-set(b))],
        "unexpected":[hash_json(k) for k in sorted(set(b)-set(a))],
        "differences":mismatches,
        "actual_runs":[{"executable_id":hash_json(r["exe"]),"summary":r["summary"],
            "result_count":len(r["tests"]),"result_digest":hash_json(r["tests"])} for r in runs]}

def do_step(name,argv):
    ctx=json.loads(Path(os.environ["SHARD_REFERENCE_CONTEXT"]).read_text())
    path=Path(os.environ["SHARD_REFERENCE_ROWS"])
    old=[json.loads(s) for s in path.read_text().splitlines()] if path.exists() else []
    spec=m.STEPS[ctx["group"]][len(old)]
    require([name,argv]==list(spec[:2]),"original step drift")
    kind=spec[2]
    row={"name":name,"argv":argv,"status":0,"identity":ctx["identity"],"artifacts":[],"inventory":[]}
    if kind=="worker":
        helper=safe_file(str(ROOT/"target/debug/nexus"))
        old_helper=old[-1]["artifacts"][0]
        require(sha(helper)==old_helper["sha256"] and libs(helper)==old_helper["runtime_libraries"],"worker helper changed before execution")
        art,runs,markers,elapsed=call(argv)
        require(not art and not runs and set(markers)==m.WORKER and len(markers)==len(m.WORKER),"incomplete worker proof")
        require(sha(helper)==old_helper["sha256"] and libs(helper)==old_helper["runtime_libraries"],"worker helper changed")
        row.update(worker_proofs=sorted(markers),actual_argv=argv,elapsed_s=elapsed,helper_before_after=old_helper["sha256"])
    else:
        if kind in ("tests","local_network_tests"):
            if name=="L3 真实场景 B":
                raw=old[-1]["artifacts"]
                require("cap_net_admin=ep" in check(["getcap",str(ROOT/"target/debug/nexus")]),"real cap lost")
                row["helper_capability"]="cap_net_admin=ep"
                prep_actual=None
            else:
                prep_actual=observe(argv,True)
                raw,runs,markers,prep_elapsed=call(prep_actual)
                require(not runs and not markers,"precompile executed tests")
                row["prep_elapsed_s"]=prep_elapsed
            before=facts(raw)
            filters=argv[argv.index("--")+1:] if "--" in argv else []
            inventories=test_inventories(before,filters)
            row.update(before_artifacts=before,prep_actual_argv=prep_actual)
        actual=observe(argv)
        raw,runs,markers,elapsed=call(actual)
        after=facts(raw)
        row.update(artifacts=after,actual_argv=actual,elapsed_s=elapsed)
        if kind in ("tests","local_network_tests"):
            require(normalized(before)==normalized(after),"pre/post artifact or library mismatch")
            if name=="L3 真实场景 B":
                require("cap_net_admin=ep" in check(["getcap",str(ROOT/"target/debug/nexus")]),"real cap lost after execution")
            after_inventory=test_inventories(after,filters)
            comparison=inventory_check(inventories,after_inventory,runs)
            row["inventory_comparison"]=comparison
            row["before_inventory"]=[dict(x) for x in inventories]
            row["after_inventory"]=after_inventory
            row["execution_order"]=[r["exe"] for r in runs]
            if not comparison["equal"]:
                failure={"group":ctx["group"],"step":name,"status":"FAIL",
                         "comparison":comparison,"diagnostic_only":True}
                Path(os.environ["SHARD_REFERENCE_FAILURE"]).write_text(m.canonical(failure))
                print("SHARD_INVENTORY_MISMATCH",m.canonical(failure))
                raise RuntimeError("pre/post inventory mismatch")
            print("SHARD_INVENTORY_EQUAL order_only="+str(comparison["order_only"]).lower())
            by={r["exe"]:r for r in runs}
            require(len(by)==len(runs)==len(inventories),"missing/duplicate harness")
            for item in inventories:
                r=by.pop(item["executable"],None)
                require(r is not None,"missing exact executable run")
                item.update(results=r["tests"],summary=r["summary"])
            require(not by,"unexpected run")
            row["inventory"]=inventories
        else:
            require(not runs and not markers,"build unexpectedly executed tests")
    with path.open("a",encoding="utf-8") as f: f.write(json.dumps(row,ensure_ascii=False)+"\n")
    print("SHARD_REFERENCE_STEP",name)
def run(group,dest):
    require(os.environ["GITHUB_REPOSITORY"]=="medivhc/nexus-next" and os.environ["GITHUB_EVENT_NAME"]=="push"
            and os.environ["GITHUB_REF"]=="refs/heads/diagnostic/ci-shard-reference-order" and os.environ["GITHUB_RUN_ATTEMPT"]=="1","foreign context")
    require(not (ROOT/"target").exists(),"cold target expected")
    ident=identity()
    metadata=json.loads(check(["cargo","metadata","--locked","--no-deps","--format-version=1"]))
    source=(ROOT/"tools/ci.sh").read_text()
    require(source.count(HOOK)==1 and {k:m.digest((ROOT/"tools"/k).read_bytes()) for k in m.SOURCE}==m.SOURCE,"source drift")
    script=source.replace(HOOK,"run_ci_command() { python3 -B "+shlex.quote(str(HERE))+' command "$@"; }')
    # Short socket paths are required by original worker fixture.
    with tempfile.TemporaryDirectory(prefix="nxr-",dir="/tmp") as temp:
        p=Path(temp);context=p/"context.json";rows=p/"rows.jsonl";times=p/"times.jsonl"
        context.write_text(json.dumps({"group":group,"identity":ident}))
        env=dict(os.environ,TMPDIR=temp,NEXUS_CI_GROUP=group,NEXUS_CI_PR_MODE="0",NEXUS_CI_LOG=str(p/"last.log"),
                 NEXUS_CI_TIMINGS=str(times),SHARD_REFERENCE_CONTEXT=str(context),SHARD_REFERENCE_ROWS=str(rows),
                 SHARD_REFERENCE_FAILURE=str(dest.with_suffix(".failure.json")))
        require(subprocess.run(["bash","-c",script,"tools/ci.sh"],cwd=ROOT,env=env).returncode==0,"original group failure")
        results=[json.loads(s) for s in rows.read_text().splitlines()]
        timings=[json.loads(s) for s in times.read_text().splitlines()]
        require(len(results)==len(timings)==len(m.STEPS[group]),"missing steps")
        for a,b in zip(results,timings):
            require(a["name"]==b["name"] and a["argv"]==b["command"] and b["status"]==0,"timing receipt mismatch")
        require(not check(["git","status","--porcelain","--untracked-files=no"]),"tracked source changed")
        dest.write_text(json.dumps({"schema":1,"run_id":os.environ["GITHUB_RUN_ID"],"attempt":1,
            "identity":ident,"metadata":metadata,"group":group,"rows":results},ensure_ascii=False))
def compare(paths,tools):
    a,b=[json.loads(p.read_text()) for p in paths]
    require(a["schema"]==b["schema"]==1 and a["attempt"]==b["attempt"]==1
            and a["run_id"]==b["run_id"]==os.environ["GITHUB_RUN_ID"]
            and a["identity"]==b["identity"] and a["metadata"]==b["metadata"],"foreign/mismatched receipt")
    require({a["group"],b["group"]}==set(m.STEPS),"missing arm")
    doc={"identity":a["identity"],"metadata":a["metadata"],"groups":{r["group"]:r["rows"] for r in (a,b)}}
    for group,rows in doc["groups"].items():
        require(len(rows)==len(m.STEPS[group]),"missing original steps")
        for index,(row,(name,argv,kind)) in enumerate(zip(rows,m.STEPS[group])):
            require(row["actual_argv"]==(argv if kind=="worker" else observe(argv)),"actual invocation mismatch")
            if kind in ("tests","local_network_tests"):
                require(normalized(row["before_artifacts"],doc["identity"]["root"])==normalized(row["artifacts"],doc["identity"]["root"]),"pre/post evidence mismatch")
                receipts={x["executable"]:x for x in row["inventory"]}
                order=row["execution_order"]
                require(len(order)==len(receipts) and set(order)==set(receipts),"execution order mismatch")
                actual=[{"exe":k,"tests":receipts[k]["results"],"summary":receipts[k]["summary"]} for k in order]
                recomputed=inventory_check(row["before_inventory"],row["after_inventory"],actual)
                require(recomputed==row["inventory_comparison"] and recomputed["equal"],"pre/post inventory proof mismatch")
                require({x["executable"]:{k:v for k,v in x.items() if k not in ("results","summary")} for x in row["inventory"]}
                        =={x["executable"]:x for x in row["before_inventory"]},"result-to-inventory mismatch")
                require(row["prep_actual_argv"]==(None if name=="L3 真实场景 B" else observe(argv,True)),"precompile invocation mismatch")
                if name=="L3 真实场景 B":
                    require(normalized(rows[index-1]["artifacts"],doc["identity"]["root"])==normalized(row["before_artifacts"],doc["identity"]["root"]),"real prebuild handoff mismatch")
            if kind=="worker":
                require(row["helper_before_after"]==rows[index-1]["artifacts"][0]["sha256"],"worker helper receipt mismatch")
    result=m.validate(doc,{k:(tools/k).read_bytes() for k in m.SOURCE})
    result["inventory_observations"]={group:[{"step":row["name"],
        "order_only":row["inventory_comparison"]["order_only"],
        "targets":len(row["inventory"]),
        "fresh":sum(v=="ok" for item in row["inventory"] for v in item["results"].values()),
        "ignored":sum(v=="ignored" for item in row["inventory"] for v in item["results"].values())}
        for row in rows if "inventory_comparison" in row] for group,rows in doc["groups"].items()}
    print(m.canonical(result))
def main():
    p=argparse.ArgumentParser(description=__doc__);sub=p.add_subparsers(dest="mode",required=True)
    c=sub.add_parser("command");c.add_argument("name");c.add_argument("argv",nargs=argparse.REMAINDER)
    r=sub.add_parser("run");r.add_argument("group",choices=tuple(m.STEPS));r.add_argument("dest",type=Path)
    v=sub.add_parser("compare");v.add_argument("paths",nargs=2,type=Path);v.add_argument("--tools",type=Path,required=True)
    a=p.parse_args()
    if a.mode=="command":do_step(a.name,a.argv)
    elif a.mode=="run":run(a.group,a.dest)
    else:compare(a.paths,a.tools)
if __name__=="__main__":main()
