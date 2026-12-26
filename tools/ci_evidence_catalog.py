#!/usr/bin/env python3
"""Offline CI Evidence DAG catalog and strict v1 action/receipt contracts.

Never executes CI commands, changes worktree, approves cached PASS, or changes
the formal CI workflow. Shell source is authoritative. Unsupported constructs
remain opaque; a changed inventory/missing explicit target fails closed.
"""
from __future__ import annotations

import argparse
import ast
import hashlib
import json
from pathlib import Path, PurePosixPath
import re
import shlex
import subprocess
import tomllib

SCHEMA = 1
HEX40 = re.compile(r"[0-9a-f]{40}\Z")
HEX64 = re.compile(r"[0-9a-f]{64}\Z")
ARRAYS = ("L2_SIM_A", "L2_SIM_B", "L3_REAL_A", "L3_REAL_B")
RISK_CLASSES = {"pure_deterministic", "simulation", "network", "performance", "device", "opaque"}
# v1 supports only reviewed non-step shell control; changes require explicit review.
SHELL_CONTROL_SHA256 = "0a9efbdc8c3dc80f4086ac11b54c7179bc98054994902be312b545b9af24f012"
STEP_LINE = re.compile(r'^(\s*)step\s+"([^"]+)"\s+(.+)$')
ARRAY_LINE = re.compile(r"^(L2_SIM_[AB]|L3_REAL_[AB])(\+?=)\((.*)\)$")
DYNAMIC_WORDS = {"$SUDO", '"$NX_HTTP_TEST_BIN"', '"${REQUIRE_ARGS[@]}"'} | {'"${'+a+'[@]}"' for a in ARRAYS}
LITERAL_WORD = re.compile(r"[A-Za-z0-9_./:=,+%-]+\Z")

def canonical(value):
    return json.dumps(value, ensure_ascii=False, sort_keys=True, separators=(",", ":"), allow_nan=False).encode()

def digest(value, domain):
    return hashlib.sha256(domain.encode()+b"\0"+canonical(value)).hexdigest()

def sha_text(value):
    return hashlib.sha256(value.encode()).hexdigest()

def require(condition, message):
    if not condition:
        raise ValueError(message)

def unique(values, label):
    require(len(values)==len(set(values)), f"duplicate {label}")
    return values

def string(value, label):
    require(isinstance(value,str) and bool(value.strip()), f"missing {label}")
    return value

def sha(value, pattern, label):
    require(isinstance(value,str) and bool(pattern.fullmatch(value)), f"invalid {label}")
    return value

def exact_keys(obj, fields, label):
    require(isinstance(obj,dict) and set(obj)==set(fields), f"{label} fields differ")
    return obj

def text_map(obj, label):
    require(isinstance(obj,dict) and all(isinstance(k,str) and k and isinstance(v,str) for k,v in obj.items()), f"invalid {label}")
    return obj

def parse_shards(source):
    """Use the literal SHARD_STEPS assignment; never import/execute Python source."""
    found=[]
    def literal_mapping(node):
        require(isinstance(node,ast.Dict),"expected literal shard dict")
        keys=[]
        for key in node.keys:
            require(isinstance(key,ast.Constant) and isinstance(key.value,str),"nonliteral shard key")
            keys.append(key.value)
        unique(keys,"shard key")
        return ast.literal_eval(node)
    for node in ast.parse(source).body:
        if isinstance(node,ast.AnnAssign) and isinstance(node.target,ast.Name) and node.target.id=="SHARD_STEPS":
            found.append(literal_mapping(node.value))
        elif isinstance(node,ast.Assign) and any(isinstance(x,ast.Name) and x.id=="SHARD_STEPS" for x in node.targets):
            found.append(literal_mapping(node.value))
    require(len(found)==1,"expected one literal SHARD_STEPS definition")
    mapping=found[0]
    require(isinstance(mapping,dict) and all(isinstance(k,str) and isinstance(v,tuple) and all(isinstance(x,str) for x in v) for k,v in mapping.items()),"invalid shard inventory")
    names=[name for values in mapping.values() for name in values]
    unique(names,"shard task ownership")
    return {name:shard for shard,values in mapping.items() for name in values}

def parse_steps(source):
    """Only reviewed shell control and literal step/array grammar are supported."""
    control=[]
    for line in source.splitlines():
        match=STEP_LINE.fullmatch(line)
        array=ARRAY_LINE.fullmatch(line.strip())
        if match:
            control.append(match.group(1)+"<STEP>")
        elif array:
            control.append(line[:line.index("(")]+"<ARRAY>")
        else:
            control.append(line)
    require(sha_text("\n".join(control))==SHELL_CONTROL_SHA256,
            "unsupported shell control/step placement: review catalog parser")
    arrays={}
    conditional={}
    tasks=[]
    previous=""
    for ln,line in enumerate(source.splitlines(),1):
        stripped=line.strip()
        ma=ARRAY_LINE.fullmatch(stripped)
        if ma:
            name,op,body=ma.groups()
            tokens=body.split()
            require(len(tokens)%2==0 and all(tokens[i]=="--test" and re.fullmatch(r"[\w-]+",tokens[i+1]) for i in range(0,len(tokens),2)),f"unknown selector in {name}")
            if op=="=":
                require(name not in arrays,f"duplicate array assignment {name}")
                arrays[name]=[]
            else:
                require(name in arrays,f"array append before assignment {name}")
            if name=="L3_REAL_B" and op=="+=" and "fullnode" in tokens:
                require(previous=='if [ -n "$FULLNODE" ]; then',"fullnode guard changed: review")
            if previous=='if [ -n "$FULLNODE" ]; then':
                require(name=="L3_REAL_B" and tokens==["--test","fullnode"],"changed conditional array: review")
                conditional.setdefault(name,[]).append({"target":"fullnode","guard":"FULLNODE nonempty"})
            arrays[name]+=tokens
        elif re.match(r"^(L2_SIM_[AB]|L3_REAL_[AB])\+?=",stripped):
            raise ValueError(f"unsupported array expression at line {ln}")
        match=STEP_LINE.fullmatch(line)
        if re.match(r"^\s*step(?:\s|$)",line) and not match:
            raise ValueError(f"unsupported step declaration at line {ln}")
        if match:
            _,name,raw=match.groups()
            require(not any(ch in name for ch in ('$', chr(96), chr(92), '"')),f"dynamic step name at line {ln}")
            require(all(LITERAL_WORD.fullmatch(w) or w in DYNAMIC_WORDS for w in raw.split()),
                    f"unsupported shell word/control operator in step {name}")
            require(raw.split()[0] in ("cargo","python3","env","$SUDO"),f"unsupported step command {name}")
            try:
                argv=shlex.split(raw)
            except ValueError as exc:
                raise ValueError(f"cannot parse step {name}") from exc
            require(not raw.endswith("\\"),f"multiline step unsupported: {name}")
            tasks.append({"name":name,"line":ln,"raw":raw,"argv":argv})
        previous=stripped
    require(set(arrays)==set(ARRAYS),"missing CI target array")
    for name,tokens in arrays.items():
        unique(tokens[1::2],f"target selector in {name}")
    unique([t["name"] for t in tasks],"CI source step")
    for task in tasks:
        expanded=[]
        guards=[]
        for token in task["argv"]:
            m=re.fullmatch(r"\$\{(L2_SIM_[AB]|L3_REAL_[AB])\[@\]\}",token)
            if m:
                name=m.group(1);expanded+=arrays[name];guards+=conditional.get(name,[])
            else:
                expanded.append(token)
        task["expanded_argv"]=expanded
        task["conditional_targets"]=guards
    return tasks, {name:tokens[1::2] for name,tokens in arrays.items()}

def workspace_inventory(root_manifest, manifests, repo_paths):
    root=tomllib.loads(root_manifest)
    workspace=root.get("workspace",{})
    require(workspace.get("members")==["crates/*"] and "default-members" not in workspace,
            "workspace member/default selection changed: review")
    packages={}
    targets={}
    for manifest_path,source in sorted(manifests.items()):
        parts=PurePosixPath(manifest_path).parts
        require(len(parts)==3 and parts[0]=="crates" and parts[2]=="Cargo.toml","unexpected workspace manifest path")
        data=tomllib.loads(source)
        pkg=string(data["package"]["name"],"package name")
        require(pkg not in packages,"duplicate package name")
        base=PurePosixPath(manifest_path).parent
        packages[pkg]={"manifest":manifest_path,"sha256":sha_text(source)}
        found={}
        if data["package"].get("autotests",True):
            for path in sorted(repo_paths):
                pp=PurePosixPath(path)
                try: rel=pp.relative_to(base/"tests")
                except ValueError: continue
                if len(rel.parts)==1 and pp.suffix==".rs":
                    name=pp.stem
                elif len(rel.parts)==2 and pp.name=="main.rs":
                    name=rel.parts[0]
                else: continue
                require(name not in found,f"duplicate auto test target {pkg}/{name}")
                found[name]=path
        declared=set()
        required_features={}
        for test in data.get("test",[]):
            name=string(test.get("name"),"explicit test target name")
            require(name not in declared,f"duplicate explicit target {pkg}/{name}")
            declared.add(name)
            required=test.get("required-features",[])
            require(isinstance(required,list) and all(isinstance(x,str) and x for x in required),f"invalid required features {pkg}/{name}")
            unique(required,f"required features {pkg}/{name}")
            required_features[name]=required
            path=str(base/PurePosixPath(test.get("path",f"tests/{name}.rs")))
            require(path in repo_paths,f"missing explicit target file {path}")
            if name in found:
                require(found[name]==path,f"conflicting automatic/explicit path {pkg}/{name}")
            found[name]=path
        for name,path in found.items():
            key=f"{pkg}::{name}"
            require(key not in targets,f"duplicate package target {key}")
            targets[key]={"package":pkg,"target":name,"path":path,"required_features":required_features.get(name,[])}
    require(packages,"empty workspace")
    return packages,targets

def cargo_details(argv,packages,targets):
    # Opaque for dynamic/non-Cargo steps; preserve raw source, never reuse.
    if "cargo" not in argv:
        return None
    i=argv.index("cargo")
    if i+1>=len(argv) or argv[i+1] not in ("test","build","clippy"):
        return None
    cmd=argv[i+1]
    before=argv[:i]
    rest=argv[i+2:]
    split=rest.index("--") if "--" in rest else len(rest)
    opts,filters=rest[:split],rest[split+1:]
    selected=[]
    names=[]
    features=[]
    for j,t in enumerate(opts):
        require(not re.match(r"^(--(?:test|package|features)=.*|-p[^-].*)$",t),f"unsupported condensed Cargo selector: {t}")
        if t in ("-p","--package","--test","--features"):
            require(j+1<len(opts),f"missing Cargo selector argument: {t}")
            value=opts[j+1]
            if t in ("-p","--package"): selected.append(value)
            elif t=="--test": names.append(value)
            else: features.extend(value.split(","))
    unique(selected,"package selector")
    unique(names,"test selector")
    unique(features,"feature selector")
    require(all(p in packages for p in selected),"unknown workspace package selector")
    external="--manifest-path" in opts
    dynamic=[x for x in opts+before if "$" in x or "`" in x]
    resolved=[]
    if names:
        require(not external and not dynamic,"unsupported dynamic explicit target selector")
        require(not any(x in ("--workspace","--exclude","--all-targets","--tests","--lib","--bins","--examples","--benches") or x.startswith("--exclude=") for x in opts),"explicit target scope modifier needs review")
        scope=set(selected or packages)
        for name in names:
            matches=sorted(k for k,d in targets.items() if d["target"]==name and d["package"] in scope)
            require(matches,f"missing CI target {name} in package scope")
            resolved.extend(matches)
        unique(resolved,"package-qualified test selection")
    return {"command":cmd,"build_argv":before+["cargo",cmd]+opts,
            "filters":filters,"no_run":"--no-run" in opts,
            "package_scope":sorted(selected or packages) if not external else [],"explicit_package_scope":bool(selected),
            "test_selectors":names,"targets":resolved,"features":features,
            "external_manifest":external,"dynamic_tokens":dynamic,
            "proof":"unproven" if names else "opaque_non_target_inventory"}

def catalog(ci,shards,root_manifest,manifests,repo_paths,source_commit,source_tree):
    sha(source_commit,HEX40,"commit");sha(source_tree,HEX40,"tree")
    ownership=parse_shards(shards)
    steps,arrays=parse_steps(ci)
    require(set(ownership)=={t["name"] for t in steps},"CI steps and shard ownership differ")
    packages,targets=workspace_inventory(root_manifest,manifests,repo_paths)
    tasks=[]
    for source in steps:
        shard=ownership[source["name"]]
        details=cargo_details(source["expanded_argv"],packages,targets)
        mode="opaque"
        if details:
            mode="build" if details["no_run"] or details["command"]=="build" else ("compile_check" if details["command"]=="clippy" else "execute")
        risk="network" if shard.startswith("l3") else "simulation" if shard.startswith("l2") else "opaque"
        # L3 covers real network, device/performance; never classify as reusable PASS.
        tasks.append({"id":digest({"name":source["name"],"shard":shard},"nexus-ci-task-v1"),
                      "name":source["name"],"source_line":source["line"],"shard":shard,
                      "raw_command":source["raw"],"conditional_targets":source["conditional_targets"],
                      "cargo":details,"mode":mode,"risk":risk,"execution_reuse":"fresh_required"})
    groups={}
    for task in tasks:
        c=task["cargo"]
        if not c or task["mode"]!="execute" or c["filters"] not in (["sim"],["real"]):
            continue
        for key in c["targets"]:
            groups.setdefault(key,{"sim":[],"real":[]})[c["filters"][0]].append(task["id"])
    candidates=[]
    for key,g in sorted(groups.items()):
        if g["sim"] and g["real"]:
            candidates.append({"target":key,**g,"state":"UNPROVEN",
                               "reason":"same qualified target only; original Cargo invocations differ; producer compatibility proof required"})
    # Lexically identical build shapes are candidates only: no toolchain/env/feature
    # proof or actual compiler artifact is asserted by this offline catalog.
    shapes={}
    for task in tasks:
        c=task["cargo"]
        if not c: continue
        shape={"build_argv":c["build_argv"],"package_scope":c["package_scope"],
               "targets":c["targets"],"features":c["features"],"conditional_targets":task["conditional_targets"]}
        key=digest(shape,"nexus-ci-build-shape-v1")
        entry=shapes.setdefault(key,{"shape_key":key,"shape":shape,"references":[],"state":"UNPROVEN_RUNTIME_CONTEXT"})
        entry["references"].append({"task_id":task["id"],"filters":c["filters"]})
    # Exact reference order inside each shard; no invented cross-shard build sharing.
    edges=[]
    previous={}
    for task in tasks:
        shard=task["shard"]
        if shard in previous:
            edges.append({"from":previous[shard],"to":task["id"],"kind":"reference_shard_order"})
        previous[shard]=task["id"]
    return {"schema":SCHEMA,"source":{"commit":source_commit,"tree":source_tree,
            "ci_sha256":sha_text(ci),"shards_sha256":sha_text(shards),"workspace_manifest_sha256":sha_text(root_manifest)},
            "packages":packages,"test_targets":targets,"selector_arrays":arrays,
            "tasks":tasks,"reference_dag":{"nodes":[t["id"] for t in tasks],"edges":edges},
            "overlap_candidates":candidates,"build_shapes":list(shapes.values()),
            "optimization_enabled":False,"all_execution_requires_fresh":True}

BUILD_FIELDS={"schema","source_commit","source_tree","lock_sha256","cargo_argv","target_triple",
              "toolchain_sha256","profile","environment","input_proof"}
PROOF_FIELDS={"complete","dependencies","method"}
REQUIRED_BUILD_ENV={"CARGO_PROFILE_DEV_DEBUG","CARGO_INCREMENTAL","RUSTFLAGS","CARGO_ENCODED_RUSTFLAGS","CARGO_TARGET_DIR","RUSTC_WRAPPER","CARGO_BUILD_TARGET","RUSTUP_TOOLCHAIN"}
def validate_proof(proof):
    exact_keys(proof,PROOF_FIELDS,"input proof")
    require(type(proof["complete"]) is bool,"invalid proof complete")
    string(proof["method"],"proof method")
    deps=text_map(proof["dependencies"],"dependency digests")
    for k,v in deps.items():
        sha(v,HEX64,"dependency digest")
    if proof["complete"]:
        require(bool(deps),"complete proof cannot be empty")
    return proof

def build_action_key(action):
    exact_keys(action,BUILD_FIELDS,"build action")
    require(type(action["schema"]) is int and action["schema"]==SCHEMA,"invalid build schema")
    sha(action["source_commit"],HEX40,"source commit");sha(action["source_tree"],HEX40,"source tree")
    sha(action["lock_sha256"],HEX64,"lock");sha(action["toolchain_sha256"],HEX64,"toolchain")
    string(action["target_triple"],"target triple");string(action["profile"],"profile")
    require(isinstance(action["cargo_argv"],list) and all(isinstance(x,str) and x for x in action["cargo_argv"]) and len(action["cargo_argv"])>=2,"invalid cargo argv")
    env=text_map(action["environment"],"build environment")
    require(REQUIRED_BUILD_ENV <= set(env),"missing relevant build environment (explicit unset required)")
    validate_proof(action["input_proof"])
    # Even complete dependency proof does NOT omit full tree in v1.
    return digest(action,"nexus-ci-build-action-v1")

EXEC_FIELDS={"schema","build_key","artifacts","cases","runtime","fixture_sha256","risk","input_proof"}
def execution_key(action):
    exact_keys(action,EXEC_FIELDS,"execution action")
    require(type(action["schema"]) is int and action["schema"]==SCHEMA,"invalid execution schema")
    sha(action["build_key"],HEX64,"build action key")
    artifacts=text_map(action["artifacts"],"artifact hashes")
    require(bool(artifacts),"missing executable artifacts")
    for v in artifacts.values(): sha(v,HEX64,"artifact digest")
    cases=action["cases"]
    require(isinstance(cases,list) and cases and all(isinstance(c,str) and c for c in cases),"empty/invalid case inventory")
    unique(cases,"execution case")
    text_map(action["runtime"],"runtime identity");require(bool(action["runtime"]),"missing runtime identity")
    sha(action["fixture_sha256"],HEX64,"fixture")
    require(isinstance(action["risk"],str) and action["risk"] in RISK_CLASSES,"unknown execution risk")
    validate_proof(action["input_proof"])
    return digest(action,"nexus-ci-execution-action-v1")

RECEIPT_FIELDS={"schema","execution_key","build_key","artifacts","case_results","provenance","wall_ms"}
PROVENANCE_FIELDS={"source_commit","run_id","job_id","manifest_sha256","runner_kind"}
def validate_receipt(build,action,receipt):
    key=build_action_key(build)
    require(action["build_key"]==key,"execution build key mismatch")
    ek=execution_key(action)
    exact_keys(receipt,RECEIPT_FIELDS,"receipt")
    require(type(receipt["schema"]) is int and receipt["schema"]==SCHEMA,"invalid receipt schema")
    require(receipt["execution_key"]==ek and receipt["build_key"]==key,"receipt action identity mismatch")
    require(receipt["artifacts"]==action["artifacts"],"receipt artifact mismatch")
    require(type(receipt["wall_ms"]) is int and receipt["wall_ms"]>=0,"invalid measured wall time")
    prov=exact_keys(receipt["provenance"],PROVENANCE_FIELDS,"provenance")
    require(prov["source_commit"]==build["source_commit"],"receipt commit mismatch")
    for k in ("run_id","job_id"):
        require(type(prov[k]) is int and prov[k]>0,f"invalid provenance {k}")
    sha(prov["manifest_sha256"],HEX64,"manifest")
    string(prov["runner_kind"],"runner kind")
    results=receipt["case_results"]
    require(isinstance(results,list) and all(isinstance(x,dict) and set(x)=={"case","status","exit_code"} for x in results),"invalid case results")
    names=[x["case"] for x in results]
    require(all(isinstance(n,str) and n for n in names),"invalid result name")
    unique(names,"executed case")
    require(set(names)==set(action["cases"]),"case inventory mismatch")
    require(all(x["status"]=="PASS" and type(x["exit_code"]) is int and x["exit_code"]==0 for x in results),"failed/skipped/nonzero case")
    return ek

def reuse_eligible(build,action,receipt,*,externally_verified_provenance=False):
    """No PASS reuse until independent provenance and input/risk verifiers exist.

    Keep the old argument for a regression against self-asserted trust, not as
    an authority. The v1 contract validates shape, not independently proven facts.
    """
    validate_receipt(build,action,receipt)
    return False

def load_from_root(root):
    root=root.resolve()
    tracked=subprocess.check_output(["git","ls-files","-z"],cwd=root).decode().split("\0")
    paths=set(p for p in tracked if p)
    manifests={p:(root/p).read_text() for p in paths if re.fullmatch(r"crates/[^/]+/Cargo\.toml",p)}
    commit=subprocess.check_output(["git","rev-parse","HEAD"],cwd=root,text=True).strip()
    tree=subprocess.check_output(["git","rev-parse","HEAD^{tree}"],cwd=root,text=True).strip()
    require(not subprocess.check_output(["git","status","--porcelain","--untracked-files=no"],cwd=root,text=True).strip(),"tracked checkout dirty")
    return catalog((root/"tools/ci.sh").read_text(),(root/"tools/ci_shards.py").read_text(),
                   (root/"Cargo.toml").read_text(),manifests,paths,commit,tree)

def main():
    ap=argparse.ArgumentParser()
    ap.add_argument("--root",type=Path,default=Path.cwd())
    args=ap.parse_args()
    print(json.dumps(load_from_root(args.root),ensure_ascii=False,sort_keys=True,indent=2))

if __name__=="__main__":
    main()
