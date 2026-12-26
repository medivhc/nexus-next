#!/usr/bin/env python3
"""Offline producer/consumer draft; never schedules, executes or authorizes reuse.

A supplied compiler evidence pack is structurally checked, NOT independently
authenticated. A shared candidate is only a plan to verify, not permission to
consume another job's output. Absent/unsupported evidence => reference build.
"""
from __future__ import annotations

import argparse
import json
from pathlib import Path, PurePosixPath
from collections import Counter
from types import MappingProxyType
import re

from ci_evidence_catalog import (HEX40, HEX64, REQUIRED_BUILD_ENV, canonical,
    digest, exact_keys, require, sha, string, text_map, unique)

CONTEXT = {"source_commit","source_tree","lock_sha256","toolchain_sha256",
           "target_triple","rustc_host","checkout_root","build_argv","environment",
           "closure_sha256","runtime_files","rustc_executable","rustc_sha256"}
PACK = {"reference_id","context","metadata","compiler_artifacts","compiler_commands"}
COMMAND = {"qualified_target","argv","artifact_sha256","output"}
# Exact reviewed immutable source census; arbitrary input cannot redefine reference
# coverage. Future catalog regeneration requires a reviewed fingerprint update.
CATALOG_FINGERPRINT = "9b261c38c91e9ae44650aeb411a50d81f6123e764bde74aad367480a54d0e03e"
# Compiler expectations must be supplied by a separately authenticated, reviewed
# capture of this frozen catalog, never by the evidence pack or a CLI flag.
# No such expectation is available in v1: the production table stays empty.
_VERIFIED_EXPECTATIONS = MappingProxyType({})
EXPECTATION = {"runtime_files","compiler_artifacts_sha256","compiler_commands_sha256",
               "rustc_executable","rustc_sha256"}
CAPS = {"l3-real-a":["reference_shell","linux_when_required","net_admin_when_required"],
        "l3-real-b":["reference_shell","linux_when_required","net_admin_when_required"],
        "l3-infra":["reference_shell","linux_when_required","net_admin_when_required"]}

def absolute(path, label):
    string(path,label)
    p=PurePosixPath(path)
    require(p.is_absolute() and ".." not in p.parts and str(p)==path,f"noncanonical {label}")
    return p

def validate_catalog(catalog):
    require(catalog.get("schema")==1 and catalog.get("optimization_enabled") is False,"unsupported catalog")
    tasks=catalog["tasks"]
    refs=unique([sha(t["id"],HEX64,"reference task id") for t in tasks],"reference task")
    dag=exact_keys(catalog["reference_dag"],{"nodes","edges"},"reference DAG")
    require(isinstance(dag["nodes"],list) and set(unique(dag["nodes"],"DAG node"))==set(refs),
            "DAG node coverage mismatch")
    expected=[]
    previous={}
    for t in tasks:
        shard=string(t["shard"],"reference shard")
        if shard in previous:
            expected.append((previous[shard],t["id"],"reference_shard_order"))
        previous[shard]=t["id"]
    require(isinstance(dag["edges"],list),"missing DAG edges")
    actual=[]
    for edge in dag["edges"]:
        exact_keys(edge,{"from","to","kind"},"DAG edge")
        require(edge["from"] in refs and edge["to"] in refs,"DAG edge has unknown endpoint")
        actual.append((edge["from"],edge["to"],edge["kind"]))
    # Equality to the original forward order within each shard proves no
    # duplicates, dropped/extra edges, reverse links or cycles.
    require(set(unique(actual,"DAG edge"))==set(expected),"DAG shard ordering/edge mismatch")
    fingerprint=digest(catalog,"nexus-ci-artifact-reference-catalog-v1")
    require(fingerprint==CATALOG_FINGERPRINT,"catalog fingerprint mismatch")
    return refs,fingerprint

def metadata_targets(metadata, root):
    """Extract exact package IDs and integration-test targets, with resolve nodes."""
    require(isinstance(metadata,dict) and metadata.get("version")==1,"Cargo metadata v1 required")
    require(metadata.get("workspace_root")==str(root),"metadata workspace root mismatch")
    packages=metadata.get("packages")
    require(isinstance(packages,list),"metadata missing packages")
    ids=unique([string(p.get("id"),"package id") for p in packages],"metadata package id")
    members=metadata.get("workspace_members")
    require(isinstance(members,list),"metadata missing workspace members")
    unique(members,"metadata workspace member")
    require(set(members)<=set(ids),"metadata member missing package")
    resolve=metadata.get("resolve")
    require(isinstance(resolve,dict) and isinstance(resolve.get("nodes"),list),"metadata full resolve required")
    nodes=resolve["nodes"]
    node_ids=unique([string(n.get("id"),"resolve id") for n in nodes],"metadata resolve node")
    require(set(node_ids)==set(ids),"incomplete metadata resolution")
    features={}
    for n in nodes:
        fs=n.get("features")
        require(isinstance(fs,list) and all(isinstance(x,str) and x for x in fs),"invalid resolved features")
        features[n["id"]]=sorted(unique(fs,"resolved feature"))
        dependencies=n.get("dependencies")
        require(isinstance(dependencies,list) and set(dependencies)<=set(ids),"incomplete resolved dependency")
    targets={}
    for pkg in packages:
        if pkg["id"] not in members: continue
        name=string(pkg.get("name"),"package name")
        manifest=absolute(pkg.get("manifest_path"),"manifest path")
        require(manifest.is_relative_to(root),"workspace manifest outside root")
        require(isinstance(pkg.get("targets"),list),"metadata missing targets")
        for t in pkg["targets"]:
            if t.get("kind")!=["test"]: continue
            key=name+"::"+string(t.get("name"),"metadata target")
            require(key not in targets,f"ambiguous qualified target {key}")
            src=absolute(t.get("src_path"),"target source")
            require(src.is_relative_to(root),"target source outside workspace")
            rf=t.get("required-features",[])
            require(isinstance(rf,list) and all(isinstance(x,str) and x for x in rf),"invalid required features")
            targets[key]={"package_id":pkg["id"],"target":t,"features":features[pkg["id"]],
                          "required_features":sorted(unique(rf,"required feature")),
                          "source_relative":str(src.relative_to(root))}
    return targets

def checked_pack(catalog,task,pack):
    exact_keys(pack,PACK,"compiler evidence pack")
    require(pack["reference_id"]==task["id"],"reference mismatch")
    cargo=task["cargo"]
    require(cargo and task["mode"] in ("build","execute") and cargo["targets"],
            "no supported explicit test inventory")
    # Conditional invocations remain reference-only until a verified shell
    # activation/capability receipt exists; do not silently drop fullnode.
    require(not task["conditional_targets"],"conditional inventory not proven")
    require(not cargo["external_manifest"] and not cargo["dynamic_tokens"],"unsupported dynamic Cargo invocation")
    ctx=exact_keys(pack["context"],CONTEXT,"build context")
    source=catalog["source"]
    require(ctx["source_commit"]==source["commit"] and ctx["source_tree"]==source["tree"],
            "evidence checkout mismatch")
    sha(ctx["source_commit"],HEX40,"commit");sha(ctx["source_tree"],HEX40,"tree")
    for k in ("lock_sha256","toolchain_sha256","closure_sha256"): sha(ctx[k],HEX64,k)
    # No invocation normalization beyond the existing catalog separating test
    # filter argv. In particular --no-run, --locked and package scopes differ.
    require(ctx["build_argv"]==cargo["build_argv"],"actual build invocation mismatch")
    triple=string(ctx["target_triple"],"target triple")
    host=string(ctx["rustc_host"],"rustc host triple")
    root=absolute(ctx["checkout_root"],"checkout root")
    rustc=absolute(ctx["rustc_executable"],"rustc executable")
    require(rustc.name=="rustc" and "-linux-" in triple,"unsupported compiler executable/target platform")
    sha(ctx["rustc_sha256"],HEX64,"rustc binary")
    env=text_map(ctx["environment"],"compiler environment")
    require(REQUIRED_BUILD_ENV<=set(env),"missing build environment values")
    files=text_map(ctx["runtime_files"],"runtime executable/helper file hashes")
    require(bool(files),"runtime helper/executable inventory unavailable")
    for path,value in files.items():
        absolute(path,"runtime file");sha(value,HEX64,"runtime file digest")
    resolved=metadata_targets(pack["metadata"],root)
    selected=cargo["targets"]
    unique(selected,"reference test selection")
    expected=set(selected)
    require(expected<=set(resolved),"qualified target missing from actual metadata")
    for key in selected:
        static=catalog["test_targets"][key]
        actual=resolved[key]
        require(actual["source_relative"]==static["path"],f"metadata target source mismatch {key}")
        require(actual["required_features"]==sorted(static["required_features"]),f"required feature mismatch {key}")
    # Actual Cargo --message-format=json rows include dependencies and possibly
    # bin/helpers; validate all test executables against exact selected inventory.
    messages=pack["compiler_artifacts"]
    require(isinstance(messages,list),"compiler-artifact rows unavailable")
    by_key={}
    normalized_rows=[]
    package_ids={m["id"] for m in pack["metadata"]["packages"]}
    for row in messages:
        require(isinstance(row,dict) and row.get("reason")=="compiler-artifact","not a compiler-artifact row")
        target=row.get("target")
        require(isinstance(target,dict) and isinstance(target.get("kind"),list),"compiler target missing")
        require(row.get("package_id") in package_ids,"compiler artifact package absent from metadata")
        require(isinstance(row.get("profile"),dict) and isinstance(row.get("features"),list)
                and isinstance(row.get("filenames"),list),"incomplete compiler artifact")
        # 'fresh' is a cache observation, not compile configuration. Preserve
        # the entire other row including non-test profile/features/dependency
        # outputs; differing artifact sets are not the same closure candidate.
        normalized_rows.append({k:v for k,v in row.items() if k!="fresh"})
        if row.get("executable") is not None:
            executable=str(absolute(row["executable"],"compiler executable"))
            require(executable in files,"compiler executable digest absent (including helpers)")
        if target.get("kind")!=["test"]: continue
        matches=[k for k in selected if row.get("package_id")==resolved[k]["package_id"] and target==resolved[k]["target"]]
        require(len(matches)==1,"unexpected or ambiguous compiled test target")
        key=matches[0]
        require(key not in by_key,"duplicate compiler test artifact")
        profile=row.get("profile")
        require(isinstance(profile,dict) and profile.get("test") is True,"non-test artifact profile")
        require(set(("opt_level","debuginfo","debug_assertions","overflow_checks","test"))<=set(profile),"incomplete artifact profile")
        features=row.get("features")
        require(isinstance(features,list) and all(isinstance(x,str) and x for x in features),"compiler features missing")
        require(sorted(unique(features,"compiler feature"))==resolved[key]["features"],"resolved and compiled feature mismatch")
        require(set(resolved[key]["required_features"])<=set(features),"required feature absent")
        exe=str(absolute(row.get("executable"),"artifact executable"))
        require(isinstance(row.get("filenames"),list) and exe in row["filenames"],"executable absent from artifact filenames")
        require(exe in files,"test executable digest absent")
        by_key[key]={"package_id":row["package_id"],"target":target,"profile":profile,
                     "features":sorted(features),"executable":exe,"artifact_sha256":files[exe]}
    require(set(by_key)==expected,"missing selected compiler test artifact")
    commands=pack["compiler_commands"]
    require(isinstance(commands,list),"compiler command records unavailable")
    seen=[]
    for command in commands:
        exact_keys(command,COMMAND,"compiler command")
        key=command["qualified_target"]
        require(key in by_key,"unexpected compiler command")
        seen.append(key)
        argv=command["argv"]
        require(isinstance(argv,list) and len(argv)>1 and all(isinstance(a,str) and a for a in argv),"invalid compiler argv")
        require(argv[0]==str(rustc),"compiler executable path mismatch")
        require(argv.count("--crate-name")==1 and argv.index("--crate-name")+1<len(argv),"compiler crate name unavailable/ambiguous")
        require(argv[argv.index("--crate-name")+1]==resolved[key]["target"]["name"].replace("-","_"),"compiler crate target mismatch")
        require(not any(a.startswith("--target=") or a.startswith("--crate-name=") for a in argv),
                "unsupported condensed compiler target/crate name")
        target_flags=[argv[i+1] for i,a in enumerate(argv[:-1]) if a=="--target"]
        require(len(target_flags)<=1 and "--target" not in argv[-1:],"ambiguous compiler target")
        require((target_flags or [host])==[triple],"compiler target triple mismatch")
        require("--test" in argv,"compiler test mode missing")
        require(not any(a.startswith("--cfg=") for a in argv),"unsupported condensed cfg")
        cfg=[argv[i+1] for i,a in enumerate(argv[:-1]) if a=="--cfg"]
        require("--cfg" not in argv[-1:],"missing compiler cfg value")
        compiled_features=[x[9:-1] for x in cfg if x.startswith('feature="') and x.endswith('"')]
        require(sorted(unique(compiled_features,"compiler cfg feature"))==by_key[key]["features"],
                "compiler cfg feature mismatch")
        require(command["artifact_sha256"]==by_key[key]["artifact_sha256"],"compiler executable digest mismatch")
        # Support only the canonical Linux Cargo rustc output form. A
        # self-reported output string alone does not bind the process output.
        require(not any(a.startswith("-o") or a.startswith("--out-dir=") or a.startswith("-Cextra-filename") for a in argv),
                "unsupported alternate compiler output form")
        require(argv.count("--out-dir")==1 and argv.index("--out-dir")+1<len(argv),"compiler output directory unavailable")
        outdir=absolute(argv[argv.index("--out-dir")+1],"compiler output directory")
        codegen=[argv[i+1] for i,a in enumerate(argv[:-1]) if a=="-C"]
        extras=[a.split("=",1)[1] for a in codegen if a.startswith("extra-filename=")]
        require(len(extras)==1 and re.fullmatch(r"-[A-Za-z0-9_-]+",extras[0]) is not None,
                "compiler output suffix unavailable")
        emits=[a.split("=",1)[1] for a in argv if a.startswith("--emit=")]
        require("--emit" not in argv and len(emits)==1 and "link" in emits[0].split(","),"compiler link output unavailable")
        output=str(outdir/(argv[argv.index("--crate-name")+1]+extras[0]))
        require(output==command["output"]==by_key[key]["executable"],"compiler output path mismatch")
        inputs=[a for a in argv[1:] if a.endswith(".rs") and not a.startswith("-")]
        require(len(inputs)==1,"compiler input source unavailable/ambiguous")
        inp=PurePosixPath(inputs[0])
        require(".." not in inp.parts and str(inp if inp.is_absolute() else root/inp)==resolved[key]["target"]["src_path"],
                "compiler input source mismatch")
        by_key[key]["compiler_argv"]=argv
    unique(seen,"compiler command for selected target")
    require(set(seen)==expected,"missing selected compiler command")
    # Full metadata and exact raw compiler commands, checkout/tree and hashes
    # make this conservative. Extra helper files/closure/env changes split keys.
    # Hashes are supplied evidence, not authenticated provenance.
    identity={"context":ctx,"metadata_sha256":digest(pack["metadata"],"nexus-cargo-metadata-v1"),
              "selected_artifacts":by_key,
              "compiler_artifacts_sha256":digest(sorted(normalized_rows,key=canonical),"nexus-compiler-artifact-rows-v1")}
    inventory={"runtime_files":files,"compiler_artifacts_sha256":identity["compiler_artifacts_sha256"],
               "compiler_commands_sha256":digest(sorted(commands,key=canonical),"nexus-compiler-commands-v1"),
               "rustc_executable":str(rustc),"rustc_sha256":ctx["rustc_sha256"]}
    return digest(identity,"nexus-ci-artifact-compatibility-v1"),inventory

def plan(catalog,packs):
    refs,fingerprint=validate_catalog(catalog)
    tasks=catalog["tasks"]
    require(isinstance(packs,list),"compiler evidence list required")
    provided={}
    for pack in packs:
        exact_keys(pack,PACK,"compiler evidence pack")
        rid=pack["reference_id"]
        require(rid in refs and rid not in provided,"unknown/duplicate evidence reference")
        provided[rid]=pack
    producers={}
    consumers=[]
    for task in tasks:
        rid=task["id"]
        cargo=task["cargo"]
        key=None
        blocker="no compiler evidence"
        if rid in provided:
            # Malformed or contradictory *provided* evidence is an error,
            # not silently downgraded to apparently complete compatible plan.
            candidate,inventory=checked_pack(catalog,task,provided[rid])
            expected=_VERIFIED_EXPECTATIONS.get((fingerprint,rid))
            blocker="no independently verified reference artifact inventory"
            if expected is not None:
                exact_keys(expected,EXPECTATION,"verified reference inventory")
                require(inventory==expected,"compiler evidence differs from independently verified inventory")
                key=candidate
                blocker=None
        pid="candidate:"+key if key else "reference:"+rid
        prod=producers.setdefault(pid,{"id":pid,"state":"STRUCTURAL_MATCH_UNAUTHENTICATED" if key else "REFERENCE_BUILD",
             "compatibility_key":key,"references":[],"blocker":blocker})
        prod["references"].append(rid)
        selected=(cargo or {}).get("targets",[])
        unique(selected,"reference logical target")
        # Each repeated reference has a distinct logical invocation; condition
        # remains explicit and original shell remains authoritative.
        logical=[{"id":digest({"reference":rid,"target":target},"nexus-ci-logical-target-v1"),
                  "qualified_target":target,"executes_test":task["mode"]=="execute",
                  "required_features":catalog["test_targets"][target]["required_features"],
                  "guards":[g["guard"] for g in task["conditional_targets"] if g["target"]==catalog["test_targets"][target]["target"]]}
                 for target in selected]
        consumers.append({"reference_id":rid,"name":task["name"],"producer":pid,"mode":task["mode"],
                          "original_command":task["raw_command"],"cargo":cargo,"logical_targets":logical,
                          "capabilities":CAPS.get(task["shard"],["reference_shell"]),
                          "conditional_targets":task["conditional_targets"],"risk":task["risk"],
                          "requires_fresh_execution":True,"reuse_authorized":False})
    require(Counter(c["reference_id"] for c in consumers)==Counter(refs),"reference coverage mismatch")
    actual=[(c["reference_id"],l["qualified_target"]) for c in consumers for l in c["logical_targets"]]
    expected=[(t["id"],target) for t in tasks for target in (t["cargo"] or {}).get("targets",[])]
    require(Counter(actual)==Counter(expected) and len(actual)==len(set(actual)),"logical target coverage mismatch")
    require(Counter(r for p in producers.values() for r in p["references"])==Counter(refs),"producer reference coverage mismatch")
    return {"schema":1,"source":catalog["source"],"producer_candidates":list(producers.values()),
            "consumers":consumers,"reference_dag":catalog["reference_dag"],
            "logical_target_count":len(actual),"optimization_enabled":False,
            "provenance_verified":False,"all_execution_requires_fresh":True}

def reject_duplicate_keys(pairs):
    out={}
    for k,v in pairs:
        require(k not in out,"duplicate JSON key")
        out[k]=v
    return out

def read_json(path):
    return json.loads(path.read_text(),object_pairs_hook=reject_duplicate_keys)

def main():
    ap=argparse.ArgumentParser()
    ap.add_argument("--catalog",type=Path,required=True)
    ap.add_argument("--evidence",type=Path)
    args=ap.parse_args()
    print(json.dumps(plan(read_json(args.catalog),read_json(args.evidence) if args.evidence else []),
                     ensure_ascii=False,sort_keys=True,indent=2))

if __name__=="__main__":
    main()
