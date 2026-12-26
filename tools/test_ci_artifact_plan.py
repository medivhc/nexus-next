#!/usr/bin/env python3
import copy
import json
from pathlib import Path
import unittest
from unittest import mock

import ci_artifact_plan as p
from ci_evidence_catalog import REQUIRED_BUILD_ENV

def fixture():
    root="/work/nexus"
    package="path+file:///work/nexus/crates/example#example@0.1.0"
    key="example::case"
    source={"commit":"a"*40,"tree":"b"*40}
    target={"kind":["test"],"crate_types":["bin"],"name":"case",
            "src_path":root+"/crates/example/tests/case.rs","edition":"2024",
            "doc":False,"doctest":False,"test":True,"required-features":["needed"]}
    metadata={"version":1,"workspace_root":root,"target_directory":root+"/target",
              "workspace_members":[package],"workspace_default_members":[package],
              "packages":[{"id":package,"name":"example","manifest_path":root+"/crates/example/Cargo.toml","targets":[target]}],
              "resolve":{"nodes":[{"id":package,"features":["needed"],"dependencies":[],"deps":[]}],"root":None}}
    argv=["cargo","test","--locked","-p","example","--test","case","--features","needed"]
    test_exe=root+"/target/debug/deps/case-abc"
    helper=root+"/target/debug/example"
    ctx={"source_commit":source["commit"],"source_tree":source["tree"],"lock_sha256":"c"*64,
         "toolchain_sha256":"d"*64,"target_triple":"x86_64-unknown-linux-gnu",
         "rustc_host":"x86_64-unknown-linux-gnu","checkout_root":root,"build_argv":argv,
         "rustc_executable":"/toolchain/bin/rustc","rustc_sha256":"3"*64,
         "environment":{k:"<unset>" for k in REQUIRED_BUILD_ENV},"closure_sha256":"e"*64,
         "runtime_files":{test_exe:"f"*64,helper:"1"*64}}
    artifact={"reason":"compiler-artifact","package_id":package,"target":target,
              "profile":{"opt_level":"1","debuginfo":0,"debug_assertions":True,
                         "overflow_checks":True,"test":True},
              "features":["needed"],"executable":test_exe,"filenames":[test_exe],"fresh":False}
    bin_artifact={"reason":"compiler-artifact","package_id":package,"target":{"kind":["bin"],"name":"example"},
                  "profile":{**artifact["profile"],"test":False},"features":["needed"],
                  "filenames":[helper],"executable":helper}
    command={"qualified_target":key,"argv":[ctx["rustc_executable"],"--crate-name","case","--test","--target",ctx["target_triple"],
                                          "--emit=dep-info,link","--out-dir",root+"/target/debug/deps",
                                          "-C","extra-filename=-abc","crates/example/tests/case.rs",
                                          "--cfg",'feature="needed"'],"artifact_sha256":"f"*64,"output":test_exe}
    tasks=[]
    packs=[]
    for i,mode in enumerate(("sim","real")):
        rid=str(i)*64
        cargo={"build_argv":argv,"targets":[key],"filters":[mode],"test_selectors":["case"],
               "package_scope":["example"],"external_manifest":False,"dynamic_tokens":[]}
        tasks.append({"id":rid,"name":mode,"shard":"l2-sim-a" if i==0 else "l3-real-a","mode":"execute",
                      "raw_command":" ".join(argv)+" -- "+mode,"cargo":cargo,
                      "conditional_targets":[],"risk":"simulation" if i==0 else "network"})
        packs.append({"reference_id":rid,"context":copy.deepcopy(ctx),"metadata":copy.deepcopy(metadata),
                      "compiler_artifacts":copy.deepcopy([artifact,bin_artifact]),
                      "compiler_commands":copy.deepcopy([command])})
    cat={"schema":1,"source":source,"optimization_enabled":False,"tasks":tasks,
         "test_targets":{key:{"path":"crates/example/tests/case.rs","target":"case","required_features":["needed"]}},
         "reference_dag":{"nodes":[t["id"] for t in tasks],"edges":[]}}
    return cat,packs

def fixture_expectations(cat,packs):
    # Synthetic test-only expectation is fixed separately before tampering.
    # Production never derives expected inventory from alleged evidence.
    fp=p.digest(cat,"nexus-ci-artifact-reference-catalog-v1")
    return {(fp,x["reference_id"]):{
        "runtime_files":copy.deepcopy(x["context"]["runtime_files"]),
        "compiler_artifacts_sha256":p.digest(sorted([{k:v for k,v in r.items() if k!="fresh"}
            for r in x["compiler_artifacts"]],key=p.canonical),"nexus-compiler-artifact-rows-v1"),
        "compiler_commands_sha256":p.digest(sorted(x["compiler_commands"],key=p.canonical),"nexus-compiler-commands-v1"),
        "rustc_executable":x["context"]["rustc_executable"],"rustc_sha256":x["context"]["rustc_sha256"]
    } for x in packs}

def synthetic_plan(cat,packs,expectations=None,fingerprint=None):
    fp=p.digest(cat,"nexus-ci-artifact-reference-catalog-v1") if fingerprint is None else fingerprint
    if expectations is None: expectations=fixture_expectations(cat,packs)
    with mock.patch.object(p,"CATALOG_FINGERPRINT",fp),mock.patch.object(p,"_VERIFIED_EXPECTATIONS",expectations):
        return p.plan(cat,packs)

class ArtifactPlanTests(unittest.TestCase):
    def test_exact_structural_group_keeps_both_logical_invocations(self):
        cat,packs=fixture()
        result=synthetic_plan(cat,packs)
        self.assertEqual(len(result["producer_candidates"]),1)
        self.assertEqual(result["producer_candidates"][0]["state"],"STRUCTURAL_MATCH_UNAUTHENTICATED")
        self.assertEqual(len(result["consumers"]),2)
        self.assertEqual(result["logical_target_count"],2)
        self.assertNotEqual(*(c["logical_targets"][0]["id"] for c in result["consumers"]))
        self.assertEqual([c["cargo"]["filters"] for c in result["consumers"]],[["sim"],["real"]])
        self.assertIn("net_admin_when_required",result["consumers"][1]["capabilities"])
        self.assertFalse(result["optimization_enabled"])
        self.assertFalse(result["provenance_verified"])
        self.assertTrue(all(c["requires_fresh_execution"] and not c["reuse_authorized"] for c in result["consumers"]))

    def test_no_or_partial_evidence_uses_reference_build(self):
        cat,packs=fixture()
        result=synthetic_plan(cat,[])
        self.assertEqual(len(result["producer_candidates"]),2)
        self.assertTrue(all(x["state"]=="REFERENCE_BUILD" for x in result["producer_candidates"]))
        partial=synthetic_plan(cat,packs[:1])
        self.assertEqual(len(synthetic_plan(cat,packs,expectations={})["producer_candidates"]),2)
        self.assertEqual(len(partial["producer_candidates"]),2)
        self.assertEqual(partial["logical_target_count"],2)

    def test_different_context_or_artifact_never_groups(self):
        for mutation in ("environment","profile","compiler","helper","closure","metadata","triple","feature","dependency_artifact"):
            cat,packs=fixture()
            second=packs[1];ctx=second["context"]
            if mutation=="environment": ctx["environment"]["RUSTFLAGS"]="-C debuginfo=2"
            elif mutation=="profile": second["compiler_artifacts"][0]["profile"]["opt_level"]="2"
            elif mutation=="compiler": second["compiler_commands"][0]["argv"].append("-Cgeneration=2")
            elif mutation=="helper":ctx["runtime_files"]["/work/nexus/target/debug/example"]="2"*64
            elif mutation=="closure":ctx["closure_sha256"]="2"*64
            elif mutation=="metadata":second["metadata"]["target_directory"]="/work/nexus/other"
            elif mutation=="triple":
                ctx["target_triple"]="aarch64-unknown-linux-gnu"
                second["compiler_commands"][0]["argv"][5]=ctx["target_triple"]
            elif mutation=="feature":
                second["metadata"]["resolve"]["nodes"][0]["features"].append("extra")
                second["compiler_artifacts"][0]["features"].append("extra")
                second["compiler_commands"][0]["argv"]+=["--cfg",'feature="extra"']
            elif mutation=="dependency_artifact":second["compiler_artifacts"][1]["profile"]["opt_level"]="2"
            with self.subTest(mutation=mutation):
                self.assertEqual(len(synthetic_plan(cat,packs)["producer_candidates"]),2)

    def test_malformed_or_omitted_selected_evidence_denied(self):
        for mutation in ("artifact","command","extra_artifact","duplicate_artifact","duplicate_command","feature",
                         "build","package","target","triple","helper","checkout","resolve","conditional","unknown_ref","cfg"):
            cat,packs=fixture();second=packs[1]
            expected=fixture_expectations(cat,packs)
            if mutation=="artifact":second["compiler_artifacts"].pop(0)
            elif mutation=="command":second["compiler_commands"].clear()
            elif mutation=="extra_artifact":
                row=copy.deepcopy(second["compiler_artifacts"][0]);row["target"]["name"]="extra"
                second["compiler_artifacts"].append(row)
            elif mutation=="duplicate_artifact":second["compiler_artifacts"].append(second["compiler_artifacts"][0])
            elif mutation=="duplicate_command":second["compiler_commands"]*=2
            elif mutation=="feature":second["compiler_artifacts"][0]["features"]=[]
            elif mutation=="cfg":second["compiler_commands"][0]["argv"][-1]='feature="wrong"'
            elif mutation=="build":second["context"]["build_argv"]=["cargo","test"]
            elif mutation=="package":second["compiler_artifacts"][0]["package_id"]="different"
            elif mutation=="target":second["metadata"]["packages"][0]["targets"][0]["src_path"]="/work/nexus/wrong.rs"
            elif mutation=="triple":second["context"]["target_triple"]="aarch64-unknown-linux-gnu"
            elif mutation=="helper":del second["context"]["runtime_files"]["/work/nexus/target/debug/example"]
            elif mutation=="checkout":second["context"]["source_tree"]="8"*40
            elif mutation=="resolve":second["metadata"]["resolve"]["nodes"]=[]
            elif mutation=="conditional":cat["tasks"][1]["conditional_targets"]=[{"target":"case","guard":"FULLNODE nonempty"}]
            elif mutation=="unknown_ref":second["reference_id"]="8"*64
            with self.subTest(mutation=mutation),self.assertRaises(ValueError):
                synthetic_plan(cat,packs,expectations=expected)

    def test_frozen_expected_helper_and_compiler_output(self):
        cat,packs=fixture()
        expected=fixture_expectations(cat,packs)
        # Both packs omit the same helper row but retain its claimed hash.
        for pack in packs: pack["compiler_artifacts"].pop(1)
        with self.assertRaisesRegex(ValueError,"verified inventory"):
            synthetic_plan(cat,packs,expectations=expected)
        # Without independent inventory, identical omissions cannot group.
        self.assertTrue(all(x["state"]=="REFERENCE_BUILD"
            for x in synthetic_plan(cat,packs,expectations={})["producer_candidates"]))
        for mutate in ("executable","output","input","hash","outdir","unexpected_row"):
            cat,packs=fixture();expected=fixture_expectations(cat,packs)
            cmd=packs[0]["compiler_commands"][0]
            if mutate=="executable":cmd["argv"][0]="not-rustc"
            elif mutate=="output":cmd["output"]="/work/nexus/unrelated"
            elif mutate=="input":cmd["argv"][11]="crates/example/tests/wrong.rs"
            elif mutate=="hash":packs[0]["context"]["rustc_sha256"]="4"*64
            elif mutate=="outdir":cmd["argv"][8]="/work/nexus/other"
            elif mutate=="unexpected_row":packs[0]["compiler_artifacts"].append(copy.deepcopy(packs[0]["compiler_artifacts"][1]))
            with self.subTest(mutation=mutate),self.assertRaises(ValueError):
                synthetic_plan(cat,packs,expectations=expected)

    def test_catalog_fingerprint_dag_coverage_and_edges(self):
        cat,packs=fixture()
        # A same-shard pair has exactly one directed reference-order edge.
        cat["tasks"][1]["shard"]=cat["tasks"][0]["shard"]
        expected_edge={"from":cat["tasks"][0]["id"],"to":cat["tasks"][1]["id"],"kind":"reference_shard_order"}
        cat["reference_dag"]["edges"]=[expected_edge]
        fp=p.digest(cat,"nexus-ci-artifact-reference-catalog-v1")
        self.assertEqual(len(synthetic_plan(cat,[],fingerprint=fp)["consumers"]),2)
        for mutate in ("missing_node","duplicate_node","missing_edge","duplicate_edge","reverse","cycle","unknown_edge","changed_raw"):
            changed=copy.deepcopy(cat)
            dag=changed["reference_dag"]
            if mutate=="missing_node":dag["nodes"].pop()
            elif mutate=="duplicate_node":dag["nodes"].append(dag["nodes"][0])
            elif mutate=="missing_edge":dag["edges"].clear()
            elif mutate=="duplicate_edge":dag["edges"].append(copy.deepcopy(expected_edge))
            elif mutate=="reverse":dag["edges"]=[{**expected_edge,"from":expected_edge["to"],"to":expected_edge["from"]}]
            elif mutate=="cycle":dag["edges"].append({**expected_edge,"from":expected_edge["to"],"to":expected_edge["from"]})
            elif mutate=="unknown_edge":dag["edges"][0]["from"]="8"*64
            elif mutate=="changed_raw":changed["tasks"][0]["raw_command"]="true"
            with self.subTest(mutation=mutate),self.assertRaises(ValueError):
                synthetic_plan(changed,[],fingerprint=fp)

    def test_duplicate_ref_and_json_keys_denied(self):
        cat,packs=fixture()
        with self.assertRaises(ValueError):synthetic_plan(cat,[packs[0],packs[0]])
        with self.assertRaises(ValueError):json.loads('{"id":1,"id":2}',object_pairs_hook=p.reject_duplicate_keys)

    def test_actual_catalog_conservative_full_reference(self):
        cat=json.loads((Path(__file__).resolve().parent.parent/"docs/measurements/ci-evidence-catalog.json").read_text())
        result=p.plan(cat,[])
        self.assertEqual(len(result["consumers"]),len(cat["tasks"]))
        self.assertEqual(len(result["producer_candidates"]),len(cat["tasks"]))
        self.assertEqual(result["logical_target_count"],sum(len((t["cargo"] or {}).get("targets",[])) for t in cat["tasks"]))
        fullnode=next(c for c in result["consumers"] if c["name"]=="L3 真实场景 B")
        self.assertEqual(next(l["guards"] for l in fullnode["logical_targets"] if l["qualified_target"]=="nexus-cli::fullnode"),["FULLNODE nonempty"])
        opaque=next(c for c in result["consumers"] if c["mode"]=="opaque")
        self.assertEqual(opaque["logical_targets"],[])
        self.assertTrue(opaque["requires_fresh_execution"])

if __name__=="__main__":
    unittest.main()
