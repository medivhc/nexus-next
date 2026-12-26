#!/usr/bin/env python3
import copy
from pathlib import Path
import subprocess
import unittest
import ci_evidence_catalog as c

ROOT=Path(__file__).resolve().parent.parent

class CatalogTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.ci=(ROOT/"tools/ci.sh").read_text()
        cls.shards=(ROOT/"tools/ci_shards.py").read_text()
        cls.cargo=(ROOT/"Cargo.toml").read_text()
        cls.paths=set(subprocess.check_output(["git","ls-files","-z"],cwd=ROOT).decode().split("\0"))-{""}
        import re
        cls.manifests={p:(ROOT/p).read_text() for p in cls.paths if re.fullmatch(r"crates/[^/]+/Cargo\.toml",p)}
        cls.cat=c.catalog(cls.ci,cls.shards,cls.cargo,cls.manifests,cls.paths,"a"*40,"b"*40)

    def test_every_reference_step_and_shard_has_node(self):
        ownership=c.parse_shards(self.shards)
        self.assertEqual({t["name"]:t["shard"] for t in self.cat["tasks"]},ownership)
        self.assertEqual(set(self.cat["reference_dag"]["nodes"]),{t["id"] for t in self.cat["tasks"]})
        self.assertEqual(len(self.cat["reference_dag"]["edges"]),len(ownership)-len(set(ownership.values())))
        self.assertTrue(all(t["execution_reuse"]=="fresh_required" for t in self.cat["tasks"]))
        self.assertTrue(all(s["state"]=="UNPROVEN_RUNTIME_CONTEXT" for s in self.cat["build_shapes"]))
        self.assertEqual(sum(len(s["references"]) for s in self.cat["build_shapes"]),sum(t["cargo"] is not None for t in self.cat["tasks"]))

    def test_package_qualified_overlap_and_conditional_target(self):
        groups={g["target"]:g for g in self.cat["overlap_candidates"]}
        for package in ("nexus-cli","nexus-net-core","nexus-testkit"):
            self.assertIn(package+"::network_runtime",groups)
        self.assertIn("nexus-cli::drive_sync",groups)
        self.assertTrue(all(g["state"]=="UNPROVEN" for g in groups.values()))
        task=next(t for t in self.cat["tasks"] if t["name"]=="L3 真实场景 B")
        self.assertEqual(task["conditional_targets"],[{"target":"fullnode","guard":"FULLNODE nonempty"}])
        self.assertIn("nexus-cli::fullnode",task["cargo"]["targets"])

    def test_missing_duplicate_drift_fails_closed(self):
        for ci in (self.ci.replace("--test scenarios","--test missing_fixture",1),
                   self.ci.replace("--test scenarios","--test agent",1),
                   self.ci.replace('step "L2 仿真场景 A"','step "unknown-shard-task"',1),
                   self.ci+"\nstep 'unregistered task' true\n",
                   self.ci.replace('if [ -n "$FULLNODE" ]; then','if true; then',1),
                   self.ci.replace('--test unified_route_preview','--test=unified_route_preview',1)):
            with self.subTest(ci_change=ci[:80]), self.assertRaises(ValueError):
                c.catalog(ci,self.shards,self.cargo,self.manifests,self.paths,"a"*40,"b"*40)

    def test_duplicate_shard_key_before_literal_eval(self):
        changed=self.shards.replace('    "build": (','    "build": ("discarded",),\n    "build": (',1)
        with self.assertRaisesRegex(ValueError,"duplicate shard key"):
            c.parse_shards(changed)

    def test_unsupported_shell_step_placement_and_dynamic_execution_deny(self):
        for changed in (self.ci+"\nif true; then step \"hidden\" true; fi\n",
                        self.ci+"\ncommand step \"hidden\" true\n",
                        self.ci.replace("echo \"全部通过\"","eval 'step \"hidden\" true'"),
                        self.ci.replace("python3 tools/check.py --self-test","python3 tools/check.py --self-test; step \"hidden\" true",1),
                        self.ci.replace("python3 tools/check.py --self-test","python3 tools/check.py $(step hidden true)",1),
                        self.ci.replace("python3 tools/check.py --self-test","python3 tools/check.py # ignored",1),
                        self.ci.replace('step "L0 clippy"','step "$TASK"',1)):
            with self.subTest(changed=changed[-100:]), self.assertRaises(ValueError):
                c.parse_steps(changed)

    def test_required_features_are_static_not_execution_parity(self):
        targets=self.cat["test_targets"]
        self.assertEqual(targets["nexus-cli::ci_l2_sim"]["required_features"],["ci-l2-bundle"])
        self.assertEqual(targets["nexus-cli::drive_sync"]["required_features"],[])
        self.assertEqual(targets["nexus-dataplane::dataplane_spec"]["required_features"],["insecure-dataplane-lab"])
        self.assertTrue(all(t["execution_reuse"]=="fresh_required" for t in self.cat["tasks"]))

    def test_duplicate_name_across_packages_distinct_not_collapsed(self):
        task=next(t for t in self.cat["tasks"] if t["name"]=="L2 仿真场景 A")
        self.assertEqual(len([x for x in task["cargo"]["targets"] if x.endswith("::network_runtime")]),3)
        self.assertEqual(len(task["cargo"]["targets"]),len(set(task["cargo"]["targets"])))

class ActionEvidenceTests(unittest.TestCase):
    def fixture(self,risk="pure_deterministic",complete=True):
        proof={"complete":complete,"dependencies":{"fixture":"c"*64},"method":"fixture graph v1"}
        b={"schema":1,"source_commit":"a"*40,"source_tree":"b"*40,"lock_sha256":"c"*64,
           "cargo_argv":["cargo","test","--test","drive_sync","--features","featureA","--no-run"],
           "target_triple":"x86_64-unknown-linux-gnu","toolchain_sha256":"d"*64,"profile":"dev/debug0",
           "environment":{k:"<unset>" for k in c.REQUIRED_BUILD_ENV},"input_proof":proof}
        e={"schema":1,"build_key":c.build_action_key(b),"artifacts":{"exe":"e"*64,"nexus":"f"*64},
           "cases":["a::sim"],"runtime":{"seed":"1","image":"fixture"},"fixture_sha256":"1"*64,
           "risk":risk,"input_proof":copy.deepcopy(proof)}
        r={"schema":1,"execution_key":c.execution_key(e),"build_key":e["build_key"],"artifacts":copy.deepcopy(e["artifacts"]),
           "case_results":[{"case":"a::sim","status":"PASS","exit_code":0}],
           "provenance":{"source_commit":b["source_commit"],"run_id":1,"job_id":2,"manifest_sha256":"2"*64,"runner_kind":"github-hosted"},
           "wall_ms":25}
        return b,e,r

    def test_identity_diff_feature_env_tree_fixture_and_canonical(self):
        b,e,_=self.fixture()
        original=c.build_action_key(b)
        self.assertEqual(original,c.build_action_key(dict(reversed(list(b.items())))))
        for field,value in (("source_tree","3"*40),("cargo_argv",b["cargo_argv"][:-2]+["featureB","--no-run"]),
                            ("environment",{**b["environment"],"RUSTFLAGS":"-C opt-level=3"})):
            altered={**b,field:value}
            self.assertNotEqual(original,c.build_action_key(altered))
        self.assertNotEqual(c.execution_key(e),c.execution_key({**e,"fixture_sha256":"4"*64}))
        with self.assertRaises(ValueError):c.build_action_key({**b,"environment":{}})

    def test_risk_and_provenance_reuse_default_fresh(self):
        b,e,r=self.fixture()
        self.assertFalse(c.reuse_eligible(b,e,r))
        self.assertFalse(c.reuse_eligible(b,e,r,externally_verified_provenance=True))
        for risk in ("network","performance","device","simulation","opaque"):
            b,e,r=self.fixture(risk)
            self.assertFalse(c.reuse_eligible(b,e,r,externally_verified_provenance=True))
        b,e,r=self.fixture(complete=False)
        self.assertFalse(c.reuse_eligible(b,e,r,externally_verified_provenance=True))
        b,e,r=self.fixture();r["provenance"]["runner_kind"]="unknown"
        self.assertFalse(c.reuse_eligible(b,e,r,externally_verified_provenance=True))

    def test_receipt_missing_duplicate_extra_nonzero_and_provenance_deny(self):
        b,e,r=self.fixture()
        self.assertEqual(c.validate_receipt(b,e,r),r["execution_key"])
        for bad in ([],r["case_results"]*2,[{"case":"wrong","status":"PASS","exit_code":0}],
                    [{"case":"a::sim","status":"SKIP","exit_code":0}],
                    [{"case":"a::sim","status":"PASS","exit_code":1}],
                    [{"case":"a::sim","status":"PASS","exit_code":False}]):
            with self.assertRaises(ValueError):c.validate_receipt(b,e,{**r,"case_results":bad})
        with self.assertRaises(ValueError):c.validate_receipt(b,e,{**r,"provenance":{**r["provenance"],"source_commit":"9"*40}})
        with self.assertRaises(ValueError):c.validate_receipt(b,e,{**r,"artifacts":{"exe":"9"*64}})

if __name__=="__main__":
    unittest.main()
