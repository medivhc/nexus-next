#!/usr/bin/env python3
import json
from pathlib import Path
import re
import subprocess
import unittest
from unittest.mock import patch
from product_ci_plan import ALL_CASES, ALWAYS_CASES, gate, selection, validated_cases, verify_selection

class ProductPlanTests(unittest.TestCase):
    def test_nightly_manual_all(self):
        for event in ("schedule", "workflow_dispatch"):
            self.assertEqual(selection([], event), (True, list(ALL_CASES)))
    def test_doc_only_is_visible_skip(self):
        self.assertEqual(selection(["README.md"], "pull_request"), (False, []))
    def test_workspace_job_and_owner_authority_select_actual_aosp_case(self):
        for path in ("android/src/link/bewith/nexus/WorkspaceDownloadJob.java",
                     "crates/nexus-cli/src/source_authority.rs"):
            run, cases = selection([path], "pull_request")
            self.assertTrue(run)
            self.assertIn("workspace_download", cases)
    def test_registered_https_exact_selection(self):
        case = "workspace_registered_https"
        for path in (
            "tools/product_registered_android.sh",
            "tools/check_android_registered_product_receipt.py",
            "tools/test_check_android_registered_product_receipt.py",
            "tools/android_registered_source_e2e.py",
            "tools/android_confirmation_scope_fixture.py",
            "tools/prepare_android_registered_fixture.py",
            "tools/android-registered-probe/RegisteredWorkspaceProbe.java",
            "tools/test_android_registered_source_e2e.py",
            "tools/test_prepare_android_registered_fixture.py",
            "tools/build-android.sh",
            "android/src/link/bewith/nexus/RegisteredWorkspaceDispatch.java",
            "android/src/link/bewith/nexus/WorkspaceNetworkScope.java",
            "android/src/link/bewith/nexus/WorkspaceDownloadJob.java",
            "android/res/xml/network_security_config.xml",
            "android/AndroidManifest.xml",
            "crates/nexus-cli/src/source_authority.rs",
        ):
            with self.subTest(path=path):
                run, cases = selection([path], "pull_request")
                self.assertTrue(run)
                self.assertIn(case, cases)
        self.assertNotIn(case, selection(["web/share.mjs"], "pull_request")[1])

    def test_registered_https_gate_requires_its_exact_result(self):
        case = "workspace_registered_https"
        good = [[c, 0] for c in (*ALWAYS_CASES, case)]
        needs = {"plan": {"result": "success", "outputs": {"run": "true",
                 "cases": json.dumps([case])}},
                 "netns": {"result": "success"}, "desktop": {"result": "success"},
                 "aosp": {"result": "success", "outputs": {"executed": json.dumps(good)}}}
        self.assertEqual(gate(needs, "pull_request"), [])
        for bad in (good[:-1], good + [[case, 0]],
                    good[:-1] + [[case, 1]], good[:-1] + [[case, False]],
                    good[:-1] + [["workspace_download", 0]]):
            needs["aosp"]["outputs"]["executed"] = json.dumps(bad)
            self.assertTrue(gate(needs, "pull_request"), bad)

    def test_shared_core_impact_conservatively_selects_all(self):
        self.assertEqual(selection(["crates/nexus-runtime/src/lib.rs"], "pull_request"), (True, list(ALL_CASES)))

    def test_android_native_crate_exercises_all_actual_journeys(self):
        # Existing target-only JNI modules, shared lib, manifest and unknown
        # future modules must not produce a green skip of Required Product.
        for path in ("crates/nexus-android/src/task_authority_screen.rs",
                     "crates/nexus-android/src/registered_source.rs",
                     "crates/nexus-android/src/lib.rs",
                     "crates/nexus-android/Cargo.toml",
                     "crates/nexus-android/src/future_jni_module.rs"):
            with self.subTest(path=path):
                self.assertEqual(selection([path], "pull_request"), (True, list(ALL_CASES)))

    def test_android_native_gate_rejects_forged_skip_or_partial_selection(self):
        sha = "b"*40
        for path in ("crates/nexus-android/src/task_authority_screen.rs",
                     "crates/nexus-android/src/lib.rs"):
            with self.subTest(path=path), \
                 patch("product_ci_plan.subprocess.run", return_value=subprocess.CompletedProcess([],0,sha+"\n","")), \
                 patch("product_ci_plan.changed_files", return_value=[path]):
                for run, cases in (("false", []), ("true", ["workspace_download"])):
                    needs = {"plan": {"outputs": {"run": run, "cases": json.dumps(cases)}}}
                    self.assertTrue(verify_selection(needs, "pull_request", sha))
                needs = {"plan": {"outputs": {"run": "true", "cases": json.dumps(list(ALL_CASES))}}}
                self.assertEqual(verify_selection(needs, "pull_request", sha), [])

    def test_policy_change_exercises_all(self):
        self.assertEqual(selection([".github/workflows/product-v1.yml"], "pull_request"), (True, list(ALL_CASES)))
    def test_workflow_selects_every_declared_case_once(self):
        workflow = (Path(__file__).resolve().parent.parent / ".github/workflows/product-v1.yml").read_text(encoding="utf-8")
        self.assertCountEqual(re.findall(r"^\s+if selected (\w+); then$", workflow, re.M), list(ALL_CASES))
        self.assertIn("name: Required Product V1 gate", workflow)
        self.assertIn("cron: '17 19 * * *'", workflow)

    def test_gate_validates_full_and_skip(self):
        def needs(run, cases, job):
            result = {"plan": {"result":"success","outputs":{"run":run,"cases":json.dumps(cases)}},
                      **{name:{"result":job} for name in ("netns","aosp","desktop")}}
            if run == "true":
                result["aosp"]["outputs"] = {"executed": json.dumps([[c,0] for c in (*ALWAYS_CASES,*cases)])}
            return result
        self.assertEqual(gate(needs("false", [], "skipped"), "pull_request"), [])
        self.assertTrue(gate(needs("false", [], "skipped"), "schedule"))
        self.assertTrue(gate(needs("true", ["workspace_download"], "success"), "schedule"))
        self.assertEqual(gate(needs("true", list(ALL_CASES), "success"), "schedule"), [])
        self.assertTrue(gate(needs("true", list(ALL_CASES), "skipped"), "schedule"))
        self.assertTrue(gate(needs("true", ["bad"], "success"), "pull_request"))

    def test_semantic_product_plan_mismatch_denies(self):
        sha = "b"*40
        needs = {"plan":{"outputs":{"run":"false","cases":"[]"}}}
        with patch("product_ci_plan.subprocess.run", return_value=subprocess.CompletedProcess([],0,sha+"\n","")), \
             patch("product_ci_plan.changed_files", return_value=["README.md"]):
            self.assertEqual(verify_selection(needs,"pull_request",sha), [])
            self.assertTrue(verify_selection(needs,"pull_request","c"*40))
            self.assertTrue(verify_selection(needs,"schedule",sha))

    def test_selector_invalid_input_denies(self):
        for bad in ("not-json", "{}", '["unknown"]', '["capture","capture"]', "[1]"):
            with self.assertRaises((ValueError,TypeError)):
                validated_cases(bad)
        self.assertEqual(validated_cases('["capture"]'), ["capture"])

    def test_receipt_missing_duplicate_extra_failed_deny(self):
        selected = ["workspace_download"]
        good = [[c, 0] for c in (*ALWAYS_CASES, *selected)]
        needs = {"plan":{"result":"success","outputs":{"run":"true","cases":json.dumps(selected)}},
                 "netns":{"result":"success"}, "desktop":{"result":"success"},
                 "aosp":{"result":"success","outputs":{"executed":json.dumps(good)}}}
        self.assertEqual(gate(needs, "pull_request"), [])
        for bad in ([], good[:-1], good + [good[0]], good + [["capture",0]],
                    good[:-1] + [["workspace_download",1]], good[:-1] + [["workspace_download",False]]):
            needs["aosp"]["outputs"]["executed"] = json.dumps(bad)
            self.assertTrue(gate(needs, "pull_request"), bad)
        needs["aosp"]["outputs"] = {}
        self.assertTrue(gate(needs, "pull_request"))

if __name__ == "__main__":
    unittest.main()
