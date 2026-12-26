#!/usr/bin/env python3
import json
from pathlib import Path
import re
import unittest
from product_ci_plan import ALL_CASES, gate, selection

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
    def test_policy_change_exercises_all(self):
        self.assertEqual(selection([".github/workflows/product-v1.yml"], "pull_request"), (True, list(ALL_CASES)))
    def test_workflow_selects_every_declared_case_once(self):
        workflow = (Path(__file__).resolve().parent.parent / ".github/workflows/product-v1.yml").read_text(encoding="utf-8")
        self.assertCountEqual(re.findall(r"^\s+if selected (\w+); then$", workflow, re.M), list(ALL_CASES))
        self.assertIn("name: Required Product V1 gate", workflow)
        self.assertIn("cron: '17 19 * * *'", workflow)

    def test_gate_validates_full_and_skip(self):
        def needs(run, cases, job):
            return {"plan": {"result":"success","outputs":{"run":run,"cases":json.dumps(cases)}},
                    **{name:{"result":job} for name in ("netns","aosp","desktop")}}
        self.assertEqual(gate(needs("false", [], "skipped"), "pull_request"), [])
        self.assertTrue(gate(needs("false", [], "skipped"), "schedule"))
        self.assertTrue(gate(needs("true", ["workspace_download"], "success"), "schedule"))
        self.assertEqual(gate(needs("true", list(ALL_CASES), "success"), "schedule"), [])
        self.assertTrue(gate(needs("true", list(ALL_CASES), "skipped"), "schedule"))
        self.assertTrue(gate(needs("true", ["bad"], "success"), "pull_request"))

if __name__ == "__main__":
    unittest.main()
