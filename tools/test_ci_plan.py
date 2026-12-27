#!/usr/bin/env python3
"""No-network, no-compiler tests for CI selection and its required gate."""
import json
import os
from pathlib import Path
import subprocess
import tempfile
import unittest
from unittest.mock import patch

from ci_gate import check, TEST_SHARDS, verify_semantic_plan
from ci_plan import Plan, classify, changed_files, select_plan


class PolicyTests(unittest.TestCase):
    def test_docs_do_not_build(self):
        self.assertEqual(classify(["README.md", "docs/testing.md", "tasks/ci/notes.txt"], "pull_request"), Plan())

    def test_web_only(self):
        self.assertEqual(classify(["web/index.html", "crates/nexus-web/src/lib.rs"], "pull_request"), Plan(smoke=True, web=True))

    def test_web_core(self):
        # testkit 的浏览器场景在 L2/L3 里直接跑网页节点核心。
        self.assertEqual(classify(["crates/nexus-web-core/src/lib.rs"], "pull_request"), Plan(smoke=True, full=True, web=True))

    def test_manual_is_executed(self):
        # L3 用户手册照着 docs/manual.md 做一遍：改手册要跑 Full。
        self.assertEqual(classify(["docs/manual.md"], "pull_request"), Plan(smoke=True, full=True))

    def test_rust_wire(self):
        self.assertEqual(classify(["crates/nexus-wire/src/lib.rs"], "pull_request"), Plan(True, True, True, True, True))

    def test_runtime(self):
        self.assertEqual(classify(["crates/nexus-runtime/src/lib.rs"], "pull_request"), Plan(True, True, True, True, True))

    def test_drive_core(self):
        # nexus-cli depends on nexus-drive-core, and the web_drive scenarios
        # run nexus-web-core (which depends on it) directly: compat and web
        # must run when it changes.
        self.assertEqual(classify(["crates/nexus-drive-core/src/lib.rs"], "pull_request"), Plan(True, True, True, True, True))

    def test_sys_real_and_sys(self):
        # nexus-sys-real is linked into the nexus binary the compat job
        # builds, and it depends on nexus-sys: both get compat (web already).
        self.assertEqual(classify(["crates/nexus-sys-real/src/lib.rs"], "pull_request"), Plan(True, True, True, True, True))
        self.assertEqual(classify(["crates/nexus-sys/src/lib.rs"], "pull_request"), Plan(True, True, True, True, True))

    def test_full_only_crates(self):
        # Test-only / platform-only code: full lane, no compat/web.
        for crate in ("nexus-sys-sim", "nexus-testkit", "nexus-android"):
            with self.subTest(crate=crate):
                self.assertEqual(classify([f"crates/{crate}/src/lib.rs"], "pull_request"), Plan(True, True, False, False))

    def test_unknown_crate_fails_closed(self):
        # A crate added without updating the planner lists runs every lane
        # instead of silently skipping compat/web.
        self.assertEqual(classify(["crates/nexus-vault/src/lib.rs"], "pull_request"), Plan(True, True, True, True, True))

    def test_unknown_tools_script_fails_closed(self):
        self.assertEqual(classify(["tools/new_tool.py"], "pull_request"), Plan(True, True, True, True, True))

    def test_crate_md_is_not_document(self):
        # A .md file inside a crate may be embedded or otherwise
        # load-bearing; only root docs and docs/ skip the build.
        self.assertEqual(classify(["crates/nexus-wire/README.md"], "pull_request"), Plan(True, True, True, True, True))
        self.assertEqual(classify(["docs/guide.md"], "pull_request"), Plan())

    def test_ci_change_triggers_all(self):
        self.assertEqual(classify([".github/workflows/ci.yml"], "pull_request"), Plan(True, True, True, True, True))
        self.assertEqual(classify(["tools/ci_plan.py"], "pull_request"), Plan(True, True, True, True, True))

    def test_unproven_standalone_workflow_and_android_app_run_full(self):
        self.assertEqual(classify([".github/workflows/android-forest.yml"], "pull_request"), Plan(True, True, True, True, True))
        self.assertEqual(classify(["android-forest/app/src/Main.kt"], "pull_request"), Plan(True, True, True, True, True))
        self.assertEqual(classify([".github/workflows/mesh-v2-netns-bench.yml"], "pull_request"), Plan(True, True, True, True, True))

    def test_standalone_crates_do_not_trigger_compat_or_web(self):
        for crate in ("nexus-proxy-core", "nexus-proxy", "nexus-dataplane", "nexus-mesh", "nexus-mesh-core", "nexus-mobile-core"):
            with self.subTest(crate=crate):
                self.assertEqual(classify([f"crates/{crate}/src/lib.rs"], "pull_request"),
                                 Plan(True, True, False, False, False))

    def test_rename_to_docs_cannot_hide_deleted_code(self):
        with tempfile.TemporaryDirectory() as tmp:
            def git(*args):
                return subprocess.check_output(["git", "-C", tmp, *args], text=True).strip()
            git("init", "-q")
            git("config", "user.name", "CI fixture")
            git("config", "user.email", "ci@example.invalid")
            path = Path(tmp) / "crates/nexus-cli/src/critical.rs"
            path.parent.mkdir(parents=True)
            path.write_text("fn fixture() {}\n", encoding="utf-8")
            git("add", ".")
            git("commit", "-qm", "base")
            base = git("rev-parse", "HEAD")
            target = Path(tmp) / "docs/critical.md"
            target.parent.mkdir()
            path.rename(target)
            git("add", "-A")
            git("commit", "-qm", "rename")
            head = git("rev-parse", "HEAD")
            old = os.getcwd()
            try:
                os.chdir(tmp)
                paths = changed_files(base, head)
            finally:
                os.chdir(old)
            self.assertCountEqual(paths, ["crates/nexus-cli/src/critical.rs", "docs/critical.md"])
            self.assertEqual(classify(paths, "pull_request"), Plan(True, True, True, True, True))

    def test_unknown_workflow_fails_closed(self):
        self.assertEqual(classify([".github/workflows/new-security-gate.yml"], "pull_request"),
                         Plan(True, True, True, True, True))

    def test_unknown_fails_closed(self):
        self.assertEqual(classify(["some-new-dir/file.bin"], "pull_request"), Plan(True, True, True, True, True))

    def test_lockfile_triggers_all(self):
        self.assertEqual(classify(["Cargo.lock"], "pull_request"), Plan(True, True, True, True, True))

    def test_scheduled_and_main_full(self):
        for event in ("push", "schedule", "workflow_dispatch"):
            with self.subTest(event=event):
                self.assertEqual(classify([], event), Plan(True, True, True, True, True))

    def test_executable_under_tasks_is_not_skipped(self):
        self.assertEqual(classify(["tasks/ci/run.py"], "pull_request"), Plan(True, True, True, True, True))

    def test_invalid_path(self):
        with self.assertRaises(ValueError):
            classify(["../etc/passwd"], "pull_request")


class GateTests(unittest.TestCase):
    def make_needs(self, *, smoke=False, full=False, compat=False, web=False, platforms=False):
        flags = {"smoke": smoke, "full": full, "compat": compat, "web": web, "platforms": platforms}
        full_jobs = ("ci-lint", "ci-build", "ci-test")
        outputs = {k: str(v).lower() for k, v in flags.items()}
        groups = ["l1-core"] if full else []
        outputs["groups"] = json.dumps(groups, separators=(",", ":"))
        outputs["matrix_groups"] = json.dumps(groups or ["__none__"], separators=(",", ":"))
        outputs["selection_mode"] = "full_backstop"
        outputs["selection_reason"] = "non_push_backstop"
        return {
            "plan": {"result": "success", "outputs": outputs},
            "sanity": {"result": "success"},
            **{
                job: {"result": "success" if active else "skipped"}
                for job, active in (
                    ("smoke", smoke),
                    *((job, full) for job in full_jobs),
                    ("compat", compat),
                    ("web", web),
                    ("platforms", platforms),
                )
            },
        }

    def test_all_skipped_intentionally(self):
        self.assertEqual(check(self.make_needs()), [])

    def test_full_runs_successfully(self):
        self.assertEqual(check(self.make_needs(smoke=True, full=True, compat=True, web=True, platforms=True)), [])

    def test_platforms_follow_compat(self):
        # M11.3：会进 nexus 二进制的改动在 macOS、Windows 上检查；网页和文档不。
        self.assertTrue(classify(["crates/nexus-cli/src/tun.rs"], "pull_request").platforms)
        self.assertTrue(classify(["tools/platform_check.py"], "pull_request").platforms)
        self.assertFalse(classify(["web/index.html"], "pull_request").platforms)
        self.assertFalse(classify(["crates/nexus-testkit/src/lib.rs"], "pull_request").platforms)
        needs = self.make_needs(full=True, compat=True, platforms=True)
        needs["platforms"]["result"] = "skipped"
        self.assertTrue(check(needs))

    def test_unexpected_skip_fails(self):
        for job in ("ci-lint", "ci-build", "ci-test"):
            with self.subTest(job=job):
                needs = self.make_needs(full=True)
                needs[job]["result"] = "skipped"
                self.assertTrue(check(needs))

    def test_full_shard_failure_fails(self):
        needs = self.make_needs(full=True, compat=True, platforms=True)
        needs["ci-test"]["result"] = "failure"
        self.assertTrue(check(needs))

    def test_full_build_failure_fails_even_if_test_success(self):
        needs = self.make_needs(full=True, compat=True, platforms=True)
        needs["ci-build"]["result"] = "failure"
        self.assertTrue(check(needs))

    def test_targeted_groups_must_match_ci_test_result(self):
        needs = self.make_needs(full=True)
        needs["ci-test"]["result"] = "success"
        self.assertEqual(check(needs), [])
        needs["ci-test"]["result"] = "skipped"
        self.assertTrue(check(needs))

    def test_full_with_empty_groups_skips_ci_test(self):
        needs = self.make_needs(full=True)
        needs["plan"]["outputs"]["groups"] = "[]"
        needs["plan"]["outputs"]["matrix_groups"] = '["__none__"]'
        needs["ci-test"]["result"] = "skipped"
        self.assertEqual(check(needs), [])
        needs["ci-test"]["result"] = "success"
        self.assertTrue(check(needs))

    def test_invalid_groups_fail_closed(self):
        needs = self.make_needs(full=True)
        for bad in ("not-json", "{}", '["unknown-shard"]', '["l1-core","l1-core"]'):
            with self.subTest(bad=bad):
                needs["plan"]["outputs"]["groups"] = bad
                self.assertTrue(check(needs))
        needs = self.make_needs(full=False)
        needs["plan"]["outputs"]["groups"] = '["l1-core"]'
        self.assertTrue(check(needs))

    def test_matrix_groups_must_match_groups(self):
        needs = self.make_needs(full=True)
        needs["plan"]["outputs"]["matrix_groups"] = '["l2-sim-a"]'
        self.assertTrue(check(needs))
        needs = self.make_needs(full=False)
        needs["plan"]["outputs"]["matrix_groups"] = "[]"
        self.assertTrue(check(needs))
        needs = self.make_needs(full=False)
        needs["plan"]["outputs"]["matrix_groups"] = '["__none__"]'
        self.assertEqual(check(needs), [])

    def test_non_pr_gate_requires_all_lanes_and_shards(self):
        for event in ("push", "schedule", "workflow_dispatch"):
            with self.subTest(event=event):
                needs = self.make_needs(smoke=True, full=True, compat=True, web=True, platforms=True)
                self.assertTrue(check(needs, event))  # incomplete shard list
                outputs = needs["plan"]["outputs"]
                outputs["groups"] = outputs["matrix_groups"] = json.dumps(TEST_SHARDS)
                self.assertEqual(check(needs, event), [])
                outputs["groups"], outputs["matrix_groups"] = "[]", '["__none__"]'
                needs["ci-test"]["result"] = "skipped"
                self.assertTrue(check(needs, event))
                self.assertTrue(check(self.make_needs(), event))

    def test_pull_request_skips_compile_only_job(self):
        needs = self.make_needs(full=True)
        needs["ci-build"]["result"] = "skipped"
        needs["plan"]["outputs"].update(selection_mode="pr_impact", selection_reason="pr_merge_base_diff")
        self.assertEqual(check(needs, "pull_request"), [])
        needs["ci-build"]["result"] = "success"
        self.assertTrue(check(needs, "pull_request"))

    def test_push_impact_gate_independently_requires_optin_smoke_and_event(self):
        needs = self.make_needs(smoke=True)
        needs["plan"]["outputs"].update(selection_mode="push_impact", selection_reason="push_endpoint_diff")
        self.assertEqual(check(needs, "push", True), [])
        self.assertTrue(check(needs, "push", False))
        self.assertTrue(check(needs, "push", True, True))
        self.assertTrue(check(needs, "schedule", True))
        needs["plan"]["outputs"]["smoke"] = "false"
        needs["smoke"]["result"] = "skipped"
        self.assertTrue(check(needs, "push", True))

    def test_semantic_gate_recomputes_plan_and_checks_endpoint(self):
        needs = self.make_needs(smoke=True)
        needs["plan"]["outputs"].update(selection_mode="push_impact", selection_reason="push_endpoint_diff")
        sha = "b"*40
        with patch("ci_gate.subprocess.run", return_value=subprocess.CompletedProcess([],0,sha+"\n","")), \
             patch("ci_gate.select_plan", return_value=("push_impact","push_endpoint_diff",[],Plan(smoke=True),[])) as select:
            self.assertEqual(verify_semantic_plan(needs, "push", sha, before="a"*40, after=sha, enabled=True), [])
            self.assertEqual(select.call_args.kwargs["before"], "a"*40)
            self.assertTrue(verify_semantic_plan(needs,"push","c"*40,after=sha,enabled=True))
            self.assertTrue(verify_semantic_plan(needs,"push",sha,after="c"*40,enabled=True))
            needs["plan"]["outputs"]["smoke"] = "false"
            self.assertTrue(verify_semantic_plan(needs,"push",sha,after=sha,enabled=True))
        # Valid syntactic mode may still lie about groups/flags; recompute denies.
        needs = self.make_needs(smoke=True)
        needs["plan"]["outputs"].update(selection_mode="push_impact", selection_reason="push_endpoint_diff")
        with patch("ci_gate.subprocess.run", return_value=subprocess.CompletedProcess([],0,sha+"\n","")), \
             patch("ci_gate.select_plan", return_value=("full_backstop","push_diff_failed",[],Plan(True,True,True,True,True),list(TEST_SHARDS))):
            self.assertTrue(verify_semantic_plan(needs,"push",sha,after=sha,enabled=True))

    def test_failure_or_cancel_fails(self):
        for result in ("failure", "cancelled"):
            needs = self.make_needs(smoke=True)
            needs["smoke"]["result"] = result
            self.assertTrue(check(needs))

    def test_failed_plan_fails(self):
        needs = self.make_needs()
        needs["plan"]["result"] = "failure"
        self.assertTrue(check(needs))

    def test_unknown_plan_value_does_not_pass(self):
        for selected in (True, False):
            needs = self.make_needs(smoke=selected)
            needs["plan"]["outputs"]["smoke"] = "typo"
            self.assertTrue(check(needs))

    def test_unexpected_needs_keys_fail(self):
        needs = self.make_needs()
        needs["extra-job"] = {"result": "success"}
        self.assertTrue(check(needs))
        needs = self.make_needs()
        del needs["web"]
        self.assertTrue(check(needs))


class PushSelectionTests(unittest.TestCase):
    def test_default_force_zero_and_nightly_full(self):
        for event, kwargs, reason in (
            ("push", {}, "main_impact_disabled"),
            ("push", {"enabled": True, "forced": True}, "force_push"),
            ("push", {"enabled": True, "before": "0"*40}, "missing_or_zero_push_sha"),
            ("schedule", {"enabled": True}, "non_push_backstop"),
            ("workflow_dispatch", {"enabled": True}, "non_push_backstop"),
        ):
            with self.subTest(event=event, reason=reason):
                mode, why, _, plan, groups = select_plan(event, **kwargs)
                self.assertEqual((mode, why), ("full_backstop", reason))
                self.assertEqual(plan, Plan(True, True, True, True, True))
                self.assertEqual(groups, list(TEST_SHARDS))

    def test_noop_endpoint_still_requires_main_smoke(self):
        sha = "b"*40
        responses = [subprocess.CompletedProcess([],0,sha+"\n",""),
                     subprocess.CompletedProcess([],0,b"",b""),
                     subprocess.CompletedProcess([],0,b"",b""),
                     subprocess.CompletedProcess([],0,b"",b""),
                     subprocess.CompletedProcess([],0,b"",b"")]
        with patch("ci_plan.subprocess.run", side_effect=responses), \
             patch("ci_plan.classify_with_dependencies", return_value=Plan()), \
             patch("ci_plan.groups_for_paths", return_value=[]):
            mode, reason, paths, plan, groups = select_plan("push", before=sha, after=sha, enabled=True)
        self.assertEqual((mode,reason,paths,plan,groups),
                         ("push_impact","push_endpoint_diff",[],Plan(smoke=True),[]))

    def test_push_diff_error_falls_back_full(self):
        before, after = "a"*40, "b"*40
        responses = [subprocess.CompletedProcess([], 0, after+"\n", ""),
                     subprocess.CompletedProcess([], 0, b"", b""),
                     subprocess.CompletedProcess([], 0, b"", b""),
                     subprocess.CompletedProcess([], 0, b"", b""),
                     subprocess.CompletedProcess([], 1, b"", b"diff error")]
        with patch("ci_plan.subprocess.run", side_effect=responses):
            mode, reason, _, plan, groups = select_plan("push", before=before, after=after, enabled=True)
        self.assertEqual((mode, reason), ("full_backstop", "push_diff_failed"))
        self.assertEqual(plan, Plan(True, True, True, True, True))
        self.assertEqual(groups, list(TEST_SHARDS))

    def test_push_multi_commit_merge_and_rename_endpoint_diff(self):
        with tempfile.TemporaryDirectory() as tmp:
            old = os.getcwd()
            try:
                os.chdir(tmp)
                def git(*argv):
                    return subprocess.check_output(["git", *argv], text=True).strip()
                git("init", "-qb", "main")
                git("config", "user.name", "CI fixture")
                git("config", "user.email", "ci@example.invalid")
                source = Path("crates/nexus-cli/src/critical.rs")
                source.parent.mkdir(parents=True)
                source.write_text("fn fixture() {}\n", encoding="utf-8")
                git("add", ".")
                git("commit", "-qm", "base")
                base = git("rev-parse", "HEAD")
                git("checkout", "-qb", "side")
                target = Path("docs/critical.md")
                target.parent.mkdir()
                source.rename(target)
                git("add", "-A")
                git("commit", "-qm", "rename code to docs")
                git("checkout", "-q", "main")
                Path("README.md").write_text("one", encoding="utf-8")
                git("add", ".")
                git("commit", "-qm", "first main commit")
                git("merge", "--no-ff", "-qm", "merge side", "side")
                after = git("rev-parse", "HEAD")
                mode, why, paths, plan, groups = select_plan("push", before=base, after=after, enabled=True)
                self.assertEqual((mode, why), ("full_backstop", "push_full_impact"))
                self.assertCountEqual(paths, ["crates/nexus-cli/src/critical.rs", "docs/critical.md", "README.md"])
                self.assertEqual(plan, Plan(True, True, True, True, True))
                self.assertEqual(groups, list(TEST_SHARDS))
                # Checkout mismatch is not allowed to return a passing full gate.
                with self.assertRaises(ValueError):
                    select_plan("push", before=base, after=base, enabled=True)
                self.assertEqual(select_plan("push", before="f"*40, after=after, enabled=True)[1], "missing_push_commit")
                git("checkout", "-qb", "other", base)
                Path("other.txt").write_text("other", encoding="utf-8")
                git("add", ".")
                git("commit", "-qm", "unrelated branch")
                nonancestor = git("rev-parse", "HEAD")
                git("checkout", "-q", "main")
                self.assertEqual(select_plan("push", before=nonancestor, after=after, enabled=True)[1], "nonancestor_or_unavailable_push_base")
                # An ordinary docs-only push still runs smoke.
                before_doc = after
                Path("README.md").write_text("two", encoding="utf-8")
                git("commit", "-qam", "doc")
                doc_head = git("rev-parse", "HEAD")
                self.assertEqual(select_plan("push", before=before_doc, after=doc_head, enabled=True)[3],
                                 Plan(smoke=True))
            finally:
                os.chdir(old)


if __name__ == "__main__":
    unittest.main()
