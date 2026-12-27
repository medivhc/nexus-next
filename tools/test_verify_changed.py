#!/usr/bin/env python3
"""No-network, no-compiler tests for tools/verify_changed.py and the shared planner."""
import io
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

import change_plan
import ci_plan
import verify_changed as vc

ROOT = vc.ROOT


def commands(plan: vc.VerifyPlan) -> list[tuple[str, ...]]:
    return [step.command for step in plan.steps]


def find_step(plan: vc.VerifyPlan, name: str) -> vc.Step:
    for step in plan.steps:
        if step.name == name:
            return step
    raise AssertionError(f"missing step {name!r}: {[s.name for s in plan.steps]}")


class ChangePlanReExportTests(unittest.TestCase):
    def test_ci_plan_reexports_shared_classifier(self):
        self.assertIs(ci_plan.Plan, change_plan.Plan)
        self.assertIs(ci_plan.classify, change_plan.classify)
        self.assertIs(ci_plan.changed_files, change_plan.changed_files)
        self.assertEqual(
            ci_plan.classify(["crates/nexus-wire/src/lib.rs"], "pull_request"),
            change_plan.Plan(True, True, True, True, True),
        )
        self.assertIs(vc.WIRE_CRATES, change_plan.WIRE_CRATES)


class DependencyGraphSafetyTests(unittest.TestCase):
    def test_malformed_manifest_is_not_silently_skipped(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            for name, data in (("a", '[package]\nname = "a"\n'), ("b", '[dependencies\n')):
                manifest = root / "crates" / name / "Cargo.toml"
                manifest.parent.mkdir(parents=True)
                manifest.write_text(data, encoding="utf-8")
            with self.assertRaisesRegex(ValueError, "Cargo.toml"):
                vc.affected_crates(["crates/a/src/lib.rs"], root)
            with self.assertRaisesRegex(ValueError, "Cargo.toml"):
                vc.dependency_closure({"b"}, root)
            err = io.StringIO()
            rc = vc.main(["--paths-json", '["crates/a/src/lib.rs"]'], root=root,
                         out=io.StringIO(), err=err)
            self.assertEqual(rc, 2)
            self.assertIn("Cargo.toml", err.getvalue())

    def test_renamed_dependency_is_included_in_both_closures(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            for name, data in (("a", '[package]\nname = "a"\n'),
                               ("b", '[dependencies]\nrenamed = { package = "a", path = "../a" }\n')):
                manifest = root / "crates" / name / "Cargo.toml"
                manifest.parent.mkdir(parents=True)
                manifest.write_text(data, encoding="utf-8")
            self.assertEqual(vc.affected_crates(["crates/a/src/lib.rs"], root), ({"a"}, {"a", "b"}))
            self.assertEqual(vc.dependency_closure({"b"}, root), {"a", "b"})


class PlanStepTests(unittest.TestCase):
    def test_docs_only_runs_only_l0(self):
        plan = vc.build_plan(["README.md", "docs/testing.md"], ROOT)
        self.assertEqual(plan.affected_crates, ())
        self.assertEqual(plan.plan, change_plan.Plan())
        self.assertEqual(commands(plan), [
            ("python3", "tools/check.py"),
            ("python3", "tools/check.py", "--self-test"),
        ])
        self.assertEqual(plan.advisories, ())

    def test_wire_change_affects_dependents_and_protocol(self):
        plan = vc.build_plan(["crates/nexus-wire/src/lib.rs"], ROOT)
        affected = set(plan.affected_crates)
        # 反向依赖闭包：直接依赖 wire 的上层 crate 都要做 clippy/编译验证。
        for crate in ("nexus-wire", "nexus-fabric", "nexus-fabric-iroh", "nexus-runtime", "nexus-cli", "nexus-android", "nexus-web-core"):
            self.assertIn(crate, affected)
        self.assertNotIn("nexus-sys", affected)
        clippy = find_step(plan, "clippy")
        self.assertEqual(clippy.command[:2], ("cargo", "clippy"))
        self.assertIn("nexus-wire", clippy.command)
        self.assertIn("nexus-cli", clippy.command)
        self.assertEqual(clippy.command[-4:], ("--all-targets", "--", "-D", "warnings"))
        wire_test = find_step(plan, "test:nexus-wire")
        self.assertEqual(
            wire_test.command,
            (
                "cargo", "test", "--locked", "--quiet", "-p", "nexus-wire",
                "--lib", "--test", "class", "--test", "framing_properties", "--test", "local_service_v2",
            ),
        )
        protocol = find_step(plan, "protocol:wire-compat-fixtures")
        self.assertEqual(
            protocol.command,
            ("cargo", "test", "--locked", "--quiet", "-p", "nexus-wire", "--test", "compat"),
        )
        # 只有间接依赖的 cli 只跑单测，不拉起全部 70 个集成测试 target。
        self.assertEqual(
            find_step(plan, "test:nexus-cli").command,
            ("cargo", "test", "--locked", "--quiet", "-p", "nexus-cli", "--lib", "--bins"),
        )
        advisory_names = [a.name for a in plan.advisories]
        self.assertIn("protocol:compat-check", advisory_names)
        self.assertIn("web:browser-e2e", advisory_names)

    def test_web_only_runs_frontend_tests_without_cargo(self):
        plan = vc.build_plan(["web/portal.mjs"], ROOT)
        self.assertEqual(plan.affected_crates, ())
        self.assertEqual(plan.plan, change_plan.Plan(smoke=True, web=True))
        self.assertFalse(any("cargo" in cmd for cmd in commands(plan)))
        node_tests = find_step(plan, "web:node-tests")
        self.assertEqual(node_tests.command[:2], ("node", "--test"))
        self.assertIn("web/portal.test.mjs", node_tests.command)
        self.assertIn("web/ssh.test.mjs", node_tests.command)
        self.assertNotIn(("bash", "tools/build-web.sh", "--check"), commands(plan))
        self.assertIn("web:browser-e2e", [a.name for a in plan.advisories])

    def test_web_crate_maps_clippy_test_and_wasm_build_check(self):
        plan = vc.build_plan(["crates/nexus-web/src/lib.rs"], ROOT)
        self.assertEqual(plan.affected_crates, ("nexus-web",))
        self.assertEqual(
            find_step(plan, "clippy").command,
            ("cargo", "clippy", "-p", "nexus-web", "--all-targets", "--", "-D", "warnings"),
        )
        self.assertEqual(
            find_step(plan, "test:nexus-web").command,
            ("cargo", "test", "--locked", "--quiet", "-p", "nexus-web"),
        )
        self.assertIn(("bash", "tools/build-web.sh", "--check"), commands(plan))
        self.assertIn("web:node-tests", [s.name for s in plan.steps])

    def test_android_paths(self):
        # Android 应用资源不改变 Rust crate，但需要 crate 单测步骤与附加建议。
        plan = vc.build_plan(["android/src/Main.java"], ROOT)
        self.assertEqual(plan.affected_crates, ())
        self.assertEqual(
            find_step(plan, "android:nexus-android-unit").command,
            ("cargo", "test", "--locked", "--quiet", "-p", "nexus-android", "--lib"),
        )
        self.assertIn("android:fast-ci", [a.name for a in plan.advisories])

        # crates/nexus-android 改动：crate 测试步骤与 Android 附加步骤按命令去重，只留一条。
        crate_plan = vc.build_plan(["crates/nexus-android/src/lib.rs"], ROOT)
        self.assertIn("nexus-android", crate_plan.affected_crates)
        android_cmds = [cmd for cmd in commands(crate_plan) if "nexus-android" in cmd]
        self.assertEqual(android_cmds.count(("cargo", "test", "--locked", "--quiet", "-p", "nexus-android", "--lib")), 1)
        self.assertIn("android:fast-ci", [a.name for a in crate_plan.advisories])

    def test_cli_target_mapping_uses_real_test_targets(self):
        # 只改测试文件：只跑对应集成测试 target，不额外跑 lib/bins。
        only_test = vc.build_plan(["crates/nexus-cli/tests/management.rs"], ROOT)
        self.assertEqual(
            find_step(only_test, "test:nexus-cli").command,
            ("cargo", "test", "--locked", "--quiet", "-p", "nexus-cli", "--test", "management"),
        )
        # 改源码：lib/bins + 同名测试 target + 显式补充映射（management → management_settings）。
        src = vc.build_plan(["crates/nexus-cli/src/management.rs"], ROOT)
        self.assertEqual(
            find_step(src, "test:nexus-cli").command,
            ("cargo", "test", "--locked", "--quiet", "-p", "nexus-cli", "--lib", "--bins",
             "--test", "management", "--test", "management_settings"),
        )
        # 没有对应测试文件的新源码只跑 lib/bins，不瞎猜 target。
        unknown_src = vc.build_plan(["crates/nexus-cli/src/brand_new_module.rs"], ROOT)
        self.assertEqual(
            find_step(unknown_src, "test:nexus-cli").command,
            ("cargo", "test", "--locked", "--quiet", "-p", "nexus-cli", "--lib", "--bins"),
        )

    def test_web_ssh_includes_share_ssh_scenario(self):
        plan = vc.build_plan(["crates/nexus-web-ssh/src/lib.rs"], ROOT)
        self.assertEqual(
            find_step(plan, "test:nexus-web-ssh->nexus-cli:share_ssh").command,
            ("cargo", "test", "--locked", "--quiet", "-p", "nexus-cli", "--test", "share_ssh"),
        )

    def test_management_app_uses_real_npm_test_target(self):
        plan = vc.build_plan(["apps/nexus-management/src/app.tsx"], ROOT)
        if not (ROOT / "apps/nexus-management/package.json").exists():
            self.skipTest("management app package.json not present")
        self.assertIn(("npm", "--prefix", "apps/nexus-management", "test"), commands(plan))

    def test_unknown_path_fails_closed_to_workspace(self):
        plan = vc.build_plan(["some-new-dir/file.bin"], ROOT)
        self.assertEqual(set(plan.affected_crates), vc.workspace_crates(ROOT))
        clippy = find_step(plan, "clippy")
        self.assertEqual(
            clippy.command,
            ("cargo", "clippy", "--workspace", "--all-targets", "--", "-D", "warnings"),
        )

    def test_vendor_iroh_change_runs_vendor_selector_tests(self):
        plan = vc.build_plan(["vendor/iroh/src/lib.rs"], ROOT)
        self.assertEqual(
            find_step(plan, "vendor:iroh-path-selector-tests").command,
            ("env", "CARGO_TARGET_DIR=target/vendor-iroh",
             "cargo", "test", "--locked", "--quiet", "--manifest-path", "vendor/iroh/Cargo.toml",
             "--lib", "socket::biased_rtt_path_selector::"),
        )
        self.assertIn(("bash", "tools/build-web.sh", "--check"), commands(plan))

    def test_vendor_noq_proto_change_runs_interactive_redundancy_tests(self):
        plan = vc.build_plan(["vendor/noq-proto/src/tests/multipath.rs"], ROOT)
        self.assertEqual(
            find_step(plan, "vendor:noq-proto-interactive-redundancy-tests").command,
            ("env", "CARGO_TARGET_DIR=target/vendor-noq-proto",
             "cargo", "test", "--locked", "--quiet", "--manifest-path", "vendor/noq-proto/Cargo.toml",
             "--lib", "nexus_interactive_duplicate_delivered_once_and_datagram_priority_not_duplicated"),
        )

    def test_root_lockfile_change_triggers_wasm_build_check(self):
        plan = vc.build_plan(["Cargo.lock"], ROOT)
        self.assertIn(("bash", "tools/build-web.sh", "--check"), commands(plan))
        self.assertEqual(set(plan.affected_crates), vc.workspace_crates(ROOT))


class CliTests(unittest.TestCase):
    def test_json_dry_run(self):
        out = io.StringIO()
        rc = vc.main(["--paths-json", json.dumps(["README.md"]), "--json"], root=ROOT, out=out, err=io.StringIO())
        self.assertEqual(rc, 0)
        report = json.loads(out.getvalue())
        self.assertTrue(report["dry_run"])
        self.assertFalse(report["plan"]["full"])
        self.assertEqual(report["affected_crates"], [])
        self.assertEqual(
            [step["shell"] for step in report["steps"]],
            ["python3 tools/check.py", "python3 tools/check.py --self-test"],
        )
        self.assertIsNone(report["base"])

    def test_invalid_paths_return_2(self):
        for payload in ('["../etc/passwd"]', "not-json", '"README.md"'):
            with self.subTest(payload=payload):
                err = io.StringIO()
                rc = vc.main(["--paths-json", payload], root=ROOT, out=io.StringIO(), err=err)
                self.assertEqual(rc, 2)
                self.assertTrue(err.getvalue().strip())

    def _fake_check_repo(self, exit_code: int) -> tempfile.TemporaryDirectory:
        tmp = tempfile.TemporaryDirectory(prefix="nexus-verify-test-")
        tools = Path(tmp.name) / "tools"
        tools.mkdir()
        (tools / "check.py").write_text(
            "import sys\n"
            f"sys.exit({exit_code})\n",
            encoding="utf-8",
        )
        return tmp

    def test_run_success_writes_evidence(self):
        with self._fake_check_repo(0) as tmp:
            root = Path(tmp)
            out = io.StringIO()
            rc = vc.main(
                ["--paths-json", json.dumps(["README.md"]), "--run"],
                root=root, out=out, err=io.StringIO(),
            )
            self.assertEqual(rc, 0)
            sha = vc.git_sha(root)
            evidence_path = root / "target" / "verify" / f"{sha}.json"
            self.assertTrue(evidence_path.exists(), out.getvalue())
            evidence = json.loads(evidence_path.read_text(encoding="utf-8"))
            self.assertFalse(evidence["dry_run"])
            self.assertTrue(evidence["ok"])
            self.assertEqual(evidence["sha"], sha)
            self.assertEqual(evidence["failed_steps"], [])
            for key in ("os", "python", "ci", "cargo_in_path", "node_in_path"):
                self.assertIn(key, evidence["env"])
            self.assertEqual(len(evidence["steps"]), 2)
            for step in evidence["steps"]:
                self.assertIsInstance(step["command"], list)
                self.assertEqual(step["exit_code"], 0)
                self.assertGreaterEqual(step["duration_s"], 0)
                self.assertIn("shell", step)
            log_path = root / evidence["log"]
            self.assertTrue(log_path.exists())
            self.assertIn("$ python3 tools/check.py --self-test", log_path.read_text(encoding="utf-8"))

    def test_run_failure_exits_nonzero_and_records_exit_code(self):
        with self._fake_check_repo(7) as tmp:
            root = Path(tmp)
            out = io.StringIO()
            rc = vc.main(
                ["--paths-json", json.dumps(["README.md"]), "--run"],
                root=root, out=out, err=io.StringIO(),
            )
            self.assertEqual(rc, 1)
            sha = vc.git_sha(root)
            evidence = json.loads((root / "target" / "verify" / f"{sha}.json").read_text(encoding="utf-8"))
            self.assertFalse(evidence["ok"])
            self.assertEqual(len(evidence["failed_steps"]), 2)
            self.assertEqual([s["exit_code"] for s in evidence["steps"]], [7, 7])
            self.assertIn("FAIL(exit=7)", out.getvalue())

    def test_missing_command_is_recorded_as_127(self):
        with tempfile.TemporaryDirectory() as tmp:
            code, duration, output = vc.execute_step(
                vc.Step("missing", ("definitely-not-a-real-command-xyz",), "test"),
                Path(tmp),
            )
            self.assertEqual(code, 127)
            self.assertGreaterEqual(duration, 0)
            self.assertIn("无法执行命令", output)

    def test_git_changed_paths_includes_modified_and_untracked(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            subprocess.run(["git", "init", "-q"], cwd=root, check=True)
            (root / "README.md").write_text("hello\n", encoding="utf-8")
            subprocess.run(["git", "add", "README.md"], cwd=root, check=True)
            subprocess.run(
                ["git", "-c", "user.name=t", "-c", "user.email=t@example.com", "commit", "-q", "-m", "init"],
                cwd=root, check=True,
            )
            (root / "README.md").write_text("changed\n", encoding="utf-8")
            (root / "new_file.txt").write_text("new\n", encoding="utf-8")
            paths = vc.git_changed_paths("HEAD", root)
            self.assertEqual(set(paths), {"README.md", "new_file.txt"})
            with self.assertRaises(ValueError):
                vc.git_changed_paths("no-such-ref", root)

    def test_git_diff_cli_uses_base(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            subprocess.run(["git", "init", "-q"], cwd=root, check=True)
            (root / "tools").mkdir()
            (root / "tools" / "check.py").write_text("import sys\nsys.exit(0)\n", encoding="utf-8")
            subprocess.run(["git", "add", "tools/check.py"], cwd=root, check=True)
            subprocess.run(
                ["git", "-c", "user.name=t", "-c", "user.email=t@example.com", "commit", "-q", "-m", "init"],
                cwd=root, check=True,
            )
            (root / "README.md").write_text("doc\n", encoding="utf-8")
            subprocess.run(["git", "add", "README.md"], cwd=root, check=True)
            out = io.StringIO()
            rc = vc.main(["--base", "HEAD", "--json"], root=root, out=out, err=io.StringIO())
            self.assertEqual(rc, 0)
            report = json.loads(out.getvalue())
            self.assertEqual(report["paths"], ["README.md"])
            self.assertEqual(report["plan"], {"smoke": False, "full": False, "compat": False, "web": False, "platforms": False})
            self.assertTrue(report["dry_run"])


if __name__ == "__main__":
    unittest.main()