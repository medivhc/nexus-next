#!/usr/bin/env python3
"""Tests for dependency/crate-based Full-CI shard selection."""
from __future__ import annotations

import tempfile
import unittest
from pathlib import Path

import ci_impact
from verify_changed import workspace_crates


ALL = ci_impact.TEST_SHARDS


class ImpactSelectionTests(unittest.TestCase):
    def test_all_workspace_crates_are_classified(self):
        ci_impact._validate_mapping(workspace_crates(ci_impact.DEFAULT_ROOT))

    def test_standalone_proxy_crate_only_needs_l1_core(self):
        self.assertEqual(
            ci_impact.groups_for_paths(["crates/nexus-proxy-core/src/path_planner.rs"], "pull_request"),
            ("l1-core",),
        )
        self.assertEqual(
            ci_impact.groups_for_paths(["crates/nexus-proxy/tests/dns_upstreams_e2e.rs"], "pull_request"),
            ("l1-core",),
        )

    def test_standalone_other_crates_only_need_l1_core(self):
        for crate in ("nexus-proxy-core", "nexus-dataplane", "nexus-mesh", "nexus-mesh-core", "nexus-mobile-core"):
            with self.subTest(crate=crate):
                self.assertEqual(
                    ci_impact.groups_for_paths([f"crates/{crate}/src/lib.rs"], "pull_request"),
                    ("l1-core",),
                )

    def test_core_binary_crates_select_every_shard(self):
        for crate in ("nexus-cli", "nexus-wire", "nexus-runtime", "nexus-fabric-iroh", "nexus-testkit"):
            with self.subTest(crate=crate):
                self.assertEqual(
                    ci_impact.groups_for_paths([f"crates/{crate}/src/lib.rs"], "pull_request"),
                    ALL,
                )

    def test_drive_core_selects_drive_shards_only(self):
        self.assertEqual(
            ci_impact.groups_for_paths(["crates/nexus-drive-core/src/lib.rs"], "pull_request"),
            ("l1-core", "l2-sim-a", "l2-sim-b", "l3-real-a", "l3-real-b", "l3-infra"),
        )

    def test_web_core_covers_share_tcp_and_share_ssh_shards(self):
        groups = ci_impact.groups_for_paths(["crates/nexus-web-core/src/share.rs"], "pull_request")
        self.assertIn("l3-core-a", groups)
        self.assertIn("l3-core-c", groups)

    def test_web_ssh_only_needs_share_ssh_shard(self):
        self.assertEqual(
            ci_impact.groups_for_paths(["crates/nexus-web-ssh/src/lib.rs"], "pull_request"),
            ("l3-core-c",),
        )

    def test_manual_doc_only_needs_l3_infra(self):
        self.assertEqual(ci_impact.groups_for_paths(["docs/manual.md"], "pull_request"), ("l3-infra",))

    def test_web_and_docs_and_android_need_no_full_shards(self):
        self.assertEqual(ci_impact.groups_for_paths(["web/index.html"], "pull_request"), ())
        self.assertEqual(ci_impact.groups_for_paths(["docs/requirements-matrix.md"], "pull_request"), ())
        self.assertEqual(ci_impact.groups_for_paths(["crates/nexus-web/src/lib.rs"], "pull_request"), ())
        self.assertEqual(ci_impact.groups_for_paths(["crates/nexus-android/src/lib.rs"], "pull_request"), ())
        self.assertEqual(ci_impact.groups_for_paths(["android-forest/app/src/Main.kt"], "pull_request"), ())
        self.assertEqual(ci_impact.groups_for_paths([".github/workflows/android-forest.yml"], "pull_request"), ())

    def test_new_crate_with_real_manifest_falls_back_to_all_shards(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            for crate in ("nexus-proxy-core", "nexus-vault"):
                d = root / "crates" / crate
                (d / "src").mkdir(parents=True)
                (d / "Cargo.toml").write_text(
                    f'[package]\nname = "{crate}"\nversion = "0.1.0"\n', encoding="utf-8"
                )
            self.assertEqual(
                ci_impact.groups_for_paths(["crates/nexus-vault/src/lib.rs"], "pull_request", root),
                ALL,
            )

    def test_unknown_android_tool_falls_back_to_all_shards(self):
        self.assertEqual(
            ci_impact.groups_for_paths(["tools/android_new.py"], "pull_request"),
            ALL,
        )

    def test_unknown_and_global_changes_fall_back_to_all_shards(self):
        for paths in (
            ["crates/nexus-vault/src/lib.rs"],
            ["Cargo.lock"],
            ["tools/new_tool.py"],
            [".github/workflows/ci.yml"],
            ["vendor/iroh/src/lib.rs"],
        ):
            with self.subTest(paths=paths):
                self.assertEqual(ci_impact.groups_for_paths(paths, "pull_request"), ALL)

    def test_multiple_crates_union_selected_shards(self):
        self.assertEqual(
            ci_impact.groups_for_paths(
                ["crates/nexus-proxy-core/src/lib.rs", "crates/nexus-web-ssh/src/lib.rs"],
                "pull_request",
            ),
            ("l1-core", "l3-core-c"),
        )

    def test_non_pull_request_runs_all_shards(self):
        for event in ("push", "schedule", "workflow_dispatch"):
            self.assertEqual(ci_impact.groups_for_paths([], event), ALL)

    def test_invalid_path_rejected(self):
        with self.assertRaises(ValueError):
            ci_impact.groups_for_paths(["../etc/passwd"], "pull_request")


if __name__ == "__main__":
    unittest.main()
