#!/usr/bin/env python3
"""Policy/unit tests for the Full CI shard map and timing helper."""
from __future__ import annotations

import json
from pathlib import Path
import tempfile
import unittest

import ci_shards


class ShardMapTests(unittest.TestCase):
    def test_ci_shard_coverage_has_no_drift(self):
        self.assertEqual(ci_shards.coverage_errors(), [])
        self.assertEqual(
            set(ci_shards.ci_sh_step_names()),
            set(ci_shards.STEP_TO_SHARD),
        )

    def test_expected_shards_and_build_ownership(self):
        self.assertEqual(
            list(ci_shards.SHARD_NAMES),
            ["build", "l0", "l1-core", "l2-sim-a", "l2-sim-b", "l3-core-a", "l3-core-b", "l3-core-c", "l3-real-a", "l3-real-b", "l3-infra"],
        )
        self.assertEqual(ci_shards.STEP_TO_SHARD["编译测试"], "build")
        self.assertEqual(ci_shards.STEP_TO_SHARD["构建运行二进制"], "build")
        self.assertEqual(ci_shards.STEP_TO_SHARD["L0 clippy"], "l0")

    def test_workflow_matrix_matches_shards(self):
        import ci_impact
        workflow = (ci_shards.ROOT / ".github" / "workflows" / "ci.yml").read_text()
        self.assertIn("group: ${{ fromJSON(needs.plan.outputs.matrix_groups) }}", workflow)
        self.assertIn("needs.plan.outputs.groups != '[]'", workflow)
        self.assertEqual(ci_impact.TEST_SHARDS,
                         tuple(name for name in ci_shards.SHARD_NAMES if name not in ("build", "l0")))

    def test_split_target_inventory_unchanged(self):
        import re
        script = ci_shards.CI_SH.read_text()
        for prefix, expected in (
            ("L2_SIM_", ["adaptive_path","agent","anchor","approval","drive","drive_mount","drive_prefetch","drive_sync","exit","exit_policy","fullnode","join_short","mcp","n3_dns_diag","n6_http_rewrite","network_runtime","open","proxy","recover","root_rotate","scenarios","services","session_restart","share","terminal","upgrade","vault","versions","web","web_approval","web_desktop","web_drive","web_hardware","web_service"]),
            ("L3_REAL_", ["adaptive_path","agent","anchor","approval","drive","drive_mount","drive_prefetch","drive_sync","exit","exit_policy","fullnode","join_short","mcp","n3_dns_diag","n6_http_rewrite","network_runtime","open","proxy","recover","root_rotate","scenarios","services","session_restart","share","ssh","terminal","upgrade","vault","versions","web","web_approval","web_desktop","web_drive","web_hardware","web_service"]),
        ):
            actual = [target for line in script.splitlines()
                      if line.strip().startswith(prefix)
                      for target in re.findall(r"--test ([a-z0-9_]+)", line)]
            self.assertCountEqual(actual, expected)
            self.assertEqual(len(actual), len(set(actual)))

    def test_every_step_belongs_to_exactly_one_shard(self):
        seen: dict[str, str] = {}
        for shard, steps in ci_shards.SHARD_STEPS.items():
            for step in steps:
                self.assertNotIn(step, seen, f"{step} assigned twice")
                seen[step] = shard
        self.assertEqual(seen, ci_shards.STEP_TO_SHARD)

    def test_should_run_matches_mapping(self):
        self.assertTrue(ci_shards.should_run("all", "编译测试"))
        self.assertTrue(ci_shards.should_run("build", "编译测试"))
        self.assertFalse(ci_shards.should_run("l1-core", "编译测试"))
        self.assertTrue(ci_shards.should_run("l3-infra", "L3 多路径（延迟）"))
        for shard, own, other in (
            ("l3-real-a", "L3 真实场景 A", "L3 真实场景 B"),
            ("l3-real-b", "L3 真实场景 B", "L3 真实场景 A"),
        ):
            self.assertFalse(ci_shards.should_run(shard, "L3 多路径（延迟）"))
            self.assertTrue(ci_shards.should_run(shard, own))
            self.assertFalse(ci_shards.should_run(shard, other))
        with self.assertRaises(ValueError):
            ci_shards.should_run("l3-real", "L3 多路径（延迟）")

    def test_unknown_group_or_step_fails_closed(self):
        with self.assertRaises(ValueError):
            ci_shards.should_run("nope", "编译测试")
        with self.assertRaises(ValueError):
            ci_shards.should_run("build", "不存在的步骤")

    def test_vendor_noq_scope_is_conservative(self):
        all_groups = [g for g in ci_shards.SHARD_NAMES if g not in ("build", "l0")]
        self.assertTrue(ci_shards.vendor_noq_required(json.dumps(all_groups)))
        for bad in ("", "not-json", "{}", '[["l1-core"]]', '["unknown"]', '["l1-core","l1-core"]'):
            self.assertTrue(ci_shards.vendor_noq_required(bad), bad)
        for partial in ([], ["l1-core"], ["l3-infra"], all_groups[:-1]):
            self.assertFalse(ci_shards.vendor_noq_required(json.dumps(partial)), partial)

    def test_vendor_and_wire_paths_cannot_select_partial(self):
        import ci_impact
        for path in ("vendor/noq-proto/src/connection/streams/state.rs", "crates/nexus-wire/src/lib.rs",
                     "Cargo.lock", "tools/ci_shards.py"):
            with self.subTest(path=path):
                groups = ci_impact.groups_for_paths([path], "pull_request")
                self.assertTrue(ci_shards.vendor_noq_required(json.dumps(groups)))

    def test_record_appends_jsonl(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "nested" / "timings.jsonl"
            ci_shards.record(str(path), "编译测试", 1.23456, 0, ["cargo", "test"])
            ci_shards.record(str(path), "构建运行二进制", 2.0, 1, ["cargo", "build"])
            rows = [json.loads(line) for line in path.read_text(encoding="utf-8").splitlines()]
        self.assertEqual(len(rows), 2)
        self.assertEqual(rows[0]["name"], "编译测试")
        self.assertEqual(rows[0]["seconds"], 1.235)
        self.assertEqual(rows[0]["status"], 0)
        self.assertEqual(rows[0]["command"], ["cargo", "test"])
        self.assertEqual(rows[1]["status"], 1)


if __name__ == "__main__":
    unittest.main()
