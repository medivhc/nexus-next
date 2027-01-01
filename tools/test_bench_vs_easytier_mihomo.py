#!/usr/bin/env python3
"""Unit tests for tools/bench_vs_easytier_mihomo.py (R400, R415)."""
# covers: R400 F400-1, F400-2, F400-3, F400-4, F400-5
from __future__ import annotations

import copy
import json
import pathlib
import tempfile
import unittest

import bench_vs_easytier_mihomo as bench


class TestMeshV2BenchmarkGates(unittest.TestCase):
    def setUp(self) -> None:
        self.gates = bench.load_gates(bench.DEFAULT_GATES)

    def test_f400_1_validate_default_and_reject_invalid_configs(self) -> None:
        bench.validate_gates(self.gates)
        self.assertEqual(len(self.gates["gates"]), 20)

        bad_schema = copy.deepcopy(self.gates)
        bad_schema["schema"] = 2
        with self.assertRaises(ValueError):
            bench.validate_gates(bad_schema)

        bad_env = copy.deepcopy(self.gates)
        bad_env["gates"][0]["allowed_envs"] = ["sim"]
        with self.assertRaises(ValueError):
            bench.validate_gates(bad_env)

        missing_pillar = copy.deepcopy(self.gates)
        missing_pillar["gates"] = [g for g in missing_pillar["gates"] if g["pillar"] != "server"]
        with self.assertRaises(ValueError):
            bench.validate_gates(missing_pillar)

    def test_f400_2_comparative_ratios_and_deltas(self) -> None:
        bundle = {
            "commit": "abc1234",
            "metrics": {
                "mesh_loss_throughput_ratio": {"nexus": 48.0, "baseline": 35.0, "env": "netns"},
                "mesh_loss_p99_ratio": {"nexus": 70.0, "baseline": 100.0, "env": "netns"},
                "mesh_nat_punch_rate_delta": {"nexus": 88.0, "baseline": 88.0, "env": "netns"},
                "proxy_rss_ratio_vs_combined": {"nexus": 30.0, "baseline_parts": [35.0, 20.0], "env": "host"},
                "server_4core_scaling_ratio": {"nexus": 7.0, "baseline": 1.9, "env": "host"},
            },
        }
        report = bench.evaluate_measurements(self.gates, bundle)
        by_id = {r["id"]: r for r in report["results"]}
        self.assertEqual(by_id["mesh_loss_throughput_ratio"]["verdict"], "PASS(netns)")
        self.assertEqual(by_id["mesh_loss_p99_ratio"]["verdict"], "PASS(netns)")
        self.assertEqual(by_id["mesh_nat_punch_rate_delta"]["verdict"], "PASS(netns)")
        self.assertEqual(by_id["proxy_rss_ratio_vs_combined"]["verdict"], "PASS(host)")
        self.assertEqual(by_id["server_4core_scaling_ratio"]["verdict"], "PASS(host)")
        self.assertEqual(report["summary"]["PASS"], 5)
        self.assertEqual(report["summary"]["FAIL"], 0)

    def test_f400_2_negative_regression_and_tcp_drop(self) -> None:
        bundle = {
            "metrics": {
                "mesh_loss_p99_ratio": {"nexus": 85.0, "baseline": 100.0, "env": "netns"},
                "mesh_migration_recovery_ms": {"value": 150.0, "tcp_drops": 2, "env": "netns"},
                "server_hotpath_heap_allocs_per_pkt": {"value": 1.0, "env": "host"},
            }
        }
        report = bench.evaluate_measurements(self.gates, bundle)
        by_id = {r["id"]: r for r in report["results"]}
        self.assertEqual(by_id["mesh_loss_p99_ratio"]["status"], "FAIL")
        self.assertEqual(by_id["mesh_migration_recovery_ms"]["status"], "FAIL")
        self.assertIn("tcp_drops=2", by_id["mesh_migration_recovery_ms"]["reason"])
        self.assertEqual(by_id["server_hotpath_heap_allocs_per_pkt"]["status"], "FAIL")

    def test_f400_3_missing_metrics_are_not_run_and_require_all_fails(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            p = pathlib.Path(tmp) / "m.json"
            md = pathlib.Path(tmp) / "out.md"
            p.write_text(json.dumps({"env": "host", "metrics": {"proxy_rule_match_us": {"value": 10.0}}}), encoding="utf-8")
            rc_relaxed = bench.main(["--evaluate", str(p), "--markdown", str(md), "--json"])
            rc_strict = bench.main(["--evaluate", str(p), "--require-all"])
            self.assertEqual(rc_relaxed, 0)
            self.assertEqual(rc_strict, 1)
            self.assertIn("NOT_RUN", md.read_text(encoding="utf-8"))

    def test_f400_4_env_downgrade_blocked_honestly(self) -> None:
        bundle = {
            "env": "netns",
            "metrics": {
                "mobile_idle_drain_pct_per_hour": {"value": 0.2},
                "mobile_active_drain_ratio": {"nexus": 3.0, "baseline": 6.0},
                "server_4core_gbps": {"value": 8.0, "env": "sim"},
            },
        }
        report = bench.evaluate_measurements(self.gates, bundle)
        by_id = {r["id"]: r for r in report["results"]}
        self.assertEqual(by_id["mobile_idle_drain_pct_per_hour"]["verdict"], "BLOCKED(env:netns<real-device)")
        self.assertEqual(by_id["mobile_active_drain_ratio"]["verdict"], "BLOCKED(env:netns<real-device)")
        self.assertEqual(by_id["server_4core_gbps"]["verdict"], "BLOCKED(env:sim<real-vps)")

    def test_f400_5_probe_env_and_self_test(self) -> None:
        info = bench.probe_env(bench.ROOT)
        self.assertIn("binaries", info)
        self.assertIn("readiness", info)
        self.assertGreaterEqual(info["cpu_cores"], 1)
        self.assertEqual(bench.self_test(), [])

    def test_missing_require_zero_field_is_not_run(self) -> None:
        bundle = {
            "env": "netns",
            "metrics": {
                # 省略 tcp_drops 字段不得判为 PASS(netns)
                "mesh_migration_recovery_ms": {"value": 240.0, "env": "netns"},
            },
        }
        report = bench.evaluate_measurements(self.gates, bundle)
        by_id = {r["id"]: r for r in report["results"]}
        self.assertEqual(by_id["mesh_migration_recovery_ms"]["status"], "NOT_RUN")
        self.assertEqual(by_id["mesh_migration_recovery_ms"]["verdict"], "NOT_RUN")
        self.assertIn("tcp_drops", by_id["mesh_migration_recovery_ms"]["reason"])

    def test_r415_discovery_cold_start_and_degradation_gates(self) -> None:
        ok_bundle = {
            "metrics": {
                "mesh_cold_start_connect_p95_ms": {"value": 1450.0, "env": "sim"},
                "mesh_discovery_outage_bootstrap_rate": {"value": 100.0, "env": "sim"},
                "mesh_revoked_record_replay_accepted": {"value": 0.0, "env": "sim"},
                "mesh_pkarr_lan_addr_leak_count": {"value": 0.0, "env": "host"},
                "mesh_proof_renew_session_drops": {
                    "value": 0.0,
                    "leaf_unsolicited_wakeups": 0,
                    "env": "sim",
                },
            }
        }
        ok_report = bench.evaluate_measurements(self.gates, ok_bundle)
        ok_by_id = {r["id"]: r for r in ok_report["results"]}
        self.assertEqual(ok_by_id["mesh_cold_start_connect_p95_ms"]["verdict"], "PASS(sim)")
        self.assertEqual(ok_by_id["mesh_discovery_outage_bootstrap_rate"]["verdict"], "PASS(sim)")
        self.assertEqual(ok_by_id["mesh_revoked_record_replay_accepted"]["verdict"], "PASS(sim)")
        self.assertEqual(ok_by_id["mesh_pkarr_lan_addr_leak_count"]["verdict"], "PASS(host)")
        self.assertEqual(ok_by_id["mesh_proof_renew_session_drops"]["verdict"], "PASS(sim)")

        # 省略 leaf_unsolicited_wakeups 必须为 NOT_RUN，非零必须 FAIL
        missing_wake = {
            "metrics": {
                "mesh_proof_renew_session_drops": {"value": 0.0, "env": "sim"},
            }
        }
        mw_by_id = {r["id"]: r for r in bench.evaluate_measurements(self.gates, missing_wake)["results"]}
        self.assertEqual(mw_by_id["mesh_proof_renew_session_drops"]["status"], "NOT_RUN")

        bad_bundle = {
            "metrics": {
                "mesh_cold_start_connect_p95_ms": {"value": 3600.0, "env": "sim"},
                "mesh_discovery_outage_bootstrap_rate": {"value": 80.0, "env": "sim"},
                "mesh_revoked_record_replay_accepted": {"value": 1.0, "env": "sim"},
                "mesh_pkarr_lan_addr_leak_count": {"value": 1.0, "env": "host"},
                "mesh_proof_renew_session_drops": {
                    "value": 0.0,
                    "leaf_unsolicited_wakeups": 1,
                    "env": "sim",
                },
            }
        }
        bad_report = bench.evaluate_measurements(self.gates, bad_bundle)
        bad_by_id = {r["id"]: r for r in bad_report["results"]}
        self.assertEqual(bad_report["summary"]["FAIL"], 5)
        self.assertIn("leaf_unsolicited_wakeups=1", bad_by_id["mesh_proof_renew_session_drops"]["reason"])


if __name__ == "__main__":
    unittest.main()
