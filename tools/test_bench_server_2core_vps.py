#!/usr/bin/env python3
"""Unit tests for tools/bench_server_2core_vps.py (R411 / R412)."""
# covers: R411 F411-1, F411-2
# covers: R412 F412-1, F412-2
from __future__ import annotations

import copy
import json
import os
import pathlib
import stat
import sys
import tempfile
import unittest

ROOT = pathlib.Path(__file__).resolve().parent.parent
if str(ROOT / "tools") not in sys.path:
    sys.path.insert(0, str(ROOT / "tools"))

import bench_server_2core_vps as bench  # noqa: E402
import bench_vs_easytier_mihomo as gate_eval  # noqa: E402


def _sample_bench_doc(
    *,
    env: str = "host",
    allocs: float = 0.0,
    pps1: float = 650_000.0,
    pps2: float = 1_240_000.0,
    pps4: float = 2_410_000.0,
    gbps2: float = 4.82,
    gbps4: float = 7.15,
    vm_hwm_mib: float = 18.5,
) -> dict:
    return {
        "env": env,
        "all_metrics": {
            "server_hotpath_heap_allocs_per_pkt": {"value": allocs, "env": env},
            "server_2core_scaling_ratio": {"nexus": pps2, "baseline": pps1, "env": env},
            "server_2core_gbps": {"value": gbps2, "env": env},
            "server_4core_scaling_ratio": {"nexus": pps4, "baseline": pps1, "env": env},
            "server_4core_gbps": {"value": gbps4, "env": env},
        },
        "details": {
            "udp_forwarding": {
                "offload_caps": {
                    "batch_mmsg": True,
                    "udp_gso_supported": True,
                    "udp_gro_supported": True,
                    "udp_gso_send_enabled": True,
                    "udp_gro_recv_enabled": True,
                    "reuseport_enabled": True,
                }
            },
            "tun_offload": {
                "checked": False,
                "status": "NOT_RUN",
                "caps": None,
                "error": None,
            },
            "memory": {
                "vm_rss_mib": 14.0,
                "vm_hwm_mib": vm_hwm_mib,
                "max_rss_mib": 200.0,
                "rss_budget_pass": vm_hwm_mib <= 200.0,
            },
        },
    }


def _build_17gate_fixture(base_15: dict) -> dict:
    cfg = copy.deepcopy(base_15)
    existing_ids = {g["id"] for g in cfg["gates"]}
    for gate in (
        {
            "id": "server_2core_scaling_ratio",
            "pillar": "server",
            "requirement": "R411",
            "tier": "required",
            "description": "2 核转发吞吐相对单核吞吐的线性扩展倍率",
            "mode": "ratio",
            "op": ">=",
            "threshold": 1.75,
            "unit": "x",
            "min_env": "host",
            "allowed_envs": ["host", "real-vps", "baremetal"],
        },
        {
            "id": "server_2core_gbps",
            "pillar": "server",
            "requirement": "R412",
            "tier": "required",
            "description": "2-vCPU VPS 服务端加密 UDP/L3 转发吞吐",
            "mode": "absolute",
            "op": ">=",
            "threshold": 2.5,
            "unit": "Gbps",
            "min_env": "real-vps",
            "allowed_envs": ["real-vps", "baremetal"],
        },
    ):
        if gate["id"] not in existing_ids:
            cfg["gates"].append(gate)
    return cfg


class BenchServer2CoreVpsTests(unittest.TestCase):
    def setUp(self) -> None:
        loaded = gate_eval.load_gates(bench.DEFAULT_GATES)
        self.gates_15 = copy.deepcopy(loaded)
        self.gates_15["gates"] = [
            g
            for g in self.gates_15["gates"]
            if g["id"] not in {"server_2core_scaling_ratio", "server_2core_gbps"}
        ]
        self.gates_17 = _build_17gate_fixture(loaded)
        self.probe = {"os": "Linux", "cpu_cores": 4, "mem_total_mib": 1945.0}

    def test_dual_schema_15gate_compatibility(self) -> None:
        bundle = bench.build_gate_bundle(
            _sample_bench_doc(env="host"),
            self.gates_15,
            requested_env="host",
            env_probe=self.probe,
            commit="deadbeef",
            max_rss_mib=200.0,
        )
        # 2-core metrics are preserved in all_metrics but filtered out of metrics for 15-gate schema
        self.assertIn("server_2core_gbps", bundle["all_metrics"])
        self.assertIn("server_2core_scaling_ratio", bundle["all_metrics"])
        self.assertNotIn("server_2core_gbps", bundle["metrics"])

        report, failures = bench.evaluate_and_check(bundle, self.gates_15, max_rss_mib=200.0)
        self.assertEqual(failures, [])
        by_id = {r["id"]: r for r in report["results"]}
        self.assertEqual(by_id["server_hotpath_heap_allocs_per_pkt"]["verdict"], "PASS(host)")
        self.assertEqual(by_id["server_4core_scaling_ratio"]["verdict"], "PASS(host)")
        self.assertEqual(by_id["server_4core_gbps"]["verdict"], "BLOCKED(env:host<real-vps)")

    def test_dual_schema_17gate_compatibility(self) -> None:
        host_bundle = bench.build_gate_bundle(
            _sample_bench_doc(env="host"),
            self.gates_17,
            requested_env="host",
            env_probe=self.probe,
            commit="deadbeef",
            max_rss_mib=200.0,
        )
        report, failures = bench.evaluate_and_check(host_bundle, self.gates_17, max_rss_mib=200.0)
        self.assertEqual(failures, [])
        by_id = {r["id"]: r for r in report["results"]}
        self.assertEqual(by_id["server_2core_scaling_ratio"]["verdict"], "PASS(host)")
        self.assertEqual(by_id["server_hotpath_heap_allocs_per_pkt"]["verdict"], "PASS(host)")
        self.assertEqual(by_id["server_2core_gbps"]["verdict"], "BLOCKED(env:host<real-vps)")

        vps_bundle = bench.build_gate_bundle(
            _sample_bench_doc(env="real-vps"),
            self.gates_17,
            requested_env="real-vps",
            env_probe=self.probe,
            commit="deadbeef",
            max_rss_mib=200.0,
        )
        vps_report, vps_failures = bench.evaluate_and_check(
            vps_bundle, self.gates_17, max_rss_mib=200.0
        )
        self.assertEqual(vps_failures, [])
        vps_by_id = {r["id"]: r for r in vps_report["results"]}
        self.assertEqual(vps_by_id["server_2core_gbps"]["verdict"], "PASS(real-vps)")

    def test_refuses_real_vps_without_confirm_and_in_ci(self) -> None:
        with self.assertRaises(ValueError):
            bench.validate_env_claim("real-vps", confirm_real_vps=False, environ={})
        with self.assertRaises(ValueError):
            bench.validate_env_claim("baremetal", confirm_real_vps=False, environ={})
        with self.assertRaises(ValueError):
            bench.validate_env_claim(
                "real-vps", confirm_real_vps=True, environ={"GITHUB_ACTIONS": "true"}
            )
        with self.assertRaises(ValueError):
            bench.validate_env_claim("real-vps", confirm_real_vps=True, environ={"CI": "true"})
        bench.validate_env_claim("real-vps", confirm_real_vps=True, environ={})
        bench.validate_env_claim("host", confirm_real_vps=False, environ={"CI": "true"})

    def test_netns_env_preserves_scaling_host_env_and_blocks_vps_gbps(self) -> None:
        bundle = bench.build_gate_bundle(
            _sample_bench_doc(env="netns"),
            self.gates_17,
            requested_env="netns",
            env_probe=self.probe,
            commit="abc1234",
            max_rss_mib=200.0,
        )
        report, failures = bench.evaluate_and_check(bundle, self.gates_17, max_rss_mib=200.0)
        self.assertEqual(failures, [])
        by_id = {r["id"]: r for r in report["results"]}
        self.assertEqual(by_id["server_hotpath_heap_allocs_per_pkt"]["verdict"], "PASS(netns)")
        self.assertEqual(by_id["server_2core_scaling_ratio"]["verdict"], "PASS(host)")
        self.assertEqual(by_id["server_2core_gbps"]["verdict"], "BLOCKED(env:netns<real-vps)")

    def test_negative_alloc_and_scaling_regressions_fail(self) -> None:
        bad_doc = _sample_bench_doc(
            env="real-vps", allocs=0.01, pps1=1_000_000.0, pps2=1_500_000.0, gbps2=1.8
        )
        bundle = bench.build_gate_bundle(
            bad_doc,
            self.gates_17,
            requested_env="real-vps",
            env_probe=self.probe,
            commit="bad",
            max_rss_mib=200.0,
        )
        report, failures = bench.evaluate_and_check(bundle, self.gates_17, max_rss_mib=200.0)
        by_id = {r["id"]: r for r in report["results"]}
        self.assertEqual(by_id["server_hotpath_heap_allocs_per_pkt"]["status"], "FAIL")
        self.assertEqual(by_id["server_2core_scaling_ratio"]["status"], "FAIL")
        self.assertEqual(by_id["server_2core_gbps"]["status"], "FAIL")
        self.assertGreaterEqual(len(failures), 3)

    def test_rss_budget_guard_200_mib(self) -> None:
        ok_bundle = bench.build_gate_bundle(
            _sample_bench_doc(vm_hwm_mib=18.5),
            self.gates_15,
            requested_env="host",
            env_probe=self.probe,
            commit="ok",
            max_rss_mib=200.0,
        )
        _, ok_failures = bench.evaluate_and_check(ok_bundle, self.gates_15, max_rss_mib=200.0)
        self.assertEqual(ok_failures, [])

        bad_bundle = bench.build_gate_bundle(
            _sample_bench_doc(vm_hwm_mib=245.0),
            self.gates_15,
            requested_env="host",
            env_probe=self.probe,
            commit="oom",
            max_rss_mib=200.0,
        )
        _, bad_failures = bench.evaluate_and_check(bad_bundle, self.gates_15, max_rss_mib=200.0)
        self.assertTrue(any("memory_rss_budget" in f for f in bad_failures))

    def test_select_netns_wrapper_priority(self) -> None:
        self.assertEqual(bench.select_netns_wrapper(True, False, False), [])
        self.assertEqual(
            bench.select_netns_wrapper(False, True, True), ["unshare", "-Urn", "--"]
        )
        self.assertEqual(
            bench.select_netns_wrapper(False, False, True), ["sudo", "-n", "unshare", "-n", "--"]
        )
        self.assertIsNone(bench.select_netns_wrapper(False, False, False))

    def test_cli_end_to_end_with_fake_bench_binary(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = pathlib.Path(tmp)
            fake_bin = tmp_path / "fake_dataplane_bench.py"
            payload = json.dumps(_sample_bench_doc(env="host"))
            fake_bin.write_text(f"#!/usr/bin/env python3\nprint({payload!r})\n", encoding="utf-8")
            fake_bin.chmod(fake_bin.stat().st_mode | stat.S_IXUSR)

            out_json = tmp_path / "out.json"
            out_md = tmp_path / "out.md"
            rc = bench.main(
                [
                    "--env",
                    "host",
                    "--dataplane-bench-bin",
                    str(fake_bin),
                    "--gates",
                    str(bench.DEFAULT_GATES),
                    "--output",
                    str(out_json),
                    "--markdown",
                    str(out_md),
                    "--evaluate-gates",
                ]
            )
            self.assertEqual(rc, 0)
            self.assertTrue(out_json.is_file())
            self.assertTrue(out_md.is_file())
            written = json.loads(out_json.read_text(encoding="utf-8"))
            self.assertEqual(written["env"], "host")
            self.assertIn("server_2core_gbps", written["all_metrics"])
            self.assertIn("server_hotpath_heap_allocs_per_pkt", written["metrics"])
            md_text = out_md.read_text(encoding="utf-8")
            self.assertIn("PASS(host)", md_text)


if __name__ == "__main__":
    unittest.main()
