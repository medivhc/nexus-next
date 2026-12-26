# covers: R403 F403-1, F403-2
# covers: R409 F409-1
import pathlib
import sys
import unittest

TOOLS_DIR = pathlib.Path(__file__).resolve().parent
if str(TOOLS_DIR) not in sys.path:
    sys.path.insert(0, str(TOOLS_DIR))

import bench_vs_easytier_mihomo as bench_eval
import mesh_v2_nat_idle_bench as nat_idle


class MeshV2NatIdleBenchTest(unittest.TestCase):
    def setUp(self) -> None:
        gates_path = TOOLS_DIR.parent / "docs" / "measurements" / "mesh-v2-gates.json"
        self.gates_doc = bench_eval.load_gates(gates_path)

    def _eval_metric(self, gate_id: str, metric: dict[str, object]) -> dict[str, object]:
        bundle = {"env": "netns", "metrics": {gate_id: metric}}
        report = bench_eval.evaluate_measurements(self.gates_doc, bundle)
        for row in report["results"]:
            if row["id"] == gate_id:
                return row
        self.fail(f"{gate_id} missing from evaluation report")

    def test_detect_direct_by_relay_bytes(self) -> None:
        self.assertTrue(nat_idle.detect_direct_by_relay_bytes(1_048_576, 32_768))
        self.assertFalse(nat_idle.detect_direct_by_relay_bytes(1_048_576, 1_100_000))
        self.assertFalse(nat_idle.detect_direct_by_relay_bytes(0, 0))

    def test_is_tls_client_hello(self) -> None:
        self.assertTrue(nat_idle.is_tls_client_hello(b"\x16\x03\x01\x00\x50\x01\x00\x00"))
        self.assertFalse(nat_idle.is_tls_client_hello(b"\x16\x03\x03\x00\x50\x02\x00\x00"))
        self.assertFalse(nat_idle.is_tls_client_hello(b"GET / HTTP/1.1"))

    def test_nat_delta_pass_and_fail(self) -> None:
        pass_m = nat_idle.compute_nat_delta_metric(
            {"cone_cone": True, "restricted_cone": True, "symmetric_cone": True, "symmetric_symmetric": False},
            {"cone_cone": True, "restricted_cone": True, "symmetric_cone": False, "symmetric_symmetric": False},
        )
        self.assertEqual(pass_m["value"], 25.0)
        self.assertEqual(self._eval_metric("mesh_nat_punch_rate_delta", pass_m)["verdict"], "PASS(netns)")

        fail_m = nat_idle.compute_nat_delta_metric(
            {"cone_cone": True, "restricted_cone": False},
            {"cone_cone": True, "restricted_cone": True},
        )
        self.assertEqual(fail_m["value"], -50.0)
        self.assertTrue(self._eval_metric("mesh_nat_punch_rate_delta", fail_m)["verdict"].startswith("FAIL"))

    def test_idle_tls_pass_and_fail(self) -> None:
        pass_m = nat_idle.compute_idle_tls_metric(0, 60.0)
        self.assertEqual(self._eval_metric("mobile_idle_tls_handshakes_per_hour", pass_m)["verdict"], "PASS(netns)")

        fail_m = nat_idle.compute_idle_tls_metric(1, 60.0)
        self.assertEqual(fail_m["value"], 60.0)
        self.assertTrue(self._eval_metric("mobile_idle_tls_handshakes_per_hour", fail_m)["verdict"].startswith("FAIL"))

    def test_dual_nat_topology_has_distinct_wan_gateways(self) -> None:
        self.assertIn("NA", nat_idle.NS)
        self.assertIn("NC", nat_idle.NS)
        self.assertIn("W", nat_idle.NS)
        self.assertEqual(len(set(nat_idle.WAN_IP.values())), 3)
        self.assertNotEqual(nat_idle.LAN_NET["A"], nat_idle.LAN_NET["C"])


if __name__ == "__main__":
    unittest.main()
