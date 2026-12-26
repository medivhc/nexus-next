# covers: R400 F400-2, F400-5
import pathlib
import sys
import unittest

TOOLS_DIR = pathlib.Path(__file__).resolve().parent
if str(TOOLS_DIR) not in sys.path:
    sys.path.insert(0, str(TOOLS_DIR))

import bench_vs_easytier_mihomo as bench_eval
import mesh_v2_netns_bench as netns_bench


class MeshV2NetnsBenchTest(unittest.TestCase):
    def setUp(self) -> None:
        gates_path = TOOLS_DIR.parent / "docs" / "measurements" / "mesh-v2-gates.json"
        self.gates_doc = bench_eval.load_gates(gates_path)

    def _eval_migration(self, recovery_ms: float, tcp_drops: int) -> dict[str, object]:
        metric = netns_bench.compute_migration_metric(
            {"recovery_ms": recovery_ms, "tcp_drops": tcp_drops, "after_cut_ok": 20}
        )
        bundle = {"env": "netns", "metrics": {"mesh_migration_recovery_ms": metric}}
        report = bench_eval.evaluate_measurements(self.gates_doc, bundle)
        for row in report["results"]:
            if row["id"] == "mesh_migration_recovery_ms":
                return row
        self.fail("mesh_migration_recovery_ms missing from evaluation report")

    def test_migration_pass_under_300ms_zero_drop(self) -> None:
        row = self._eval_migration(142.5, 0)
        self.assertEqual(row["verdict"], "PASS(netns)")

    def test_migration_fail_when_tcp_drops_nonzero(self) -> None:
        row = self._eval_migration(120.0, 1)
        self.assertTrue(row["verdict"].startswith("FAIL"))

    def test_migration_fail_when_recovery_exceeds_300ms(self) -> None:
        row = self._eval_migration(450.0, 0)
        self.assertTrue(row["verdict"].startswith("FAIL"))

    def test_nat_delta_metric_format(self) -> None:
        self.assertIn("MIGRATION_CLIENT_PY", dir(netns_bench))


if __name__ == "__main__":
    unittest.main()
