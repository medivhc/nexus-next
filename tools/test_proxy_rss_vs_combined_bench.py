# covers: R400 F400-2, F400-5
import pathlib
import sys
import tempfile
import unittest

TOOLS_DIR = pathlib.Path(__file__).resolve().parent
if str(TOOLS_DIR) not in sys.path:
    sys.path.insert(0, str(TOOLS_DIR))

import bench_vs_easytier_mihomo as bench_eval
import proxy_rss_vs_combined_bench as rss_bench


class ProxyRssBenchTest(unittest.TestCase):
    def setUp(self) -> None:
        gates_path = TOOLS_DIR.parent / "docs" / "measurements" / "mesh-v2-gates.json"
        self.gates_doc = bench_eval.load_gates(gates_path)

    def test_generate_100k_rules_yaml(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            p = pathlib.Path(td) / "rules.yaml"
            count = rss_bench.generate_mihomo_yaml(p)
            self.assertEqual(count, 100_000)
            text = p.read_text(encoding="utf-8")
            self.assertIn("DOMAIN-SUFFIX,s49999.example.net,DIRECT", text)
            self.assertIn("DOMAIN,exact-39999.svc.test,DIRECT", text)
            self.assertIn("DOMAIN-KEYWORD,keyword-99,REJECT", text)

    def test_rss_ratio_pass_and_fail_evaluation(self) -> None:
        ok_bundle = rss_bench.build_rss_bundle(30.0, 0.43, 45.0, 25.0)
        ok_report = bench_eval.evaluate_measurements(self.gates_doc, ok_bundle)
        ok_row = next(r for r in ok_report["results"] if r["id"] == "proxy_rss_ratio_vs_combined")
        self.assertEqual(ok_row["verdict"], "PASS(host)")

        bad_bundle = rss_bench.build_rss_bundle(50.0, 0.43, 40.0, 20.0)
        bad_report = bench_eval.evaluate_measurements(self.gates_doc, bad_bundle)
        bad_row = next(r for r in bad_report["results"] if r["id"] == "proxy_rss_ratio_vs_combined")
        self.assertTrue(bad_row["verdict"].startswith("FAIL"))


if __name__ == "__main__":
    unittest.main()
