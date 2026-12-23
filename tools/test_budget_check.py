#!/usr/bin/env python3
"""budget_check.py 的单测（python3 -m unittest discover -s tools -p 'test_budget_check.py'）。"""
import pathlib
import sys
import unittest

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
import budget_check  # noqa: E402


class BudgetCheckTest(unittest.TestCase):
    def test_repo_config_is_valid(self):
        config = budget_check.load_config(budget_check.DEFAULT_CONFIG)
        ids = {item["id"] for item in config["artifacts"] + config["benchmarks"]}
        self.assertIn("wasm_gzip", ids)
        self.assertEqual(config["artifacts"][0]["max_bytes"], 1310720)

    def test_self_test(self):
        budget_check.self_test()


if __name__ == "__main__":
    unittest.main()
