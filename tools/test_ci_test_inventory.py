#!/usr/bin/env python3
from pathlib import Path
import unittest
import hashlib
from unittest.mock import patch

from ci_test_inventory import evaluate, inventory, selected_targets


def metadata(targets, features=None):
    return {"version": 1, "workspace_members": ["a"], "workspace_default_members": ["a"],
            "packages": [{"id": "a", "name": "a", "features": features or {},
                          "targets": [
                              {"kind": ["test"], "name": name, "src_path": f"/fixture/{name}.rs",
                               "test": True, "required-features": required}
                              for name, required in targets]}]}


def script(args, name="L1 纯逻辑"):
    return f'step "{name}" cargo test {args}\n'


class InventoryTests(unittest.TestCase):
    def test_new_unassigned_target_is_not_covered_by_compile_only(self):
        data = metadata([("old", []), ("new", [])])
        report = evaluate(data, script("-p a --test old") + script("--no-run", "编译测试"), "", Path("/fixture"))
        self.assertEqual(report["assigned"], [{"package":"a","target":"old","lanes":["l1-core"]}])
        self.assertEqual(report["unassigned"], [{"package":"a","target":"new"}])
        self.assertEqual(report["compile_only"], [{"package":"a","target":"new","lanes":["build"]}])

    def test_renamed_target_and_unsupported_selection_fail_closed(self):
        data = metadata([("new", [])])
        for args in ("-p a --test old", "-p departed --test new", "-p a --test",
                     "-p a --exclude b", '"${UNKNOWN[@]}"'):
            with self.subTest(args=args), self.assertRaises(ValueError):
                evaluate(data, script(args), "", Path("/fixture"))

    def test_actual_package_and_array_selectors(self):
        data = metadata([("old", []), ("new", [])])
        src = 'L2_SIM_A=(--test old)\nstep "L2 仿真场景 A" cargo test "${L2_SIM_A[@]}" -- sim\n'
        report = evaluate(data, src, "jobs:\n  smoke:\n    steps:\n      - run: cargo test -p a\n", Path("/fixture"))
        self.assertEqual(report["unassigned"], [])
        self.assertEqual(report["assigned"][1]["lanes"], ["l2-sim-a","smoke"])

    def test_features_and_test_flag_fail_closed(self):
        data=metadata([("default_test", []), ("gated", ["lab"]), ("off", [])], {"lab":[]})
        data["packages"][0]["targets"][2]["test"] = False
        packages,default,tests = inventory(data)
        selected,_ = selected_targets(["-p","a"], packages,default,tests)
        self.assertEqual(selected, {("a","default_test")})
        selected,_ = selected_targets(["-p","a","--features","a/lab"], packages,default,tests)
        self.assertEqual(selected, {("a","default_test"),("a","gated")})
        selected,_ = selected_targets(["-p","a","--test","off"], packages,default,tests)
        self.assertEqual(selected, {("a","off")})

    def test_malformed_metadata(self):
        for bad in (metadata([("x", []), ("x", [])]), {"version":1}, {"version":2}):
            with self.assertRaises((ValueError,KeyError)):
                inventory(bad)

    def test_audited_ignore_requires_exact_identity(self):
        data = metadata([("ignored", [])])
        key = ("a","ignored")
        audit = {key: ("ignored.rs", hashlib.sha256(b"audited").hexdigest(), "only ignored")}
        with patch("ci_test_inventory.IGNORED", audit):
            with patch.object(Path, "read_bytes", return_value=b"audited"):
                report=evaluate(data,"","",Path("/fixture"))
                self.assertEqual(report["unassigned"], [])
                self.assertEqual(report["audited_ignored"], [{"package":"a","target":"ignored","reason":"only ignored"}])
            with patch.object(Path, "read_bytes", return_value=b"changed"), self.assertRaises(ValueError):
                evaluate(data,"","",Path("/fixture"))

    def test_unknown_conditional_array_fails(self):
        data=metadata([("old", []), ("new", [])])
        source='L2_SIM_A=(--test old)\nif false; then\n  L2_SIM_A+=(--test new)\nfi\n'
        with self.assertRaises(ValueError):
            evaluate(data,source,"",Path("/fixture"))

    def test_informational_workflow_step_does_not_cover_target(self):
        data=metadata([("network", [])])
        workflow='jobs:\n  ci-test:\n    steps:\n      - name: informational\n        continue-on-error: true\n        run: cargo test -p a --test network -- --ignored\n'
        self.assertEqual(evaluate(data,"",workflow,Path("/fixture"))["unassigned"],
                         [{"package":"a","target":"network"}])


if __name__ == "__main__":
    unittest.main()
