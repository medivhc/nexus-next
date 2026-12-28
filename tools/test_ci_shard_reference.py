#!/usr/bin/env python3
import unittest
import ci_shard_reference as r

class Tests(unittest.TestCase):
    def test_cargo_observation_keeps_filter_and_targets(self):
        argv=["cargo","test","--quiet","--test","drive_sync","--","real"]
        self.assertEqual(r.observe(argv),["cargo","test","--test","drive_sync","--message-format=json","--","real"])
        self.assertEqual(r.observe(argv,True),["cargo","test","--test","drive_sync","--no-run","--message-format=json"])
        self.assertEqual(argv,["cargo","test","--quiet","--test","drive_sync","--","real"])
    def test_compilation_no_execution(self):
        argv=["cargo","test","--no-run","--quiet","--test","drive_sync"]
        self.assertEqual(r.observe(argv),["cargo","test","--no-run","--test","drive_sync","--message-format=json"])
        with self.assertRaises(RuntimeError): r.observe(argv,True)
    def test_exact_worker_marker_and_test_harness(self):
        art,runs,markers=r.parse([
            '{"reason":"compiler-artifact","executable":"/some/file","fresh":true}',
            '{"reason":"compiler-artifact","executable":null,"fresh":true}',
            "     Running tests/example.rs (target/debug/deps/example-123)",
            "test case::sim ... ok",
            "test other::sim ... ignored, not supported",
            "test result: ok. 1 passed; 0 failed; 1 ignored; 0 measured",
            "PASS: fixture",
        ])
        self.assertEqual(len(art),1)
        self.assertEqual(runs[0]["tests"],{"case::sim":"ok","other::sim":"ignored"})
        self.assertEqual(runs[0]["summary"],[1,1])
        self.assertEqual(markers,["PASS: fixture"])
    def test_duplicate_receipt_rejected(self):
        with self.assertRaises(RuntimeError):
            r.parse(["Running tests/a.rs (target/debug/deps/a)", "test a ... ok","test a ... ok"])
    def test_unknown_command_rejected(self):
        with self.assertRaises(RuntimeError): r.observe(["cargo","run","--quiet"])
    def test_missing_harness_rejected(self):
        with self.assertRaises(RuntimeError): r.parse(["test a ... ok"])
    def test_duplicate_summary_rejected(self):
        with self.assertRaises(RuntimeError): r.parse(["Running tests/a.rs (target/debug/deps/a)", "test result: ok. 0 passed; 0 failed; 0 ignored;", "test result: ok. 0 passed; 0 failed; 0 ignored;"])

    def test_inventory_order_only_preserved(self):
        a={"executable":"/target/a","listed":["a::sim"],"ignored":[],"cwd":"/pkg","args":["sim"]}
        b={"executable":"/target/b","listed":["b::sim"],"ignored":[],"cwd":"/pkg","args":["sim"]}
        runs=[{"exe":"/target/b","tests":{"b::sim":"ok"},"summary":[1,0]},
              {"exe":"/target/a","tests":{"a::sim":"ok"},"summary":[1,0]}]
        result=r.inventory_check([a,b],[b,a],runs)
        self.assertTrue(result["equal"])
        self.assertTrue(result["order_only"])
        self.assertNotEqual(result["before_order"],result["after_order"])
        self.assertEqual(result["actual_runs"][0]["executable_id"],r.hash_json("/target/b"))
    def test_actual_inventory_drift_not_order_only(self):
        a={"executable":"/target/a","listed":["a::sim"],"ignored":[],"cwd":"/pkg","args":["sim"]}
        altered=dict(a,listed=["other::sim"])
        result=r.inventory_check([a],[altered],[])
        self.assertFalse(result["equal"])
        self.assertFalse(result["order_only"])
        self.assertEqual(result["differences"][0]["different_fields"],["listed"])
        self.assertNotIn("other::sim",str(result))
    def test_missing_inventory_not_order_only(self):
        a={"executable":"/target/a","listed":[],"ignored":[],"cwd":"/pkg","args":[]}
        result=r.inventory_check([a],[],[])
        self.assertFalse(result["equal"])
        self.assertEqual(result["missing"],[r.hash_json("/target/a")])
    def test_duplicate_inventory_rejected(self):
        a={"executable":"/target/a","listed":[],"ignored":[],"cwd":"/pkg","args":[]}
        with self.assertRaises(RuntimeError):r.inventory_check([a,a],[a],[])
    def test_changed_ignored_filter_cwd_rejected(self):
        a={"executable":"/target/a","listed":["case"],"ignored":[],"cwd":"/pkg","args":[]}
        altered=dict(a,ignored=["case"],cwd="/other",args=["sim"])
        result=r.inventory_check([a],[altered],[])
        self.assertFalse(result["equal"])
        self.assertEqual(result["differences"][0]["different_fields"],["args","cwd","ignored"])
if __name__=="__main__":unittest.main()
