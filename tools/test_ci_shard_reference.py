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
if __name__=="__main__":unittest.main()
