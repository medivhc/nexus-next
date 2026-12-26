#!/usr/bin/env python3
import json
import unittest
from tools import r57_diagnostic_trials as r57
from unittest.mock import patch


def valid_record(first="link1", pause=0.08):
    second = "link2" if first == "link1" else "link1"
    return {"rate1_mbit": 0, "rate2_mbit": 0, "rtt_ms": 20, "rtt2_ms": 20,
            "failover": [{"cut": first, "max_pause_s": pause, "alive": True},
                         {"cut": second, "max_pause_s": 0.02, "alive": True}]}


class DiagnosticTests(unittest.TestCase):
    def test_redact_every_identity_and_only_keep_timing_flags(self):
        timing = {"cut": "link1", "measured_start_utc_us": 2_000_000, "measured_end_utc_us": 3_000_000,
                  "max_pause_s": 1.612, "alive": True, "pre_cut_link_bytes_1s": {"link1": 20, "secret-ip": 5}}
        exec_info = {"status": "CAPTURED", "conn": 987654321, "snapshots": [{"conn": 987654321,
            "paths": [{"id": "secret-path", "local": "10.81.1.1", "remote": "private-host",
                       "selected": True, "rtt_us": 20000}]}]}
        lines = [
            "1970-01-01T00:00:02.100000Z TRACE drive{stable_id=987654321 token=private-token}: nexus_r57: R57_PTO decision path_id=123 pto_count=1 in_flight=4096 oldest_ms=Some(90) healthy_alternate=true",
            "1970-01-01T00:00:02.200000Z TRACE drive{stable_id=987654321}: nexus_r57: R57_PTO path path_id=456 failed_path=123 validated=true cid=true abandoned=false available=true pto_count=0 rx_bytes=55 tx_bytes=66 remote=secret-host",
            "1970-01-01T00:00:03.200000Z TRACE drive{stable_id=987654321}: nexus_r57: R57_PTO decision path_id=123 healthy_alternate=false",
        ]
        raw = "\n".join("R57 round 1 " + label + ": " + json.dumps(data) for label, data in [
            ("failover timing", timing), ("laptop exec connection", exec_info),
            ("laptop bounded PTO trace", {"status": "CAPTURED", "first": lines, "unparsed_matching": 0}),
            ("home final path events", [{"remote": "private-address"}])])
        out = r57.parse_output(raw)
        encoded = json.dumps(out)
        for secret in ("987654321", "private", "secret", "10.81.1.1", "measured_start_utc_us", "2000000"):
            self.assertNotIn(secret, encoded)
        events = out[0]["endpoints"]["laptop"]["pto"]["events"]
        self.assertEqual(len(events), 2)
        self.assertEqual(events[0]["since_cut_ms"], 100)
        self.assertEqual(events[0]["oldest_ms"], 90)
        self.assertTrue(events[0]["reinjection_requested"])
        self.assertEqual(events[1]["failed_path"], events[0]["path_id"])
        self.assertTrue(events[1]["validated"])
        self.assertTrue(events[1]["cid"])
        self.assertEqual(out[0]["endpoints"]["home"]["pto"]["status"], "NOT_CAPTURED")

    def test_inventory_retains_failures_and_all_six_independent_attempts(self):
        calls, checkpoints = [], []
        def trial(link, run):
            calls.append((link, run))
            return r57.outcome(link, run, 1 if run == 2 else 0,
                               valid_record(link, 1.612 if run == 2 else .08), "", "completed", True)
        rows = r57.inventory(trial, lambda rows: checkpoints.append([row["status"] for row in rows]), preflight=set)
        self.assertEqual(calls, r57.PLANNED)
        self.assertEqual([row["status"] for row in rows], ["PASS", "FAIL", "PASS"]*2)
        self.assertEqual(checkpoints[0], ["NOT_RUN"]*6)
        self.assertEqual(len(checkpoints), 7)

    def test_missing_or_inconsistent_record_cannot_pass(self):
        self.assertEqual(r57.outcome("link1", 1, 0, None, "")["status"], "FAIL")
        self.assertEqual(r57.outcome("link1", 1, 0, valid_record("link2"), "")["status"], "FAIL")
        self.assertEqual(r57.outcome("link1", 1, 0, valid_record(pause=1.001), "")["status"], "FAIL")
        self.assertEqual(r57.outcome("link1", 1, 1, valid_record(), "")["status"], "FAIL")

    def test_unclean_timeout_preserves_inventory_and_stops(self):
        rows = r57.inventory(lambda link, run: r57.outcome(link, run, -9, None, "", "timeout", False), lambda _: None, preflight=set)
        self.assertEqual([row["status"] for row in rows], ["TIMEOUT"]+["NOT_RUN"]*5)

    def test_existing_namespace_preflight_does_not_run_or_clean(self):
        calls, checkpoints = [], []
        rows = r57.inventory(lambda *args: calls.append(args),
                             lambda rows: checkpoints.append([row["status"] for row in rows]),
                             preflight=lambda: {"nxma1234"})
        self.assertEqual(calls, [])
        self.assertEqual([row["status"] for row in rows], ["NOT_RUN"]*6)
        self.assertEqual(checkpoints, [["NOT_RUN"]*6])
        with patch.object(r57.tempfile, "TemporaryDirectory") as tmp, \
             patch.object(r57, "namespace_names", return_value={"nxma1234"}), \
             patch.object(r57.subprocess, "Popen") as popen, \
             patch.object(r57, "cleanup_timeout") as cleanup:
            tmp.return_value.__enter__.return_value = "/unused"
            with self.assertRaises(RuntimeError):
                r57.run_trial("test", "test", "link1", 1)
            popen.assert_not_called()
            cleanup.assert_not_called()

if __name__ == "__main__":
    unittest.main()
