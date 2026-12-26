#!/usr/bin/env python3
"""Synthetic R57 diagnostic attribution tests, no network/root required."""
import unittest
from multipath_check import r57_exec_id, r57_pto_trace


def event(conn, t, direction="out"):
    return {"kind": "r57.exec_connection", "conn": conn, "t": t, "direction": direction}


def line(conn, seconds, text="decision"):
    return (f"1970-01-01T00:00:{seconds}Z TRACE drive{{id=7 stable_id={conn}}}: "
            f"nexus_r57: R57_PTO {text} path_id=1\n")


class Attribution(unittest.TestCase):
    def test_exec_id_only_in_expected_endpoint_and_launch_window(self):
        events = [event(1, 900), event(2, 1050, "in"), event(12, 1100), event(3, 3100)]
        self.assertEqual(r57_exec_id(events, "out", 1000, 2000, 3000)[0], 12)
        self.assertEqual(r57_exec_id(events, "in", 1000, 2000, 3000)[0], 2)
        self.assertIsNone(r57_exec_id(events + [event(13, 1900)], "out", 1000, 2000, 3000)[0])
        self.assertIsNone(r57_exec_id([event(12, 2100)], "out", 1000, 2000, 3000)[0])
        self.assertIsNone(r57_exec_id([], "out", 1000, 2000, 3000)[0])

    def test_filter_exact_id_and_both_utc_boundaries_before_caps(self):
        noise = [line(123, "02.100000")] * 200
        lines = noise + [line(12, "01.999999"), line(12, "02.000000"),
                         line(12, "03.000000"), line(12, "03.000001")]
        trace = r57_pto_trace(lines, 12, 2_000_000, 3_000_000)
        self.assertEqual(trace["first"], [lines[-3].rstrip(), lines[-2].rstrip()])
        self.assertEqual(trace["last"], [])
        self.assertEqual(trace["status"], "CAPTURED")
        self.assertEqual(r57_pto_trace(noise, 12, 2_000_000, 3_000_000)["status"], "NOT_CAPTURED")
        self.assertEqual(r57_pto_trace(lines, None, 2_000_000, 3_000_000)["status"], "NOT_CAPTURED")

    def test_cap_and_reject_unusable_timestamp_or_span(self):
        matched = [line(12, "02.500000", str(i)) for i in range(80)]
        invalid = "invalid TRACE drive{id=7 stable_id=12}: R57_PTO decision"
        no_span = "1970-01-01T00:00:02.5Z TRACE stable_id=12 R57_PTO fake"
        trace = r57_pto_trace(matched + [invalid, no_span], 12, 2_000_000, 3_000_000)
        self.assertEqual(trace["first"], [s.rstrip() for s in matched[:48]])
        self.assertEqual(trace["last"], [s.rstrip() for s in matched[-16:]])
        self.assertEqual(trace["unparsed_matching"], 1)


if __name__ == "__main__":
    unittest.main()
