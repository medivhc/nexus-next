import unittest
from collections import deque
from types import SimpleNamespace
from multipath_check import Ticker


class GapDiagnosticTests(unittest.TestCase):
    def fixture(self, arrivals, source_ns, wall_ns):
        tick = Ticker.__new__(Ticker)
        tick.arrivals = arrivals
        tick.samples = deque(((a, w, src, i) for i, (a, w, src)
                              in enumerate(zip(arrivals, wall_ns, source_ns), 1)),
                             maxlen=4096)
        return tick

    def test_sender_gap_and_arrival_only_are_distinct(self):
        origin = 1800000000000000000
        tick = self.fixture([1.02, 1.27, 1.52],
                            [origin, origin + 20_000_000, origin + 270_000_000],
                            [origin + 10_000_000, origin + 260_000_000, origin + 510_000_000])
        gaps = tick.gaps(1, 1.6)
        evidence = tick.gap_diagnostic(1, 1.6, .01, .02, gaps)
        self.assertEqual(evidence["status"], "CAPTURED")
        rows = [r for r in evidence["largest_gaps"] if r["kind"] == "interior"]
        self.assertEqual([r["sender_gap_ms"] for r in rows], [20.0, 250.0])
        self.assertEqual([r["arrival_gap_ms"] for r in rows], [250.0, 250.0])
        self.assertEqual([r["relative_age_change_ms"] for r in rows], [230.0, 0.0])
        self.assertGreater(max(gaps), .2)

    def test_boundary_and_missing_source_not_attributed(self):
        tick = self.fixture([0.99, 1.26, 1.28], [None, None, 1800000000000000000],
                            [0, 10, 20])
        evidence = tick.gap_diagnostic(1, 1.3, 0, 0, tick.gaps(1, 1.3))
        self.assertEqual(evidence["largest_gaps"][0]["kind"], "window_start")
        self.assertNotIn("sender_gap_ms", evidence["largest_gaps"][0])
        self.assertEqual(evidence["paired_samples"], 2)
        self.assertEqual(evidence["parsed_source_timestamps"], 1)

    def test_empty_window(self):
        tick = self.fixture([], [], [])
        evidence = tick.gap_diagnostic(1, 7, 0, 0, tick.gaps(1, 7))
        self.assertEqual(evidence["largest_gaps"], [
            {"start_offset_ms": 0, "arrival_gap_ms": 6000, "kind": "empty_window"}])

    def test_late_append_and_unpaired_sample(self):
        tick = self.fixture([1.1, 1.2], [None, None], [10, 20])
        gaps = tick.gaps(1, 2)
        tick.arrivals.append(1.5)
        result = tick.gap_diagnostic(1, 2, 0, 0, gaps)
        self.assertEqual(result["status"], "GATE_SNAPSHOT_CHANGED")
        self.assertEqual(result["arrivals"], 3)
        self.assertEqual(result["paired_samples"], 2)

    def test_reader_retains_only_numeric_fixture_timestamp(self):
        tick = Ticker.__new__(Ticker)
        tick.proc = SimpleNamespace(stdout=iter(["prompt NXT1800000000000000000\n",
             "NXT1800000000000000000\r\n", "NXTnot-a-timestamp\n"]))
        tick.marker = "NXT"
        tick.diagnostic = True
        tick.samples = deque(maxlen=4096)
        tick.arrivals = []
        tick._read()
        self.assertEqual(len(tick.arrivals), 2)
        self.assertEqual([s[2] for s in tick.samples], [1800000000000000000, None])
        self.assertEqual([s[3] for s in tick.samples], [1, 2])

    def test_default_observer_does_not_capture(self):
        tick = Ticker.__new__(Ticker)
        tick.proc = SimpleNamespace(stdout=iter(["NXT1800000000000000000\n"]))
        tick.marker = "NXT"
        tick.diagnostic = False
        tick.samples = None
        tick.arrivals = []
        tick._read()
        self.assertEqual(len(tick.arrivals), 1)
        self.assertIsNone(tick.samples)


if __name__ == "__main__":
    unittest.main()
