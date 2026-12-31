"""Unit evidence for bounded, fail-closed capture-flow queries (no Android device)."""
import unittest
from unittest.mock import Mock, call

from android_remote_management_e2e import flow_tail, flow_window


def page(boot, next_sequence, ids, *, gap=False):
    return {"state": {"flows": {"next_cursor": f"{boot}:{next_sequence}", "gap": gap,
                               "flows": [{"flow_id": i} for i in ids]}}}


class FlowWindowTests(unittest.TestCase):
    def test_tail_then_forward_multiple_pages_and_fixed_end(self):
        # Capture before the probe. The target can add unrelated records
        # between the fixed end snapshot and our page reads.
        admin = Mock(side_effect=[
            page(17, 60, [60]), page(17, 170, [170]),
            page(17, 160, range(61, 161)), page(17, 177, range(161, 178)),
        ])
        start, end = flow_tail(admin), flow_tail(admin)
        rows = flow_window(admin, start, end)
        self.assertEqual([row["flow_id"] for row in rows], list(range(61, 171)))
        self.assertEqual(admin.call_args_list, [
            call("manage", "state", "phone", "--view", "flows", "--limit", "1"),
            call("manage", "state", "phone", "--view", "flows", "--limit", "1"),
            call("manage", "state", "phone", "--view", "flows", "--limit", "100", "--cursor", "17:60"),
            call("manage", "state", "phone", "--view", "flows", "--limit", "100", "--cursor", "17:160"),
        ])

    def test_gap_and_restart_fail_without_retry(self):
        for result in (page(17, 120, range(111, 121), gap=True),
                       page(18, 65, range(61, 66))):
            with self.subTest(result=result):
                admin = Mock(return_value=result)
                with self.assertRaises(AssertionError):
                    flow_window(admin, (17, 60), (17, 121))
                self.assertEqual(admin.call_count, 1)
        admin = Mock()
        with self.assertRaises(AssertionError):
            flow_window(admin, (17, 60), (18, 121))
        admin.assert_not_called()

    def test_truncated_or_stalled_cursor_fails(self):
        for result in (page(17, 65, [61, 62, 64, 65]),  # missing row
                       page(17, 60, []),                 # no progress
                       page(17, 65, [61, 62, 62, 64, 65])):  # duplicate
            with self.subTest(result=result):
                admin = Mock(return_value=result)
                with self.assertRaises(AssertionError):
                    flow_window(admin, (17, 60), (17, 65))
                self.assertEqual(admin.call_count, 1)

    def test_window_cap_fails_closed(self):
        admin = Mock(side_effect=[page(17, 100, range(1, 101)),
                                  page(17, 200, range(101, 201)),
                                  page(17, 300, range(201, 301))])
        with self.assertRaises(AssertionError):
            flow_window(admin, (17, 0), (17, 301))
        self.assertEqual(admin.call_count, 3)


if __name__ == "__main__":
    unittest.main()
