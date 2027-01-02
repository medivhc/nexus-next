import unittest
import xml.etree.ElementTree as ET
from unittest.mock import Mock
from android_registered_source_e2e import parse_receipt, fixture_counts, JOBS, scroll_confirmation

class RegisteredFixtureEvidenceTests(unittest.TestCase):
    def test_confirmation_scroll_uses_actual_native_bounds(self):
        device = Mock()
        tree = ET.fromstring('<hierarchy><node text="确认下载"/><node class="android.widget.ScrollView" scrollable="true" bounds="[10,100][310,400]"/></hierarchy>')
        self.assertTrue(scroll_confirmation(device, tree))
        device.shell.assert_called_once_with("input", "swipe", 160, 340, 160, 160, 350)
        for attrs in ('scrollable="false" bounds="[10,100][310,400]"',
                      'scrollable="true" bounds="[10,400][310,100]"',
                      'scrollable="true" bounds="[-10,100][310,400]"'):
            device.reset_mock()
            tree = ET.fromstring(f'<hierarchy><node text="确认下载"/><node class="android.widget.ScrollView" {attrs}/></hierarchy>')
            self.assertFalse(scroll_confirmation(device, tree))
            device.shell.assert_not_called()

    def test_receipt_only_exact_allowlisted_markers(self):
        text="\n".join(f"INSTRUMENTATION_RESULT: {job}=PASS" for job in JOBS)
        text += "\nINSTRUMENTATION_RESULT: registered_probe=PASS\nINSTRUMENTATION_RESULT: verified_bytes=32768\nINSTRUMENTATION_RESULT: secret=private"
        result=parse_receipt(text)
        self.assertEqual(set(result), set(JOBS)|{"registered_probe","verified_bytes"})
        self.assertNotIn("private", repr(result))
        self.assertNotIn(JOBS[0], parse_receipt(text+"\nINSTRUMENTATION_RESULT: "+JOBS[0]+"=FAIL"))

    def test_confirmation_markers_are_exact_and_fail_closed(self):
        text = "INSTRUMENTATION_RESULT: source_confirmation=PASS\nINSTRUMENTATION_RESULT: network_confirmation=PASS"
        facts = parse_receipt(text)
        self.assertEqual(facts, {"source_confirmation":"PASS","network_confirmation":"PASS"})
        self.assertNotIn("source_confirmation", parse_receipt(text + "\nINSTRUMENTATION_RESULT: source_confirmation=FAIL"))

    def test_server_counts_keep_failures_not_retry_or_fallback(self):
        lines=(["TLS_ATTEMPT_GOOD","TLS_HANDSHAKE_GOOD","TLS_APP_BYTES_GOOD"]*3
                +["TLS_FIXTURE_GOOD_P","TLS_FIXTURE_GOOD_C","TLS_FIXTURE_GOOD_L",
                  "TLS_ATTEMPT_ALTERNATE_LEAF","TLS_HANDSHAKE_ALTERNATE_LEAF","TLS_NO_APP_BYTES_ALTERNATE_LEAF"])
        self.assertEqual(fixture_counts("\n".join(lines))["TLS_ATTEMPT_GOOD"],3)
        ui = lines + ["UI_PERSISTED_BEFORE_TLS","TLS_ATTEMPT_GOOD","TLS_HANDSHAKE_GOOD","TLS_APP_BYTES_GOOD","TLS_FIXTURE_GOOD_U"]
        self.assertEqual(fixture_counts("\n".join(ui), ui=True)["UI_PERSISTED_BEFORE_TLS"], 1)
        for missing in ("UI_PERSISTED_BEFORE_TLS","TLS_FIXTURE_GOOD_U"):
            with self.assertRaises(AssertionError): fixture_counts("\n".join(x for x in ui if x != missing), ui=True)
        with self.assertRaises(AssertionError): fixture_counts("\n".join(ui + ["UI_PERSISTENCE_DENIED"]), ui=True)
        for extra in ("TLS_ATTEMPT_GOOD","TLS_APP_BYTES_ALTERNATE_LEAF","TLS_FIXTURE_ALTERNATE_LEAF_P"):
            with self.assertRaises(AssertionError): fixture_counts("\n".join(lines+[extra]))

if __name__ == "__main__": unittest.main()
