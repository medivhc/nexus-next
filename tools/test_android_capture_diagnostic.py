import json
import unittest
from unittest.mock import patch
import android_capture_diagnostic as d


class CaptureDiagnosticTests(unittest.TestCase):
    def test_flow_scope_and_redaction(self):
        row = {"target": "ip#1234567890abcdef:12345", "app_id": "private.proxy", "ingress": "tun",
               "protocol": "tcp", "decision": "reject", "decision_reason": "android_application_policy",
               "outcome": "blocked", "identity": "secret-identity", "payload": "secret-bytes"}
        doc = {"state": {"flows": {"flows": [row, row, dict(row, app_id="secret-other", protocol="secret-proto",
                outcome="secret-outcome", decision_reason="secret-reason"), dict(row, target="secret-host:12345"),
                dict(row, target="ip#1234567890abcdef:54321")]}}}
        out = d.flow_counts(doc, 12345, "private.proxy", "private.bypass")
        self.assertEqual(sum(v["count"] for v in out), 3)
        self.assertIn({"app": "PROXY", "ingress": "tun", "protocol": "tcp", "decision": "reject",
                       "reason": "android_application_policy", "outcome": "blocked", "error": "MISSING", "count": 2}, out)
        for secret in ("private", "secret", "1234567890abcdef", "12345"):
            self.assertNotIn(secret, json.dumps(out))

    def test_hits_only_exact_probe_payloads(self):
        out = d.hits(([("socks-tcp", "secret-host", b"secret-token"), ("socks-udp", "secret-host", b"other")],
                      [], [("direct-udp", "secret-host", b"secret-blocked")]), b"secret-token", b"secret-blocked")
        self.assertEqual(out, {"socks1": [{"app": "PROXY", "protocol": "socks-tcp", "count": 1}],
                               "socks2": [], "direct": [{"app": "BYPASS", "protocol": "direct-udp", "count": 1}]})
        self.assertNotIn("secret", json.dumps(out))

    def test_original_exception_preserved_and_success_no_evidence(self):
        error = RuntimeError("private original")
        def fail():
            raise error
        with patch.object(d, "write_evidence") as write:
            diag = lambda: {"safe": True}
            self.assertEqual(d.probe_with_failure_evidence(lambda: 7, diag, "/unused"), 7)
            write.assert_not_called()
            with self.assertRaises(RuntimeError) as caught:
                d.probe_with_failure_evidence(fail, diag, "/unused")
            self.assertIs(caught.exception, error)
            write.assert_called_once_with("/unused", {"safe": True})
            write.side_effect = OSError("secret")
            with self.assertRaises(RuntimeError) as caught:
                d.probe_with_failure_evidence(fail, diag, "/unused")
            self.assertIs(caught.exception, error)

    def test_unavailable_and_missing_evidence_never_pass(self):
        def unavailable():
            raise ValueError("secret")
        self.assertEqual(d.attempt(unavailable), {"available": False})
        with patch("pathlib.Path.stat", side_effect=OSError("secret")):
            report = d.report(1, __import__("pathlib").Path("/unused"))
            self.assertEqual(report["status"], "FAIL")
            self.assertIsNone(report["failure_evidence"])


if __name__ == "__main__":
    unittest.main()
