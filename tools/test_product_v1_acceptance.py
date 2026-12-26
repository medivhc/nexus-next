import json
from pathlib import Path
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch

import product_v1_acceptance as acceptance


class AcceptanceTest(unittest.TestCase):
    def test_selected_case_with_missing_prerequisite_is_not_a_pass(self):
        with patch.object(acceptance, "prerequisites", return_value="missing"), \
                patch.object(acceptance, "run_step") as run:
            result = acceptance.check_case("sanity", SimpleNamespace(timeout=15))
        self.assertEqual(result["status"], "NOT_RUN")
        self.assertEqual(result["steps"], [])
        run.assert_not_called()

    def test_failure_keeps_exit_code_and_does_not_report_a_pass(self):
        step = {"exit_code": 7, "evidence": []}
        with patch.object(acceptance, "prerequisites", return_value=None), \
                patch.object(acceptance, "run_step", return_value=step):
            result = acceptance.check_case("sanity", SimpleNamespace(timeout=15))
        self.assertEqual(result["status"], "FAIL")
        self.assertEqual(result["steps"], [step])

    def test_evidence_excludes_output_from_assertion_details(self):
        output = (
            "通过  设备在线\n"
            "失败  界面显示短加入码：{'long_code': 'nxj2-private-value'}\n"
            "Cookie: secret\n"
            "test service::sim ... ok\n"
        )
        self.assertEqual(acceptance.safe_evidence(output), [
            "通过  设备在线", "失败  界面显示短加入码", "test service::sim ... ok",
        ])

    def test_checkpoint_report_is_replaced(self):
        with tempfile.TemporaryDirectory() as directory:
            report = Path(directory) / "evidence" / "report.json"
            acceptance.save_report(report, {"state": "NOT_RUN"})
            acceptance.save_report(report, {"state": "PASS"})
            self.assertEqual(json.loads(report.read_text()), {"state": "PASS"})
            self.assertEqual(list(report.parent.iterdir()), [report])


    def test_multipath_metrics_and_failure_labels_exclude_untrusted_details(self):
        output = ("失败：终端输出没有两条链路都走：{'secret': 'private'}\n"
                  "失败：断开 link1 后命令结束了：private-token\n"
                  "失败：unrecognized secret")
        self.assertEqual(acceptance.multipath_failure_labels(output),
                         ["R58_REDUNDANCY", "R57_EXEC_EXIT", "MULTIPATH_OTHER"])
        metrics = acceptance.numeric_record({
            "paths": [{"local": "private-ip"}],
            "failover": [{"cut": "link1", "alive": False, "max_pause_s": 1.1},
                         {"cut": "private-name", "max_pause_s": "private"}],
            "redundancy": {"bytes": {"link1": 67015, "link2": 1349, "private": 1}},
            "relay": {"direct_back_s": 20.1, "after_relay_share": float("nan")},
        })
        self.assertEqual(metrics["failover"], [
            {"cut": "link1", "alive": False, "max_pause_s": 1.1}, {}])
        self.assertEqual(metrics["redundancy"]["bytes"], {"link1": 67015, "link2": 1349})
        self.assertEqual(metrics["relay"], {"direct_back_s": 20.1})
        self.assertNotIn("private", json.dumps(metrics))

    def test_multipath_failure_keeps_original_gate_and_exact_failed_step(self):
        adaptive = ["python", "tools/adaptive_netem.py"]
        multi = ["python", "tools/multipath_check.py", "--require"]
        success = {"exit_code": 0, "evidence": []}
        fail = {"exit_code": 1, "evidence": [], "failure_labels": ["R86_RESTORE"],
                "record_available": True, "record_status": "available",
                "metrics": {"relay": {"direct_back_s": 20.1}}}
        with patch.object(acceptance.platform, "system", return_value="Linux"), \
                patch.object(acceptance, "commands", return_value=[adaptive, multi]), \
                patch.object(acceptance, "prerequisites", return_value=None), \
                patch.object(acceptance, "run_step", return_value=success) as plain, \
                patch.object(acceptance, "run_multipath_step", return_value=fail) as diagnostic:
            result = acceptance.check_case("netns", SimpleNamespace(timeout=15))
        self.assertEqual(result["status"], "FAIL")
        self.assertEqual(result["failed_step"], "multipath_check.py")
        plain.assert_called_once_with(adaptive, 15)
        diagnostic.assert_called_once_with(multi, 15)

    def test_multipath_missing_record_does_not_hide_nonzero_exit(self):
        with patch.object(acceptance.tempfile, "TemporaryDirectory") as tmp, \
                patch.object(acceptance, "run_step", return_value={
                    "exit_code": 1, "evidence": [], "failure_labels": []}) as step, \
                patch.object(acceptance.Path, "stat", side_effect=FileNotFoundError):
            tmp.return_value.__enter__.return_value = "/fixture"
            result = acceptance.run_multipath_step(["python", "tools/multipath_check.py"], 15)
        step.assert_called_once_with(["python", "tools/multipath_check.py", "--record",
                                     "/fixture/metrics.json"], 15, multipath=True)
        self.assertEqual(result["exit_code"], 1)
        self.assertFalse(result["record_available"])
        self.assertEqual(result["record_status"], "missing")
        self.assertEqual(result["failure_labels"], ["MULTIPATH_NO_SAFE_DETAIL"])


    def test_record_availability_requires_useful_metric(self):
        self.assertFalse(acceptance.has_metrics(acceptance.numeric_record({
            "redundancy": {}, "relay": {}, "failover": [{}]})))
        self.assertTrue(acceptance.has_metrics(acceptance.numeric_record({
            "relay": {"alive": False}})))
        self.assertTrue(acceptance.has_metrics(acceptance.numeric_record({
            "rtt_ms": 0})))
        with patch.object(acceptance.tempfile, "TemporaryDirectory") as tmp, \
                patch.object(acceptance, "run_step", return_value={
                    "exit_code": 0, "evidence": [], "failure_labels": []}), \
                patch.object(acceptance.Path, "stat", return_value=SimpleNamespace(st_size=20)), \
                patch.object(acceptance.Path, "read_text", return_value='{"relay": {}}'):
            tmp.return_value.__enter__.return_value = "/fixture"
            result = acceptance.run_multipath_step(["python", "tools/multipath_check.py"], 15)
        self.assertEqual(result["exit_code"], 0)
        self.assertFalse(result["record_available"])
        self.assertEqual(result["record_status"], "empty")

if __name__ == "__main__":
    unittest.main()
