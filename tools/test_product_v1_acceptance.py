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


if __name__ == "__main__":
    unittest.main()
