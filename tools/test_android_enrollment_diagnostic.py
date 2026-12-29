import importlib.util, io, os, subprocess, unittest
from unittest.mock import Mock, patch, call
from contextlib import redirect_stdout
from pathlib import Path

spec=importlib.util.spec_from_file_location("enroll", Path(__file__).with_name("android_enrollment_e2e.py"))
m=importlib.util.module_from_spec(spec)
spec.loader.exec_module(m)
URL="http://192.0.2.1:8001"
HOST="192.0.2.1"
TOKEN="nxi1-PRIVATE_FIXTURE_TOKEN"
DUMP="Active default network: 9\n NetworkAgentInfo{network{9} ni{WIFI CONNECTED} VALIDATED}\n NetworkAgentInfo{network{12} ni{VPN CONNECTED}}"

class EnrollmentDiagnostic(unittest.TestCase):
    def setUp(self):
        self.device=Mock()
        self.device.shell.side_effect=[DUMP,"192.0.2.1 dev wlan0 src 192.0.2.2"]
        self.dev_env=patch.dict(os.environ,{"NEXUS_ENROLL_PRE_DIAG":"0"})
        self.dev_env.start()
        self.addCleanup(self.dev_env.stop)
    def test_default_success_no_diagnostic_or_probe(self):
        self.device.nexus.return_value={"record":{"status":"pending"}}
        with patch.object(m.socket,"create_connection") as connect:
            out=m.observed_enrollment_request(self.device,TOKEN,URL,HOST)
        self.assertEqual(out,{"record":{"status":"pending"}})
        self.device.shell.assert_not_called()
        connect.assert_not_called()
        self.device.nexus.assert_called_once_with("enroll","request",TOKEN,"--name","phone","--platform","android")
    def test_failed_request_collects_after_only_preserves_nonzero(self):
        self.device.nexus.side_effect=RuntimeError("Network is unreachable "+TOKEN)
        s=io.StringIO()
        with redirect_stdout(s), patch.object(m.socket,"create_connection") as connect:
            with self.assertRaisesRegex(RuntimeError,"^Android enrollment request failed: NETWORK_UNREACHABLE$") as err:
                m.observed_enrollment_request(self.device,TOKEN,URL,HOST)
            connect.assert_called_once_with((HOST,8001),timeout=2)
        self.assertIsNone(err.exception.__cause__)
        self.assertNotIn(TOKEN,str(err.exception))
        self.assertNotIn(TOKEN,s.getvalue())
        self.assertNotIn(HOST,s.getvalue())
        self.assertIn("REQUEST_FAILURE DEFAULT WIFI",s.getvalue())
        self.assertIn("REQUEST_FAILURE VALIDATION YES",s.getvalue())
        self.assertIn("REQUEST_FAILURE VPN OBSERVED",s.getvalue())
        self.assertIn("REQUEST_FAILURE ADB_SHELL_ROUTE WIFI",s.getvalue())
        self.assertIn("REQUEST_FAILURE HOST_FIXTURE_TCP CONNECTED",s.getvalue())
        self.assertEqual(self.device.shell.call_count,2)
    def test_timeout_and_no_route_preserved(self):
        self.device.nexus.side_effect=subprocess.TimeoutExpired(["nexus",TOKEN],1)
        self.device.shell.side_effect=[subprocess.TimeoutExpired("dumpsys",5),RuntimeError("Network is unreachable "+TOKEN)]
        s=io.StringIO()
        with redirect_stdout(s),patch.object(m.socket,"create_connection",side_effect=OSError(TOKEN)):
            with self.assertRaisesRegex(RuntimeError,"CLI_TIMEOUT"):
                m.observed_enrollment_request(self.device,TOKEN,URL,HOST)
        self.assertIn("CONNECTIVITY UNAVAILABLE",s.getvalue())
        self.assertIn("ADB_SHELL_ROUTE NO_ROUTE",s.getvalue())
        self.assertIn("HOST_FIXTURE_TCP UNAVAILABLE",s.getvalue())
        self.assertNotIn(TOKEN,s.getvalue())
    def test_invalid_fixture_no_probes_preserves_original(self):
        self.device.nexus.side_effect=RuntimeError("No route to host "+TOKEN)
        s=io.StringIO()
        with redirect_stdout(s),patch.object(m.socket,"create_connection") as connect:
            with self.assertRaisesRegex(RuntimeError,"NO_ROUTE"):
                m.observed_enrollment_request(self.device,TOKEN,"http://wrong.example:8001/",HOST)
        self.device.shell.assert_not_called()
        connect.assert_not_called()
        self.assertIn("REQUEST_FAILURE OBSERVATION UNAVAILABLE",s.getvalue())
    def test_optin_before_request_no_active_host_probe(self):
        self.device.nexus.return_value={"ok":True}
        s=io.StringIO()
        with redirect_stdout(s),patch.dict(os.environ,{"NEXUS_ENROLL_PRE_DIAG":"1"}),patch.object(m.socket,"create_connection") as connect:
            self.assertEqual(m.observed_enrollment_request(self.device,TOKEN,URL,HOST),{"ok":True})
        self.assertIn("PRE_REQUEST DEFAULT WIFI",s.getvalue())
        connect.assert_not_called()
    def test_no_pre_diag_without_exact_optin(self):
        self.device.nexus.return_value={}
        with patch.dict(os.environ,{"NEXUS_ENROLL_PRE_DIAG":"true"}):
            m.observed_enrollment_request(self.device,TOKEN,URL,HOST)
        self.device.shell.assert_not_called()
    def test_unknown_default_does_not_leak_raw_text(self):
        self.device.shell.side_effect=["Active default network: 7\n"+TOKEN,"dev "+TOKEN]
        s=io.StringIO()
        with redirect_stdout(s),patch.object(m.socket,"create_connection") as connect:
            m.enrollment_network_diagnostic(self.device,"PRE_REQUEST",URL,HOST)
        self.assertIn("DEFAULT UNKNOWN",s.getvalue())
        self.assertIn("VALIDATION UNKNOWN",s.getvalue())
        self.assertNotIn(TOKEN,s.getvalue())
        connect.assert_not_called()
    def test_invalid_endpoint_variants_no_probe(self):
        for url in ["https://192.0.2.1:8001","http://192.0.2.2:8001","http://u:p@192.0.2.1:8001","http://192.0.2.1:8001/path","http://192.0.2.1:8001?q=x","http://192.0.2.1:8001#x","http://192.0.2.1"]:
            with self.assertRaises(ValueError):
                m.enrollment_network_diagnostic(self.device,"REQUEST_FAILURE",url,HOST)
        self.device.shell.assert_not_called()

if __name__=="__main__":
    unittest.main(verbosity=2)
