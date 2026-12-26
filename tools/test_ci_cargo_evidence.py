#!/usr/bin/env python3
import io
import json
from pathlib import Path
import unittest
from unittest.mock import patch,MagicMock
import ci_cargo_evidence as c


def row():
    return {"reason":"compiler-artifact","package_id":"path+file:///checkout/crates/demo#1.0.0",
            "target":{"name":"drive_sync","kind":["test"],"crate_types":["bin"],"src_path":"/private/source"},
            "profile":{"opt_level":"0","debuginfo":0,"debug_assertions":True,"overflow_checks":True,"test":True},
            "features":["default","test-lab"],"fresh":False,"executable":None,
            "filenames":["/private/secret"],"arbitrary":"token-fixture"}


class Contract(unittest.TestCase):
    def test_only_existing_command_forms_and_filter_exact(self):
        args=["cargo","test","--quiet","--test","drive_sync","--","real"]
        self.assertEqual(c.instrument(args),args[:-2]+["--message-format=json,json-render-diagnostics"]+args[-2:])
        self.assertEqual(c.instrument(["cargo","test","--no-run","--quiet"]),
                         ["cargo","test","--no-run","--quiet","--message-format=json,json-render-diagnostics"])
        for a in [["cargo","run"],["cargo","test","--message-format=json"],["cargo","test","--","--ignored"],
                  ["cargo","test","-p","../private"],["cargo","test","--target-dir","/tmp/data"]]:
            with self.subTest(a=a),self.assertRaises(ValueError):c.instrument(a)

    def test_identity_no_paths_or_arbitrary_fields(self):
        r=row()
        result=c.artifact(r,Path("/checkout"))
        rendered=json.dumps(result)
        for secret in ("/checkout","/private","token-fixture","src_path","filenames"):
            self.assertNotIn(secret,rendered)
        r["package_id"]="path+file:///another/crates/demo#1.0.0"
        self.assertEqual(c.artifact(r,Path("/another"))["package_key"],result["package_key"])
        external=c.package_identity("git+https://user:token@host/private#demo",Path("/checkout"))
        self.assertNotIn("token",external)
        self.assertTrue(external.startswith("opaque:"))

    def test_invalid_and_outside_executable_fails_closed(self):
        r=row()
        r["fresh"]="true"
        with self.assertRaises(ValueError):c.artifact(r,Path("/checkout"))
        r=row()
        r["executable"]="/etc/passwd"
        with self.assertRaises(ValueError):c.artifact(r,Path("/checkout"))

    def test_post_build_harness_spoof_not_accepted(self):
        capture=c.Capture(Path("/checkout"))
        self.assertFalse(capture.consume(b"ordinary output"))
        self.assertTrue(capture.consume(json.dumps(row()).encode()))
        self.assertTrue(capture.consume(b'{"reason":"build-finished","success":true}'))
        self.assertFalse(capture.consume(json.dumps(row()).encode()))
        self.assertFalse(capture.consume(b"test result: ok"))
        report=capture.report(0)
        self.assertTrue(report["complete_observation"])
        self.assertEqual(report["artifact_count"],1)
        self.assertEqual(report["nonfresh_count"],1)
        self.assertFalse(report["reuse_authorized"])

    def test_missing_malformed_and_failed_build_not_complete(self):
        for event in (None,{"reason":"build-finished","success":"yes"},{"reason":"build-finished","success":False}):
            cap=c.Capture(Path("/checkout"))
            cap.consume(json.dumps(row()).encode())
            if event:cap.consume(json.dumps(event).encode())
            self.assertFalse(cap.report(101)["complete_observation"])
        cap=c.Capture(Path("/checkout"))
        bad=row();bad["fresh"]=None
        cap.consume(json.dumps(bad).encode())
        cap.consume(b'{"reason":"build-finished","success":true}')
        self.assertFalse(cap.report(0)["complete_observation"])
        self.assertEqual(cap.report(0)["errors"],["empty_inventory","invalid_artifact"])

    def test_exit_and_harness_output_preserved(self):
        proc=MagicMock()
        proc.__enter__.return_value=proc
        proc.stdout=[json.dumps(row()).encode()+b"\n",b'{"reason":"build-finished","success":true}\n',
                     b"running 6 tests\n",b"test result: FAILED\n"]
        proc.wait.return_value=101
        writer=MagicMock()
        output=MagicMock()
        output.open.return_value.__enter__.return_value=writer
        stdout=MagicMock()
        args=["cargo","test","--quiet","--test","drive_sync","--","real"]
        with patch.object(c.subprocess,"Popen",return_value=proc) as popen,patch.object(c,"identity",return_value={"fixture":True}),patch.object(c.sys,"stdout",stdout):
            code=c.run(args,output)
        self.assertEqual(code,101)
        self.assertEqual(popen.call_args.args[0],c.instrument(args))
        self.assertEqual([x.args[0] for x in stdout.buffer.write.call_args_list],proc.stdout[-2:])
        receipt=json.loads("".join(x.args[0] for x in writer.write.call_args_list))
        self.assertEqual(receipt["command_exit"],101)
        self.assertFalse(receipt["reuse_authorized"])
        self.assertTrue(receipt["complete_observation"]) # compile observed; test still failed

    def test_receipt_write_problem_does_not_hide_cargo_failure(self):
        proc=MagicMock()
        proc.__enter__.return_value=proc;proc.stdout=[];proc.wait.return_value=101
        out=MagicMock()
        out.open.side_effect=OSError("fixture")
        with patch.object(c.subprocess,"Popen",return_value=proc),patch.object(c,"identity",return_value={}):
            self.assertEqual(c.run(["cargo","test","--no-run"],out),101)


if __name__=="__main__":
    unittest.main()
