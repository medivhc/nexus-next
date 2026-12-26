#!/usr/bin/env python3
import io
import json
from pathlib import Path
import unittest
from unittest.mock import patch,MagicMock
import ci_cargo_evidence as c


def state(clean=True):
    return {"checkout":"a"*40,"tree":"b"*40,"lock_sha256":"c"*64,"source_clean":clean}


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
        with patch.object(c.subprocess,"Popen",return_value=proc) as popen,patch.object(c,"identity",return_value=state()),patch.object(c,"source_state",return_value=state()),patch.object(c.sys,"stdout",stdout):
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
        with patch.object(c.subprocess,"Popen",return_value=proc),patch.object(c,"identity",return_value=state()),patch.object(c,"source_state",return_value=state()):
            self.assertEqual(c.run(["cargo","test","--no-run"],out),101)

    def test_hostile_metadata_never_serialized(self):
        cases=[("target","name","/private/path"),("target","name","../secret"),
               ("target","kind",["test","/private/path"]),("target","kind",["invented"]),
               ("target","crate_types",["../secret"]),("target","crate_types",["test"]),
               ("target","required-features",["dep:/private/path"]),
               ("target","required-features",["a/../secret"]),
               ("features",None,["/private/path"]),("features",None,["a/../secret"]),
               ("features",None,["a/b/c"]),("features",None,["a?/b/c"]),
               ("features",None,["dep:../secret"]),("features",None,["a?"])]
        for key,sub,value in cases:
            r=row()
            if sub:r[key][sub]=value
            else:r[key]=value
            capture=c.Capture(Path("/checkout"))
            with self.subTest(key=key,sub=sub,value=value):
                self.assertFalse(capture.consume(json.dumps(r).encode()))
                capture.consume(b'{"reason":"build-finished","success":true}')
                receipt=capture.report(0)
                self.assertFalse(receipt["complete_observation"])
                self.assertEqual(receipt["artifact_count"],0)
                self.assertNotIn("/private",json.dumps(receipt))
                self.assertNotIn("../secret",json.dumps(receipt))
        self.assertIsNone(c.package_label("path+file:///checkout/../secret#1.0.0",Path("/checkout")))
        r=row();r["features"]=["default","dep:serde","serde?/derive","foo/bar","rustls-webpki"]
        self.assertEqual(c.artifact(r,Path("/checkout"))["features"],sorted(r["features"]))

    def test_malformed_protocol_frame_forwarded_but_incomplete(self):
        for bad in (b'{"reason":"compiler-artifact","target":',
                    b'{"reason":"build-finished","success":',
                    b'{"reason":"compiler-artifact","reason":"unknown"}',
                    b'{"reason":"compiler-artifact',
                    b'{"reason":"compiler-artifact","target":"\xff"'):
            with self.subTest(bad=bad):
                cap=c.Capture(Path("/checkout"))
                self.assertTrue(cap.consume(json.dumps(row()).encode()))
                self.assertFalse(cap.consume(bad))
                self.assertTrue(cap.consume(b'{"reason":"build-finished","success":true}'))
                receipt=cap.report(0)
                self.assertFalse(receipt["complete_observation"])
                self.assertIn("malformed_protocol_frame",receipt["errors"])
        cap=c.Capture(Path("/checkout"))
        self.assertFalse(cap.consume(b"ordinary malformed {"))
        self.assertFalse(cap.consume(b'{"message":broken'))
        cap.consume(json.dumps(row()).encode())
        cap.consume(b'{"reason":"build-finished","success":true}')
        self.assertTrue(cap.report(0)["complete_observation"])

    def test_source_status_only_known_ignored_target_excluded(self):
        self.assertTrue(c.clean_status(b""))
        self.assertTrue(c.clean_status(b"!! target/\x00"))
        self.assertTrue(c.clean_status(b"!! target/debug/fixture\x00"))
        for data in (b" M private.rs\x00",b"?? untracked.rs\x00",b"!! .env\x00",
                     b"?? target/unknown\x00",b"R  target/old\x00target/new\x00",b"!! target-other/\x00"):
            self.assertFalse(c.clean_status(data))

    def test_dirty_or_changed_source_marks_receipt_incomplete_without_exit_change(self):
        for before,after,expected in ((state(False),state(),"source_dirty_before"),
                                      (state(),state(False),"source_dirty_after"),
                                      (state(),{**state(),"lock_sha256":"d"*64},"source_identity_changed_or_unavailable"),
                                      (state(),state(),None)):
            proc=MagicMock()
            proc.__enter__.return_value=proc
            proc.stdout=[json.dumps(row()).encode()+b"\n",b'{"reason":"build-finished","success":true}\n']
            proc.wait.return_value=0
            writer=MagicMock();output=MagicMock()
            output.open.return_value.__enter__.return_value=writer
            with patch.object(c.subprocess,"Popen",return_value=proc),patch.object(c,"identity",return_value=before),patch.object(c,"source_state",return_value=after):
                self.assertEqual(c.run(["cargo","test","--no-run"],output),0)
            report=json.loads("".join(x.args[0] for x in writer.write.call_args_list))
            if expected:
                self.assertIn(expected,report["errors"])
                self.assertFalse(report["complete_observation"])
            else:
                self.assertTrue(report["complete_observation"])
            self.assertFalse(report["reuse_authorized"])

    def test_hosted_mode_suppresses_hostile_protocol_before_valid_boundary(self):
        hostile=row()
        hostile["target"]["name"]="/private/fixture-token"
        hostile["package_id"]="git+https://user:fixture-token@host/private"
        cap=c.Capture(Path("/checkout"),hosted_safe_output=True)
        stderr=io.StringIO()
        with patch.object(c.sys,"stderr",stderr):
            for line in (json.dumps(hostile).encode(),
                         b'{"reason":"compiler-artifact","secret":"/private/fixture-token"',
                         b'{"reason":"build-finished","success":"fixture-token"}',
                         b'{"reason":"compiler-artifact","secret":"/private/fixture-token"',
                         b'{"reason":"compiler-message","message":"/private/fixture-token"',
                         b'{"reason":"build-script-executed","env":[["TOKEN","fixture-token"]]',
                         rb'{"r\u0065ason":"compiler\u002dartifact","x":"/private/fixture-token"'):
                self.assertTrue(cap.consume(line))
                self.assertIsNone(cap.finished)
            self.assertFalse(cap.consume(b"ordinary stdout"))
            self.assertTrue(cap.consume(b'{"reason":"build-finished","success":true}'))
            # Valid completion is the boundary: ordinary harness bytes,
            # including JSON-looking text, must still be relayed unchanged.
            self.assertFalse(cap.consume(b'{"reason":"compiler-artifact","harness":"post-build"}'))
        message=stderr.getvalue()
        self.assertIn("suppressed invalid protocol metadata",message)
        self.assertNotIn("/private",message)
        self.assertNotIn("fixture-token",message)
        self.assertEqual(message.count("malformed_protocol_frame"),1)
        receipt=cap.report(101)
        self.assertTrue(receipt["hosted_safe_output"])
        self.assertFalse(receipt["complete_observation"])
        self.assertNotIn("fixture-token",json.dumps(receipt))

    def test_hosted_failed_command_log_keeps_human_diagnostics_and_exit(self):
        hostile=row();hostile["target"]["name"]="/private/fixture-token"
        human=b"ordinary cargo text\n"
        harness=b"test result: FAILED\n"
        rendered={"reason":"compiler-message","message":{"rendered":"error: human diagnostic marker\n",
                     "raw":{"url":"https://user:fixture-token@host/private"}}}
        build_script={"reason":"build-script-executed","env":[["TOKEN","fixture-token"]]}
        proc=MagicMock();proc.__enter__.return_value=proc
        proc.stdout=[human,json.dumps(hostile).encode()+b"\n",
                     b'{"reason":"build-script-executed","env":"/private/fixture-token"\n',
                     json.dumps(build_script).encode()+b"\n",
                     json.dumps(rendered).encode()+b"\n",
                     json.dumps(row()).encode()+b"\n",
                     b'{"reason":"build-finished","success":true}\n',harness]
        proc.wait.return_value=101
        writer=MagicMock();output=MagicMock();stdout=MagicMock();stderr=io.StringIO()
        output.open.return_value.__enter__.return_value=writer
        with patch.object(c.subprocess,"Popen",return_value=proc) as popen,patch.object(c,"identity",return_value=state()),patch.object(c,"source_state",return_value=state()),patch.object(c.sys,"stdout",stdout),patch.object(c.sys,"stderr",stderr):
            self.assertEqual(c.run(["cargo","test","--no-run"],output,hosted_safe_output=True),101)
        self.assertEqual(popen.call_count,1) # no fallback or retry
        self.assertNotIn("stderr",popen.call_args.kwargs) # original human stderr inherited
        self.assertEqual([x.args[0] for x in stdout.buffer.write.call_args_list],[human,harness])
        log=stderr.getvalue()
        self.assertIn("human diagnostic marker",log)
        self.assertIn("suppressed invalid protocol metadata",log)
        self.assertNotIn("fixture-token",log)
        self.assertNotIn("/private",log)
        receipt=json.loads("".join(x.args[0] for x in writer.write.call_args_list))
        self.assertFalse(receipt["complete_observation"])
        self.assertEqual(receipt["command_exit"],101)
        self.assertNotIn("fixture-token",json.dumps(receipt))


if __name__=="__main__":
    unittest.main()
