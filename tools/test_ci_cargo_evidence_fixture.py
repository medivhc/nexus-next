#!/usr/bin/env python3
import copy
import hashlib
import json
from pathlib import Path
import unittest
from unittest.mock import MagicMock,patch
import ci_cargo_evidence_fixture as f


def observation(rc=0,marker="sim_pass",summary=None):
    return {"exit":rc,"marker":marker,
            "test_summary":[[1,0,0,0,2]] if summary is None else summary,
            "test_fail_diagnostic":False,"compile_fail_diagnostic":False,
            "raw_protocol_stdout":False,"unsupported_diagnostic":False}


def receipt(rc=0,complete=True,clean=True):
    return {"command_exit":rc,"diagnostic_only":True,"reuse_authorized":False,"hosted_safe_output":True,
            "source_identity_unchanged":True,"identity":{"source_clean":clean},
            "source_clean_after":clean,"complete_observation":complete,
            "build_finished":True,"artifact_count":1,"fresh_count":0,"nonfresh_count":1,
            "artifacts":[{"target":{"name":"fixture","kind":["test"]},
                          "executable":{"size":12,"sha256":"a"*64}}],
            "errors":[]}


class Contract(unittest.TestCase):
    def test_clean_pass_and_exact_selector(self):
        plain=observation();wrapped=copy.deepcopy(plain);r=receipt()
        f.validate_case("pass",plain,wrapped,r)
        for key,value in (("marker","wrong"),("test_summary",[[0,0,0,0,3]]),
                          ("raw_protocol_stdout",True),("exit",101)):
            bad={**wrapped,key:value}
            with self.subTest(key=key),self.assertRaises(RuntimeError):
                f.validate_case("pass",plain,bad,r)
        with self.assertRaises(RuntimeError):
            f.validate_case("pass",plain,wrapped,{**r,"reuse_authorized":True})
        with self.assertRaises(RuntimeError):
            f.validate_case("pass",plain,wrapped,{**r,"hosted_safe_output":False})

    def test_compile_failure_and_no_run_do_not_execute(self):
        plain=observation(101,None,[]);plain["compile_fail_diagnostic"]=True
        r=receipt(101,False);r["build_finished"]=False
        f.validate_case("compile_fail",plain,plain,r)
        with self.assertRaises(RuntimeError):
            f.validate_case("compile_fail",plain,plain,{**r,"complete_observation":True})
        no=observation(0,None,[])
        f.validate_case("no_run",no,no,receipt())

    def test_failing_test_exit_and_dirty_incomplete(self):
        fail=observation(101,"real_fail",[[0,1,0,0,2]]);fail["test_fail_diagnostic"]=True
        f.validate_case("fail",fail,fail,receipt(101))
        dirty=receipt(0,False,False);dirty["errors"]=["source_dirty_before","source_dirty_after"]
        f.validate_case("dirty",observation(),observation(),dirty)
        with self.assertRaises(RuntimeError):
            f.validate_case("dirty",observation(),observation(),{**dirty,"complete_observation":True})

    def test_unsupported_no_invocation_or_receipt(self):
        actual=observation(0,"ignored_only")
        refused=observation(2,None,[]);refused["unsupported_diagnostic"]=True
        f.validate_case("unsupported",actual,refused,None)
        with self.assertRaises(RuntimeError):
            f.validate_case("unsupported",actual,refused,receipt())

    def test_build_output_and_executable_identity(self):
        a=observation(0,None,[])
        a.update(binary_run_exit=0,binary_output_exact=True,cargo_output_equal=True)
        r=receipt()
        r["artifacts"][0]["target"]={"name":"fixture-bin","kind":["bin"]}
        f.validate_case("build",a,a,r)
        with self.assertRaises(RuntimeError):
            f.validate_case("build",a,{**a,"cargo_output_equal":False},r)
        with self.assertRaises(RuntimeError):
            f.validate_case("build",a,{**a,"binary_output_exact":False},r)

    def test_reported_executable_path_size_and_digest_recomputed(self):
        root=MagicMock(spec=Path)
        base=root.__truediv__.return_value
        base.resolve.return_value=base;base.is_symlink.return_value=False
        path=MagicMock(spec=Path)
        path.resolve.return_value=path;path.is_symlink.return_value=False;path.is_file.return_value=True
        path.relative_to.return_value.as_posix.return_value="debug/fixture-bin"
        path.stat.return_value.st_size=12;base.rglob.return_value=[path]
        key=hashlib.sha256(b"debug/fixture-bin").hexdigest()
        r=receipt();r["artifacts"][0]["executable"]["target_path_sha256"]=key
        with patch.object(f,"sha_file",return_value="a"*64):
            self.assertEqual(f.verify_executables(r,root),1)
            for field,value in (("sha256","b"*64),("size",13),("target_path_sha256","c"*64)):
                bad=copy.deepcopy(r);bad["artifacts"][0]["executable"][field]=value
                with self.subTest(field=field),self.assertRaises(RuntimeError):
                    f.verify_executables(bad,root)

    def test_all_case_statuses_preserved_on_early_failure(self):
        output=MagicMock()
        args=MagicMock(report=output)
        def failed(report):
            report["cases"][0]["status"]="RUNNING"
            raise RuntimeError("fixture_failure")
        with patch.object(f.argparse.ArgumentParser,"parse_args",return_value=args),patch.object(f,"run",side_effect=failed),patch("builtins.print"):
            self.assertEqual(f.main(),1)
        r=json.loads(output.write_text.call_args.args[0])
        self.assertEqual(len(r["cases"]),7)
        self.assertEqual(r["cases"][0]["status"],"FAIL")
        self.assertTrue(all(x["status"]=="NOT_RUN" for x in r["cases"][1:]))


if __name__=="__main__":
    unittest.main()
