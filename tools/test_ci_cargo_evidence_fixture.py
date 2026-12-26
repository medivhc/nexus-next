#!/usr/bin/env python3
import copy
import unittest
import ci_cargo_evidence_fixture as f


def observation(rc=0,marker="sim_pass",summary=None):
    return {"exit":rc,"marker":marker,
            "test_summary":[[1,0,0,0,2]] if summary is None else summary,
            "test_fail_diagnostic":False,"compile_fail_diagnostic":False,
            "raw_protocol_stdout":False,"unsupported_diagnostic":False}


def receipt(rc=0,complete=True,clean=True):
    return {"command_exit":rc,"diagnostic_only":True,"reuse_authorized":False,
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


if __name__=="__main__":
    unittest.main()
