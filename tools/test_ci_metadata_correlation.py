import json
import subprocess
import unittest
from pathlib import Path
from unittest.mock import patch
import ci_metadata_correlation as m
from ci_cargo_evidence import package_identity

ROOT = Path("/fixture")
A = "path+file:///fixture/crates/a#a@1.0"
B = "registry+https://private.example.invalid/index#b@2.0"
TARGET = {"name":"a","kind":["lib"],"crate_types":["lib"]}
STATE = {"checkout":"0"*40,"tree":"1"*40,"lock_sha256":"2"*64,"source_clean":True}

def metadata():
    return {"version":1,"packages":[{"id":A,"targets":[TARGET]}, {"id":B,"targets":[TARGET]}],
            "resolve":{"nodes":[{"id":A,"features":["a","b"],"dependencies":[B]},
                                {"id":B,"features":[],"dependencies":[]}]}}

def row(features, key=A, target=TARGET):
    return {"package_key":package_identity(key,ROOT),"target":target,"features":features}

def ident(root, argv):
    return {**STATE, "compiler_environment_sha256":"3"*64,
            "cargo_version_sha256":"4"*64, "rustc_version_sha256":"5"*64,
            "command_sha256":m.digest(m.canonical(argv))}

def reports():
    rows=[row(["a","b"]),row(["a"]),row(["bad"]),row([],key="unknown"),
          row([],target={**TARGET,"name":"wrong"})]
    return {name:{"artifacts":rows,"artifact_count":len(rows),"identity":ident(ROOT,m.COMMANDS[name])}
            for name in ("helper","tests")}

class CorrelationTests(unittest.TestCase):
    def test_counts_and_privacy(self):
        result=m.correlate(metadata(),reports(),ROOT)
        self.assertEqual(result["package_count"],2)
        self.assertEqual(result["edge_count"],1)
        self.assertEqual(result["observed"]["helper"],
            dict(rows=5,package_missing=1,target_missing=1,feature_exact=1,feature_subset=1,feature_not_covered=1))
        self.assertNotIn("private.example",json.dumps(result))
        self.assertNotIn("/fixture",json.dumps(result))
    def test_projection_order_independent(self):
        data=metadata()
        first=m.correlate(data,reports(),ROOT)
        data["packages"].reverse()
        data["resolve"]["nodes"].reverse()
        self.assertEqual(first,m.correlate(data,reports(),ROOT))
    def test_duplicate_or_missing_nodes(self):
        data=metadata()
        data["resolve"]["nodes"].append(data["resolve"]["nodes"][0])
        with self.assertRaises(ValueError): m.correlate(data,reports(),ROOT)
        data=metadata()
        data["resolve"]["nodes"].pop()
        with self.assertRaises(ValueError): m.correlate(data,reports(),ROOT)
    def test_required_features_mismatch(self):
        data=metadata()
        data["packages"][0]["targets"]=[{**TARGET,"required-features":["a"]}]
        self.assertEqual(m.correlate(data,reports(),ROOT)["observed"]["helper"]["target_missing"],4)
    def test_collect_offline_source_exact(self):
        with patch.object(m,"read_report",side_effect=lambda path: reports()[path.stem]), \
             patch.object(m,"identity",side_effect=ident), \
             patch.object(m,"source_state",return_value=STATE), \
             patch.object(m.subprocess,"run",return_value=subprocess.CompletedProcess(
                 [],0,stdout=json.dumps(metadata()).encode())) as run:
            self.assertEqual(m.collect(ROOT,ROOT)["package_count"],2)
            args, kwargs=run.call_args
            self.assertEqual(args[0],["cargo","metadata","--format-version","1","--locked","--offline"])
            self.assertEqual(kwargs["env"]["CARGO_NET_OFFLINE"],"true")
            self.assertEqual(kwargs["stderr"],subprocess.DEVNULL)
            self.assertEqual(run.call_count,1)
    def test_source_mismatch_prevents_invocation(self):
        with patch.object(m,"read_report",side_effect=lambda path: reports()[path.stem]), \
             patch.object(m,"identity",side_effect=ident), \
             patch.object(m,"source_state",return_value={**STATE,"tree":"3"*40}), \
             patch.object(m.subprocess,"run") as run:
            with self.assertRaises(ValueError): m.collect(ROOT,ROOT)
            run.assert_not_called()
    def test_swapped_receipts_rejected(self):
        with patch.object(m,"read_report",return_value=reports()["helper"]), \
             patch.object(m,"identity",side_effect=ident), \
             patch.object(m,"source_state",return_value=STATE), \
             patch.object(m.subprocess,"run") as run:
            with self.assertRaises(ValueError): m.collect(ROOT,ROOT)
            run.assert_not_called()
    def test_toolchain_mismatch_rejected(self):
        with patch.object(m,"read_report",side_effect=lambda path: reports()[path.stem]), \
             patch.object(m,"identity",side_effect=lambda root,argv: {**ident(root,argv),"cargo_version_sha256":"6"*64}), \
             patch.object(m,"source_state",return_value=STATE), \
             patch.object(m.subprocess,"run") as run:
            with self.assertRaises(ValueError): m.collect(ROOT,ROOT)
            run.assert_not_called()
    def test_source_changed_during(self):
        with patch.object(m,"read_report",side_effect=lambda path: reports()[path.stem]), \
             patch.object(m,"identity",side_effect=ident), \
             patch.object(m,"source_state",side_effect=[STATE,{**STATE,"tree":"3"*40}]), \
             patch.object(m.subprocess,"run",return_value=subprocess.CompletedProcess([],0,stdout=b"{}")):
            with self.assertRaises(ValueError): m.collect(ROOT,ROOT)
if __name__=="__main__":
    unittest.main()
