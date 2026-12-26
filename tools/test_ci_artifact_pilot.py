#!/usr/bin/env python3
import copy
import io
import json
from pathlib import Path
import tarfile
import tempfile
import unittest
from unittest.mock import patch
import ci_artifact_pilot as pilot
from ci_artifact_pilot import expected_names, parse_inventory, parse_results, compare

class ContractTests(unittest.TestCase):
    def test_exact_inventory_and_execution(self):
        for mode in ("sim","real"):
            names=expected_names(mode)
            self.assertEqual(parse_inventory("\n".join(n+": test" for n in names),mode),names)
            self.assertEqual(len(parse_results("\n".join("test "+n+" ... ok" for n in names),mode)),6)
            with self.assertRaises(RuntimeError):
                parse_results("\n".join("test "+n+" ... ok" for n in names[:-1]),mode)
            with self.assertRaises(RuntimeError):
                parse_results("\n".join("test "+n+" ... ignored" for n in names),mode)
            with self.assertRaises(RuntimeError):
                parse_inventory("\n".join(n+": test" for n in names+names[:1]),mode)
    def reports(self):
        manifest={"inventory":{m:expected_names(m) for m in ("sim","real")}}
        ident={"checkout":"fixture"}
        common={"identity":ident,"manifest":manifest,"status":"PASS","wall_s":1.0}
        producer={**common,"kind":"producer","filter":None,"cargo":[{}],"bundle_sha256":"abc","bundle_bytes":1}
        reports=[producer]
        for mode in ("sim","real"):
            results=[[n,"ok"] for n in expected_names(mode)]
            reports.append({**common,"kind":"traditional","filter":mode,"cargo":[{}] if mode=="sim" else [{},{}],"results":results})
            reports.append({**common,"kind":"consumer","filter":mode,"cargo":[],"results":results,"bundle_sha256":"abc"})
        return reports
    def test_compare_denies_missing_failure_mismatch_and_recompile(self):
        good=self.reports()
        self.assertEqual(compare(good)["shared_build_invocations"],1)
        for kind in ("missing","fail","hash","compile","inventory","identity","failed_test"):
            r=copy.deepcopy(good)
            if kind=="missing": r.pop()
            if kind=="fail": r[-1]["status"]="FAIL"
            if kind=="hash": r[-1]["bundle_sha256"]="wrong"
            if kind=="compile": r[-1]["cargo"]=[{}]
            if kind=="inventory": r[-1]["results"].pop()
            if kind=="identity": r[-1]["identity"]={"checkout":"other"}
            if kind=="failed_test": r[-1]["results"][0][1]="FAILED"; r[-2]["results"][0][1]="FAILED"
            with self.subTest(kind=kind), self.assertRaises(RuntimeError):
                compare(r)

    def test_archive_fresh_restore_hash_and_extra_member_rejected(self):
        with tempfile.TemporaryDirectory() as tmp:
            root=Path(tmp).resolve();bundle=root/"bundle.tar.gz"
            test="target/debug/deps/drive_sync-abc";helper="target/debug/nexus"
            data={test:b"test binary",helper:b"helper binary"}
            m={"schema":1,"identity":{"fixture":True},"test":test,"helper":helper,
               "files":{p:{"size":len(v),"sha256":__import__("hashlib").sha256(v).hexdigest()} for p,v in data.items()},
               "runtime_libraries":{},"inventory":{mode:expected_names(mode) for mode in ("sim","real")}}
            def archive(extra=False, bad=False):
                with tarfile.open(bundle,"w:gz") as tf:
                    files={"manifest.json":json.dumps(m).encode(),**data}
                    if extra: files["../escape"]=b"x"
                    if bad: files[test]=b"evil binary"
                    for path,value in files.items():
                        member=tarfile.TarInfo(path);member.size=len(value);tf.addfile(member,io.BytesIO(value))
            with patch.object(pilot,"ROOT",root), patch.object(pilot,"runtime_libraries",return_value={}), \
                 patch.object(pilot,"inventory",side_effect=lambda test,mode:expected_names(mode)):
                archive(extra=True)
                with self.assertRaises(RuntimeError):pilot.unpack(bundle,m["identity"])
                archive()
                restored,_=pilot.unpack(bundle,m["identity"])
                self.assertEqual(restored,m)
                self.assertEqual((root/test).read_bytes(),data[test])
                with self.assertRaises(RuntimeError):pilot.unpack(bundle,m["identity"])
                (root/test).unlink();(root/helper).unlink()
                archive(bad=True)
                with self.assertRaises(RuntimeError):pilot.unpack(bundle,m["identity"])

if __name__=="__main__":
    unittest.main()
