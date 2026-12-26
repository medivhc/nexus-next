#!/usr/bin/env python3
import copy
import io
import json
from pathlib import Path
import tarfile
import tempfile
import subprocess
import unittest
from unittest.mock import patch
import ci_artifact_pilot as pilot
from ci_artifact_pilot import expected_names, parse_inventory, parse_results, compare, job_metrics, validate_artifact_paths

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
        manifest={"inventory":{m:expected_names(m) for m in ("sim","real")},"runtime_libraries":{"lib":"fixture"}}
        ident={"checkout":"fixture"}
        common={"identity":ident,"manifest":manifest,"status":"PASS","wall_s":1.0,"cache_policy":{"registry_cache_hit":"true"}}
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
        self.assertTrue(compare(good)["registry_cache_comparable"])
        altered=copy.deepcopy(good);altered[1]["cache_policy"]={"registry_cache_hit":"false"}
        self.assertFalse(compare(altered)["registry_cache_comparable"])
        for kind in ("missing","fail","hash","compile","inventory","identity","failed_test","runtime_libraries"):
            r=copy.deepcopy(good)
            if kind=="missing": r.pop()
            if kind=="fail": r[-1]["status"]="FAIL"
            if kind=="hash": r[-1]["bundle_sha256"]="wrong"
            if kind=="compile": r[-1]["cargo"]=[{}]
            if kind=="inventory": r[-1]["results"].pop()
            if kind=="identity": r[-1]["identity"]={"checkout":"other"}
            if kind=="failed_test": r[-1]["results"][0][1]="FAILED"; r[-2]["results"][0][1]="FAILED"
            if kind=="runtime_libraries": r[1]["manifest"]={**r[1]["manifest"],"runtime_libraries":{"lib":"different"}}
            with self.subTest(kind=kind), self.assertRaises(RuntimeError):
                compare(r)

    def test_compare_pipeline_failure_is_not_masked(self):
        result=subprocess.run(["bash","-c","set -euo pipefail; false | tee /dev/null"], capture_output=True)
        self.assertNotEqual(result.returncode,0)
        workflow=(Path(__file__).resolve().parent.parent/".github/workflows/ci-evidence-artifact-pilot.yml").read_text()
        self.assertIn("set -euo pipefail\n          test",workflow)
        self.assertIn("if-no-files-found: error",workflow.split("name: Upload pilot comparison",1)[1])

    def test_actual_job_and_transfer_metrics(self):
        steps={"traditional (sim)":["Upload pilot traditional receipt"],
               "traditional (real)":["Upload pilot traditional receipt"],
               "producer":["Upload pilot bundle","Upload pilot producer receipt"],
               "consumer (sim)":["Download pilot producer bundle","Upload pilot consumer receipt"],
               "consumer (real)":["Download pilot producer bundle","Upload pilot consumer receipt"],
               "compare":["Download pilot receipts","Upload pilot comparison"]}
        a,b="2026-12-26T00:00:00Z","2026-12-26T00:01:00Z"
        jobs=[{"name":name,"status":"completed","id":i,"conclusion":"success","started_at":a,"completed_at":b,
               "steps":[{"name":s,"started_at":a,"completed_at":b} for s in transfer]}
              for i,(name,transfer) in enumerate(steps.items())]
        result=job_metrics(jobs)
        self.assertEqual(result["traditional"]["runner_minutes"],2)
        self.assertEqual(result["shared"]["runner_minutes"],3)
        self.assertEqual(result["jobs"]["producer"]["artifact_transfer_steps_s"]["Upload pilot bundle"],60)
        with self.assertRaises(ValueError):job_metrics(jobs[:-1])
        jobs[2]["steps"].pop()
        with self.assertRaises(ValueError):job_metrics(jobs)

    def test_cargo_artifact_layouts_are_exact(self):
        helper="target/debug/nexus"
        legacy="target/debug/deps/drive_sync-0737843caaf007dc"
        current="target/debug/build/nexus-cli/0737843caaf007dc/out/drive_sync-0737843caaf007dc"
        for path in (legacy,current):
            validate_artifact_paths(path,helper)
        for path in (
            "/"+current,
            current.replace("nexus-cli","other-package"),
            current.replace("/out/","/../out/"),
            current.replace("/out/","/out//"),
            current.replace("drive_sync-0737843caaf007dc","drive_sync-1111111111111111"),
            current+"/suffix",
            "target/debug/deps/drive_sync-abc",
            "target/release/deps/drive_sync-0737843caaf007dc",
        ):
            with self.subTest(path=path), self.assertRaises(RuntimeError):
                validate_artifact_paths(path,helper)
        for path in ("target/debug/../nexus","target/release/nexus","/target/debug/nexus"):
            with self.subTest(helper=path), self.assertRaises(RuntimeError):
                validate_artifact_paths(current,path)

    def test_archive_fresh_restore_hash_and_extra_member_rejected(self):
        with tempfile.TemporaryDirectory() as tmp:
            root=Path(tmp).resolve();bundle=root/"bundle.tar.gz"
            test="target/debug/build/nexus-cli/0737843caaf007dc/out/drive_sync-0737843caaf007dc";helper="target/debug/nexus"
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
                outside=root/"outside-target"
                outside.mkdir()
                (root/"target").symlink_to(outside, target_is_directory=True)
                with self.assertRaises(RuntimeError):pilot.unpack(bundle,m["identity"])
                self.assertEqual(list(outside.iterdir()),[])
                (root/"target").unlink()
                restored,_=pilot.unpack(bundle,m["identity"])
                self.assertEqual(restored,m)
                self.assertEqual((root/test).read_bytes(),data[test])
                with self.assertRaises(RuntimeError):pilot.unpack(bundle,m["identity"])
                (root/test).unlink();(root/helper).unlink()
                archive(bad=True)
                with self.assertRaises(RuntimeError):pilot.unpack(bundle,m["identity"])

if __name__=="__main__":
    unittest.main()
