#!/usr/bin/env python3
import copy
import io
import json
import os
import textwrap
from pathlib import Path
import tarfile
import tempfile
import subprocess
import unittest
import zipfile
from unittest.mock import patch
import ci_artifact_pilot as pilot
from ci_artifact_pilot import expected_names, parse_inventory, parse_results, compare, job_metrics, validate_artifact_paths

class ContractTests(unittest.TestCase):
    def test_exact_inventory_and_execution(self):
        for mode in ("sim","real"):
            names=expected_names(mode)
            self.assertEqual(parse_inventory("\n".join(n+": test" for n in names),mode),names)
            self.assertEqual(len(parse_results("\n".join("test "+n+" ... ok" for n in names),mode)),len(names))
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
        root=Path(__file__).resolve().parent.parent
        workflow=(root/".github/workflows/ci-protected-artifact-pilot.yml").read_text()
        compare_step=workflow.split("name: Verify exact fresh execution receipts",1)[1].split("      - name: Upload pilot comparison",1)[0]
        run=textwrap.dedent(compare_step.split("        run: |\n",1)[1])
        self.assertTrue(run.startswith("set -euo pipefail\n"))
        self.assertIn("if-no-files-found: error",workflow.split("name: Upload pilot comparison",1)[1])
        # Execute the actual compare step, including its embedded Python. Its
        # producer/consumer outcomes, exact positive results and identity must
        # all agree before a summary can be produced.
        with tempfile.TemporaryDirectory() as tmp:
            t=Path(tmp); receipts=t/"pilot-receipts"; receipts.mkdir()
            env=dict(os.environ,RUNNER_TEMP=tmp,TRADITIONAL_RESULT="success",PRODUCER_RESULT="success",
                     CONSUMER_RESULT="success",EXPECTED_ARTIFACT_ID="42",
                     EXPECTED_BUNDLE_SHA="b"*64,GITHUB_SHA="a"*40,
                     GITHUB_RUN_ID="17")
            prod={"kind":"producer","filter":None,"status":"PASS","cargo":[{}],
                  "identity":{"checkout":env["GITHUB_SHA"]},"manifest":{"inventory":{lane:expected_names(lane) for lane in ("sim","real")},"runtime_libraries":{},"files":{"test":"hash","helper":"hash"}},
                  "selected_compile_evidence":{"test":{"profile":"dev"},"helper":{"profile":"dev"}},"cache_policy":{"registry_cache_hit":"true"},
                  "bundle_sha256":env["EXPECTED_BUNDLE_SHA"],"bundle_bytes":10,"wall_s":1.0}
            rows=[prod]
            for lane in ("sim","real"):
                rows.append({**prod,"kind":"consumer","filter":lane,"cargo":[],
                    "results":[[n,"ok"] for n in expected_names(lane)],"test_s":0.5,
                    "provenance":{"bundle_sha256":env["EXPECTED_BUNDLE_SHA"],
                                  "artifact_id":42,"run_id":17,"attempt":1}})
                rows.append({**prod,"kind":"traditional","filter":lane,"cargo":[{}] if lane=="sim" else [{},{}],"results":[[n,"ok"] for n in expected_names(lane)]})
            paths=[receipts/f"{i}.json" for i in range(5)]
            summary=t/"protected-pilot-summary.json"
            def execute(current, changed=None):
                summary.unlink(missing_ok=True)
                for path in paths: path.unlink(missing_ok=True)
                for path,row in zip(paths,current): path.write_text(json.dumps(row))
                return subprocess.run(["bash","-c",run],cwd=root,
                                      env={**env,**(changed or {})},capture_output=True,text=True)
            good=execute(rows)
            self.assertEqual(good.returncode,0,good.stderr)
            self.assertEqual(json.loads(summary.read_text())["fresh_tests"],sum(len(expected_names(x)) for x in ("sim","real")))
            for kind in ("missing","producer_fail","consumer_fail","traditional_fail","wrong_artifact","wrong_inventory","recompile","wrong_cargo_identity","wrong_binary_hash"):
                changed={}; mutated=copy.deepcopy(rows)
                if kind=="missing": mutated.pop()
                if kind=="producer_fail": changed["PRODUCER_RESULT"]="failure"
                if kind=="consumer_fail": changed["CONSUMER_RESULT"]="failure"
                if kind=="traditional_fail": changed["TRADITIONAL_RESULT"]="failure"
                if kind=="wrong_artifact": mutated[-2]["provenance"]["artifact_id"]=43
                if kind=="wrong_inventory": mutated[-1]["results"].pop()
                if kind=="recompile": mutated[-2]["cargo"]=[{}]
                if kind=="wrong_cargo_identity": mutated[-1]["selected_compile_evidence"]={"bad":"value"}
                if kind=="wrong_binary_hash": mutated[-1]["manifest"]={**mutated[-1]["manifest"],"files":{"test":"different"}}
                with self.subTest(kind=kind):
                    self.assertNotEqual(execute(mutated,changed).returncode,0)
                    self.assertFalse(summary.exists())

    def test_download_layout_exact_single_id(self):
        from ci_protected_artifact_pilot import open_downloaded_bundle
        with tempfile.TemporaryDirectory() as tmp:
            root=Path(tmp).resolve()
            download=root/"pilot-download"
            nested=download/"pilot-bundle"
            nested.mkdir(parents=True)
            bundle=nested/"pilot-bundle.tar.gz"
            # Official action's observed exact-ID, merge-multiple:false shape.
            outer=io.BytesIO()
            with zipfile.ZipFile(outer,"w") as z: z.writestr(bundle.name,b"fixture archive")
            with zipfile.ZipFile(outer) as z: z.extractall(nested)
            with open_downloaded_bundle(bundle,root) as f:
                self.assertEqual(f.read(),b"fixture archive")
            with self.assertRaises(ValueError):
                open_downloaded_bundle(download/bundle.name,root)
            for extra in (download/"other-id", nested/"extra"):
                extra.touch()
                with self.assertRaises(ValueError): open_downloaded_bundle(bundle,root)
                extra.unlink()
            bundle.unlink()
            outside=root/"outside"; outside.write_bytes(b"external")
            bundle.symlink_to(outside)
            with self.assertRaises(OSError): open_downloaded_bundle(bundle,root)
            bundle.unlink()
            bundle.hardlink_to(outside)
            with self.assertRaises(ValueError): open_downloaded_bundle(bundle,root)
            bundle.unlink()
            bundle.touch()
            with self.assertRaises(ValueError): open_downloaded_bundle(bundle,root)
            bundle.unlink()
            nested.rmdir()
            nested.symlink_to(root,target_is_directory=True)
            with self.assertRaises(ValueError): open_downloaded_bundle(bundle,root)

    def test_consumer_shell_missing_download_cannot_continue(self):
        root=Path(__file__).resolve().parent.parent
        workflow=(root/".github/workflows/ci-protected-artifact-pilot.yml").read_text()
        self.assertIn("merge-multiple: false",workflow)
        step=workflow.split("name: Verify and execute fresh exact artifact without Cargo build",1)[1].split("      - name: Upload pilot consumer receipt",1)[0]
        run=textwrap.dedent(step.split("        run: |\n",1)[1])
        with tempfile.TemporaryDirectory() as tmp:
            t=Path(tmp); bin_dir=t/"bin";bin_dir.mkdir()
            # Observe invocation only; no real API or Cargo.
            stub=bin_dir/"python3"
            stub.write_text('#!/bin/sh\nprintf "%s\\n" "$@" > "$RUNNER_TEMP/called"\n')
            stub.chmod(0o700)
            env=dict(os.environ,RUNNER_TEMP=tmp,LANE="sim",
                     PATH=str(bin_dir)+os.pathsep+os.environ["PATH"])
            expected=t/"pilot-download/pilot-bundle/pilot-bundle.tar.gz"
            expected.parent.mkdir(parents=True)
            called=t/"called"
            def execute():
                called.unlink(missing_ok=True)
                return subprocess.run(["bash","-c",run],cwd=root,env=env,capture_output=True,text=True)
            self.assertNotEqual(execute().returncode,0)
            self.assertFalse(called.exists())
            outside=t/"outside";outside.write_bytes(b"fixture")
            expected.symlink_to(outside)
            self.assertNotEqual(execute().returncode,0)
            self.assertFalse(called.exists())
            expected.unlink()
            expected.write_bytes(b"fixture")
            self.assertEqual(execute().returncode,0)
            self.assertIn(str(expected),called.read_text().splitlines())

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

    def test_selected_cargo_metadata_is_exact_and_unique(self):
        from ci_artifact_pilot import selected_compile_evidence
        manifest={"test":"target/debug/deps/drive_sync-0123456789abcdef","helper":"target/debug/nexus"}
        rows=[{"executable":str(pilot.ROOT/rel),"package_id":"fixture","target":{"name":name},
               "features":["z","a"],"profile":{"test":name=="drive_sync","opt_level":"1"}}
              for name,rel in (("drive_sync",manifest["test"]),("nexus",manifest["helper"]))]
        r=selected_compile_evidence(rows,manifest)
        self.assertEqual(set(r),set(manifest.values()))
        self.assertEqual(r[manifest["test"]]["features"],["a","z"])
        with self.assertRaises(RuntimeError): selected_compile_evidence(rows[:1],manifest)
        with self.assertRaises(RuntimeError): selected_compile_evidence(rows+rows[:1],manifest)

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
