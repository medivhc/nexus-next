import os, unittest, json, tempfile, subprocess
from pathlib import Path
from unittest.mock import patch, Mock, MagicMock
from ci_cargo_unit_timings import projection,prepare,finish,cache_safe,CARGO_SHA,RUSTC_SHA,ENV_SHA,ORIGINAL,MAX_BYTES

def unit(i=0, **kwargs):
    u={"i":i,"name":"nexus-cli","version":"0.6.13","mode":"todo","target":' scenarios "test" (test)',"features":["default"],"start":1.2,"duration":20.5,"unblocked_units":[],"unblocked_rmeta_units":[],"sections":None}
    return dict(u,**kwargs)

def raw(*units):
    return ('<h1>Cargo Build Timings</h1><script>\nconst UNIT_DATA = '+json.dumps(units)+';\n</script>').encode()

def receipt(**kwargs):
    r={"complete_observation":True,"command_exit":0,"source_clean_after":True,"source_identity_unchanged":True,"instrumented_command_wall_s":100,
       "artifacts":[{"package_label":"nexus-cli","features":["default"],"package_key":"opaque:fixture","target":{"name":"scenarios","kind":["test"]},"profile":{"test":True},"fresh":False}]}
    return dict(r,**kwargs)

class Timing(unittest.TestCase):
    def test_projection_known_and_unknown(self):
        v=projection(raw(unit(),unit(1,name="unknown-package",target="")),receipt())
        self.assertEqual((v["projected_rows"],v["unknown_rows"]),(1,1))
        self.assertEqual(v["rows"][0]["duration_s"],20.5)
        self.assertEqual(v["rows"][0]["target"]["name"],"scenarios")
        self.assertEqual(v["rows"][0]["match"],"unique_label_candidate")
        self.assertFalse(v["exact_unit_identity_proven"])
        self.assertNotIn("unknown-package",json.dumps(v))
        self.assertFalse(v["gate_credit"])
    def test_ambiguous_never_picks_unit(self):
        a=receipt()["artifacts"]
        v=projection(raw(unit()),receipt(artifacts=a+a))
        self.assertEqual(v["ambiguous_rows"],1)
        self.assertNotIn("profile",v["rows"][0])
    def test_invalid_descriptor_path_dropped_entire_report(self):
        with self.assertRaises(ValueError):projection(raw(unit(target="/home/runner/private-token")),receipt())
    def test_duplicate_and_negative_and_out_of_bounds(self):
        for blob in (raw(unit(),unit()),raw(unit(start=-1)),raw(unit(duration=101,start=10)),raw(unit(features=["default","default"])),raw(unit())+b'const UNIT_DATA = []'):
            with self.subTest(blob=blob[:100]), self.assertRaises(ValueError):projection(blob,receipt())
    def test_incomplete_original_receipt(self):
        for change in ({"command_exit":101},{"source_identity_unchanged":False},{"complete_observation":False}):
            with self.assertRaises(ValueError):projection(raw(unit()),receipt(**change))
    def test_empty_report_distinct_no_timing(self):
        v=projection(raw(),receipt())
        self.assertEqual(v["status"],"no_timed_units")
        self.assertEqual(v["timed_row_count"],0)
        self.assertEqual(v["projected_rows"],0)
    def test_preflight_drift_and_exact_scope(self):
        root=Mock()
        ident={"source_clean":True,"cargo_version_sha256":CARGO_SHA,"rustc_version_sha256":RUSTC_SHA,"compiler_environment_sha256":ENV_SHA}
        with patch.dict(os.environ,{"NEXUS_CI_UNIT_TIMINGS":"0"}):self.assertIsNone(prepare(root,ORIGINAL[0],ident,True))
        with patch.dict(os.environ,{"NEXUS_CI_UNIT_TIMINGS":"1"}):
            self.assertIsNone(prepare(root,ORIGINAL[0],dict(ident,cargo_version_sha256="bad"),True))
            self.assertIsNone(prepare(root,["cargo","test"],ident,True))
            self.assertIsNone(prepare(root,ORIGINAL[0],ident,False))

    def test_one_original_invocation_failure_preserved(self):
        import ci_cargo_evidence as evidence
        ident={"source_clean":True,"checkout":"A","tree":"B","lock_sha256":"C"}
        proc=MagicMock()
        proc.__enter__.return_value.stdout=[]
        proc.__enter__.return_value.wait.return_value=101
        output=MagicMock()
        capture=MagicMock()
        capture.report.return_value={}
        with patch.dict(os.environ,{"NEXUS_CI_UNIT_TIMINGS":"1"}), \
             patch.object(evidence,"identity",return_value=ident), \
             patch.object(evidence,"source_state",return_value=ident), \
             patch.object(evidence,"Capture",return_value=capture), \
             patch.object(evidence.subprocess,"Popen",return_value=proc) as popen, \
             patch("ci_cargo_unit_timings.prepare",return_value=Path("/fixture/target/cargo-timings")), \
             patch("ci_cargo_unit_timings.finish",side_effect=ValueError("must not surface or retry")):
            self.assertEqual(evidence.run(ORIGINAL[1],output,hosted_safe_output=True),101)
        popen.assert_called_once()
        self.assertEqual(popen.call_args.args[0],ORIGINAL[1]+["--message-format=json,json-render-diagnostics","--timings"])


class RealFilesystem(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory(prefix="nexus-unit-timing-review-")
        self.addCleanup(self.tmp.cleanup)
        self.root=Path(self.tmp.name).resolve()
        self.base=self.root/"target"
        self.dest=self.base/"cargo-timings"
        self.current=self.dest/"cargo-timing.html"
        self.copy=self.dest/"cargo-timing-20261229T161555879Z-b0fd440798ab3cfb.html"
        self.ident={"source_clean":True,"cargo_version_sha256":CARGO_SHA,"rustc_version_sha256":RUSTC_SHA,"compiler_environment_sha256":ENV_SHA}
    def ready(self):
        with patch.dict(os.environ,{"NEXUS_CI_UNIT_TIMINGS":"1"}):
            return prepare(self.root,ORIGINAL[0],self.ident,True)
    def guard(self,expected):
        p=subprocess.run(["bash","-euc","[[ ! -e target/cargo-timings && ! -L target/cargo-timings ]]"],cwd=self.root)
        self.assertEqual(p.returncode==0,expected)
        self.assertEqual(cache_safe(self.root),expected)
    def make_pair(self,blob=None,second=None):
        self.dest.mkdir(parents=True)
        blob=raw(unit()) if blob is None else blob
        self.current.write_bytes(blob)
        self.copy.write_bytes(blob if second is None else second)
    def preserve_pair(self,first,second):
        self.assertEqual(self.current.read_bytes(),first)
        self.assertEqual(self.copy.read_bytes(),second)
        self.guard(False)
    def test_prepare_cold_target_and_existing_target(self):
        self.assertFalse(self.base.exists())
        self.assertEqual(self.ready(),self.dest)
        self.assertFalse(self.base.exists())
        self.base.mkdir()
        self.assertEqual(self.ready(),self.dest)
        self.dest.mkdir()
        self.assertIsNone(self.ready())
        self.guard(False)
    def test_reject_target_symlink_and_target_file(self):
        other=self.root/"other"
        other.mkdir()
        self.base.symlink_to(other,target_is_directory=True)
        self.assertIsNone(self.ready())
        self.base.unlink()
        self.base.write_text("not a directory")
        self.assertIsNone(self.ready())
    def test_actual_canonical_timestamp_cleanup(self):
        self.make_pair()
        self.guard(False)
        d=finish(self.dest,receipt())
        self.assertEqual(d["status"],"observed")
        self.assertTrue(d["raw_cleanup_verified"])
        self.assertFalse(self.dest.exists())
        self.assertTrue(self.base.is_dir())
        self.guard(True)
    def test_actual_cargo_hardlink_pair_cleanup(self):
        self.dest.mkdir(parents=True)
        self.copy.write_bytes(raw(unit()))
        os.link(self.copy,self.current)
        self.assertEqual(self.copy.stat().st_nlink,2)
        d=finish(self.dest,receipt())
        self.assertEqual(d["status"],"observed")
        self.assertTrue(d["raw_cleanup_verified"])
        self.guard(True)
    def test_real_pair_plus_external_link_untouched(self):
        self.dest.mkdir(parents=True)
        self.copy.write_bytes(raw(unit()))
        os.link(self.copy,self.current)
        outside=self.root/"outside"
        os.link(self.copy,outside)
        d=finish(self.dest,receipt())
        self.assertEqual(d["status"],"unavailable")
        self.assertFalse(d["raw_cleanup_verified"])
        self.assertEqual(outside.stat().st_nlink,3)
        self.guard(False)
    def test_legacy_timestamp_copy_cleanup(self):
        self.copy=self.dest/"cargo-timing-20261229T161555.879263Z.html"
        self.make_pair()
        d=finish(self.dest,receipt())
        self.assertEqual(d["status"],"observed")
        self.assertTrue(d["raw_cleanup_verified"])
        self.guard(True)
    def test_invalid_schema_cleanup_but_no_coverage(self):
        self.make_pair(b"unsupported format")
        d=finish(self.dest,receipt())
        self.assertEqual(d["status"],"unavailable")
        self.assertTrue(d["raw_cleanup_verified"])
        self.guard(True)
    def test_unexpected_file_scope_untouched(self):
        first=raw(unit()); self.make_pair(first)
        extra=self.dest/"unexpected.bin"
        extra.write_bytes(b"keep")
        d=finish(self.dest,receipt())
        self.assertEqual(d["status"],"unavailable")
        self.assertFalse(d["raw_cleanup_verified"])
        self.preserve_pair(first,first)
        self.assertEqual(extra.read_bytes(),b"keep")
    def test_copy_mismatch_untouched(self):
        a=raw(unit());b=raw(unit(duration=9))
        self.make_pair(a,b)
        d=finish(self.dest,receipt())
        self.assertEqual(d["status"],"unavailable")
        self.assertFalse(d["raw_cleanup_verified"])
        self.preserve_pair(a,b)
    def test_symlink_and_external_target_untouched(self):
        other=self.root/"private.txt";other.write_text("outside")
        self.dest.mkdir(parents=True)
        self.current.symlink_to(other)
        self.copy.write_bytes(raw(unit()))
        d=finish(self.dest,receipt())
        self.assertFalse(d["raw_cleanup_verified"])
        self.assertEqual(d["status"],"unavailable")
        self.assertTrue(self.current.is_symlink())
        self.assertEqual(other.read_text(),"outside")
        self.assertEqual(self.copy.read_bytes(),raw(unit()))
        self.guard(False)
    def test_dangling_dir_symlink_and_guard(self):
        self.base.mkdir()
        self.dest.symlink_to(self.root/"absent",target_is_directory=True)
        self.assertIsNone(self.ready())
        self.assertFalse(finish(self.dest,receipt())["raw_cleanup_verified"])
        self.assertTrue(self.dest.is_symlink())
        self.guard(False)
    def test_hardlink_untouched(self):
        self.dest.mkdir(parents=True)
        other=self.root/"outside-report";other.write_bytes(raw(unit()))
        os.link(other,self.current)
        self.copy.write_bytes(raw(unit()))
        d=finish(self.dest,receipt())
        self.assertFalse(d["raw_cleanup_verified"])
        self.assertEqual(other.stat().st_nlink,2)
        self.guard(False)
    def test_oversize_preserves_files(self):
        self.dest.mkdir(parents=True)
        with self.current.open("wb") as f:f.truncate(MAX_BYTES+1)
        self.copy.write_bytes(raw(unit()))
        d=finish(self.dest,receipt())
        self.assertFalse(d["raw_cleanup_verified"])
        self.assertEqual(self.current.stat().st_size,MAX_BYTES+1)
        self.assertEqual(self.copy.read_bytes(),raw(unit()))
        self.guard(False)
    def test_bounded_edges_and_projection(self):
        with patch("ci_cargo_unit_timings.MAX_EDGES",1):
            with self.assertRaises(ValueError):projection(raw(unit(unblocked_units=[1,2])),receipt())
        with patch("ci_cargo_unit_timings.MAX_PROJECTED_BYTES",1):
            with self.assertRaises(ValueError):projection(raw(unit()),receipt())
        with patch("ci_cargo_unit_timings.MAX_UNITS",1):
            with self.assertRaises(ValueError):projection(raw(unit(),unit(1)),receipt())

if __name__=="__main__":unittest.main()
