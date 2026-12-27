import io, os, sys, tempfile, unittest
from pathlib import Path
from unittest.mock import patch
from ci_artifact_stage import prepare, open_verified_pair, rename_noreplace, DIR_FLAGS
from test_ci_artifact_preflight import bundle, IDENT, INV, FILES, TEST, HELPER

@unittest.skipUnless(sys.platform == "linux", "Linux descriptor staging")
class StageTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name)
        self.fd = os.open(self.root, DIR_FLAGS)
    def tearDown(self):
        os.close(self.fd)
        self.tmp.cleanup()
    def prepare(self, f=None, h=None, observed=None, libs=None):
        if f is None: f,h = bundle()
        p = dict(repository="owner/repo",workflow="fixed workflow sha",run_id=123,attempt=1,producer_job_id=456,artifact_id=789,bundle_sha256=h)
        self.p = p
        return prepare(self.fd, f, p, observed if observed is not None else p, IDENT, INV, libs if libs is not None else {})
    def test_success(self):
        prepared = self.prepare()
        ready = prepared.ready
        self.assertEqual([p.name for p in self.root.iterdir()], [ready])
        f,g = open_verified_pair(self.fd,prepared,self.p,self.p)
        try:
            self.assertEqual(os.read(f,100),FILES[TEST])
            self.assertEqual(os.read(g,100),FILES[HELPER])
        finally:
            os.close(f);os.close(g)
    def test_stale(self):
        f,h = bundle()
        with self.assertRaises(ValueError): self.prepare(f,h,observed={})
        self.assertEqual(list(self.root.iterdir()),[])
    def test_invalid_digest_and_partial(self):
        f,h = bundle()
        with self.assertRaises(ValueError): self.prepare(f,"0"*64)
        f,h = bundle(omit=HELPER)
        with self.assertRaises(ValueError): self.prepare(f,h)
        f,h = bundle(extra=[("../escape",b"x")])
        with self.assertRaises(ValueError): self.prepare(f,h)
        self.assertEqual(list(self.root.iterdir()),[])
    def test_libraries_mismatch(self):
        with self.assertRaises(ValueError): self.prepare(libs={"libc":"0"*64})
        self.assertEqual(list(self.root.iterdir()),[])
    def test_stale_ready_and_directory_swap(self):
        prepared = self.prepare()
        newer = dict(self.p, attempt=2)
        with self.assertRaises(ValueError): open_verified_pair(self.fd,prepared,newer,newer)
        os.rename(self.root/prepared.ready,self.root/'old')
        (self.root/prepared.ready).mkdir(mode=0o700)
        with self.assertRaises(ValueError): open_verified_pair(self.fd,prepared,self.p,self.p)
    def test_tamper(self):
        prepared = self.prepare()
        ready = prepared.ready
        target=self.root/ready/TEST
        target.chmod(0o700);target.write_bytes(b"tamper");target.chmod(0o500)
        with self.assertRaises(ValueError): open_verified_pair(self.fd,prepared,self.p,self.p)
    def test_symlink_and_missing(self):
        prepared = self.prepare()
        ready = prepared.ready
        target=self.root/ready/HELPER
        target.unlink()
        with self.assertRaises(OSError): open_verified_pair(self.fd,prepared,self.p,self.p)
        target.symlink_to(self.root/ready/TEST)
        with self.assertRaises(OSError): open_verified_pair(self.fd,prepared,self.p,self.p)
    def test_atomic_no_replace(self):
        (self.root/"already").mkdir()
        (self.root/"stage").mkdir()
        with self.assertRaises(FileExistsError): rename_noreplace(self.fd,"stage","already")
        self.assertTrue((self.root/"already").is_dir())
        self.assertTrue((self.root/"stage").is_dir())
    def test_publish_failure_cleanup(self):
        with patch("ci_artifact_stage.rename_noreplace",side_effect=OSError("fixture failure")):
            with self.assertRaises(OSError): self.prepare()
        self.assertEqual(list(self.root.iterdir()),[])
    def test_insecure_root(self):
        self.root.chmod(0o755)
        try:
            with self.assertRaises(ValueError): self.prepare()
        finally:
            self.root.chmod(0o700)
if __name__ == "__main__": unittest.main()
