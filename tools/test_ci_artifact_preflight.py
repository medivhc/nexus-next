import io, tarfile, json, hashlib, unittest
from ci_artifact_preflight import verify

TEST = "target/debug/build/nexus-cli/0737843caaf007dc/out/drive_sync-0737843caaf007dc"
HELPER = "target/debug/nexus"
IDENT = {"checkout": "fixture", "lock": "fixture"}
INV = {"sim": ["s"], "real": ["r"]}
FILES = {TEST: b"binary", HELPER: b"helper"}
def bundle(*, change=None, extra=None, raw=None, attrs=None, omit=None):
    m = {"schema": 1, "identity": IDENT, "test": TEST, "helper": HELPER,
         "files": {k:{"size":len(v),"sha256":hashlib.sha256(v).hexdigest()} for k,v in FILES.items()},
         "runtime_libraries": {}, "inventory": INV}
    if change:
        change(m)
    f = io.BytesIO()
    with tarfile.open(fileobj=f, mode="w:gz") as t:
        for k,v in [("manifest.json", raw if raw is not None else json.dumps(m).encode()), *FILES.items(), *(extra or [])]:
            if k == omit: continue
            i = tarfile.TarInfo(k); i.size = len(v)
            if attrs and k == TEST: attrs(i)
            t.addfile(i, io.BytesIO(v))
    return f, hashlib.sha256(f.getvalue()).hexdigest()

class TestPreflight(unittest.TestCase):
    def test_exact(self):
        f,h = bundle()
        self.assertEqual(verify(f,h,IDENT,INV)["test"],TEST)
    def test_external_digest(self):
        f,h = bundle()
        with self.assertRaises(ValueError): verify(f,"0"*64,IDENT,INV)
    def test_identity(self):
        f,h = bundle()
        with self.assertRaises(ValueError): verify(f,h,{},INV)
    def test_duplicate_json(self):
        f,h = bundle(raw=b'{"schema":1,"schema":1}')
        with self.assertRaises(ValueError): verify(f,h,IDENT,INV)
    def test_extra_and_duplicate_members(self):
        for k in ("../escape", TEST):
            f,h = bundle(extra=[(k,b"x")])
            with self.assertRaises(ValueError): verify(f,h,IDENT,INV)
    def test_bad_hash_and_bool_size(self):
        for value in ("0"*64,):
            f,h = bundle(change=lambda m:m["files"][TEST].update(sha256=value))
            with self.assertRaises(ValueError): verify(f,h,IDENT,INV)
        f,h = bundle(change=lambda m:m["files"][TEST].update(size=True))
        with self.assertRaises(ValueError): verify(f,h,IDENT,INV)
    def test_pilot_fractional_mtime(self):
        f,h = bundle(attrs=lambda i: setattr(i,"mtime",123.25))
        self.assertEqual(verify(f,h,IDENT,INV)["test"],TEST)
    def test_pax_path_and_size_rejected(self):
        for attrs in ({"path":TEST}, {"size":"6"}, {"mtime":"1","path":TEST}):
            f,h = bundle(attrs=lambda i: setattr(i,"pax_headers",attrs))
            with self.assertRaises(ValueError): verify(f,h,IDENT,INV)
    def test_nonregular_and_missing(self):
        for typ in (tarfile.SYMTYPE, tarfile.LNKTYPE, tarfile.GNUTYPE_SPARSE,tarfile.GNUTYPE_LONGNAME):
            f,h = bundle(attrs=lambda i: setattr(i,"type",typ))
            with self.assertRaises(ValueError): verify(f,h,IDENT,INV)
        f,h = bundle(omit=HELPER)
        with self.assertRaises(ValueError): verify(f,h,IDENT,INV)
    def test_hidden_tail_and_truncation(self):
        import gzip
        f,h = bundle()
        raw = gzip.decompress(f.getvalue())
        for tail in (raw+b"hidden",raw[:-1024]+b"hidden"*200):
            bad=gzip.compress(tail)
            with self.assertRaises(ValueError): verify(io.BytesIO(bad),hashlib.sha256(bad).hexdigest(),IDENT,INV)
if __name__ == "__main__": unittest.main()
