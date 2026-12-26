"""Shadow graph tests: never grant reuse or skip."""
import hashlib
from pathlib import Path
import subprocess
import tempfile
import unittest
from unittest.mock import patch
from ci_lock_shadow import lock_graph, shadow_report, verify_source


LOCK = '''version = 4
[[package]]
name = "a"
version = "1"
dependencies = ["b", "vendor", "same 1"]
[[package]]
name = "b"
version = "1"
[[package]]
name = "c"
version = "1"
[[package]]
name = "vendor"
version = "1"
dependencies = ["same 2"]
[[package]]
name = "same"
version = "1"
source = "registry+https://example.invalid/index"
[[package]]
name = "same"
version = "2"
source = "registry+https://example.invalid/index"
'''

def catalog():
    return {"source": {}, "optimization_enabled": False, "all_execution_requires_fresh": True,
            "packages": {k: {"manifest": f"crates/{k}/Cargo.toml"} for k in "abc"},
            "test_targets": {"a::test": {"package": "a"}},
            "tasks": [
                {"id": "1", "name": "a-test", "cargo": {"targets": ["a::test"], "external_manifest": False, "dynamic_tokens": []}},
                {"id": "2", "name": "c-test", "cargo": {"targets": [],
                    "package_scope": ["c"], "external_manifest": False, "dynamic_tokens": []}},
                {"id": "3", "name": "opaque", "cargo": None}]}

class LockShadowTests(unittest.TestCase):
    def setUp(self):
        self.provenance = patch("ci_lock_shadow.verify_source")
        self.provenance.start()
        self.addCleanup(self.provenance.stop)
    def test_transitive_and_vendored_packages(self):
        r = shadow_report(catalog(), LOCK.encode(), ["crates/b/src/lib.rs"])
        self.assertEqual(r["tasks"][0]["local_closure"], ["a", "b", "vendor"])
        self.assertEqual(r["unmapped_local_packages"], ["vendor"])
        self.assertEqual([x["classification"] for x in r["tasks"]],
                         ["SHADOW_AFFECTED", "SHADOW_NO_PACKAGE_PATH", "SHADOW_UNKNOWN"])
        self.assertTrue(all(x["required_execution"] == "FRESH" for x in r["tasks"]))
        self.assertFalse(r["reuse_authorized"])
        self.assertFalse(r["runtime_input_proof"])

    def test_global_paths(self):
        for path in ["Cargo.lock", "crates/b/build.rs", "vendor/src/lib.rs",
                     "crates/c/Cargo.toml", "crates/a/src/../../b.rs", "/x.rs"]:
            with self.subTest(path=path):
                r = shadow_report(catalog(), LOCK.encode(), [path])
                self.assertEqual(r["global_unknown_paths"], [path])
                self.assertTrue(all(t["classification"] == "SHADOW_UNKNOWN" for t in r["tasks"]))

    def test_ambiguous_resolution_rejected(self):
        with self.assertRaisesRegex(ValueError, "ambiguous"):
            lock_graph(LOCK.replace('"same 1"', '"same"'), catalog()["packages"])

    def test_missing_dependency_rejected(self):
        with self.assertRaisesRegex(ValueError, "absent"):
            lock_graph(LOCK.replace('"same 1"', '"missing"'), catalog()["packages"])

    def test_ambiguous_workspace_id_rejected(self):
        with self.assertRaisesRegex(ValueError, "ambiguous local"):
            lock_graph(LOCK + '\n[[package]]\nname="a"\nversion="2"\n', catalog()["packages"])

    def test_missing_workspace_package_rejected(self):
        with self.assertRaisesRegex(ValueError, "missing"):
            lock_graph(LOCK, {"unknown": {}})

    def test_target_scope_unknown_with_dynamic_external_or_missing_fields(self):
        for changes in ({"dynamic_tokens": ["$TESTS"]}, {"external_manifest": True},
                        {"dynamic_tokens": None}, {"external_manifest": None}):
            with self.subTest(changes=changes):
                c = catalog()
                c["tasks"][0]["cargo"].update(changes)
                r = shadow_report(c, LOCK.encode(), ["crates/b/src/lib.rs"])
                self.assertEqual(r["tasks"][0]["classification"], "SHADOW_UNKNOWN")
                self.assertEqual(r["tasks"][0]["roots"], [])
                self.assertEqual(r["tasks"][0]["required_execution"], "FRESH")

    def test_no_authorizing_catalog(self):
        c = catalog()
        c["optimization_enabled"] = True
        with self.assertRaisesRegex(ValueError, "non-authorizing"):
            shadow_report(c, LOCK.encode(), [])

class SourceBindingTests(unittest.TestCase):
    def test_exact_git_read_contract_rejects_mismatch(self):
        c = catalog()
        commit, tree = "a" * 40, "b" * 40
        fixture = {("rev-parse", commit + "^{commit}"): commit.encode(),
                   ("rev-parse", commit + "^{tree}"): tree.encode(),
                   ("show", commit + ":Cargo.lock"): LOCK.encode()}
        c["source"] = {"commit": commit, "tree": tree}
        for field, path in (("ci_sha256", "tools/ci.sh"),
                            ("shards_sha256", "tools/ci_shards.py"),
                            ("workspace_manifest_sha256", "Cargo.toml")):
            data = path.encode()
            fixture[("show", commit + ":" + path)] = data
            c["source"][field] = hashlib.sha256(data).hexdigest()
        def exact_read(repo, *args):
            self.assertEqual(repo, Path("."))
            return fixture[args]
        with patch("ci_lock_shadow.git_bytes", side_effect=exact_read):
            r = shadow_report(c, LOCK.encode(), [])
            self.assertTrue(r["catalog_source_matches_local_git"])
            self.assertTrue(all(t["required_execution"] == "FRESH" for t in r["tasks"]))
            with self.assertRaisesRegex(ValueError, "lock source mismatch"):
                shadow_report(c, LOCK.encode() + b" ", [])
            for k, v in (("tree", "0" * 40), ("ci_sha256", "0" * 64),
                         ("commit", "HEAD"), ("shards_sha256", None)):
                with self.subTest(field=k):
                    bad = {**c, "source": {**c["source"], k: v}}
                    with self.assertRaises(ValueError):
                        shadow_report(bad, LOCK.encode(), [])
        with patch("ci_lock_shadow.git_bytes", side_effect=ValueError("catalog source unavailable")):
            with self.assertRaisesRegex(ValueError, "source unavailable"):
                shadow_report(c, LOCK.encode(), [])

    def test_real_local_git_binding_accepts_exact_and_rejects_drift(self):
        with tempfile.TemporaryDirectory() as td:
            repo = Path(td)
            def git(*args):
                return subprocess.check_output(["git", "-C", td, *args],
                                               stderr=subprocess.DEVNULL).strip()
            git("init", "-q")
            git("config", "user.email", "fixture@example.invalid")
            git("config", "user.name", "fixture")
            contents = {"Cargo.lock": LOCK.encode(), "Cargo.toml": b"workspace",
                        "tools/ci.sh": b"ci", "tools/ci_shards.py": b"shards"}
            for path, data in contents.items():
                target = repo / path
                target.parent.mkdir(parents=True, exist_ok=True)
                target.write_bytes(data)
            git("add", ".")
            git("commit", "-qm", "fixture")
            c = catalog()
            source = {"commit": git("rev-parse", "HEAD").decode(),
                      "tree": git("rev-parse", "HEAD^{tree}").decode()}
            for field, path in (("ci_sha256", "tools/ci.sh"),
                                ("shards_sha256", "tools/ci_shards.py"),
                                ("workspace_manifest_sha256", "Cargo.toml")):
                source[field] = hashlib.sha256(contents[path]).hexdigest()
            c["source"] = source
            r = shadow_report(c, LOCK.encode(), [], repo)
            self.assertTrue(r["catalog_source_matches_local_git"])
            self.assertTrue(all(t["required_execution"] == "FRESH" for t in r["tasks"]))
            with self.assertRaisesRegex(ValueError, "lock source mismatch"):
                shadow_report(c, LOCK.encode() + b" ", [], repo)
            for k, v in (("tree", "0" * 40), ("ci_sha256", "0" * 64),
                         ("commit", "0" * 40), ("commit", "HEAD")):
                with self.subTest(field=k, value=v):
                    bad = {**c, "source": {**source, k: v}}
                    with self.assertRaises(ValueError):
                        shadow_report(bad, LOCK.encode(), [], repo)
            with self.assertRaisesRegex(ValueError, "source unavailable"):
                shadow_report(c, LOCK.encode(), [], repo / "missing")


if __name__ == "__main__":
    unittest.main()
