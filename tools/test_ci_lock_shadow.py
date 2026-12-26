"""Shadow graph tests: never grant reuse or skip."""
import unittest
from ci_lock_shadow import lock_graph, shadow_report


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
                {"id": "1", "name": "a-test", "cargo": {"targets": ["a::test"]}},
                {"id": "2", "name": "c-test", "cargo": {"targets": [],
                    "package_scope": ["c"], "external_manifest": False, "dynamic_tokens": []}},
                {"id": "3", "name": "opaque", "cargo": None}]}

class LockShadowTests(unittest.TestCase):
    def test_transitive_and_vendored_packages(self):
        r = shadow_report(catalog(), LOCK, ["crates/b/src/lib.rs"])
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
                r = shadow_report(catalog(), LOCK, [path])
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

    def test_no_authorizing_catalog(self):
        c = catalog()
        c["optimization_enabled"] = True
        with self.assertRaisesRegex(ValueError, "non-authorizing"):
            shadow_report(c, LOCK, [])

if __name__ == "__main__":
    unittest.main()
