import unittest,copy
import ci_shared_subset as s
class Tests(unittest.TestCase):
    def sample(self):
        root="/checkout"
        rows=[]
        for n in (*s.NAMES,"nexus"):
            test=n!="nexus"
            path=root+"/target/debug/"+("deps/"+n if test else n)
            rows.append({"reason":"compiler-artifact","executable":path,
                "manifest_path":root+"/crates/nexus-cli/Cargo.toml","package_id":"fixture",
                "target":{"name":n,"kind":["test" if test else "bin"],"src_path":root+"/crates/nexus-cli/"+n+".rs"},
                "profile":{"test":test},"features":[],"sha256":"a"*64,"size":1,"runtime_libraries":{}})
        return root,rows
    def test_exact_three_and_helper(self):
        root,rows=self.sample()
        self.assertEqual(set(s.selected({"artifacts":rows},root)),set((*s.NAMES,"nexus")))
    def test_duplicate_selection_rejected(self):
        root,rows=self.sample()
        with self.assertRaises(ValueError):s.selected({"artifacts":rows+[rows[0]]},root)
    def test_missing_selection_rejected(self):
        root,rows=self.sample()
        with self.assertRaises(ValueError):s.selected({"artifacts":rows[:-1]},root)
    def test_wrong_package_rejected(self):
        root,rows=self.sample();rows[0]["manifest_path"]=root+"/other/Cargo.toml"
        with self.assertRaises(ValueError):s.selected({"artifacts":rows},root)
    def test_reference_scope_not_all_shards(self):
        self.assertEqual(len(s.NAMES),3);self.assertEqual(s.MAX,256*1024**2)
if __name__=="__main__":unittest.main()
