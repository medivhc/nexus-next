import copy
import json
import unittest
from pathlib import Path
from unittest.mock import patch

import ci_colocated_pair as p

class Evidence(unittest.TestCase):
    def fixture(self):
        exe=str(p.ROOT/"target/debug/deps/anchor-a")
        event={"reason":"compiler-artifact","fresh":False,"executable":exe,
               "package_id":"cli","target":{"kind":["test"],"name":"anchor","src_path":str(p.ROOT/"crates/nexus-cli/tests/anchor.rs")},"profile":{"test":True},
               "manifest_path":str(p.ROOT/"crates/nexus-cli/Cargo.toml")}
        compiled,runs,_=p.parse_events([json.dumps(event),f"     Running tests/anchor.rs ({exe})",
               "test sample::sim ... ok","test ignored::sim ... ignored, fixture",
               "test result: ok. 1 passed; 0 failed; 1 ignored; 0 measured;"])
        return compiled,runs,["cargo","test","--quiet","--test","anchor","--","sim"]
    def validate(self,c,r,a,meta=None):
        def listed(exe,cwd,filters,ignored=False):
            self.assertEqual(filters,["sim"])
            return {"ignored::sim"} if ignored else {"sample::sim","ignored::sim"}
        with patch.object(Path,"is_file",return_value=True):
            return p.validate_tests(c,r,a,listed,meta or self.metadata())
    def metadata(self, duplicate=False):
        rows=[]
        for pid,package,name in (("cli","nexus-cli","anchor"),("core","nexus-core-proto","anchor"))[:2 if duplicate else 1]:
            base=p.ROOT/"crates"/package
            rows.append(dict(id=pid,name=package,manifest_path=str(base/"Cargo.toml"),
                             targets=[dict(kind=["test"],name=name,src_path=str(base/"tests"/(name+".rs")))]))
        return dict(packages=rows,workspace_members=[r["id"] for r in rows],
                    workspace_default_members=[r["id"] for r in rows])
    def test_duplicate_across_packages(self):
        c,r,a=self.fixture();meta=self.metadata(True)
        d=copy.deepcopy(c[0]); rr=copy.deepcopy(r[0])
        d.update(package_id="core",manifest_path=meta["packages"][1]["manifest_path"],
                 executable=str(p.ROOT/"target/debug/deps/anchor-b"))
        d["target"]["src_path"]=meta["packages"][1]["targets"][0]["src_path"]
        rr["exe"]=d["executable"]
        got=self.validate(c+[d],r+[rr],a,meta)
        self.assertEqual(set(got),{'["cli","anchor"]','["core","anchor"]'})
        with self.assertRaises(RuntimeError): self.validate(c,r,a,meta)
        with self.assertRaises(RuntimeError): self.validate(c+[d],r,a,meta)
        with self.assertRaises(RuntimeError): self.validate(c+[d],r+[rr],a+[],self.metadata())
        self.assertEqual(len(self.validate(c,r,a[:2]+["-p","nexus-cli"]+a[2:],meta)),1)
    def test_positive(self):
        c,r,a=self.fixture()
        self.assertEqual(self.validate(c,r,a),{'["cli","anchor"]':{"sample::sim":"ok","ignored::sim":"ignored"}})
    def test_missing_test(self):
        c,r,a=self.fixture();del r[0]["tests"]["sample::sim"]
        with self.assertRaises(RuntimeError): self.validate(c,r,a)
    def test_wrong_target(self):
        c,r,a=self.fixture();c[0]["target"]["name"]="other"
        with self.assertRaises(RuntimeError): self.validate(c,r,a)
    def test_missing_exec(self):
        c,r,a=self.fixture()
        with self.assertRaises(RuntimeError): self.validate(c,[],a)
    def test_wrong_summary(self):
        c,r,a=self.fixture();r[0]["summary"]=[0,2]
        with self.assertRaises(RuntimeError): self.validate(c,r,a)
    def test_wrong_ignore(self):
        c,r,a=self.fixture();r[0]["tests"]["sample::sim"]="ignored"
        with self.assertRaises(RuntimeError): self.validate(c,r,a)
    def test_duplicate_event(self):
        c,r,a=self.fixture()
        with self.assertRaises(RuntimeError): self.validate(c+c,r,a)
    def test_hook_only(self):
        self.assertEqual(p.instrument_script("before\n"+p.HOOK+"\nafter"),"before\n"+p.REPLACEMENT+"\nafter")
        for text in ("absent", p.HOOK+"\n"+p.HOOK):
            with self.assertRaises(RuntimeError): p.instrument_script(text)
    def groups(self):
        def row(name):
            return dict(name=name,argv=["cargo","test"],status=0,cargo=True,fresh=2,nonfresh=1,
                        tests={"sample":{"a":"ok"}})
        def rec(groups):
            return dict(identity={"head":"a"},run_id=1,attempt=1,groups={g:[row(n) for n in p.expected_steps(g)] for g in groups},elapsed_s=1)
        return rec(p.GROUPS[:1]),rec(p.GROUPS[1:]),rec(p.GROUPS)
    def test_compare(self):
        a,b,c=self.groups()
        self.assertEqual(p.compare(a,b,c)["status"],"PASS")
    def test_compare_negatives(self):
        for mutate in (lambda c: c["identity"].update(head="b"),lambda c:c.update(attempt=2),
                       lambda c:c["groups"].pop(p.GROUPS[0]),
                       lambda c:c["groups"][p.GROUPS[0]].pop(),
                       lambda c:c["groups"][p.GROUPS[1]][0]["tests"]["sample"].update(a="ignored"),
                       lambda c:c["groups"][p.GROUPS[1]][0]["argv"].append("--ignored")):
            a,b,c=self.groups();mutate(c)
            with self.assertRaises(RuntimeError):p.compare(a,b,c)

if __name__=="__main__":
    unittest.main()
