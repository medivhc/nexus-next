#!/usr/bin/env python3
import copy
from pathlib import Path
import unittest
import ci_shard_artifact_map as m

ROOT="/fixture"
CLI=ROOT+"/crates/nexus-cli"
KIT=ROOT+"/crates/nexus-testkit"
CLI_ID="path+file://"+CLI+"#0.6.13"
KIT_ID="path+file://"+KIT+"#0.6.13"
def target(name,kind,base):
    return {"name":name,"kind":[kind],"src_path":base+("/tests/"+name+".rs" if kind=="test" else "/src/main.rs")}
def fixture():
    helper=target("nexus","bin",CLI)
    cli=[target(n,"test",CLI) for n in sorted(set(m.SIM+m.REAL+["drive_delivery"]))]+[helper]
    kit=[target(n,"test",KIT) for n in ("network_runtime","n3_dns_runtime")]
    packages=[{"id":CLI_ID,"name":"nexus-cli","manifest_path":CLI+"/Cargo.toml","targets":cli},
              {"id":KIT_ID,"name":"nexus-testkit","manifest_path":KIT+"/Cargo.toml","targets":kit}]
    identity={"head":m.HEAD,"tree":m.TREE,"os":"Linux","arch":"X64","environment":m.ENV,
              "lock_sha256":"a"*64,"root":ROOT,"rustc":"rustc fixture","cargo":"cargo fixture","image":"image fixture",
              "libc":"glibc fixture","nonroot_sudo":True,"ci_pr_mode":"0"}
    metadata={"packages":packages,"workspace_members":[CLI_ID,KIT_ID],"workspace_default_members":[CLI_ID,KIT_ID]}
    groups={}
    def artifact(p,t):
        tst=t["kind"]==["test"]
        name=ROOT+"/target/debug/"+("deps/"+t["name"]+("-cli" if p["id"]==CLI_ID else "-kit") if tst else "nexus")
        return {"reason":"compiler-artifact","profile":{"test":tst,"opt_level":"1"},"features":[],
                "package_id":p["id"],"manifest_path":p["manifest_path"],"target":t,"executable":name,
                "sha256":"b"*64,"size":1,"runtime_libraries":{"/lib/test.so":"c"*64}}
    for group,specs in m.STEPS.items():
        rows=[]
        for name,argv,kind in specs:
            expected=m.targets(metadata,argv,ROOT) if kind not in ("worker","worker_build") else {}
            arts=[]
            for (pid,_),(manifest,t) in expected.items():
                arts.append(artifact(next(p for p in packages if p["id"]==pid),t))
            if kind in ("worker_build","prebuild") or name in ("L2 仿真场景 A","L3 真实场景 B"):
                arts.append(artifact(packages[0],helper))
            inv=[]
            if kind not in ("worker_build","prebuild"):
                filters=argv[argv.index("--")+1:] if "--" in argv else []
                case="sample"+("::"+filters[0] if filters else "")
                for a in arts:
                    if a["target"]["kind"]==["test"]:
                        inv.append({"executable":a["executable"],"listed":[case],"ignored":[],
                            "results":{case:"ok"},"summary":[1,0],"cwd":str(Path(a["manifest_path"]).parent),"args":filters})
            rows.append({"name":name,"argv":argv,"status":0,"identity":identity,"artifacts":arts,
                         "inventory":inv,"worker_proofs":list(m.WORKER) if kind=="worker" else [],
                         "helper_capability":"cap_net_admin=ep"})
        groups[group]=rows
    return copy.deepcopy({"identity":identity,"metadata":metadata,"groups":groups})
class Tests(unittest.TestCase):
    def validate(self,d):
        return m.validate(d,{k:(Path(__file__).parent/k).read_bytes() for k in m.SOURCE})
    def bad(self,change):
        d=fixture(); change(d)
        with self.assertRaises(ValueError): self.validate(d)
    def test_full_mapping_not_admission(self):
        r=self.validate(fixture())
        self.assertEqual(r["original_steps_mapped"],7)
        self.assertEqual(r["common_target_count"],16) # 15 names, network_runtime in two packages
        self.assertEqual(len(r["byte_and_metadata_equal_targets"]),16)
        self.assertFalse(r["reuse_authorized"])
        self.assertFalse(r["whole_shard_supported"])
    def test_missing_target(self):
        self.bad(lambda d:d["groups"]["l2-sim-a"][0]["artifacts"].pop(0))
    def test_missing_step(self):
        self.bad(lambda d:d["groups"]["l3-real-b"].pop())
    def test_duplicate_executable(self):
        self.bad(lambda d:d["groups"]["l2-sim-a"][0]["artifacts"].append(d["groups"]["l2-sim-a"][0]["artifacts"][0]))
    def test_wrong_profile_prebuild(self):
        self.bad(lambda d:d["groups"]["l3-real-b"][0]["artifacts"][0]["profile"].update(opt_level="0"))
    def test_wrong_filter(self):
        self.bad(lambda d:d["groups"]["l3-real-b"][1]["inventory"][0].update(args=["sim"]))
    def test_missing_fresh_result(self):
        self.bad(lambda d:d["groups"]["l2-sim-a"][0]["inventory"][0].update(results={}))
    def test_worker_missing_marker(self):
        self.bad(lambda d:d["groups"]["l3-real-b"][-1]["worker_proofs"].pop())
    def test_missing_capability(self):
        self.bad(lambda d:d["groups"]["l3-real-b"][1].update(helper_capability=""))
    def test_changed_compile_bytes_not_a_candidate(self):
        d=fixture()
        d["groups"]["l2-sim-a"][0]["artifacts"][2]["sha256"]="d"*64
        r=self.validate(d)
        self.assertEqual(len(r["incompatible_targets"]),1)
    def test_env_mismatch(self):
        self.bad(lambda d:d["identity"].update(environment={}))
    def test_source_drift(self):
        with self.assertRaises(ValueError): m.validate(fixture(),{"ci.sh":b""})
if __name__=="__main__": unittest.main()
