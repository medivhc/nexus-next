import hashlib, io, json, os, subprocess, tarfile, tempfile, unittest
from unittest.mock import patch
from pathlib import Path
from ci_artifact_stage import prepare, DIR_FLAGS
from ci_artifact_run import run_verified
from ci_artifact_pilot import expected_names, runtime_libraries
from test_ci_artifact_preflight import TEST, HELPER

class RunnerTests(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory()
        self.base=Path(self.tmp.name)
        self.checkout=self.base/"checkout";self.checkout.mkdir(mode=0o700)
        (self.checkout/"crates/nexus-cli").mkdir(parents=True)
        self.stage=self.base/"stage";self.stage.mkdir(mode=0o700)
        self.checkout_fd=os.open(self.checkout,DIR_FLAGS)
        self.stage_fd=os.open(self.stage,DIR_FLAGS)
        self.addCleanup(self.tmp.cleanup)
        self.addCleanup(os.close,self.checkout_fd)
        self.addCleanup(os.close,self.stage_fd)
        self.producer=self.base/"producer";self.producer.mkdir()
        helper=self.checkout/HELPER
        hsrc=self.producer/"helper.c";hs=self.producer/"helper"
        hsrc.write_text('#include <stdio.h>\n#include <stdlib.h>\nint main(void){puts("fixture helper ran");return getenv("FIXTURE_HELPER_FAIL") ? 7 : 0;}\n')
        subprocess.run(["/usr/bin/cc","-Wall","-Werror",str(hsrc),"-o",str(hs)],check=True)
        tsrc=self.producer/"test.c";ts=self.producer/"test"
        names={k:expected_names(k) for k in ("sim","real")}
        sim=", ".join(json.dumps(x) for x in names["sim"])
        real=", ".join(json.dumps(x) for x in names["real"])
        tsrc.write_text(
            '#include <stdio.h>\n#include <string.h>\n#include <unistd.h>\n#include <sys/wait.h>\n#include <stdlib.h>\n#include <sys/stat.h>\n'
            f'static const char *sim[] = {{{sim}}};\nstatic const char *real[] = {{{real}}};\n'
            'int main(int argc,char**argv){if(argc<2)return 2; const char**names=strcmp(argv[1],"sim")==0?sim:real;'
            f'if(argc>2 && strcmp(argv[2],"--list")==0 && getenv("FIXTURE_LIST_MUTATES")){{const char *path={json.dumps(str(helper))};if(chmod(path,0700))return 4;FILE *f=fopen(path,"ab");if(!f)return 5;fputc(0,f);if(fclose(f)||chmod(path,0500))return 6;}}'
            'for(size_t i=0;i<sizeof(sim)/sizeof(sim[0]);i++){if(argc>2 && strcmp(argv[2],"--list")==0){printf("%s: test\\n",names[i]);continue;}'
            f'pid_t p=fork();if(p==0){{execl({json.dumps(str(helper))},"nexus",(char*)0);_exit(127);}}'
            'int status=0;if(p<0||waitpid(p,&status,0)!=p||!WIFEXITED(status)||WEXITSTATUS(status))return 3;'
            'printf("test %s ... ok\\n",names[i]);}return 0;}')
        subprocess.run(["/usr/bin/cc","-Wall","-Werror",str(tsrc),"-o",str(ts)],check=True)
        files={TEST:ts.read_bytes(),HELPER:hs.read_bytes()}
        # Runtime mapping originates independently from the producer binaries,
        # not from the candidate archive.
        libs=runtime_libraries([str(ts),str(hs)])
        self.ident={"root":str(self.checkout),"fixture":True}
        m={"schema":1,"identity":self.ident,"test":TEST,"helper":HELPER,"files":{
            k:{"sha256":hashlib.sha256(v).hexdigest(),"size":len(v)} for k,v in files.items()},
            "runtime_libraries":libs,"inventory":names}
        b=io.BytesIO()
        with tarfile.open(fileobj=b,mode="w:gz") as t:
            for k,v in [("manifest.json",json.dumps(m).encode()),*files.items()]:
                i=tarfile.TarInfo(k);i.size=len(v);t.addfile(i,io.BytesIO(v))
        self.p=dict(repository="fixture/repo",workflow="fixture",run_id=1,attempt=1,producer_job_id=2,artifact_id=3,bundle_sha256=hashlib.sha256(b.getvalue()).hexdigest())
        self.libs=libs
        self.prepared=prepare(self.stage_fd,b,self.p,self.p,self.ident,names,libs)

    def run_fixture(self,which="sim"):
        return run_verified(self.stage_fd,self.prepared,self.checkout_fd,self.checkout,self.p,self.p,which,self.libs)
    def test_real_elf_invocation_and_compiled_absolute_helper(self):
        r=self.run_fixture()
        self.assertEqual(r["status"],"PASS")
        self.assertEqual(r["results"],[(x,"ok") for x in expected_names("sim")])
        self.assertEqual(r["cargo"],[])
        self.assertEqual(r["provenance"],self.p)
    def test_helper_failure_cannot_be_cached_pass(self):
        with patch.dict(os.environ,{"FIXTURE_HELPER_FAIL":"1"}):
            with self.assertRaisesRegex(RuntimeError,"verified process failed"):
                self.run_fixture()
        self.assertTrue((self.checkout/HELPER).is_file())
        with self.assertRaises((OSError,ValueError)):
            self.run_fixture()
    def test_inventory_mutation_rejected_before_next_invocation(self):
        with patch.dict(os.environ,{"FIXTURE_LIST_MUTATES":"1"}):
            with self.assertRaisesRegex(ValueError,"staged hash mismatch"):
                self.run_fixture()
    def test_existing_target_is_never_overwritten(self):
        target=self.checkout/"target";target.mkdir()
        marker=target/"sentinel";marker.write_text("keep")
        with self.assertRaises(FileExistsError):self.run_fixture()
        self.assertEqual(marker.read_text(),"keep")
        self.assertFalse((self.checkout/HELPER).exists())
    def test_real_lane_requires_capability(self):
        with self.assertRaises(ValueError):self.run_fixture("real")
        self.assertFalse((self.checkout/"target").exists())
    def test_stale_rejected_prior_to_publication(self):
        newer=dict(self.p,attempt=2)
        with self.assertRaises(ValueError):
            run_verified(self.stage_fd,self.prepared,self.checkout_fd,self.checkout,newer,newer,"sim",self.libs)
        self.assertFalse((self.checkout/"target").exists())

if __name__ == "__main__": unittest.main()
