import copy, unittest
from ci_artifact_provenance import provenance,WORKFLOW_PATH,BRANCH,EVENT

class ProvenanceTests(unittest.TestCase):
    def setUp(self):
        sha="a"*40
        self.context=dict(repository="owner/repo",repository_id=1,run_id=2,attempt=1,head_sha=sha,workflow_sha=sha,workflow_id=4)
        self.outputs=dict(result="success",bundle_sha="f"*64,artifact_id=6)
        repo=dict(full_name="owner/repo",id=1)
        self.run=dict(id=2,run_attempt=1,head_sha=sha,head_branch=BRANCH,event=EVENT,path=WORKFLOW_PATH,workflow_id=4,repository=repo,head_repository=repo)
        self.jobs=[dict(id=5,name="producer",run_id=2,run_attempt=1,head_sha=sha,status="completed",conclusion="success",steps=[
            dict(name=n,status="completed",conclusion="success") for n in ("Build once and package Cargo-selected executable","Upload pilot bundle")])]
        self.art=dict(id=6,name="pilot-bundle",expired=False,workflow_run=dict(id=2,repository_id=1,head_repository_id=1,head_branch=BRANCH,head_sha=sha))
    def call(self):
        return provenance(self.context,self.outputs,self.run,self.jobs,self.art)
    def test_exact(self):
        a,b=self.call();self.assertEqual(a,b);self.assertEqual(a["bundle_sha256"],"f"*64)
    def test_protected_main_shadow_context(self):
        from ci_protected_artifact_pilot import validate_context, REPO
        env={"GITHUB_REPOSITORY":REPO,"GITHUB_EVENT_NAME":EVENT,"GITHUB_REF":"refs/heads/main","GITHUB_REF_PROTECTED":"true","GITHUB_RUN_ATTEMPT":"1","GITHUB_SHA":"a"*40,"GITHUB_WORKFLOW_SHA":"a"*40,"GITHUB_WORKFLOW_REF":REPO+"/"+WORKFLOW_PATH+"@refs/heads/main"}
        validate_context(env)
        for key,value in env.items():
            with self.subTest(key=key), self.assertRaises(ValueError): validate_context({**env,key:value+"wrong"})
    def test_attempt(self):
        self.jobs[0]["run_attempt"]=2
        with self.assertRaises(ValueError): self.call()
    def test_foreign_artifact(self):
        self.art["workflow_run"]["head_repository_id"]=7
        with self.assertRaises(ValueError): self.call()
    def test_wrong_id_and_expired(self):
        self.art["id"]=7
        with self.assertRaises(ValueError):self.call()
        self.art["id"]=6;self.art["expired"]=True
        with self.assertRaises(ValueError):self.call()
    def test_producer_step_failure(self):
        self.jobs[0]["steps"][1]["conclusion"]="failure"
        with self.assertRaises(ValueError): self.call()
    def test_ambiguous_producer(self):
        self.jobs.append(copy.deepcopy(self.jobs[0]))
        with self.assertRaises(ValueError):self.call()
    def test_needs_result_and_digest(self):
        self.outputs["result"]="skipped"
        with self.assertRaises(ValueError):self.call()
        self.outputs["result"]="success";self.outputs["bundle_sha"]="bad"
        with self.assertRaises(ValueError):self.call()
if __name__=="__main__":unittest.main()
