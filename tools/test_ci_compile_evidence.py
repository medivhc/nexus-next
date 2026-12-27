#!/usr/bin/env python3
"""No Cargo invocation; test optional compile-only command routing."""
import os
from pathlib import Path
import subprocess
import unittest

def shell_source():
    return Path(__file__).with_name("ci_compile_evidence.sh").read_text()


class Contract(unittest.TestCase):
    def invoke(self,args,*,enabled="1",group="build",hosted="true",ready=True,rc="0"):
        env={**os.environ,"CI_GROUP":group,"GITHUB_ACTIONS":hosted,
             "NEXUS_CI_COMPILE_EVIDENCE":enabled,"NEXUS_CI_COMPILE_EVIDENCE_DIR":"/fixture",
             "FIXTURE_RC":rc,"FIXTURE_READY":"0" if ready else "1"}
        mock=r'''
cargo() { printf 'cargo'; printf '|%s' "$@"; printf '\n'; return "$FIXTURE_RC"; }
python3() { printf 'python'; printf '|%s' "$@"; printf '\n'; return "$FIXTURE_RC"; }
compile_evidence_ready() { return "$FIXTURE_READY"; }
run_ci_command "$@" || exit $?
'''
        return subprocess.run(["bash","-euc",shell_source()+"\n"+mock,"bash",*args],env=env,
                              capture_output=True,text=True,check=False)

    def test_two_exact_compile_commands_only(self):
        for step,cmd,report in (("构建运行二进制",["cargo","build","--quiet","-p","nexus-cli","--bin","nexus"],"helper.json"),
                                ("编译测试",["cargo","test","--no-run","--quiet"],"tests.json")):
            p=self.invoke([step,*cmd])
            self.assertEqual(p.returncode,0)
            self.assertEqual(p.stdout.strip(),"|".join(["python","-B","tools/ci_cargo_evidence.py","--hosted-safe-output",
                "--report","/fixture/"+report,"--",*cmd]))

    def test_default_off_non_build_and_local_unchanged(self):
        for opts in ({"enabled":"0"},{"group":"l3-real-b"},{"hosted":"false"},{"ready":False}):
            p=self.invoke(["编译测试","cargo","test","--no-run","--quiet"],**opts)
            self.assertEqual(p.returncode,0)
            self.assertEqual(p.stdout.strip(),"cargo|test|--no-run|--quiet")

    def test_drift_or_other_step_runs_original(self):
        for args in (["编译测试","cargo","test","--no-run","--locked","--quiet"],
                     ["编译测试","cargo","test"],["different","cargo","test","--quiet","--test","drive_sync"]):
            p=self.invoke(args)
            self.assertEqual(p.returncode,0)
            self.assertEqual(p.stdout.strip(),"|".join(args[1:]))

    def test_failure_not_retried_and_status_preserved(self):
        p=self.invoke(["编译测试","cargo","test","--no-run","--quiet"],rc="101")
        self.assertEqual(p.returncode,101)
        self.assertEqual(len(p.stdout.splitlines()),1)
        self.assertTrue(p.stdout.startswith("python|"))
        p=self.invoke(["编译测试","cargo","test","--no-run","--quiet"],ready=False,rc="101")
        self.assertEqual(p.returncode,101)
        self.assertEqual(p.stdout.strip(),"cargo|test|--no-run|--quiet")


if __name__=="__main__":
    unittest.main()
