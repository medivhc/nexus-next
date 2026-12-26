#!/usr/bin/env python3
"""Deterministic shadow contract; actual hosted tests remain mandatory."""
import copy
import unittest
from unittest.mock import patch

import ci_grouped_shadow as s


def stat(hits, misses):
    return {"stats":{"cache_hits":{"counts":{"Rust":hits}},"cache_misses":{"counts":{"Rust":misses}}}}


class Contract(unittest.TestCase):
    def reports(self):
        ident={"checkout":"fixture","environment":{"RUSTC_WRAPPER":"sccache"}}
        inventory={mode:s.p.expected_names(mode) for mode in s.MODES}
        manifest={"runtime_libraries":{"lib":"hash"},"inventory":inventory}
        base={"identity":ident,"manifest":manifest,"status":"PASS","wall_s":1,
              "cache_policy":{"registry_restore_hit":"false","target_restore_hit":"false"},
              "cache_delta":{"hit_rate":.95}}
        rows={mode:[[name,"ok"] for name in inventory[mode]] for mode in s.MODES}
        return [
            {**base,"role":"traditional-sim","cargo":[{}],"results":{"sim":rows["sim"]}},
            {**base,"role":"traditional-real","cargo":[{},{}],"results":{"real":rows["real"]}},
            {**base,"role":"grouped","cargo":[{}],"results":rows},
        ]

    def test_compare_exact_results_and_cache_labels(self):
        reports=self.reports()
        self.assertTrue(s.compare(reports)["compiler_high_hit_comparable"])
        reports[1]["cache_delta"]={"hit_rate":.5}
        self.assertFalse(s.compare(reports)["compiler_high_hit_comparable"])
        reports[1]["cache_policy"]={"registry_restore_hit":"true","target_restore_hit":"false"}
        self.assertFalse(s.compare(reports)["registry_restore_comparable"])
        for mutation in ("missing","ignored","rebuild","identity","runtime","inventory","failed"):
            rows=copy.deepcopy(self.reports())
            if mutation=="missing": rows[-1]["results"].pop("real")
            if mutation=="ignored": rows[-1]["results"]["real"][0][1]="ignored"
            if mutation=="rebuild": rows[-1]["cargo"].append({})
            if mutation=="identity": rows[-1]["identity"]={"checkout":"other"}
            if mutation=="runtime": rows[0]["manifest"]={**rows[0]["manifest"],"runtime_libraries":{}}
            if mutation=="inventory": rows[0]["manifest"]={**rows[0]["manifest"],"inventory":{}}
            if mutation=="failed": rows[-1]["status"]="FAIL"
            with self.subTest(mutation=mutation),self.assertRaises(RuntimeError):s.compare(rows)

    def test_cache_deltas_not_fabricated(self):
        self.assertEqual(s.cache_delta(stat(10,2),stat(100,12)),{"rust_hits":90,"rust_misses":10,"hit_rate":.9})
        self.assertIsNone(s.cache_delta(None,stat(100,12)))
        self.assertIsNone(s.cache_delta(stat(10,2),stat(9,12)))
        self.assertIsNone(s.cache_delta({},stat(100,12)))
        self.assertIsNone(s.cache_delta(stat(10,2),stat(10,2))["hit_rate"])

    def test_grouped_single_compile_fresh_independent_filters(self):
        calls=[]
        def cargo(flags,report):
            calls.append(("cargo",flags));report["cargo"].append({});return [],""
        def run(test,mode):
            calls.append(("run",mode));return [["fixture::"+mode,"ok"]],1
        report={"cargo":[],"results":{},"test_s":{}}
        with patch.object(s,"identity",return_value={"environment":{"RUSTC_WRAPPER":""}}), \
             patch.object(s,"cache_snapshot",return_value=None), \
             patch.object(s.p,"cargo_run",side_effect=cargo), \
             patch.object(s.p,"manifest",return_value={"test":"test","helper":"helper","files":{}}), \
             patch.object(s.p,"setcap",side_effect=lambda helper:calls.append(("setcap",helper))), \
             patch.object(s.p,"run_direct",side_effect=run), \
             patch.object(s.p,"checked",return_value="helper cap_net_admin=ep"):
            s.execute("grouped",report)
        self.assertEqual(calls,[("cargo",["--no-run"]),("run","sim"),("setcap","helper"),("run","real")])
        self.assertEqual(set(report["results"]),{"sim","real"})

    def test_failed_sim_still_runs_real_and_fails_group(self):
        modes=[]
        def run(test,mode):
            modes.append(mode)
            if mode=="sim": raise RuntimeError("sim failed")
            return [["fixture::real","ok"]],1
        report={"cargo":[],"results":{},"test_s":{}}
        with patch.object(s,"identity",return_value={"environment":{"RUSTC_WRAPPER":""}}), \
             patch.object(s,"cache_snapshot",return_value=None), \
             patch.object(s.p,"cargo_run",return_value=([],"")), \
             patch.object(s.p,"manifest",return_value={"test":"test","helper":"helper","files":{}}), \
             patch.object(s.p,"setcap"), patch.object(s.p,"run_direct",side_effect=run), \
             patch.object(s.p,"checked",return_value="helper cap_net_admin=ep"), \
             self.assertRaisesRegex(RuntimeError,"sim failed"):
            s.execute("grouped",report)
        self.assertEqual(modes,["sim","real"])


    def test_job_metrics_exact_completed_steps(self):
        times={"started_at":"2026-12-26T00:00:00Z","completed_at":"2026-12-26T00:01:00Z"}
        arm=["Restore production registry cache","Restore production target cache",
             "Install production compiler cache","Probe compiler cache before starting build",
             "Execute exact shadow arm","Upload shadow receipt"]
        compare=["Download shadow receipts","Compare fresh execution and cache evidence","Upload shadow comparison"]
        names=["shadow ("+role+")" for role in s.ROLES]+["compare"]
        jobs=[{"name":name,"status":"completed","conclusion":"success","id":i,**times,
               "steps":[{"name":step,"conclusion":"success",**times}
                        for step in (compare if name=="compare" else arm)]}
              for i,name in enumerate(names)]
        result=s.job_metrics(jobs)
        self.assertEqual(result["traditional"]["worker_s"],120)
        self.assertEqual(result["grouped"]["worker_s"],60)
        self.assertEqual(result["compare_wall_s"],60)
        with self.assertRaises(ValueError):s.job_metrics(jobs[:-1])
        jobs[2]["steps"][-1]["conclusion"]="skipped"
        with self.assertRaises(ValueError):s.job_metrics(jobs)


if __name__=="__main__":
    unittest.main()
