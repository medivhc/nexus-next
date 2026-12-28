#!/usr/bin/env python3
import json
import unittest
import ci_unit_timings as p

def fixture():
    units = [
        dict(i=7,name="nexus-cli",version="0.6.13",mode="todo",target=' test "one" (test)',
             start=1,duration=10,features=[],
             unblocked_units=[],unblocked_rmeta_units=[42],sections=[["frontend",{"start":0,"end":2}],["codegen",{"start":2,"end":10}]]),
        dict(i=42,name="nexus-cli",version="0.6.13",mode="todo",target=' test "two" (test)',
             start=3,duration=20,features=[],unblocked_units=[],unblocked_rmeta_units=[],sections=None),
    ]
    rows=[dict(package_label="nexus-cli",target={"name":name}) for name in ("one","two")]
    return units,rows

def html(units, concurrency=None):
    if concurrency is None:
        concurrency=[dict(t=0,active=0,waiting=0,inactive=2),dict(t=3,active=2,waiting=0,inactive=0)]
    return "const UNIT_DATA = "+json.dumps(units)+";\nconst CONCURRENCY_DATA = "+json.dumps(concurrency)+";\n"

class TestTimings(unittest.TestCase):
    def test_metadata_unlock_chain(self):
        u,r=fixture()
        s=p.timing_summary(html(u),r,23)
        self.assertEqual(s["observed_unlock_chain_lower_bound_s"],22)
        self.assertEqual(s["observed_unlock_chain"],[7,42])
        self.assertEqual(s["unit_duration_sum_s"],30)
        self.assertEqual(s["peak_units"]["active"],2)
        self.assertEqual(s["units"][1]["target"],"two")
        self.assertFalse(s["dependency_closure_proven"])
    def test_unknown_shape(self):
        u,r=fixture();u[0]["new"]="unknown"
        with self.assertRaises(ValueError): p.timing_summary(html(u),r,23)
    def test_target_not_leaked(self):
        u,r=fixture();u[0]["target"]="/secret/path"
        s=p.timing_summary(html(u),r,23)
        self.assertIsNone(s["units"][0]["target"])
        self.assertNotIn("/secret/path",json.dumps(s))
    def test_wrong_graph_chronology(self):
        u,r=fixture();u[1]["start"]=2
        with self.assertRaises(ValueError): p.timing_summary(html(u),r,23)
    def test_duplicate_assignment(self):
        u,r=fixture();h=html(u)
        with self.assertRaises(ValueError): p.timing_summary(h+h,r,23)
    def test_cycle_zero_duration(self):
        u,r=fixture()
        for item in u: item.update(start=0,duration=0,sections=None,unblocked_rmeta_units=[])
        u[0]["unblocked_units"]=[42];u[1]["unblocked_units"]=[7]
        with self.assertRaises(ValueError): p.timing_summary(html(u),r,23)
    def test_nonfinite_and_bool(self):
        u,r=fixture();u[0]["duration"]=float("nan")
        with self.assertRaises(ValueError): p.timing_summary(html(u),r,23)
        u,r=fixture();u[0]["duration"]=True
        with self.assertRaises(ValueError): p.timing_summary(html(u),r,23)
    def test_missing_sparse_index(self):
        u,r=fixture();u[0]["unblocked_units"]=[100]
        with self.assertRaises(ValueError): p.timing_summary(html(u),r,23)
    def test_missing_frontend_fallback(self):
        u,r=fixture();u[0]["sections"]=None;u[1]["start"]=11
        self.assertEqual(p.timing_summary(html(u),r,31)["observed_unlock_chain_lower_bound_s"],30)
    def test_new_schema_peak_and_named_section(self):
        u,r=fixture();u[0]["peak_memory"]=123;u[0]["sections"].append(["secret/path",{"start":3,"end":4}])
        s=p.timing_summary(html(u),r,23)
        self.assertEqual(s["units"][0]["peak_memory_bytes"],123)
        self.assertNotIn("secret/path",json.dumps(s))
    def test_safe_failure_receipt(self):
        from unittest.mock import patch, MagicMock
        import io
        import contextlib
        dest=MagicMock()
        dest.with_suffix.return_value.is_file.return_value=False
        dest.with_suffix.return_value.open.side_effect=OSError()
        b=io.StringIO()
        with contextlib.redirect_stderr(b):
            p.failure("helper",dest,{"phase":"cargo_observation","cargo_exit":101},ValueError("secret/path"))
        self.assertNotIn("secret/path",b.getvalue())
        self.assertIn('"cargo_exit": 101',b.getvalue())
        self.assertIn('"reason": "ValueError"',b.getvalue())
    def test_inventory_multiplicity(self):
        r=dict(package_key="opaque",package_label="x",target={},profile={},features=[],executable=None,fresh=True)
        self.assertNotEqual(p.inv_digest([r]),p.inv_digest([r,r]))
        changed=dict(r,fresh=False)
        self.assertEqual(p.inv_digest([r]),p.inv_digest([changed]))
    def test_concurrency_shape(self):
        u,r=fixture()
        with self.assertRaises(ValueError): p.timing_summary(html(u,[dict(t=1,active=True,waiting=0,inactive=0)]),r,23)

if __name__=="__main__":
    unittest.main()
