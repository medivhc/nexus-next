import unittest
from unittest.mock import patch
import ci_l2_a_grouped_gate as g

class FormalGateTest(unittest.TestCase):
    def test_inventory_and_exact_filters(self):
        self.assertEqual(len(g.ORIGINAL),17)
        self.assertEqual(len(g.AGGREGATE),13)
        self.assertEqual(len(g.EXTERNAL),5)
        rows=[v for x in g.FULL.values() for v in g.selected(x).values()]
        self.assertEqual((rows.count("ok"),rows.count("ignored")),(74,18))
        full=g.full_group_inventory()
        for n in g.AGGREGATE:
            filters=g.group_filters(n)
            self.assertEqual(filters[0],"--exact")
            self.assertEqual(set(filters[1:]),set(g.prefixed(n,g.selected(g.FULL[n]))))
            self.assertEqual(len(filters)-1,len(set(filters[1:])))
            self.assertTrue(set(filters[1:])<=set(full))
        self.assertNotIn("recover::recovered_admin_revokes_an_unlisted_agent::sim",g.group_filters("agent"))
        self.assertTrue(all(not g.selected(v) for v in g.EXTERNAL.values()))
    def test_failure_propagation_parser(self):
        expected={"a::sim":"ok","b::sim":"ignored"}
        good="test a::sim ... ok\ntest b::sim ... ignored\ntest result: ok. 1 passed; 0 failed; 1 ignored; 0 measured; 0 filtered out;"
        self.assertEqual(g.parse_results(good,expected,2),expected)
        for bad in (good.replace("... ok","... FAILED"),good.replace("... ignored","... ok"),good.replace("1 passed","0 passed"),good+good):
            with self.subTest(bad=bad),self.assertRaises(ValueError):g.parse_results(bad,expected,2)
    def test_residual_named_counts(self):
        good="\n".join("test "+n+" ... ok\ntest result: ok. 1 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out;" for n in g.RESIDUAL.values())
        self.assertEqual(g.parse_residual(good),{n:"ok" for n in g.RESIDUAL.values()})
        for bad in (good.replace("... ok","... FAILED",1),good.replace(next(iter(g.RESIDUAL.values())),"other"),good+good,good.replace("1 passed","0 passed",1)):
            with self.subTest(bad=bad),self.assertRaises(ValueError):g.parse_residual(bad)
    def test_optin_context_default_off(self):
        base={"NEXUS_CI_L2_A_GROUPED":"1","NEXUS_CI_GROUP":"l2-sim-a","GITHUB_EVENT_NAME":"pull_request",
              "GITHUB_REPOSITORY":"medivhc/nexus-next","GITHUB_HEAD_REF":"test/ci-l2-a-formal-optin"}
        for key,value in (("NEXUS_CI_L2_A_GROUPED","0"),("NEXUS_CI_GROUP","all"),("GITHUB_EVENT_NAME","push"),("GITHUB_HEAD_REF","other"),("GITHUB_REPOSITORY","other/repo")):
            with self.subTest(key=key),patch.dict(g.os.environ,{**base,key:value},clear=True),self.assertRaises(ValueError):g.context_identity()
    def test_wrong_merge_parent_fail_closed(self):
        env={"NEXUS_CI_L2_A_GROUPED":"1","NEXUS_CI_GROUP":"l2-sim-a","GITHUB_EVENT_NAME":"pull_request",
             "GITHUB_REPOSITORY":"medivhc/nexus-next","GITHUB_HEAD_REF":"test/ci-l2-a-formal-optin","GITHUB_SHA":"a"*40,"NEXUS_CI_L2_A_PR_HEAD":"b"*40}
        with patch.dict(g.os.environ,env,clear=True),patch.object(g.core,"git",side_effect=["a"*40,"parent "+"c"*40+"\nparent "+"d"*40]),self.assertRaises(ValueError):
            g.context_identity()
if __name__=="__main__":unittest.main()
