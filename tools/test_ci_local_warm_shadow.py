#!/usr/bin/env python3
import copy
from pathlib import Path
import unittest
from unittest.mock import patch, MagicMock

import ci_local_warm_shadow as w
from test_ci_grouped_shadow import Contract as GroupedContract


class Contract(unittest.TestCase):
    def reports(self):
        rows=copy.deepcopy(GroupedContract().reports())
        for r in rows:
            r["cache_delta"]={"rust_hits":449,"rust_misses":1,"hit_rate":449/450}
            r["cargo"][0]={"fresh":0,"not_fresh":543}
            r["manifest"]["files"]={"test":{"sha256":"a"},"helper":{"sha256":"b"}}
        rows[1]["cargo"][1]={"fresh":543,"not_fresh":0}
        return rows

    def test_parity_and_binary_hash_output(self):
        r=w.compare(self.reports())
        self.assertTrue(r["local_warm_comparable"])
        self.assertEqual(r["rust_cache_denominators"],[450]*3)
        self.assertEqual(r["measurement_order"],list(w.ORDER))
        self.assertEqual(r["baseline_estimated_critical_s"],1)
        self.assertTrue(r["sequential_measurement_not_parallel"])
        self.assertEqual(r["binary_hashes_by_role"]["grouped"]["test"],"a")

    def test_cold_or_different_denominator_not_comparable(self):
        for delta in ({"rust_hits":0,"rust_misses":450,"hit_rate":0},
                      {"rust_hits":448,"rust_misses":1,"hit_rate":448/449},
                      {"rust_hits":429,"rust_misses":21,"hit_rate":429/450},None):
            rows=self.reports()
            rows[-1]["cache_delta"]=delta
            with self.subTest(delta=delta):
                self.assertFalse(w.compare(rows)["local_warm_comparable"])

    def test_target_freshness_and_rebuild_not_comparable(self):
        for role,i,mutation in ((0,0,{"fresh":1,"not_fresh":542}),
                                (1,1,{"fresh":542,"not_fresh":1}),
                                (2,0,{"fresh":0,"not_fresh":544})):
            rows=self.reports()
            rows[role]["cargo"][i]=mutation
            self.assertFalse(w.compare(rows)["local_warm_comparable"])

    def test_local_backend_is_mandatory(self):
        cache=Path("/tmp/mock-cache")
        with patch.object(w.p,"checked",return_value="Cache location   Local disk: \"/tmp/mock-cache\""):
            self.assertIn("Local disk",w.assert_local(cache))
        for value in ("Cache location ghac, name: mock","Cache location Local disk: /tmp/other",""):
            with patch.object(w.p,"checked",return_value=value),self.assertRaises(RuntimeError):
                w.assert_local(cache)

    def test_local_env_drops_remote_config(self):
        config=MagicMock()
        with patch.dict(w.os.environ,{"SCCACHE_GHA_ENABLED":"true","SCCACHE_BUCKET":"foreign","AWS_ACCESS_KEY_ID":"fixture"},clear=True):
            w.configure_local(Path("/tmp/local"),config)
            self.assertNotIn("SCCACHE_GHA_ENABLED",w.os.environ)
            self.assertNotIn("SCCACHE_BUCKET",w.os.environ)
            self.assertNotIn("AWS_ACCESS_KEY_ID",w.os.environ)
            self.assertEqual(w.os.environ["SCCACHE_DIR"],"/tmp/local")
            config.write_text.assert_called_once_with("")

    def test_target_guard_refuses_symlink_and_tracked_files(self):
        root=MagicMock()
        root.resolve.return_value=root
        target=root.__truediv__.return_value
        target.is_symlink.return_value=True
        with patch.object(w.shutil,"rmtree") as rm,self.assertRaises(RuntimeError):
            w.reset_target(root)
        rm.assert_not_called()
        target.is_symlink.return_value=False
        with patch.object(w.p,"checked",return_value="target/tracked"),patch.object(w.shutil,"rmtree") as rm,self.assertRaises(RuntimeError):
            w.reset_target(root)
        rm.assert_not_called()


if __name__=="__main__":
    unittest.main()
