#!/usr/bin/env python3
"""Unit tests for tools/android_mobile_metrics_e2e.py (R409 / R410).

# covers: R409 F409-1, F409-2
# covers: R410 F410-1
"""

from __future__ import annotations

import contextlib
import io
import pathlib
import sys
import tempfile
import unittest

TOOLS_DIR = pathlib.Path(__file__).resolve().parent
if str(TOOLS_DIR) not in sys.path:
    sys.path.insert(0, str(TOOLS_DIR))

import android_mobile_metrics_e2e as metrics  # noqa: E402
import bench_vs_easytier_mihomo as bench  # noqa: E402

SAMPLE_PROC_STATUS = """\
Name:	link.bewith.nexus
Umask:	0077
State:	S (sleeping)
Tgid:	12345
Pid:	12345
VmPeak:	 1654320 kB
VmSize:	 1621000 kB
VmRSS:	   78400 kB
RssAnon:	   14336 kB
RssFile:	   63800 kB
RssShmem:	     264 kB
Threads:	22
"""

SAMPLE_DUMPSYS_MEMINFO = """\
Applications Memory Usage (in Kilobytes):
Uptime: 185432 Realtime: 185432

** MEMINFO in pid 12345 [link.bewith.nexus] **
                   Pss  Private  Private  SwapPss      Rss     Heap     Heap     Heap
                 Total    Dirty    Clean    Dirty    Total     Size    Alloc     Free
                ------   ------   ------   ------   ------   ------   ------   ------
  Native Heap     6574     6246        0        0     8345    12288     9120     3168
  Dalvik Heap     2355     2200        0        0     3200     5120     2560     2560
      .so mmap    3942      120     2100        0    22100
      Unknown     1229     1228        0        0     1500
        TOTAL    21914    13107     6400        0    78400    17408    11680     5728

 App Summary
                       Pss(KB)                        Rss(KB)
                        ------                         ------
           Java Heap:     2355                           3200
         Native Heap:     6574                           8345
                Code:     6120                          35000
               Stack:      420                            420
            Graphics:        0                              0
       Private Other:     1229
              System:     5216
             Unknown:                                    1500

           TOTAL PSS:    21914            TOTAL RSS:    78400       TOTAL SWAP PSS:        0
"""

SAMPLE_DUMPSYS_ALARM_START = """\
Current Alarm Manager state:
  Alarm Stats:
    1000:android +1s200ms running, 12 wakeups:
      +800ms 0 wakes 4 alarms, last -1m:
        *alarm*:android.intent.action.TIME_TICK
    u0a195:link.bewith.nexus +50ms running, 2 wakeups:
      +50ms 2 wakes 2 alarms, last -2m:
        *walarm*:link.bewith.nexus.KEEPALIVE
    u0a200:com.other.app +2s running, 99 wakeups:
      +2s 99 wakes 99 alarms, last -1s:
        *walarm*:com.other.app.POLL
"""

SAMPLE_DUMPSYS_ALARM_END = SAMPLE_DUMPSYS_ALARM_START.replace(
    "u0a195:link.bewith.nexus +50ms running, 2 wakeups:",
    "u0a195:link.bewith.nexus +55ms running, 3 wakeups:",
)

SAMPLE_IDLE_LOGCAT_QUIET = """\
12-30 01:00:01.000 I/NexusDiag(12345): {"t":1767056401000,"src":"shell","kind":"power.policy_applied","profile":"ultra_save_leaf","allow_transit":false,"idle_poll_timers":false}
12-30 01:00:02.000 I/NexusDiag(12345): {"t":1767056402000,"src":"shell","kind":"mobile.memory_budget","status":"{\\"ok\\":true,\\"private_mib\\":14.0}"}
12-30 01:01:00.000 I/UnrelatedTag(999): noise
"""


class AndroidMobileMetricsTests(unittest.TestCase):
    def test_parse_proc_status_memory(self) -> None:
        parsed = metrics.parse_proc_status_memory(SAMPLE_PROC_STATUS)
        self.assertEqual(parsed["vm_rss_kib"], 78400)
        self.assertAlmostEqual(parsed["vm_rss_mib"], 76.56, places=2)
        self.assertEqual(parsed["rss_anon_kib"], 14336)
        self.assertAlmostEqual(parsed["rss_anon_mib"], 14.0, places=2)
        self.assertEqual(parsed["rss_file_kib"], 63800)
        self.assertEqual(parsed["rss_shmem_kib"], 264)

        with self.assertRaises(ValueError):
            metrics.parse_proc_status_memory("Name:\tlink.bewith.nexus\nState:\tS\n")

    def test_parse_dumpsys_meminfo(self) -> None:
        parsed = metrics.parse_dumpsys_meminfo(SAMPLE_DUMPSYS_MEMINFO)
        self.assertAlmostEqual(parsed["native_heap_pss_mib"], 6.42, places=2)
        self.assertAlmostEqual(parsed["so_mmap_pss_mib"], 3.85, places=2)
        self.assertAlmostEqual(parsed["total_pss_mib"], 21.40, places=2)
        self.assertAlmostEqual(parsed["total_rss_mib"], 76.56, places=2)
        self.assertEqual(parsed["total_swap_pss_mib"], 0.0)

        with self.assertRaises(ValueError):
            metrics.parse_dumpsys_meminfo("")
        with self.assertRaises(ValueError):
            metrics.parse_dumpsys_meminfo("No process found for: link.bewith.nexus\n")

    def test_parse_dumpsys_alarm_wakeups(self) -> None:
        self.assertEqual(metrics.parse_dumpsys_alarm_wakeups(SAMPLE_DUMPSYS_ALARM_START), 2)
        self.assertEqual(metrics.parse_dumpsys_alarm_wakeups(SAMPLE_DUMPSYS_ALARM_END), 3)
        self.assertEqual(
            metrics.parse_dumpsys_alarm_wakeups(SAMPLE_DUMPSYS_ALARM_START, package="com.absent.pkg"),
            0,
        )

    def test_thread_ctxt_switch_deltas_catch_legacy_pollers(self) -> None:
        before = metrics.parse_thread_ctxt_switches(
            {
                "12350": "Name:\tnexus-approvals\nvoluntary_ctxt_switches:\t5\nnonvoluntary_ctxt_switches:\t0\n",
                "12351": "Name:\tnexus-policy\nvoluntary_ctxt_switches:\t3\nnonvoluntary_ctxt_switches:\t0\n",
                "12352": "Name:\tnexus-jni-rt\nvoluntary_ctxt_switches:\t10\nnonvoluntary_ctxt_switches:\t0\n",
            }
        )
        after_quiet = metrics.parse_thread_ctxt_switches(
            {
                "12350": "Name:\tnexus-approvals\nvoluntary_ctxt_switches:\t5\nnonvoluntary_ctxt_switches:\t0\n",
                "12351": "Name:\tnexus-policy\nvoluntary_ctxt_switches:\t3\nnonvoluntary_ctxt_switches:\t0\n",
                "12352": "Name:\tnexus-jni-rt\nvoluntary_ctxt_switches:\t11\nnonvoluntary_ctxt_switches:\t0\n",
            }
        )
        quiet = metrics.compute_thread_switch_deltas(before, after_quiet)
        self.assertEqual(quiet["poller_thread_wakeups"], 0)
        self.assertEqual(quiet["all_thread_ctxt_switches_total"], 1)

        after_legacy = metrics.parse_thread_ctxt_switches(
            {
                "12350": "Name:\tnexus-approvals\nvoluntary_ctxt_switches:\t45\nnonvoluntary_ctxt_switches:\t0\n",
                "12351": "Name:\tnexus-policy\nvoluntary_ctxt_switches:\t27\nnonvoluntary_ctxt_switches:\t0\n",
            }
        )
        legacy = metrics.compute_thread_switch_deltas(before, after_legacy)
        self.assertEqual(legacy["poller_thread_ctxt_switches"]["nexus-approvals"], 40)
        self.assertEqual(legacy["poller_thread_ctxt_switches"]["nexus-policy"], 24)
        self.assertEqual(legacy["poller_thread_wakeups"], 64)

    def test_evaluate_bundle_roundtrip_pass_fail_and_env_guard(self) -> None:
        gates = bench.load_gates()
        proc_ok = metrics.parse_proc_status_memory(SAMPLE_PROC_STATUS)
        meminfo_ok = metrics.parse_dumpsys_meminfo(SAMPLE_DUMPSYS_MEMINFO)
        logcat_ok = metrics.parse_idle_logcat_wake_events(SAMPLE_IDLE_LOGCAT_QUIET)
        self.assertIsNotNone(logcat_ok["core_budget_event"])
        self.assertIsNotNone(logcat_ok["power_policy_event"])

        quiet_threads = {
            "poller_thread_ctxt_switches": {"nexus-approvals": 0, "nexus-policy": 0},
            "poller_thread_wakeups": 0,
            "all_thread_ctxt_switches_total": 2,
        }

        # 1. Positive AOSP pass: rss_anon = 14.0 MiB <= 25.0, wakeups = 1 / 2min = 0.5/min <= 1.0
        bundle_pass = metrics.build_metrics_bundle(
            commit="deadbeef",
            env="aosp",
            serial="emulator-5554",
            package="link.bewith.nexus",
            pid=12345,
            android_release="14",
            sdk_int=34,
            power_mode_requested="ultra_save_leaf",
            warmup_seconds=15.0,
            idle_seconds=120.0,
            rss_source="rss_anon",
            proc_status=proc_ok,
            dumpsys_meminfo=meminfo_ok,
            alarm_wakeups_start=2,
            alarm_wakeups_end=3,
            logcat_summary=logcat_ok,
            thread_deltas=quiet_threads,
        )
        report_pass = bench.evaluate_measurements(gates, bundle_pass)
        by_id = {r["id"]: r for r in report_pass["results"]}
        self.assertEqual(by_id["mobile_rss_mib"]["verdict"], "PASS(aosp)")
        self.assertEqual(by_id["mobile_idle_wakeups_per_min"]["verdict"], "PASS(aosp)")
        self.assertEqual(report_pass["summary"]["FAIL"], 0)

        # 2. Negative RSS case: 28.5 MiB > 25.0 MiB -> FAIL(aosp)
        proc_high_rss = dict(proc_ok, rss_anon_kib=29184, rss_anon_mib=28.5)
        bundle_rss_fail = metrics.build_metrics_bundle(
            commit="deadbeef",
            env="aosp",
            serial="emulator-5554",
            package="link.bewith.nexus",
            pid=12345,
            android_release="14",
            sdk_int=34,
            power_mode_requested="ultra_save_leaf",
            warmup_seconds=15.0,
            idle_seconds=120.0,
            rss_source="rss_anon",
            proc_status=proc_high_rss,
            dumpsys_meminfo=meminfo_ok,
            alarm_wakeups_start=2,
            alarm_wakeups_end=2,
            logcat_summary=logcat_ok,
            thread_deltas=quiet_threads,
        )
        report_rss_fail = bench.evaluate_measurements(gates, bundle_rss_fail)
        by_id_rss = {r["id"]: r for r in report_rss_fail["results"]}
        self.assertEqual(by_id_rss["mobile_rss_mib"]["verdict"], "FAIL(aosp)")

        # 3. Negative legacy polling case: 64 poller thread wakes over 120s -> 32.0/min -> FAIL(aosp)
        legacy_threads = {
            "poller_thread_ctxt_switches": {"nexus-approvals": 40, "nexus-policy": 24},
            "poller_thread_wakeups": 64,
            "all_thread_ctxt_switches_total": 70,
        }
        bundle_wake_fail = metrics.build_metrics_bundle(
            commit="deadbeef",
            env="aosp",
            serial="emulator-5554",
            package="link.bewith.nexus",
            pid=12345,
            android_release="14",
            sdk_int=34,
            power_mode_requested="ultra_save_leaf",
            warmup_seconds=15.0,
            idle_seconds=120.0,
            rss_source="rss_anon",
            proc_status=proc_ok,
            dumpsys_meminfo=meminfo_ok,
            alarm_wakeups_start=2,
            alarm_wakeups_end=2,
            logcat_summary=logcat_ok,
            thread_deltas=legacy_threads,
        )
        report_wake_fail = bench.evaluate_measurements(gates, bundle_wake_fail)
        by_id_wake = {r["id"]: r for r in report_wake_fail["results"]}
        self.assertEqual(by_id_wake["mobile_idle_wakeups_per_min"]["verdict"], "FAIL(aosp)")
        self.assertAlmostEqual(by_id_wake["mobile_idle_wakeups_per_min"]["actual"], 32.0, places=2)

        # 4. Environment downgrade guard: env="sim" must yield BLOCKED(env:sim<aosp)
        bundle_sim = dict(bundle_pass, env="sim")
        bundle_sim["metrics"] = {
            k: dict(v, env="sim") for k, v in bundle_pass["metrics"].items()
        }
        report_sim = bench.evaluate_measurements(gates, bundle_sim)
        by_id_sim = {r["id"]: r for r in report_sim["results"]}
        self.assertEqual(by_id_sim["mobile_rss_mib"]["verdict"], "BLOCKED(env:sim<aosp)")
        self.assertEqual(
            by_id_sim["mobile_idle_wakeups_per_min"]["verdict"],
            "BLOCKED(env:sim<aosp)",
        )

    def test_preflight_blocked_does_not_fabricate_output(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            out_path = pathlib.Path(tmp) / "metrics.json"
            missing_apk = pathlib.Path(tmp) / "missing-debug.apk"
            stderr_soft = io.StringIO()
            with contextlib.redirect_stderr(stderr_soft):
                rc_soft = metrics.main(
                    [
                        "--adb",
                        "/nonexistent/adb-binary",
                        "--apk",
                        str(missing_apk),
                        "--out",
                        str(out_path),
                    ]
                )
            self.assertEqual(rc_soft, 0)
            self.assertIn("BLOCKED(", stderr_soft.getvalue())
            self.assertFalse(out_path.exists())

            stderr_req = io.StringIO()
            with contextlib.redirect_stderr(stderr_req):
                rc_req = metrics.main(
                    [
                        "--adb",
                        "/nonexistent/adb-binary",
                        "--apk",
                        str(missing_apk),
                        "--out",
                        str(out_path),
                        "--require",
                    ]
                )
            self.assertEqual(rc_req, 1)
            self.assertIn("BLOCKED(", stderr_req.getvalue())
            self.assertFalse(out_path.exists())


if __name__ == "__main__":
    unittest.main()
