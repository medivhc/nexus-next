"""Focused caller tests: synthetic protected control-plane data and harmless
FD copy with exact original release-layout script. NOT real Nexus/Cargo/CI.
"""
import copy
import os
import subprocess
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from ci_cli_artifact import BUILD, SCHEMA, WORKFLOW, canonical
from ci_cli_release_pilot import (
    EXPECTED_STDOUT, LANE, LAYOUT, LAYOUT_LINES, PROFILE, PRODUCTION_TRUST, REPO,
    RUNTIME_SCHEMA, capture, compare, layout_env, layout_receipt, match_runtime,
    open_exact_bundle, pinned_target, run_layout_held, runtime_digest, sha_bytes,
    validate_context, validate_runtime, checkout, exact_tracked_bytes, receipt_context, REPORT_STEPS,
    recheck_source,
)


def context():
    return {"GITHUB_REPOSITORY": REPO, "GITHUB_EVENT_NAME": "workflow_dispatch",
            "GITHUB_REF": "refs/heads/main", "GITHUB_REF_PROTECTED": "true",
            "GITHUB_RUN_ATTEMPT": "1", "RUNNER_OS": "Linux", "RUNNER_ARCH": "X64",
            "GITHUB_WORKFLOW_REF": REPO + "/" + WORKFLOW + "@refs/heads/main",
            "GITHUB_SHA": "a" * 40, "GITHUB_WORKFLOW_SHA": "a" * 40,
            "PILOT_ENABLED": "true", "PILOT_TIMINGS_DISABLED": "true",
            "ImageOS": "ubuntu24", "ImageVersion": "fixture",
            "PILOT_RUST_VERSION": "1.101.0", "GITHUB_RUN_ID": "2", "GITHUB_REPOSITORY_ID": "1"}


def runtime():
    lib = "/usr/lib/x86_64-linux-gnu/ld-linux-x86-64.so.2"
    return {"schema": RUNTIME_SCHEMA, "trust_mode": PRODUCTION_TRUST, "glibc": "glibc 2.39",
            "entry_sha256": "a"*64, "interpreter": lib, "cache_sha256": "b"*64,
            "inspection_tools": {"readelf": "c"*64, "ldconfig": "d"*64},
            "runtime_libraries": {lib: "e"*64}, "declared_graph": {"@cli": {}, lib: {}}}


def records():
    ident = {"checkout": "a"*40, "tree": "b"*40, "root": "/fixture",
             "lock_sha256": "c"*64, "config_sha256": "d"*64,
             "rustc": "fixture", "cargo": "fixture", "machine": "x86_64",
             "libc": ["glibc", "2.39"], "runner_os": "ubuntu24", "runner_image": "fixture",
             "cargo_command": BUILD, "environment": {"CARGO_INCREMENTAL": "0"},
             "package_id": "fixture", "target": {"name": "nexus", "kind": ["bin"],
             "crate_types": ["bin"]}, "features": [], "profile": PROFILE}
    rt = runtime()
    manifest = {"schema": SCHEMA, "identity": ident, "file": {"sha256": rt["entry_sha256"], "size": 123},
                "runtime_libraries": rt["runtime_libraries"]}
    shared = {"lane": LANE, "identity": ident, "runtime": rt,
              "runtime_sha256": runtime_digest(rt), "status": "PASS"}
    cargo = [{"argv": BUILD, "returncode": 0, "fresh": False, "seconds": 3.0}]
    prefetch = {"argv": ["cargo", "fetch", "--locked", "--target", "x86_64-unknown-linux-gnu"],
                "returncode": 0, "count": 7, "cache_sha256": "f"*64, "seconds": 1.0}
    receipt = {"status": "PASS", "returncode": 0, "markers": LAYOUT_LINES,
               "stdout_sha256": sha_bytes(EXPECTED_STDOUT), "seconds": 0.5}
    prod = dict(shared, kind="producer", manifest=manifest, bundle_sha256="1"*64,
                cargo=cargo, prefetch=prefetch)
    base = dict(shared, kind="traditional", cargo=cargo, prefetch=prefetch, receipt=receipt)
    cons = dict(shared, kind="consumer", cargo=[], receipt=receipt, manifest=manifest,
                bundle_sha256="1"*64, provenance={"repository": REPO,
                    "workflow": WORKFLOW + "@" + ident["checkout"], "artifact_id": 5,
                    "run_id": 2, "attempt": 1, "bundle_sha256": "1"*64, "producer_job_id": 30})
    for row in (prod, base, cons):
        row['report_context'] = receipt_context(context(), row['kind'])
    return copy.deepcopy(prod), copy.deepcopy(base), copy.deepcopy(cons)


def same_run_reports(rows):
    # Mock only the authenticated control plane/immutable needs outputs;
    # compare consumes actual canonical receipt bytes. Production workflow
    # must supply these from current protected jobs, not reports themselves.
    roles = ("producer", "traditional", "consumer")
    data = [(canonical(row)+"\n").encode() for row in rows]
    outs = {row["kind"]: {"result": "success", "receipt_sha256": sha_bytes(b),
                         "artifact_id": 10+roles.index(row["kind"])}
            for row,b in zip(rows,data)}
    repo = {"id": 1, "full_name": REPO}
    run = {"id": 2, "run_attempt": 1, "head_sha": "a"*40, "head_branch": "main",
           "event": "workflow_dispatch", "path": WORKFLOW, "workflow_id": 3,
           "repository": repo, "head_repository": repo}
    jobs = [{"name": role, "id": 30+i, "run_id": 2, "run_attempt": 1,
             "head_sha": "a"*40, "status": "completed", "conclusion": "success",
             "steps": [{"name": step, "status": "completed", "conclusion": "success"}
                       for step in REPORT_STEPS[role]]} for i,role in enumerate(roles)]
    artifacts = {f"actions/artifacts/{10+i}": {
        "id": 10+i, "name": "standalone-cli-"+role+"-receipt", "expired": False,
        "workflow_run": {"id": 2, "head_sha": "a"*40, "head_branch": "main",
                         "repository_id": 1, "head_repository_id": 1}}
        for i,role in enumerate(roles)}
    api_rows = {"actions/workflows/"+Path(WORKFLOW).name: {"path": WORKFLOW, "id": 3},
                "actions/runs/2": run,
                "actions/runs/2/attempts/1/jobs?per_page=100": {"total_count": 3, "jobs": jobs},
                **artifacts}
    return data,outs,api_rows


def checked_compare(rows):
    data,outs,api_rows = same_run_reports(rows)
    with patch("ci_cli_release_pilot.api", side_effect=api_rows.__getitem__):
        return compare(data,"1"*64,5,2,context=dict(context(), GITHUB_JOB="compare"),report_outputs=outs)


class ProtectedCallerTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name).resolve()

    def test_context_rejects_stale_unsafe_or_timing_flag(self):
        validate_context(context())
        for key, value in (("GITHUB_REF", "refs/heads/other"),
                           ("GITHUB_REF_PROTECTED", "false"),
                           ("GITHUB_RUN_ATTEMPT", "2"),
                           ("GITHUB_EVENT_NAME", "pull_request"),
                           ("GITHUB_WORKFLOW_SHA", "f"*40),
                           ("PILOT_TIMINGS_DISABLED", "false"),
                           ("PILOT_RUST_VERSION", "stable"),
                           ("RUNNER_ARCH", "ARM64")):
            with self.subTest(key=key), self.assertRaises(ValueError):
                validate_context(dict(context(), **{key: value}))

    def test_pinned_metadata_only_exact_target_and_no_defaults(self):
        target = {"name": "nexus", "kind": ["bin"], "crate_types": ["bin"],
                  "src_path": str(self.root / "crates/nexus-cli/src/main.rs")}
        package = {"name": "nexus-cli", "id": "exact-package",
                   "manifest_path": str(self.root / "crates/nexus-cli/Cargo.toml"),
                   "targets": [target], "features": {"ci-l2-bundle": []}}
        meta = {"packages": [package], "target_directory": str(self.root / "target")}
        self.assertEqual(pinned_target(self.root, meta), ("exact-package", target))
        for change in ({"targets": [target, target]}, {"features": {"default": []}},
                       {"manifest_path": "/tmp/wrong.toml"}):
            with self.subTest(change=change), self.assertRaises(ValueError):
                pinned_target(self.root, dict(meta, packages=[dict(package, **change)]))
        with self.assertRaises(ValueError):
            pinned_target(self.root, dict(meta, target_directory="/tmp/wrong"))

    def test_runtime_production_only_and_exact_receipt_sha(self):
        actual = runtime()
        match_runtime(actual, copy.deepcopy(actual), "a"*64)
        for change in ({"trust_mode": "mapped-fixture-only"}, {"inspection_tools": {}},
                       {"entry_sha256": "f"*64}, {"cache_sha256": "f"*64}):
            with self.subTest(change=change), self.assertRaises(ValueError):
                match_runtime(actual, dict(actual, **change), "a"*64)

    def test_layout_receipt_no_cached_or_partial_pass(self):
        ok = {"returncode": 0, "stdout": EXPECTED_STDOUT, "stderr": b"", "seconds": 1.0}
        self.assertEqual(layout_receipt(ok)["markers"], LAYOUT_LINES)
        for change in ({"returncode": 1}, {"stderr": b"warning"},
                       {"stdout": (LAYOUT_LINES[2] + "\n").encode()},
                       {"stdout": b"files-only; skipped\n"},
                       {"stdout": EXPECTED_STDOUT + b"duplicate\n"}):
            with self.subTest(change=change), self.assertRaises(ValueError):
                layout_receipt(dict(ok, **change))

    def test_run_layout_uses_held_fd_exact_original_command(self):
        f = self.root / "harmless"
        f.write_bytes(b"fixture")
        fd = os.open(f, os.O_RDONLY)
        self.addCleanup(os.close, fd)
        env = layout_env(self.root, {"HOME": str(self.root), "PILOT_TOKEN": "not-passed"})
        self.assertNotIn("PILOT_TOKEN", env)
        result = {"returncode": 0, "stdout": EXPECTED_STDOUT, "stderr": b"", "seconds": 1}
        with patch("ci_cli_release_pilot.capture", return_value=result) as observed:
            run_layout_held(self.root, fd, env)
            observed.assert_called_once_with(
                ["/usr/bin/python3", LAYOUT, "--bin", f"/proc/self/fd/{fd}"],
                self.root, env, pass_fds=(fd,), timeout=120)

    def test_actual_original_files_only_held_fd_diagnostic_not_pass(self):
        # Exact main script copied alongside this test by the harness.
        upstream = Path(__file__).resolve().parent / "check_release_layout.py"
        self.assertTrue(upstream.is_file(), "exact main original layout script required")
        tools = self.root / "tools"
        tools.mkdir()
        (tools / "check_release_layout.py").write_bytes(upstream.read_bytes())
        # Real /usr/bin/true bytes are harmless. No ELF actually executed.
        src = self.root / "selected"
        src.write_bytes(Path("/usr/bin/true").read_bytes())
        src.chmod(0o500)
        fd = os.open(src, os.O_RDONLY)
        self.addCleanup(os.close, fd)
        src.rename(self.root / "original")
        src.write_bytes(b"replacement unrelated to original descriptor")
        package = self.root / "package"
        assets = package / "management/assets"
        assets.mkdir(parents=True)
        (assets / "app-check.js").write_text("console.log('fixture')\n")
        (assets / "app-check.css").write_text("body{}\n")
        (package / "management/index.html").write_text(
            '<script src="/assets/app-check.js"></script><link href="/assets/app-check.css">')
        # The original --bin branch copies via shutil.copy2 but ignores
        # --files-only. Explicitly replicate that copy, then use the original
        # --package --files-only branch that truly avoids payload execution.
        copied = capture(["/usr/bin/python3", "-c",
                          "import shutil,sys; shutil.copy2(sys.argv[1],sys.argv[2])",
                          f"/proc/self/fd/{fd}", str(package / "nexus")],
                         self.root, layout_env(self.root, {"HOME": str(self.root)}),
                         timeout=15, pass_fds=(fd,))
        self.assertEqual(copied["returncode"], 0, copied["stderr"])
        self.assertEqual((package / "nexus").read_bytes(), Path("/usr/bin/true").read_bytes())
        out = capture(["/usr/bin/python3", LAYOUT, "--package", str(package),
                       "--files-only"], self.root, layout_env(self.root, {"HOME": str(self.root)}),
                      timeout=15)
        self.assertEqual(out["returncode"], 0, out["stderr"])
        self.assertIn("跳过 nexus ui 实测", out["stdout"].decode())
        with self.assertRaises(ValueError):
            layout_receipt(out)
        print("ORIGINAL_LAYOUT_FILES_ONLY_FD_COPY_PASS (not UI acceptance)")

    def test_exact_artifact_download_inventory_and_no_symlink(self):
        download = self.root / "pilot-download"
        nested = download / "standalone-cli-bundle"
        download.mkdir(mode=0o700)
        nested.mkdir(mode=0o700)
        artifact = nested / "standalone-cli-bundle.tar.gz"
        artifact.write_bytes(b"synthetic")
        with open_exact_bundle(self.root) as f:
            self.assertEqual(f.read(), b"synthetic")
        (nested / "second").write_bytes(b"unknown")
        with self.assertRaises(ValueError):
            open_exact_bundle(self.root)
        (nested / "second").unlink()
        artifact.rename(self.root / "original")
        artifact.symlink_to(self.root / "original")
        with self.assertRaises((ValueError, OSError)):
            open_exact_bundle(self.root)

    def test_comparison_preserves_actual_fresh_markers_and_identity(self):
        prod, base, consumer = records()
        result = checked_compare([prod, base, consumer])
        self.assertEqual(result["fresh_layout_checks"], 4)
        self.assertEqual(result["consumer_cli_builds"], 0)
        for kind, key, value in (
                ("consumer", "cargo", [{"argv": BUILD}]),
                ("traditional", "prefetch", dict(base["prefetch"], count=6)),
                ("traditional", "runtime_sha256", "f"*64),
                ("consumer", "receipt", dict(consumer["receipt"], markers=LAYOUT_LINES[2:])),
                ("consumer", "provenance", dict(consumer["provenance"], artifact_id=6)),
                ("consumer", "identity", dict(prod["identity"], checkout="b"*40)),
                ("traditional", "status", "FAIL")):
            rows = records()
            next(row for row in rows if row["kind"] == kind)[key] = value
            with self.subTest(kind=kind, key=key), self.assertRaises(ValueError):
                checked_compare(rows)


    def test_reject_stale_baseline_report_digest_context_or_api_artifact(self):
        rows = records()
        data,outs,api_rows = same_run_reports(rows)
        old = dict(rows[1], report_context=dict(rows[1]["report_context"], run_id=1))
        stale = (canonical(old)+"\n").encode()
        with patch("ci_cli_release_pilot.api", side_effect=api_rows.__getitem__):
            with self.assertRaisesRegex(ValueError, "report bytes"):
                compare([data[0], stale, data[2]], "1"*64, 5, 2,
                        context=dict(context(), GITHUB_JOB="compare"), report_outputs=outs)
        changed = copy.deepcopy(outs)
        changed["traditional"]["receipt_sha256"] = sha_bytes(stale)
        with patch("ci_cli_release_pilot.api", side_effect=api_rows.__getitem__):
            with self.assertRaisesRegex(ValueError, "same-run role"):
                compare([data[0], stale, data[2]], "1"*64, 5, 2,
                        context=dict(context(), GITHUB_JOB="compare"), report_outputs=changed)
        old_api = copy.deepcopy(api_rows)
        old_api["actions/artifacts/11"]["workflow_run"]["id"] = 1
        with patch("ci_cli_release_pilot.api", side_effect=old_api.__getitem__):
            with self.assertRaisesRegex(ValueError, "stale report artifact"):
                compare(data, "1"*64, 5, 2, context=dict(context(), GITHUB_JOB="compare"), report_outputs=outs)
        bad_jobs = copy.deepcopy(api_rows)
        bad_jobs["actions/runs/2/attempts/1/jobs?per_page=100"]["jobs"][1]["conclusion"] = "failure"
        with patch("ci_cli_release_pilot.api", side_effect=bad_jobs.__getitem__):
            with self.assertRaisesRegex(ValueError, "unsuccessful same-run report job"):
                compare(data, "1"*64, 5, 2, context=dict(context(), GITHUB_JOB="compare"), report_outputs=outs)

    def test_actual_git_hidden_index_flags_and_raw_bytes(self):
        root = self.root / "checkout"
        root.mkdir()
        env = {"HOME": str(self.root), "PATH": "/usr/bin:/bin", "LC_ALL": "C"}
        def git(*args):
            p = subprocess.run(["/usr/bin/git", *args], cwd=root, env=env,
                               check=True, capture_output=True, text=True)
            return p.stdout.strip()
        git("init", "-q")
        p = root / "source"
        p.write_text("genuine exact source\n")
        git("add", "source")
        git("-c", "user.name=Fixture", "-c", "user.email=fixture@example.invalid",
            "commit", "-qm", "fixture")
        ctx = {"GITHUB_SHA": git("rev-parse", "HEAD")}
        self.assertEqual(checkout(root,ctx,env), git("rev-parse","HEAD^{tree}"))
        ident = {"checkout": ctx["GITHUB_SHA"], "tree": git("rev-parse","HEAD^{tree}")}
        recheck_source(root,ident,env)
        for flag,undo in (("--assume-unchanged","--no-assume-unchanged"),
                          ("--skip-worktree","--no-skip-worktree")):
            git("update-index", flag, "source")
            p.write_text("changed source\n")
            self.assertEqual(git("status","--porcelain","--untracked-files=all"), "")
            self.assertEqual(git("clean","-ndx"), "")
            with self.assertRaisesRegex(ValueError, "nonordinary worktree index"):
                checkout(root,ctx,env)
            with self.assertRaisesRegex(ValueError, "tracked bytes differ"):
                exact_tracked_bytes(root,env)
            with self.assertRaisesRegex(ValueError, "tracked bytes differ"):
                recheck_source(root,ident,env)
            p.write_text("genuine exact source\n")
            git("update-index", undo, "source")
        self.assertEqual(checkout(root,ctx,env), git("rev-parse","HEAD^{tree}"))


if __name__ == "__main__":
    unittest.main()
