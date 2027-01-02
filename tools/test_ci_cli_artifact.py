"""Offline candidate unit tests (no network, CI, or executable invocation)."""
import copy
import hashlib
import io
import json
import os
from pathlib import Path
import tarfile
import tempfile
import unittest

from ci_cli_artifact import (
    BUILD, CLI_NAME, WORKFLOW, canonical, consumer_commands, open_verified_cli,
    package, prepare, provenance, select_cli, verify,
)


@unittest.skipUnless(os.name == "posix" and hasattr(os, "listxattr"),
                     "Linux filesystem semantics needed")
class StandaloneCLI(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name).resolve()
        self.cli = self.root / "target/debug/nexus"
        self.cli.parent.mkdir(parents=True)
        self.cli.write_bytes(b"fixture, never executed")
        self.cli.chmod(0o700)
        self.stage = self.root / "stage"
        self.stage.mkdir(mode=0o700)
        self.ident = {
            "checkout": "a"*40, "tree": "b"*40, "root": str(self.root),
            "lock_sha256": "c"*64, "config_sha256": "d"*64,
            "rustc": "rustc fixture", "cargo": "cargo fixture", "machine": "x86_64",
            "libc": ["glibc", "2.39"], "runner_os": "ubuntu24",
            "runner_image": "fixture", "cargo_command": BUILD,
            "environment": {"CARGO_INCREMENTAL": "0"}, "package_id": "path+file:///test#nexus-cli@0.6.13",
            "target": {"name": "nexus", "kind": ["bin"], "crate_types": ["bin"]},
            "features": ["default"], "profile": {"test": False, "opt_level": "0"},
        }
        self.libs = {"/lib/test.so": "e"*64}
        self.row = {
            "reason": "compiler-artifact", "executable": str(self.cli), "fresh": False,
            "manifest_path": str(self.root / "crates/nexus-cli/Cargo.toml"),
            "package_id": self.ident["package_id"], "target": self.ident["target"],
            "profile": self.ident["profile"], "features": ["default"],
            "filenames": [str(self.cli)],
        }
        self.finish = {"reason": "build-finished", "success": True}
        self.bundle = self.root / "bundle.tar.gz"
        self.ctx = {"repository": "medivhc/nexus-next", "repository_id": 1,
                    "run_id": 2, "attempt": 1, "head_sha": "a"*40,
                    "workflow_sha": "a"*40, "workflow_id": 3}
        repo = {"id": 1, "full_name": self.ctx["repository"]}
        self.run = {"id": 2, "run_attempt": 1, "head_sha": "a"*40,
                    "head_branch": "main", "event": "workflow_dispatch",
                    "path": WORKFLOW, "workflow_id": 3, "repository": repo,
                    "head_repository": dict(repo)}
        self.jobs = [{"name": "producer", "id": 4, "run_id": 2, "run_attempt": 1,
                      "head_sha": "a"*40, "status": "completed", "conclusion": "success",
                      "steps": [{"name": n, "status": "completed", "conclusion": "success"}
                                for n in ("Build and package standalone CLI",
                                          "Upload standalone CLI bundle")]}]
        self.art = {"id": 5, "name": "standalone-cli-bundle", "expired": False,
                    "workflow_run": {"id": 2, "repository_id": 1, "head_repository_id": 1,
                                     "head_branch": "main", "head_sha": "a"*40}}

    def select(self, events):
        return select_cli(events, self.ident, argv=BUILD, returncode=0)

    def build_bundle(self):
        return package(self.bundle, self.ident, [self.row, self.finish], self.libs,
                       argv=BUILD, returncode=0)

    def get_prov(self, sha):
        outputs = {"result": "success", "bundle_sha": sha, "artifact_id": 5}
        return provenance(self.ctx, outputs, self.run, self.jobs, self.art)

    def test_select_exact_cargo_row_and_ignore_nonexecutables(self):
        self.assertEqual(self.select([{"reason": "compiler-artifact", "executable": None},
                                      self.row, self.finish]), self.cli)
        # Cargo may legitimately hardlink its stable path to a deps output.
        os.link(self.cli, self.cli.with_name("cargo-hardlink"))
        self.assertEqual(self.select([self.row, self.finish]), self.cli)

    def test_reject_missing_duplicate_and_alternate_output(self):
        for events in ([], [self.row], [self.row, dict(self.finish, success=False)],
                       [self.row, self.finish, self.finish], [self.row, self.row, self.finish],
                       [self.row, dict(self.row, executable=str(self.cli.with_name("other"))), self.finish]):
            with self.subTest(events=events), self.assertRaises(ValueError):
                self.select(events)

    def test_reject_wrong_package_manifest_feature_profile_or_kind(self):
        for change in ({"package_id": "foreign"}, {"manifest_path": "/tmp/other.toml"},
                       {"features": ["other"]}, {"profile": {"test": True}},
                       {"target": {"name": "nexus", "kind": ["test"], "crate_types": ["bin"]}},
                       {"filenames": []}):
            with self.subTest(change=change), self.assertRaises(ValueError):
                self.select([dict(self.row, **change), self.finish])

    def test_reject_symlink_and_privileged_inode(self):
        self.cli.chmod(0o4700)
        with self.assertRaises(ValueError):
            self.select([self.row, self.finish])
        self.cli.chmod(0o700)
        other = self.cli.with_name("other")
        self.cli.rename(other)
        self.cli.symlink_to(other)
        with self.assertRaises(ValueError):
            self.select([self.row, self.finish])

    def test_roundtrip_private_single_file_stage(self):
        m, sha = self.build_bundle()
        expected, observed = self.get_prov(sha)
        with self.bundle.open("rb") as f:
            prepared = prepare(self.stage, f, expected, observed, self.ident, self.libs)
        self.assertEqual(json.loads(prepared.manifest_json), m)
        fd, result = open_verified_cli(self.stage, prepared, expected, observed)
        try:
            self.assertEqual(os.read(fd, len(self.cli.read_bytes())), self.cli.read_bytes())
        finally:
            os.close(fd)
        self.assertEqual(result.read_bytes(), self.cli.read_bytes())
        self.assertEqual(result.stat().st_mode & 0o7777, 0o500)
        self.assertEqual(result.stat().st_nlink, 1)
        self.assertEqual(list(result.parent.iterdir()), [result])
        self.assertEqual(self.cli.stat().st_mode & 0o7777, 0o700)

    def test_package_requires_exact_successful_cold_cargo(self):
        for events, argv, returncode in (
            ([self.row, self.finish], BUILD, 1),
            ([self.row, self.finish], BUILD[:-1], 0),
            ([dict(self.row, fresh=True), self.finish], BUILD, 0),
            ([self.finish], BUILD, 0),
        ):
            with self.subTest(events=events, argv=argv, code=returncode):
                with self.assertRaises(ValueError):
                    package(self.bundle, self.ident, events, self.libs,
                            argv=argv, returncode=returncode)
                self.assertFalse(self.bundle.exists())

    def test_unsafe_ancestor_or_replaced_root_rejected(self):
        _, sha = self.build_bundle()
        expected, observed = self.get_prov(sha)
        unsafe = self.root / "unsafe"
        unsafe.mkdir()
        unsafe.chmod(0o777)
        child = unsafe / "private"
        child.mkdir(mode=0o700)
        with self.bundle.open("rb") as f, self.assertRaises(ValueError):
            prepare(child, f, expected, observed, self.ident, self.libs)
        with self.bundle.open("rb") as f:
            record = prepare(self.stage, f, expected, observed, self.ident, self.libs)
        self.stage.rename(self.root / "old-stage")
        self.stage.mkdir(mode=0o700)
        with self.assertRaises(ValueError):
            open_verified_cli(self.stage, record, expected, observed)

    def test_replaced_stage_or_file_bytes_rejected(self):
        _, sha = self.build_bundle()
        expected, observed = self.get_prov(sha)
        with self.bundle.open("rb") as f:
            record = prepare(self.stage, f, expected, observed, self.ident, self.libs)
        ready = self.stage / record.ready
        path = ready / CLI_NAME
        path.chmod(0o700)
        path.write_bytes(b"x" * len(self.cli.read_bytes()))
        path.chmod(0o500)
        with self.assertRaises(ValueError):
            open_verified_cli(self.stage, record, expected, observed)
        path.rename(ready / "original")
        path.write_bytes(self.cli.read_bytes())
        path.chmod(0o500)
        # Keep original inode alive to rule out filesystem inode reuse.
        # Replacing an identical file also must not confer the old lease.
        with self.assertRaises(ValueError):
            open_verified_cli(self.stage, record, expected, observed)
        ready.rename(self.stage / "older")
        ready.mkdir(mode=0o700)
        with self.assertRaises(ValueError):
            open_verified_cli(self.stage, record, expected, observed)

    def test_wrong_bundle_or_expected_identity_or_libraries(self):
        _, sha = self.build_bundle()
        for expected_sha, ident, libs in (
            ("0"*64, self.ident, self.libs),
            (sha, dict(self.ident, checkout="f"*40), self.libs),
            (sha, self.ident, {"/lib/test.so": "f"*64}),
        ):
            with self.subTest(sha=expected_sha), self.bundle.open("rb") as f, self.assertRaises(ValueError):
                verify(f, expected_sha, ident, libs)

    def tamper_bundle(self, m, content, name="nexus", extra=False, raw_manifest=None,
                      tar_mode=None, pax=False):
        out = io.BytesIO()
        with tarfile.open(fileobj=out, mode="w:gz",
                          format=tarfile.PAX_FORMAT if pax else tarfile.USTAR_FORMAT) as tar:
            for key, blob in [("manifest.json", raw_manifest or canonical(m).encode()),
                              (name, content)] + ([("other", b"x")] if extra else []):
                member = tarfile.TarInfo(key)
                member.size = len(blob)
                member.mode = 0o600 if key == "manifest.json" else 0o500
                if key == name and tar_mode is not None:
                    member.mode = tar_mode
                if key == name and pax:
                    member.pax_headers = {"mtime": "1.25"}
                tar.addfile(member, io.BytesIO(blob))
        blob = out.getvalue()
        return io.BytesIO(blob), hashlib.sha256(blob).hexdigest()

    def test_reject_duplicate_manifest_extra_traversal_corrupt_and_failed_cleanup(self):
        m, _ = self.build_bundle()
        payload = self.cli.read_bytes()
        duplicate = json.dumps(m).encode()[:-1] + b', "schema": "nexus-cli-standalone/v1"}'
        for kwargs, data in [
            ({"extra": True}, payload), ({"name": "../nexus"}, payload),
            ({}, b"x"*len(payload)), ({"raw_manifest": duplicate}, payload),
            ({"pax": True}, payload), ({"tar_mode": 0o4755}, payload),
            ({"raw_manifest": json.dumps(m).encode()}, payload),
        ]:
            with self.subTest(kwargs=kwargs):
                stream, sha = self.tamper_bundle(m, data, **kwargs)
                expected, observed = self.get_prov(sha)
                with self.assertRaises(ValueError):
                    prepare(self.stage, stream, expected, observed, self.ident, self.libs)
                self.assertEqual(list(self.stage.iterdir()), [])

    def test_reject_wrong_provenance(self):
        outputs = {"result": "success", "bundle_sha": "1"*64, "artifact_id": 5}
        for part, change in (
            ("context", {"attempt": 2}), ("context", {"workflow_sha": "f"*40}),
            ("run", {"head_sha": "f"*40}), ("run", {"event": "pull_request"}),
            ("job", {"run_attempt": 2}), ("job", {"conclusion": "failure"}),
            ("artifact", {"id": 6}), ("artifact", {"expired": True}),
            ("artifact", {"name": "pilot-bundle"}), ("artifact", {"id": True}),
            ("outputs", {"result": "failure"}),
        ):
            parts = dict(context=copy.deepcopy(self.ctx), run=copy.deepcopy(self.run),
                         jobs=copy.deepcopy(self.jobs), artifact=copy.deepcopy(self.art),
                         outputs=copy.deepcopy(outputs))
            if part == "job":
                parts["jobs"][0].update(change)
            else:
                parts[part].update(change)
            with self.subTest(part=part, change=change), self.assertRaises(ValueError):
                provenance(**parts)

    def test_consumer_commands_use_explicit_paths_and_keep_required_flags(self):
        b, relay, lib = "/private/nexus", "/local/relay", "/local/test"
        self.assertEqual(consumer_commands("l3-core-b", b)[0][-2:], ["--bin", b])
        self.assertEqual(consumer_commands("l3-real-b", b)[0][-2:], ["--bin", b])
        cmds = consumer_commands("l3-infra", b, relay=relay, lib_test=lib)
        self.assertEqual(len(cmds), 6)
        self.assertEqual(cmds[1][-4:], ["--old-bin", b, "--new-bin", b])
        self.assertIn("--require", cmds[2])
        for mp in (cmds[3], cmds[5]):
            self.assertIn("--require", mp)
            self.assertEqual(mp[mp.index("--relay-bin")+1], relay)
        self.assertEqual(cmds[4][-3:], ["--directory-bin", lib, b])
        with self.assertRaises(ValueError):
            consumer_commands("l3-infra", b)


if __name__ == "__main__":
    unittest.main()
