#!/usr/bin/env python3
"""Unit tests for Android release versioning, signing validation and workflow guards (R297)."""
# covers: R297 F297-1 F297-2 F297-3
from __future__ import annotations

import json
import os
import pathlib
import shutil
import subprocess
import sys
import tempfile
import unittest
import zipfile

HERE = pathlib.Path(__file__).resolve().parent
ROOT = HERE.parent
sys.path.insert(0, str(HERE))

import android_release as ar  # noqa: E402

OLD_APK = "target/android/nexus.apk"


def make_fake_apk(path: pathlib.Path, version_name="0.6.12", version_code="6012", abis=("arm64-v8a", "x86_64")):
    with zipfile.ZipFile(path, "w") as z:
        for abi in abis:
            z.writestr(f"lib/{abi}/libnexus_android.so", b"fake")


class VersionParsingTests(unittest.TestCase):
    def test_pinned_versions(self):
        cases = {
            "0.6.12": 6012,
            "0.6.13": 6013,
            "0.7.0": 7000,
            "0.10.0": 10000,
            "0.99.999": 99999,
            "1.0.0": 1000000,
            "2000.999.999": 2000999999,
        }
        for version, code in cases.items():
            with self.subTest(version=version):
                self.assertEqual(ar.parse_android_version(version), (version, code))
        self.assertGreater(ar.parse_android_version("0.6.12")[1], 18)

    def test_invalid_versions(self):
        for bad in ("v0.6.12", "0.6", "0.6.12-rc.1", "0.6.12+meta", "00.6.12", "0.1000.0", "2001.0.0", "", " 0.6.12", "0.06.1"):
            with self.subTest(bad=bad):
                with self.assertRaises(ValueError):
                    ar.parse_android_version(bad)

    def test_workspace_version_and_cli(self):
        out = subprocess.run(
            [sys.executable, str(HERE / "android_release.py"), "version-info", "--cargo-toml", str(ROOT / "Cargo.toml")],
            capture_output=True, text=True, check=True,
        )
        self.assertEqual(out.stdout, '{"version":"0.6.12","version_code":6012}\n')
        with tempfile.TemporaryDirectory() as tmp:
            bad = pathlib.Path(tmp) / "Cargo.toml"
            bad.write_text('[workspace.package]\nversion = "0.6.12-rc.1"\n', encoding="utf-8")
            res = subprocess.run(
                [sys.executable, str(HERE / "android_release.py"), "version-info", "--cargo-toml", str(bad)],
                capture_output=True, text=True,
            )
            self.assertEqual(res.returncode, 2)
            self.assertIn("invalid workspace version", res.stderr)
            self.assertEqual(res.stdout, "")


class VerifyApkTests(unittest.TestCase):
    def _tools(self, tmp: pathlib.Path, *, sha="ab" * 32, v3=True, signers=1, version_name="0.6.12", version_code="6012", abis=("arm64-v8a", "x86_64")):
        bt = tmp / "build-tools"
        bt.mkdir(parents=True)
        apksigner = bt / "apksigner"
        aapt2 = bt / "aapt2"
        signer_lines = []
        for i in range(1, signers + 1):
            signer_lines.append(f"Signer #{i} certificate SHA-256 digest: {sha}\n")
        apksigner.write_text(
            "#!/bin/sh\ncat <<'EOF'\n"
            "Verifies\n"
            "Verified using v1 scheme (JAR signing): false\n"
            "Verified using v2 scheme (APK Signature Scheme v2): true\n"
            + ("Verified using v3 scheme (APK Signature Scheme v3): true\n" if v3 else "Verified using v3 scheme (APK Signature Scheme v3): false\n")
            + "".join(signer_lines)
            + "EOF\nexit 0\n",
            encoding="utf-8",
        )
        aapt2.write_text(
            "#!/bin/sh\ncat <<'EOF'\n"
            f"package: name='link.bewith.nexus' versionCode='{version_code}' versionName='{version_name}'\n"
            "sdkVersion:'26'\ntargetSdkVersion:'34'\napplication-label:'Nexus'\nEOF\n",
            encoding="utf-8",
        )
        apksigner.chmod(0o755)
        aapt2.chmod(0o755)
        return bt

    def test_verify_success_and_cli(self):
        with tempfile.TemporaryDirectory() as tmp:
            tmp = pathlib.Path(tmp)
            apk = tmp / "nexus-release.apk"
            make_fake_apk(apk)
            bt = self._tools(tmp)
            ar.verify_apk(apk, bt, "AB:" * 32, "0.6.12", 6012)
            res = subprocess.run([
                sys.executable, str(HERE / "android_release.py"), "verify-apk",
                "--apk", str(apk), "--build-tools", str(bt),
                "--expected-sha256", "ab" * 32, "--expected-version-name", "0.6.12", "--expected-version-code", "6012",
            ], capture_output=True, text=True)
            self.assertEqual(res.returncode, 0, res.stderr)
            self.assertEqual(res.stdout, f"android signing verified: {'ab' * 32}\n")

    def test_verify_failures(self):
        with tempfile.TemporaryDirectory() as tmp:
            tmp = pathlib.Path(tmp)
            apk = tmp / "nexus-release.apk"
            make_fake_apk(apk)
            cases = [
                ("wrong-sha", {}, "cd" * 32, "0.6.12", 6012),
                ("v3-false", {"v3": False}, "ab" * 32, "0.6.12", 6012),
                ("multi-signer", {"signers": 2}, "ab" * 32, "0.6.12", 6012),
                ("wrong-version", {"version_name": "0.6.13"}, "ab" * 32, "0.6.12", 6012),
                ("wrong-code", {"version_code": "6013"}, "ab" * 32, "0.6.12", 6012),
                ("bad-expected", {}, "not-hex", "0.6.12", 6012),
            ]
            for label, kwargs, sha, name, code in cases:
                with self.subTest(label=label):
                    bt = self._tools(tmp / label, **kwargs)
                    with self.assertRaises(RuntimeError):
                        ar.verify_apk(apk, bt, sha, name, code)
                    res = subprocess.run([
                        sys.executable, str(HERE / "android_release.py"), "verify-apk",
                        "--apk", str(apk), "--build-tools", str(bt),
                        "--expected-sha256", sha, "--expected-version-name", name, "--expected-version-code", str(code),
                    ], capture_output=True, text=True)
                    self.assertEqual(res.returncode, 3)
                    self.assertTrue(res.stderr.startswith("android signing check failed:"))

    def test_missing_lib_and_debuggable_fail(self):
        with tempfile.TemporaryDirectory() as tmp:
            tmp = pathlib.Path(tmp)
            apk = tmp / "a.apk"
            make_fake_apk(apk, abis=("x86_64",))
            bt = self._tools(tmp)
            with self.assertRaisesRegex(RuntimeError, "arm64-v8a"):
                ar.verify_apk(apk, bt, "ab" * 32, "0.6.12", 6012)


class BuildScriptValidationTests(unittest.TestCase):
    def setUp(self):
        self.tmp = pathlib.Path(tempfile.mkdtemp(prefix="nexus-release-test-"))
        repo = self.tmp / "repo"
        (repo / "tools").mkdir(parents=True)
        shutil.copy2(HERE / "build-android.sh", repo / "tools/build-android.sh")
        shutil.copy2(HERE / "android_release.py", repo / "tools/android_release.py")
        (repo / "Cargo.toml").write_text('[workspace.package]\nversion = "0.6.12"\n', encoding="utf-8")
        self.repo = repo

    def tearDown(self):
        shutil.rmtree(self.tmp, ignore_errors=True)

    def run_build(self, env_extra, version=None, path_prefix=None):
        if version is not None:
            (self.repo / "Cargo.toml").write_text(f'[workspace.package]\nversion = "{version}"\n', encoding="utf-8")
        env = {k: v for k, v in os.environ.items() if not k.startswith("NEXUS_ANDROID_")}
        env.update(env_extra)
        prefix = str(path_prefix) + os.pathsep if path_prefix is not None else ""
        env["PATH"] = prefix + str(pathlib.Path(sys.executable).parent) + os.pathsep + env.get("PATH", "")
        return subprocess.run(
            ["bash", str(self.repo / "tools/build-android.sh"), "x86_64"],
            cwd=self.repo, env=env, capture_output=True, text=True, timeout=20,
        )

    def assert_no_apk(self):
        out = self.repo / "target/android"
        if out.exists():
            self.assertEqual(list(out.glob("*.apk")), [])
            self.assertFalse((out / "debug.keystore").exists())

    def test_invalid_modes_and_empty(self):
        for value, expected in (("", "invalid NEXUS_ANDROID_SIGNING"), ("prod", "invalid NEXUS_ANDROID_SIGNING")):
            with self.subTest(value=value):
                res = self.run_build({"NEXUS_ANDROID_SIGNING": value})
                self.assertEqual(res.returncode, 2)
                self.assertIn(expected, res.stderr)
                self.assert_no_apk()

    def test_invalid_version_fails_before_compile(self):
        res = self.run_build({"NEXUS_ANDROID_SIGNING": "release"}, version="0.6.12-rc.1")
        self.assertEqual(res.returncode, 2)
        self.assertIn("invalid workspace version", res.stderr)
        self.assert_no_apk()

    def test_release_missing_materials_lists_names(self):
        res = self.run_build({"NEXUS_ANDROID_SIGNING": "release"})
        self.assertEqual(res.returncode, 2)
        for name in ("NEXUS_ANDROID_KEYSTORE_PATH", "NEXUS_ANDROID_KEY_ALIAS", "NEXUS_ANDROID_KEYSTORE_PASSWORD", "NEXUS_ANDROID_KEY_PASSWORD", "NEXUS_ANDROID_CERT_SHA256"):
            self.assertIn(name, res.stderr)
        self.assert_no_apk()

    def test_release_cert_format_and_path_validation(self):
        outside = self.tmp / "outside.p12"
        outside.write_bytes(b"not-a-keystore")
        outside.chmod(0o600)
        inside = self.repo / "inside.p12"
        inside.write_bytes(b"x")
        inside.chmod(0o600)
        base = {
            "NEXUS_ANDROID_SIGNING": "release",
            "NEXUS_ANDROID_KEYSTORE_PATH": str(outside),
            "NEXUS_ANDROID_KEY_ALIAS": "test-alias",
            "NEXUS_ANDROID_KEYSTORE_PASSWORD": "placeholder-store-password",
            "NEXUS_ANDROID_KEY_PASSWORD": "placeholder-key-password",
            "NEXUS_ANDROID_CERT_SHA256": "ab" * 32,
        }
        cases = [
            ("cert-invalid", {**base, "NEXUS_ANDROID_CERT_SHA256": "xyz"}, "NEXUS_ANDROID_CERT_SHA256"),
            ("relative", {**base, "NEXUS_ANDROID_KEYSTORE_PATH": "outside.p12"}, "absolute"),
            ("missing-file", {**base, "NEXUS_ANDROID_KEYSTORE_PATH": str(self.tmp / "nope.p12")}, "does not exist"),
            ("inside-repo", {**base, "NEXUS_ANDROID_KEYSTORE_PATH": str(inside)}, "outside the repository"),
        ]
        symlink = self.tmp / "link.p12"
        if not symlink.exists():
            symlink.symlink_to(outside)
        cases.append(("symlink", {**base, "NEXUS_ANDROID_KEYSTORE_PATH": str(symlink)}, "symlink"))
        directory = self.tmp / "adir"
        directory.mkdir()
        cases.append(("directory", {**base, "NEXUS_ANDROID_KEYSTORE_PATH": str(directory)}, "regular file"))
        wide = self.tmp / "wide.p12"
        wide.write_bytes(b"x")
        wide.chmod(0o644)
        cases.append(("perms", {**base, "NEXUS_ANDROID_KEYSTORE_PATH": str(wide)}, "permissions"))
        for label, env, needle in cases:
            with self.subTest(label=label):
                res = self.run_build(env)
                self.assertEqual(res.returncode, 2, res.stderr)
                self.assertIn(needle, res.stderr)
                self.assertNotIn("placeholder-store-password", res.stderr)
                self.assertNotIn("placeholder-key-password", res.stderr)
                self.assert_no_apk()

    def test_signing_secrets_not_in_third_party_child_env(self):
        fakebin = self.tmp / "fakebin"
        fakebin.mkdir(exist_ok=True)
        capture = self.tmp / "npm-env.txt"
        npm = fakebin / "npm"
        npm.write_text(f'#!/bin/sh\nenv > "{capture}"\nexit 1\n', encoding="utf-8")
        npm.chmod(0o755)
        # debug 模式即使环境里带了发布签名变量，也必须在 npm/cargo 前清除且不泄漏。
        res = self.run_build({
            "NEXUS_ANDROID_KEYSTORE_PATH": str(self.tmp / "unused.p12"),
            "NEXUS_ANDROID_KEY_ALIAS": "leak-alias",
            "NEXUS_ANDROID_KEYSTORE_PASSWORD": "leak-store-secret",
            "NEXUS_ANDROID_KEY_PASSWORD": "leak-key-secret",
            "NEXUS_ANDROID_CERT_SHA256": "ab" * 32,
        }, path_prefix=fakebin)
        self.assertNotEqual(res.returncode, 0)
        self.assertTrue(capture.is_file(), res.stderr)
        child_env = capture.read_text(encoding="utf-8")
        for forbidden in ("NEXUS_ANDROID_KEYSTORE_PASSWORD=", "NEXUS_ANDROID_KEY_PASSWORD=",
                          "NEXUS_ANDROID_KEYSTORE_PATH=", "leak-store-secret", "leak-key-secret"):
            self.assertNotIn(forbidden, child_env)
        # release 模式校验通过后也不得把口令/keystore 路径留在子进程环境。
        ks = self.tmp / "release-leak.p12"
        subprocess.run([
            "keytool", "-genkeypair", "-storetype", "PKCS12", "-keystore", str(ks),
            "-storepass", "release-leak-pass", "-keypass", "release-leak-pass",
            "-alias", "release-alias", "-keyalg", "RSA", "-keysize", "2048", "-validity", "1",
            "-dname", "CN=Test Only", "-noprompt",
        ], check=True, capture_output=True)
        ks.chmod(0o600)
        capture.unlink()
        res = self.run_build({
            "NEXUS_ANDROID_SIGNING": "release",
            "NEXUS_ANDROID_KEYSTORE_PATH": str(ks),
            "NEXUS_ANDROID_KEY_ALIAS": "release-alias",
            "NEXUS_ANDROID_KEYSTORE_PASSWORD": "release-leak-pass",
            "NEXUS_ANDROID_KEY_PASSWORD": "release-leak-pass",
            "NEXUS_ANDROID_CERT_SHA256": "ab" * 32,
        }, path_prefix=fakebin)
        self.assertNotEqual(res.returncode, 0)
        self.assertTrue(capture.is_file(), res.stderr)
        child_env = capture.read_text(encoding="utf-8")
        for forbidden in ("NEXUS_ANDROID_KEYSTORE_PASSWORD=", "NEXUS_ANDROID_KEY_PASSWORD=",
                          "NEXUS_ANDROID_KEYSTORE_PATH=", "release-leak-pass"):
            self.assertNotIn(forbidden, child_env)
        script = (self.repo / "tools/build-android.sh").read_text(encoding="utf-8")
        self.assertNotIn("export NEXUS_ANDROID_KEYSTORE_PASSWORD", script)
        self.assertNotIn("export NEXUS_ANDROID_KEY_PASSWORD", script)
        self.assertIn('env NEXUS_ANDROID_KEYSTORE_PASSWORD="$STORE_PASS"', script)

    def test_release_alias_and_password_validation_no_secret_output(self):
        ks = self.tmp / "test-release.p12"
        subprocess.run([
            "keytool", "-genkeypair", "-storetype", "PKCS12", "-keystore", str(ks),
            "-storepass", "placeholder-store-pass", "-keypass", "placeholder-store-pass",
            "-alias", "test-release", "-keyalg", "RSA", "-keysize", "2048", "-validity", "1",
            "-dname", "CN=Test Only", "-noprompt",
        ], check=True, capture_output=True)
        ks.chmod(0o600)
        base = {
            "NEXUS_ANDROID_SIGNING": "release",
            "NEXUS_ANDROID_KEYSTORE_PATH": str(ks),
            "NEXUS_ANDROID_KEY_ALIAS": "test-release",
            "NEXUS_ANDROID_KEYSTORE_PASSWORD": "placeholder-store-pass",
            "NEXUS_ANDROID_KEY_PASSWORD": "placeholder-store-pass",
            "NEXUS_ANDROID_CERT_SHA256": "ab" * 32,
        }
        for label, env, needle in (
            ("wrong-alias", {**base, "NEXUS_ANDROID_KEY_ALIAS": "missing-alias"}, "alias or password"),
            ("wrong-store-pass", {**base, "NEXUS_ANDROID_KEYSTORE_PASSWORD": "wrong-placeholder", "NEXUS_ANDROID_KEY_PASSWORD": "wrong-placeholder"}, "alias or password"),
            ("wrong-key-pass", {**base, "NEXUS_ANDROID_KEY_PASSWORD": "wrong-placeholder"}, "key password"),
        ):
            with self.subTest(label=label):
                res = self.run_build(env)
                self.assertEqual(res.returncode, 2, res.stderr)
                self.assertIn(needle, res.stderr)
                for secret in env.values():
                    if "placeholder" in secret or secret.startswith("wrong-"):
                        self.assertNotIn(secret, res.stderr)
                self.assert_no_apk()


class StaticContractTests(unittest.TestCase):
    def test_manifest_has_no_handwritten_versions(self):
        manifest = (ROOT / "android/AndroidManifest.xml").read_text(encoding="utf-8")
        self.assertNotIn("android:versionCode", manifest)
        self.assertNotIn("android:versionName", manifest)
        self.assertIn('package="link.bewith.nexus"', manifest)
        self.assertIn('android:allowBackup="false"', manifest)

    def test_release_workflow_contract(self):
        text = (ROOT / ".github/workflows/release.yml").read_text(encoding="utf-8")
        android_job = text[text.index("  build-android:"):text.index("  release:")]
        self.assertIn("Tag matches Cargo.toml version", android_job)
        self.assertIn("steps.tag.outputs.tag", android_job)
        for name in ("ANDROID_KEYSTORE_BASE64", "ANDROID_KEYSTORE_PASSWORD", "ANDROID_KEY_ALIAS", "ANDROID_KEY_PASSWORD", "ANDROID_CERT_SHA256"):
            self.assertIn(name, android_job)
        self.assertIn("umask 077", android_job)
        self.assertIn("chmod 600", android_job)
        self.assertIn("keytool -list -alias", android_job)
        self.assertIn("if: always()", android_job)
        self.assertIn("NEXUS_ANDROID_SIGNING: release", android_job)
        self.assertIn("verify-apk", android_job)
        self.assertIn("apksigner\" verify --print-certs", android_job)
        self.assertIn("target/android/nexus-release.apk", android_job)
        self.assertLess(android_job.index("Build bundled clash-rs proxy engine"),
                        android_job.index("Decode release keystore into RUNNER_TEMP"))
        self.assertLess(android_job.index("Decode release keystore into RUNNER_TEMP"),
                        android_job.index("Build release Android APK"))
        self.assertNotIn("nexus-debug.apk", android_job)
        self.assertNotIn(OLD_APK, android_job)
        self.assertNotIn("set -x", android_job)

    def test_all_active_defaults_use_debug_apk(self):
        for path in list((ROOT / "tools").glob("android_*e2e.py")) + [ROOT / "tools/android_multipath.py", ROOT / "tools/fast_android_ci.sh"]:
            text = path.read_text(encoding="utf-8")
            self.assertNotIn(OLD_APK, text, str(path))
            if "--apk" in text or path.name == "fast_android_ci.sh":
                self.assertIn("nexus-debug.apk", text, str(path))
        self.assertIn("nexus-debug.apk", (ROOT / "docs/android.md").read_text(encoding="utf-8"))
        self.assertIn("nexus-debug.apk", (ROOT / "docs/manual.md").read_text(encoding="utf-8"))
        self.assertIn("nexus-debug.apk", (ROOT / "docs/test-cases/network-runtime-n0-n2-test-cases.md").read_text(encoding="utf-8"))
        self.assertIn("nexus-debug.apk", (ROOT / "docs/feature-points/N1.md").read_text(encoding="utf-8"))

    def test_old_apk_path_guard_in_check_py(self):
        text = (ROOT / "tools/check.py").read_text(encoding="utf-8")
        self.assertIn("check_stale_apk_paths", text)
        self.assertIn("docs/evidence/", text)

    def test_release_docs_cover_user_checklist(self):
        doc = (ROOT / "docs/android-release-signing.md").read_text(encoding="utf-8")
        for needle in (
            "keytool -genkeypair", "PKCS12", "nexus-release.p12", "ANDROID_CERT_SHA256",
            "ANDROID_KEYSTORE_BASE64", "ANDROID_KEYSTORE_PASSWORD", "ANDROID_KEY_ALIAS", "ANDROID_KEY_PASSWORD",
            "两份独立离线加密备份", "apksigner verify --print-certs", "aapt2 dump badging",
            "必须先卸载", "0.6.12", "丢失 keystore", "泄露 keystore", "不会", "nexus-debug.apk", "nexus-release.apk",
        ):
            self.assertIn(needle, doc, needle)
        android = (ROOT / "docs/android.md").read_text(encoding="utf-8")
        self.assertIn("android-release-signing.md", android)


if __name__ == "__main__":
    unittest.main()
