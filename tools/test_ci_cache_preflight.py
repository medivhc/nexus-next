"""CI compiler-cache selection: optional cache, mandatory compiler/tests."""
import os
from pathlib import Path
import subprocess
import tempfile
import unittest

SCRIPT = Path(__file__).with_name("ci_cache_preflight.sh").resolve()


class CachePreflight(unittest.TestCase):
    def run_preflight(self, *, setup="success", cache_exit=0, rustc_exit=0):
        with tempfile.TemporaryDirectory() as root:
            root = Path(root)
            # Tiny stand-ins log invocations and deterministically return the
            # specified status; no cloud credentials or remote cache access.
            trace = root / "trace"
            for name, command in (
                ("rustc", f'echo "rustc $*" >> "$TRACE"\nexit {rustc_exit}'),
                ("sccache", f'echo "sccache $*" >> "$TRACE"\nexit {cache_exit}'),
            ):
                executable = root / name
                executable.write_text("#!/bin/sh\n" + command + "\n")
                executable.chmod(0o700)
            github_env = root / "github-env"
            env = os.environ.copy()
            env.update(PATH=str(root) + os.pathsep + env["PATH"],
                       GITHUB_ENV=str(github_env), CACHE_SETUP_OUTCOME=setup,
                       TRACE=str(trace))
            result = subprocess.run(["bash", str(SCRIPT)], env=env,
                                    capture_output=True, text=True, timeout=10)
            return (result.returncode, github_env.read_text() if github_env.exists() else "",
                    trace.read_text(), result.stdout)

    def test_healthy_cache_enabled(self):
        rc, settings, trace, output = self.run_preflight()
        self.assertEqual(rc, 0)
        self.assertEqual(settings, "RUSTC_WRAPPER=sccache\n")
        self.assertEqual(trace, "rustc -vV\nsccache rustc -vV\n")
        self.assertIn("passed", output)

    def test_unavailable_cache_falls_back(self):
        for code in (2, 124):
            with self.subTest(cache_exit=code):
                rc, settings, trace, output = self.run_preflight(cache_exit=code)
                self.assertEqual(rc, 0)
                self.assertEqual(settings, "RUSTC_WRAPPER=\n")
                self.assertEqual(trace, "rustc -vV\nsccache rustc -vV\n")
                self.assertIn("::warning::", output)

    def test_failed_install_does_not_attempt_wrapper(self):
        rc, settings, trace, _ = self.run_preflight(setup="failure")
        self.assertEqual(rc, 0)
        self.assertEqual(settings, "RUSTC_WRAPPER=\n")
        self.assertEqual(trace, "rustc -vV\n")

    def test_broken_compiler_fails_the_job(self):
        rc, settings, trace, _ = self.run_preflight(rustc_exit=17)
        self.assertEqual(rc, 17)
        self.assertEqual(settings, "")
        self.assertEqual(trace, "rustc -vV\n")


if __name__ == "__main__":
    unittest.main()
