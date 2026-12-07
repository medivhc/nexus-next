#!/usr/bin/env python3
"""Exercise a real management window against an independent test daemon."""

import argparse
import json
import os
from pathlib import Path
import platform
import subprocess
import tempfile
import time
from contextlib import ExitStack


def stop(process):
    if process.poll() is None:
        process.terminate()
        try:
            process.wait(timeout=10)
        except subprocess.TimeoutExpired:
            process.kill()
            process.wait()


def eventually(description, check, process, seconds=40):
    deadline = time.monotonic() + seconds
    while time.monotonic() < deadline:
        if process.poll() is not None:
            raise RuntimeError(f"{description}: process exited {process.returncode}")
        result = check()
        if result:
            return result
        time.sleep(0.4)
    raise RuntimeError(f"{description}: timed out")


def run(command, env=None):
    return subprocess.run(command, env=env, encoding="utf-8", errors="replace", capture_output=True,
                          timeout=8, check=False)


def close_window(app):
    if platform.system() == "Windows":
        def close_main_window():
            try:
                result = run(["powershell.exe", "-NoProfile", "-NonInteractive", "-Command",
                              f'$p = Get-Process -Id {app.pid}; if ($p.MainWindowHandle -eq 0) {{ exit 1 }}; '
                              'if (-not $p.CloseMainWindow()) { exit 1 }'])
            except subprocess.TimeoutExpired:
                return False
            return result.returncode == 0

        eventually("Windows management window", close_main_window, app)
        return
    window = eventually(
        "Linux management window",
        lambda: run(["xdotool", "search", "--onlyvisible", "--pid", str(app.pid)]).stdout.splitlines(),
        app,
    )[0]
    action = run(["xdotool", "windowactivate", "--sync", window, "key", "--clearmodifiers", "alt+F4"])
    if action.returncode != 0:
        raise RuntimeError("Linux management window could not be closed")


def check(binary, desktop):
    with ExitStack() as resources:
        directory = resources.enter_context(tempfile.TemporaryDirectory(prefix="nexus-desktop-check-"))
        env = dict(os.environ, NEXUS_DATA_DIR=directory)
        if platform.system() == "Linux":
            wm = subprocess.Popen(["openbox"], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
            resources.callback(stop, wm)
            env["GDK_BACKEND"] = "x11"
        daemon = subprocess.Popen([binary, "daemon", "--name", "product-v1-ui", "--relay", "disabled",
                                   "--no-discovery", "--rendezvous", "disabled"],
                                  env=env, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        resources.callback(stop, daemon)

        def cli_json(*arguments):
            result = run([binary, *arguments, "--json"], env)
            if result.returncode:
                return None
            return json.loads(result.stdout)

        eventually("independent daemon", lambda: cli_json("status"), daemon)
        if not cli_json("init", "--skip-recovery-check", "--name", "product-v1-ui"):
            raise RuntimeError("could not initialize test network")
        before = cli_json("status")
        if not before or not before["online"]:
            raise RuntimeError("test daemon did not come online")
        app = subprocess.Popen([desktop], env=env, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        resources.callback(stop, app)
        close_window(app)
        if app.wait(timeout=20) != 0:
            raise RuntimeError("management window did not exit normally")
        after = cli_json("status")
        if daemon.poll() is not None or not after or not after["online"] or after.get("name") != before.get("name"):
            raise RuntimeError("the independent daemon stopped or changed identity when the window closed")
        print(f"PASS({platform.system()}): management window closed; daemon still online")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--bin", type=Path, required=True)
    parser.add_argument("--app", type=Path, required=True)
    args = parser.parse_args()
    check(str(args.bin.resolve(strict=True)), str(args.app.resolve(strict=True)))


if __name__ == "__main__":
    main()
