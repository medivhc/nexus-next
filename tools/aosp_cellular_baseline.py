#!/usr/bin/env python3
"""Test the existing cellular fixture on a freshly booted emulator, with no Nexus package."""
import json
from pathlib import Path
import sys
import time

from android_proxy_e2e import Emulator, NEXUS


def main():
    out = Path("target/aosp-no-vpn")
    out.mkdir(parents=True, exist_ok=True)
    emulator = Emulator(Path(sys.argv[1]), "emulator-5554", out, "AndroidWifi")
    emulator.root()
    if emulator.shell(f"pm path {NEXUS}", check=False).startswith("package:"):
        raise AssertionError("control is invalid: Nexus is installed")
    if any("ni{VPN CONNECTED" in line for line in emulator.connectivity().splitlines()):
        raise AssertionError("control is invalid: VPN network is registered")

    def snapshot(label):
        for service in ("connectivity", "telephony.registry", "carrier_config"):
            (out / f"{label}-{service}.txt").write_text(
                emulator.shell(f"dumpsys {service}", check=False) + "\n"
            )
        (out / f"{label}-radio.txt").write_text(
            emulator.shell("logcat -b radio -d -t 500", check=False) + "\n"
        )

    print("AOSP_BASELINE_IMAGE " + json.dumps({
        "build": emulator.shell("getprop ro.build.fingerprint"),
        "sim_state": emulator.shell("getprop gsm.sim.state"),
        "sim_operator": emulator.shell("getprop gsm.sim.operator.numeric"),
        "network_operator": emulator.shell("getprop gsm.operator.numeric"),
    }), flush=True)
    print("AOSP_BASELINE Nexus absent; VPN absent; identical Product V1 cellular transition", flush=True)
    snapshot("boot")
    emulator.set_mobile_data("enable")
    emulator.wifi_default()
    snapshot("wifi-default")
    start = time.monotonic()
    code = 0
    try:
        emulator.cellular_only()
    except RuntimeError as err:
        print(f"AOSP_BASELINE_ERROR {err}", flush=True)
        code = 1
    finally:
        snapshot("after-switch")
        print("AOSP_BASELINE_RESULT " + json.dumps({
            "source": "API 34 Google APIs without Nexus installed",
            "elapsed_s": round(time.monotonic()-start, 2),
            "cellular_agent_matches": emulator.mobile_network_ready(),
            "mobile_is_default": emulator.default_is("MOBILE"),
        }), flush=True)
    return code


if __name__ == "__main__":
    raise SystemExit(main())
