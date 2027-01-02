#!/usr/bin/env python3
"""Product V1 always-visible gate and explicit Android scenario selection."""
from __future__ import annotations

import argparse
from fnmatch import fnmatchcase
import json
import os
import re
import sys
import subprocess

from change_plan import changed_files
from verify_changed import classify_with_dependencies

PRODUCT_PATHS = [
    ".github/workflows/product-v1.yml",
    "tools/product_v1_acceptance.py",
    "tools/test_product_v1_acceptance.py",
    "tools/product_v1_desktop_check.py",
    "tools/adaptive_netem.py",
    "tools/android_proxy_e2e.py",
    "tools/android_proxy_fixtures.py",
    "tools/android_management_e2e.py",
    "tools/android_workspace_download_e2e.py",
    "crates/nexus-cli/src/drive_delivery.rs",
    "crates/nexus-android/src/lib.rs",
    "tools/android_remote_management_e2e.py",
    "tools/android_enrollment_e2e.py",
    "tools/android_security_overview_e2e.py",
    "tools/android_share_link_e2e.py",
    "tools/android_app_routing_e2e.py",
    "web/share.mjs",
    "crates/nexus-android/src/security_overview.rs",
    "crates/nexus-runtime/src/inbox.rs",
    "crates/nexus-runtime/src/sensor.rs",
    "crates/nexus-android/src/sensors.rs",
    "crates/nexus-runtime/src/push_wake.rs",
    "crates/nexus-android/src/push_wake.rs",
    "crates/nexus-android/src/signed_approval.rs",
    "tools/linux_remote_management_e2e.py",
    "android/**",
    "crates/nexus-cli/tests/service_health.rs",
    "crates/nexus-cli/tests/flow_diagnostics.rs",
    "crates/nexus-cli/tests/remote_node_management.rs",
    "apps/nexus-management/**"
]
# Preserve the existing PR feature selection, with one source of truth.
CASE_PATTERNS = {
    "delegated_approval": r"tools/android_enrollment_e2e\.py|android/src/link/bewith/nexus/EnrollmentNotice\.java|apps/nexus-management/src/DelegatedEnrollment\.tsx",
    "delegated_notice": r"android/src/link/bewith/nexus/EnrollmentNotice\.java",
    "capture": r"tools/android_remote_management_e2e\.py",
    "inbox": r"tools/android_management_e2e\.py|apps/nexus-management/src/InboxPanel\.tsx|android/src/link/bewith/nexus/(ApprovalNotifier|ManagementActivity)\.java|crates/nexus-runtime/src/inbox\.rs",
    "sensors": r"tools/android_management_e2e\.py|apps/nexus-management/src/(SensorsPanel|InboxPanel)\.tsx|android/src/link/bewith/nexus/(ApprovalNotifier|ManagementActivity|SensorCaptureActivity|PhoneSensorService|PhoneSensors)\.java|android/AndroidManifest\.xml|crates/nexus-runtime/src/sensor\.rs|crates/nexus-android/src/sensors\.rs",
    "push_wake": r"tools/android_management_e2e\.py|tools/android-management-probe/FakeDistributor\.java|android/src/link/bewith/nexus/(PushWake|PushWakeActivity|UnifiedPushReceiver|ApprovalNotifier)\.java|android/AndroidManifest\.xml|crates/nexus-runtime/src/push_wake\.rs|crates/nexus-android/src/push_wake\.rs",
    "security_overview": r"tools/android_security_overview_e2e\.py|android/src/link/bewith/nexus/SecurityOverviewActivity\.java|android/src/link/bewith/nexus/SignedApprovalActivity\.java|android/src/link/bewith/nexus/ApprovalNotifier\.java|crates/nexus-android/src/signed_approval\.rs",
    "share_link": r"tools/android_share_link_e2e\.py|android/src/link/bewith/nexus/GuestShare(Activity|Link)\.java|web/(share\.mjs|app\.js|sw\.js)",
    "app_routing": r"tools/android_app_routing_e2e\.py|android/src/link/bewith/nexus/(AppRouting|MainActivity)\.java|android/AndroidManifest\.xml",
    "workspace_download": r"tools/android_workspace_download_e2e\.py|android/src/link/bewith/nexus/(WorkspaceDownloadActivity|WorkspaceDownloadJob|NexusCore)\.java|crates/nexus-cli/src/(drive_delivery|source_authority)\.rs|crates/nexus-android/src/lib\.rs",
    "workspace_registered_https": r"tools/(android_registered_source_e2e\.py|android_confirmation_scope_fixture\.py|prepare_android_registered_fixture\.py|test_android_registered_source_e2e\.py|test_prepare_android_registered_fixture\.py|product_registered_android\.sh|check_android_registered_product_receipt\.py|test_check_android_registered_product_receipt\.py|build-android\.sh|android-registered-probe/RegisteredWorkspaceProbe\.java|android_workspace_download_e2e\.py)|android/src/link/bewith/nexus/(RegisteredWorkspace[^/]*|WorkspaceNetworkScope|WorkspaceDownload[^/]*|NexusCore|NexusVpnService)\.java|android/(AndroidManifest\.xml|res/xml/network_security_config\.xml)|crates/nexus-cli/src/(drive_delivery|source_authority)\.rs|crates/nexus-android/src/registered_source\.rs",
}
ALL_CASES = tuple(CASE_PATTERNS)
ALWAYS_CASES = ("profiles", "profile_enrollment", "network")

def selection(paths, event):
    if event != "pull_request":
        return True, list(ALL_CASES)
    plan = classify_with_dependencies(paths, event)
    cases = [name for name, pattern in CASE_PATTERNS.items()
             if any(re.fullmatch(pattern, path) for path in paths)]
    # Changes to the workflow or its policy must actually exercise every branch.
    if any(path in (".github/workflows/product-v1.yml", "tools/product_ci_plan.py",
                    "tools/test_product_ci_plan.py") for path in paths):
        return True, list(ALL_CASES)
    # Shared/unknown native impact may affect any Android journey. Do not
    # infer optional cases from a narrow filename list in that situation.
    if plan.compat:
        return True, list(ALL_CASES)
    # Android-only Rust has no native CI test shard or reverse consumer.
    # Host clippy does not compile target_os=android JNI, and new/shared
    # modules cannot be assigned to one optional AOSP journey safely.
    if any(path.startswith("crates/nexus-android/") for path in paths):
        return True, list(ALL_CASES)
    run = bool(cases) or any(fnmatchcase(path, pat) for path in paths for pat in PRODUCT_PATHS)
    return run, cases if run else []

def validated_cases(raw):
    cases = json.loads(raw)
    if not isinstance(cases, list) or any(not isinstance(c, str) or c not in ALL_CASES for c in cases) or len(cases) != len(set(cases)):
        raise ValueError("invalid Product V1 case selection")
    return cases

def gate(needs, event):
    errors = []
    if set(needs) != {"plan", "netns", "aosp", "desktop"}:
        return ["invalid Product V1 needs inventory"]
    if needs["plan"].get("result") != "success":
        return ["Product V1 planning failed"]
    out = needs["plan"].get("outputs", {})
    run = out.get("run")
    try:
        cases = validated_cases(out.get("cases", ""))
    except (TypeError, ValueError):
        cases = None
    if run not in ("true", "false") or not isinstance(cases, list) or any(
        not isinstance(c, str) or c not in ALL_CASES for c in cases
    ) or len(cases) != len(set(cases)):
        return ["invalid Product V1 selection"]
    if run == "false" and cases:
        errors.append("skipped Product V1 has selected cases")
    if event != "pull_request" and (run != "true" or set(cases) != set(ALL_CASES)):
        errors.append("nightly/manual Product V1 must run every scenario")
    expected = "success" if run == "true" else "skipped"
    for job in ("netns", "aosp", "desktop"):
        if needs[job].get("result") != expected:
            errors.append(f"{job}: expected {expected}, got {needs[job].get('result')}")
    receipt_raw = needs["aosp"].get("outputs", {}).get("executed", "")
    if run == "true":
        try:
            receipt = json.loads(receipt_raw)
        except (TypeError, ValueError):
            receipt = None
        if not isinstance(receipt, list) or any(
            not isinstance(item, list) or len(item) != 2 or not isinstance(item[0], str)
            or type(item[1]) is not int for item in receipt
        ):
            errors.append("missing/invalid Android executed-case receipt")
        else:
            names = [item[0] for item in receipt]
            if len(names) != len(set(names)) or set(names) != set(ALWAYS_CASES) | set(cases):
                errors.append("Android receipt missing, duplicate or unexpected case")
            if any(code != 0 for _, code in receipt):
                errors.append("Android receipt includes failed case")
    elif receipt_raw:
        errors.append("skipped Product V1 unexpectedly reported execution")
    return errors

def verify_selection(needs, event, expected_checkout, base="", head=""):
    if not re.fullmatch(r"[0-9a-fA-F]{40}", expected_checkout):
        return ["missing/invalid Product gate checkout SHA"]
    try:
        checked = subprocess.run(["git", "rev-parse", "HEAD"], capture_output=True, text=True, check=True).stdout.strip()
        if checked != expected_checkout.lower():
            return ["Product gate checkout does not match event SHA"]
        paths = changed_files(base, head) if event == "pull_request" else []
        run, cases = selection(paths, event)
        out = needs.get("plan", {}).get("outputs", {})
        if out.get("run") != str(run).lower() or json.loads(out.get("cases", "")) != cases:
            return ["Product semantic plan mismatch"]
    except (OSError, ValueError, TypeError, subprocess.SubprocessError) as exc:
        return [f"Product plan could not be recomputed: {type(exc).__name__}"]
    return []

def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--event", required=True)
    parser.add_argument("--base", default="")
    parser.add_argument("--head", default="")
    parser.add_argument("--gate", action="store_true")
    args = parser.parse_args()
    if args.gate:
        needs = json.loads(os.environ["PRODUCT_NEEDS_JSON"])
        errors = gate(needs, args.event)
        if not errors:
            errors.extend(verify_selection(needs, args.event, os.environ.get("PRODUCT_EXPECTED_SHA", ""), args.base, args.head))
        if errors:
            print("; ".join(errors), file=sys.stderr)
            return 1
        print("Product V1 gate passed")
        return 0
    paths = changed_files(args.base, args.head) if args.event == "pull_request" else []
    run, cases = selection(paths, args.event)
    print(json.dumps({"run": run, "cases": cases, "always_if_run": ALWAYS_CASES}))
    if os.environ.get("GITHUB_OUTPUT"):
        with open(os.environ["GITHUB_OUTPUT"], "a", encoding="utf-8") as f:
            f.write("run=" + str(run).lower() + "\n")
            f.write("cases=" + json.dumps(cases, separators=(",", ":")) + "\n")
    return 0

if __name__ == "__main__":
    raise SystemExit(main())
