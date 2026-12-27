#!/usr/bin/env python3
"""Apply *diagnostic-only* instrumentation/trust overlay to a disposable worktree.
Never run in production checkout; resulting APK is not a release artifact.
"""
import argparse
import os
from pathlib import Path
import subprocess
import xml.etree.ElementTree as ET

ROOT = Path(__file__).resolve().parent.parent
NAME = "link.bewith.nexus.RegisteredWorkspaceProbe"
MANIFEST_MARKER = "</manifest>"
TRUST_MARKER = "</network-security-config>"

def exactly_once(text, marker, addition):
    if text.count(marker) != 1:
        raise ValueError("unexpected fixture overlay base")
    return text.replace(marker, addition + "\n" + marker)

def manifest_overlay(text):
    if NAME in text:
        raise ValueError("fixture instrumentation already present")
    result = exactly_once(text, MANIFEST_MARKER, '    <instrumentation android:name="' + NAME
        + '" android:targetPackage="link.bewith.nexus" />')
    ET.fromstring(result)
    return result

def trust_overlay(text):
    if "registered_fixture_ca" in text or "scope-fixture.test" in text:
        raise ValueError("fixture CA already present")
    result = exactly_once(text, TRUST_MARKER, """    <!-- Diagnostic-only domain trust; never included in release. -->
    <domain-config cleartextTrafficPermitted="false">
        <domain includeSubdomains="false">scope-fixture.test</domain>
        <trust-anchors><certificates src="@raw/registered_fixture_ca" /></trust-anchors>
    </domain-config>""")
    ET.fromstring(result)
    return result

def apply(checkout, ca):
    checkout = checkout.resolve(strict=True)
    if checkout == ROOT or ROOT in checkout.parents:
        raise ValueError("requires separate disposable worktree, not repository")
    # Prevent accidental modification of user checkout; caller must opt in and
    # invoke from the exact disposable hosted-runner worktree below RUNNER_TEMP.
    runner_temp = Path(os.environ["RUNNER_TEMP"]).resolve(strict=True)
    if os.environ.get("GITHUB_ACTIONS") != "true" or runner_temp not in checkout.parents:
        raise ValueError("requires disposable GitHub hosted runner checkout")
    dirty = subprocess.check_output(["git", "-C", str(checkout), "status", "--porcelain"], text=True)
    if dirty:
        raise ValueError("fixture checkout must be clean")
    pem = ca.read_bytes()
    if len(pem) > 8192 or pem.count(b"-----BEGIN CERTIFICATE-----") != 1 or b"PRIVATE KEY" in pem:
        raise ValueError("fixture expects one public CA certificate")
    manifest = checkout / "android/AndroidManifest.xml"
    trust = checkout / "android/res/xml/network_security_config.xml"
    source = checkout / "android/src/link/bewith/nexus/RegisteredWorkspaceProbe.java"
    raw = checkout / "android/res/raw/registered_fixture_ca.pem"
    if source.exists() or raw.exists():
        raise ValueError("fixture already applied")
    new_manifest = manifest_overlay(manifest.read_text())
    new_trust = trust_overlay(trust.read_text())
    instrumentation = (ROOT / "tools/android-registered-probe/RegisteredWorkspaceProbe.java").read_text()
    raw.parent.mkdir(exist_ok=True)
    raw.write_bytes(pem)
    source.write_text(instrumentation)
    manifest.write_text(new_manifest)
    trust.write_text(new_trust)
    print("DIAGNOSTIC_OVERLAY_ONLY")

def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--checkout", required=True, type=Path)
    parser.add_argument("--ca", required=True, type=Path)
    parser.add_argument("--diagnostic-only", required=True, action="store_true")
    args = parser.parse_args()
    apply(args.checkout, args.ca)

if __name__ == "__main__":
    main()
