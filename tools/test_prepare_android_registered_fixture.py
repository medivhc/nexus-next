import unittest
import xml.etree.ElementTree as ET
from prepare_android_registered_fixture import manifest_overlay, trust_overlay

class DiagnosticOverlayTests(unittest.TestCase):
    def test_manifest_only_adds_instrumentation(self):
        before='<manifest xmlns:android="http://schemas.android.com/apk/res/android"><application /></manifest>'
        root=ET.fromstring(manifest_overlay(before))
        self.assertEqual([c.tag for c in root], ["application","instrumentation"])
        self.assertEqual(root[1].get("{http://schemas.android.com/apk/res/android}targetPackage"),"link.bewith.nexus")
        with self.assertRaises(ValueError): manifest_overlay(manifest_overlay(before))

    def test_trust_only_exact_fixture_domain(self):
        before='<network-security-config><base-config cleartextTrafficPermitted="false" /></network-security-config>'
        result=ET.fromstring(trust_overlay(before))
        self.assertEqual(result[0].attrib,{"cleartextTrafficPermitted":"false"})
        domain=result[1].find("domain")
        self.assertEqual(domain.text,"scope-fixture.test")
        self.assertEqual(domain.get("includeSubdomains"),"false")
        self.assertEqual(result[1].find("trust-anchors/certificates").get("src"),"@raw/registered_fixture_ca")
        with self.assertRaises(ValueError): trust_overlay(trust_overlay(before))

if __name__ == "__main__": unittest.main()
