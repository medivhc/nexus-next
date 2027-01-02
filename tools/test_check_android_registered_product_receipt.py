import copy
import json
import unittest
from check_android_registered_product_receipt import (JOBS, MARKERS, BYTES, COUNTS,
                                                        MAX_RECEIPT_BYTES, validate)

class ProductReceiptTests(unittest.TestCase):
    def good(self):
        return {"diagnostic_only":True,"status":"PASS",
                "jobs":[{"job":j,"instrumentation":"PASS","disk":"PASS",
                         "bytes":32768 if j == JOBS[0] else 0} for j in JOBS],
                "facts":{**dict.fromkeys(MARKERS,"PASS"),**dict.fromkeys(BYTES,32768),
                         "fixture_counts":dict(COUNTS)}}
    def test_failure_ui_markers_are_bounded_and_not_a_success(self):
        doc = self.good()
        doc["status"] = "FAIL"
        doc["facts"].update(ui_failure_step="choose-wifi", ui_wifi_options={"all": 3, "nonmetered": 1})
        self.assertEqual(validate(json.dumps(doc), False), doc)
        with self.assertRaises(ValueError): validate(json.dumps(doc), True)
        for key, value in (("ui_failure_step", "raw private error"),
                           ("ui_wifi_options", {"all": 0, "nonmetered": 1}),
                           ("ui_wifi_options", {"all": 65, "nonmetered": 1}),
                           ("ui_wifi_options", {"all": 1, "nonmetered": True}),
                           ("ui_wifi_options", {"all": 1, "nonmetered": 1, "ssid": "private"})):
            bad = copy.deepcopy(doc)
            bad["facts"][key] = value
            with self.assertRaises(ValueError): validate(json.dumps(bad), False)
        doc["status"] = "PASS"
        with self.assertRaises(ValueError): validate(json.dumps(doc), False)

    def test_exact_success(self):
        doc=self.good()
        self.assertEqual(validate(json.dumps(doc),True),doc)
        self.assertEqual(validate(json.dumps(doc),False)["status"],"FAIL")
    def test_missing_bad_unknown_and_duplicate_fail(self):
        doc=self.good()
        for field in (*MARKERS,*BYTES,"fixture_counts"):
            bad=copy.deepcopy(doc)
            del bad["facts"][field]
            with self.assertRaises(ValueError): validate(json.dumps(bad),True)
        for path,value in (("ui_actual_download","NOT_RUN"),("ui_recovery_exact_job","FAIL"),
                           ("verified_bytes",True),("verified_bytes",0),("secret","never upload")):
            bad=copy.deepcopy(doc); bad["facts"][path]=value
            with self.assertRaises(ValueError): validate(json.dumps(bad),True)
        for rows in (doc["jobs"][:-1],doc["jobs"]+[doc["jobs"][0]],list(reversed(doc["jobs"]))):
            bad={**doc,"jobs":rows}
            with self.assertRaises(ValueError): validate(json.dumps(bad),True)
        raw=json.dumps(doc).replace('"status": "PASS"','"status": "PASS", "status": "PASS"',1)
        with self.assertRaises(ValueError): validate(raw,True)
        with self.assertRaises(ValueError): validate(" "*(MAX_RECEIPT_BYTES+1),False)
    def test_receipt_fail_keeps_only_known_bounded_facts(self):
        doc=self.good();doc["status"]="FAIL";doc["facts"]["ui_recovery_exact_job"]="NOT_RUN"
        self.assertEqual(validate(json.dumps(doc),False),doc)
        with self.assertRaises(ValueError): validate(json.dumps(doc),True)
        doc["facts"]["fixture_counts"]["TLS_ATTEMPT_GOOD"]=100
        with self.assertRaises(ValueError): validate(json.dumps(doc),False)

if __name__ == "__main__":
    unittest.main()
