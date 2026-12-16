"""CORE-01 independent classical identity assertions, synthetic evidence only."""
import json
import unittest
from pathlib import Path
from cryptoscan import scanner, cbom

ROOT = Path(__file__).resolve().parents[1] / "interop/fixtures/v0.1/CORE-01"

class ClassicalIdentityTests(unittest.TestCase):
    def test_lexical_scanner_keeps_keysize_and_curve_unverified(self):
        result = scanner.scan(str(ROOT / "source"))
        found = {f.algo_key: f for f in result}
        self.assertEqual(set(found), {"rsa", "ecdsa"})
        self.assertEqual([(o.path, o.line) for o in found["rsa"].occurrences], [("identity.cs", 1)])
        self.assertEqual([(o.path, o.line) for o in found["ecdsa"].occurrences], [("identity.cs", 2)])
        for version in ("1.6", "1.7"):
            with self.subTest(version=version):
                doc = cbom.build(result, "core01-lexical-source", spec_version=version)
                comps = {c["name"]: c for c in doc["components"]}
                self.assertEqual(set(comps), {"RSA", "ECDSA"})
                for component in comps.values():
                    self.assertNotIn("parameterSetIdentifier", component["cryptoProperties"]["algorithmProperties"])
                    self.assertEqual(len(component["evidence"]["occurrences"]), 1)
                    self.assertNotIn("dependsOn", component)
                self.assertNotIn("dependencies", doc)
                self.assertNotIn("2048", json.dumps(doc))
                self.assertNotIn("P-256", json.dumps(doc))

    def test_hand_authored_identity_assertions_not_inferred_usage(self):
        for version in ("1.6", "1.7"):
            with self.subTest(version=version):
                doc = json.loads((ROOT / ("hand-authored-" + version + ".json")).read_text())
                self.assertEqual(doc["specVersion"], version)
                self.assertEqual(len(doc["components"]), 2)
                parts = {c["bom-ref"]: c for c in doc["components"]}
                self.assertEqual(set(parts), {"core01/rsa-2048", "core01/ecdsa-p256"})
                rsa, ecdsa = parts["core01/rsa-2048"], parts["core01/ecdsa-p256"]
                self.assertEqual((rsa["name"], ecdsa["name"]), ("RSA-2048", "ECDSA P-256"))
                self.assertEqual(rsa["properties"], [{"name": "interop:reportedKeyBits", "value": "2048"}])
                self.assertEqual(ecdsa["properties"], [{"name": "interop:reportedCurve", "value": "P-256"}])
                self.assertEqual(rsa["evidence"]["occurrences"], [{"location":"identity.cs","line":1}])
                self.assertEqual(ecdsa["evidence"]["occurrences"], [{"location":"identity.cs","line":2}])
                self.assertNotIn("nistQuantumSecurityLevel", rsa["cryptoProperties"]["algorithmProperties"])
                self.assertNotIn("nistQuantumSecurityLevel", ecdsa["cryptoProperties"]["algorithmProperties"])
                self.assertNotIn("dependencies", doc)
                self.assertNotIn("algorithmFamily", rsa["cryptoProperties"]["algorithmProperties"])
                self.assertEqual(ecdsa["cryptoProperties"]["algorithmProperties"].get("algorithmFamily"),
                                 "ECDSA" if version == "1.7" else None)
if __name__ == "__main__":
    unittest.main()
