"""CORE-08 provisional semantics tests. Not official CycloneDX validation or joint conformance."""
import copy
import json
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1] / "interop/fixtures/v0.1/CORE-08"
LOAD = lambda f: json.loads((ROOT / f).read_text(encoding="utf-8"))


def audit_pair(doc16, doc17, expected):
    errors = []
    if (doc16.get("bomFormat"), doc16.get("specVersion")) != ("CycloneDX", "1.6"):
        errors.append("invalid 1.6 document identity")
    if (doc17.get("bomFormat"), doc17.get("specVersion")) != ("CycloneDX", "1.7"):
        errors.append("invalid 1.7 document identity")
    a = {c.get("bom-ref"): c for c in doc16.get("components", [])}
    b = {c.get("bom-ref"): c for c in doc17.get("components", [])}
    expected_a = {x["bom_ref_16"] for x in expected["logical_assets"]}
    expected_b = {x["bom_ref_17"] for x in expected["logical_assets"]}
    if set(a) != expected_a or set(b) != expected_b:
        errors.append("component refs missing, duplicated, or unexpectedly present")
    for x in expected["logical_assets"]:
        if x["bom_ref_16"] not in a or x["bom_ref_17"] not in b:
            continue
        c16, c17 = a[x["bom_ref_16"]], b[x["bom_ref_17"]]
        for version, comp in (("1.6", c16), ("1.7", c17)):
            if comp.get("type") != "cryptographic-asset":
                errors.append(f"{x['id']} {version}: wrong component type")
            cp = comp.get("cryptoProperties", {})
            alg = cp.get("algorithmProperties", {})
            if cp.get("assetType") != "algorithm":
                errors.append(f"{x['id']} {version}: wrong assetType")
            if comp.get("name") != x["name"]:
                errors.append(f"{x['id']} {version}: name changed")
            if alg.get("primitive") != x["primitive"]:
                errors.append(f"{x['id']} {version}: primitive changed")
            if x["parameter_state"] == "reported":
                if not alg.get("parameterSetIdentifier"):
                    errors.append(f"{x['id']} {version}: lost reported parameter set")
            elif "parameterSetIdentifier" in alg:
                errors.append(f"{x['id']} {version}: invented parameter set")
            if x["oid_state"] == "reported":
                if not cp.get("oid"):
                    errors.append(f"{x['id']} {version}: lost reported OID")
            elif "oid" in cp:
                errors.append(f"{x['id']} {version}: invented OID")
            if version == "1.6" and "algorithmFamily" in alg:
                errors.append(f"{x['id']}: unsupported 1.6 algorithmFamily field")
            if version == "1.7" and alg.get("algorithmFamily") != x["family_17"]:
                errors.append(f"{x['id']}: missing or wrong 1.7 family")
        p16 = c16["cryptoProperties"]["algorithmProperties"]
        p17 = c17["cryptoProperties"]["algorithmProperties"]
        for key in ("primitive", "parameterSetIdentifier"):
            if p16.get(key) != p17.get(key):
                errors.append(f"{x['id']}: semantic {key} mismatch")
        if c16["cryptoProperties"].get("oid") != c17["cryptoProperties"].get("oid"):
            errors.append(f"{x['id']}: OID mismatch")
    return errors


class Core08Tests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.a = LOAD("cbom-1.6.json")
        cls.b = LOAD("cbom-1.7.json")
        cls.expected = LOAD("expected.semantic.json")

    def test_positive_semantic_crosswalk(self):
        self.assertEqual([], audit_pair(self.a, self.b, self.expected))

    def test_version_mismatch_is_rejected(self):
        bad = copy.deepcopy(self.a); bad["specVersion"] = "1.7"
        self.assertTrue(audit_pair(bad, self.b, self.expected))

    def test_16_forbidden_algorithm_family_is_rejected(self):
        bad = copy.deepcopy(self.a)
        bad["components"][0]["cryptoProperties"]["algorithmProperties"]["algorithmFamily"] = "ML-KEM"
        self.assertTrue(any("1.6 algorithmFamily" in e for e in audit_pair(bad, self.b, self.expected)))

    def test_17_dropped_family_is_rejected(self):
        bad = copy.deepcopy(self.b)
        del bad["components"][0]["cryptoProperties"]["algorithmProperties"]["algorithmFamily"]
        self.assertTrue(any("1.7 family" in e for e in audit_pair(self.a, bad, self.expected)))

    def test_17_parameter_loss_is_rejected(self):
        bad = copy.deepcopy(self.b)
        del bad["components"][0]["cryptoProperties"]["algorithmProperties"]["parameterSetIdentifier"]
        self.assertTrue(any("parameter" in e for e in audit_pair(self.a, bad, self.expected)))

    def test_false_unknown_oid_is_rejected(self):
        bad = copy.deepcopy(self.b); bad["components"][2]["cryptoProperties"]["oid"] = "1.2.3"
        self.assertTrue(any("invented OID" in e for e in audit_pair(self.a, bad, self.expected)))

    def test_false_unknown_parameter_is_rejected(self):
        bad = copy.deepcopy(self.a)
        bad["components"][2]["cryptoProperties"]["algorithmProperties"]["parameterSetIdentifier"] = "768"
        self.assertTrue(any("invented parameter" in e for e in audit_pair(bad, self.b, self.expected)))

    def test_ref_not_assumed_same_across_versions(self):
        self.assertFalse({c["bom-ref"] for c in self.a["components"]} & {c["bom-ref"] for c in self.b["components"]})
        self.assertEqual(3, len(self.expected["logical_assets"]))

    def test_wrong_crosswalk_is_rejected(self):
        bad = copy.deepcopy(self.expected)
        bad["logical_assets"][0]["bom_ref_17"] = "core08-17-2"
        self.assertTrue(audit_pair(self.a, self.b, bad))


if __name__ == "__main__":
    unittest.main()
