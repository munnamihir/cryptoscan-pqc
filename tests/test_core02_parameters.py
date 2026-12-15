"""CORE-02 synthetic parameter identity tests: source observation is not runtime evidence.

FIPS 203: https://csrc.nist.gov/pubs/fips/203/final
FIPS 204: https://csrc.nist.gov/pubs/fips/204/final
"""
import json
import tempfile
import unittest
from pathlib import Path

from cryptoscan import cbom, scanner
from cryptoscan.knowledge import lookup


CASES = {
    "ml-kem-512": ("ML-KEM-512", "ML-KEM", "512", 1),
    "ml-kem-768": ("ML-KEM-768", "ML-KEM", "768", 3),
    "ml-kem-1024": ("ML-KEM-1024", "ML-KEM", "1024", 5),
    "ml-dsa-44": ("ML-DSA-44", "ML-DSA", "44", 2),
    "ml-dsa-65": ("ML-DSA-65", "ML-DSA", "65", 3),
    "ml-dsa-87": ("ML-DSA-87", "ML-DSA", "87", 5),
}


class Core02ParameterIdentity(unittest.TestCase):
    def test_six_parameter_sets_are_detected_without_generic_duplicates(self):
        with tempfile.TemporaryDirectory() as directory:
            source = Path(directory) / "pqc.py"
            source.write_text("\n".join(CASES) + "\n", encoding="utf-8")
            findings = scanner.scan(str(source))
        by_key = {f.algo_key: f for f in findings}
        self.assertEqual(set(by_key), set(CASES))
        for lineno, key in enumerate(CASES, 1):
            with self.subTest(key=key):
                self.assertEqual([o.line for o in by_key[key].occurrences], [lineno])

    def test_parameter_sets_serialize_precisely_in_cyclonedx_17(self):
        for key, (name, family, parameter, level) in CASES.items():
            with self.subTest(key=key):
                knowledge = lookup(key)
                self.assertEqual(knowledge.nist_quantum_level, level)
                document = cbom.build([scanner.Finding(key, [scanner.Occurrence("pqc.py", 1, key)])],
                                      "pqc-fixture", spec_version="1.7")
                component = document["components"][0]
                self.assertEqual(component["name"], name)
                props = component["cryptoProperties"]["algorithmProperties"]
                self.assertEqual(props["algorithmFamily"], family)
                self.assertEqual(props["parameterSetIdentifier"], parameter)
                self.assertEqual(props["nistQuantumSecurityLevel"], level)

    def test_generic_references_do_not_invent_a_security_level(self):
        with tempfile.TemporaryDirectory() as directory:
            source = Path(directory) / "unspecified.py"
            source.write_text("ML-KEM\nML-DSA\n", encoding="utf-8")
            findings = scanner.scan(str(source))
        self.assertEqual({f.algo_key for f in findings}, {"ml-kem", "ml-dsa"})
        for version in ("1.6", "1.7"):
            with self.subTest(version=version):
                document = cbom.build(findings, "unknown-parameters", spec_version=version)
                self.assertEqual(document["specVersion"], version)
                for component in document["components"]:
                    props = component["cryptoProperties"]["algorithmProperties"]
                    self.assertNotIn("nistQuantumSecurityLevel", props)
                    self.assertNotIn("parameterSetIdentifier", props)
                    if version == "1.7":
                        self.assertIn(props["algorithmFamily"], {"ML-KEM", "ML-DSA"})
                    else:
                        self.assertNotIn("algorithmFamily", props)

    def test_no_unverified_pqc_level_in_16_or_17(self):
        for version in ("1.6", "1.7"):
            for key in ("ml-kem", "ml-dsa"):
                with self.subTest(version=version, key=key):
                    doc = cbom.build([scanner.Finding(key, [scanner.Occurrence("x.py", 1, key)])],
                                     "unknown", spec_version=version)
                    self.assertNotIn(
                        "nistQuantumSecurityLevel",
                        doc["components"][0]["cryptoProperties"]["algorithmProperties"],
                    )


if __name__ == "__main__":
    unittest.main()
