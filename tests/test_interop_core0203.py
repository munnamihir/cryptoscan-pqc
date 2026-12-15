"""Provisional CORE-02/03 producer regression; synthetic source only."""
import json
import unittest
from pathlib import Path

from cryptoscan import cbom
from cryptoscan.scanner import scan

HERE = Path(__file__).resolve().parents[1] / "interop/fixtures/v0.1/CORE-02-03"
SPEC = json.loads((HERE / "expected.semantic.json").read_text(encoding="utf-8"))


class Core0203Producer(unittest.TestCase):
    def test_exact_source_and_all_eight_distinct_assets(self):
        explicit = (HERE / "source/explicit.py").read_text(encoding="utf-8").splitlines()
        generic = (HERE / "source/family_only.py").read_text(encoding="utf-8").splitlines()
        self.assertEqual(explicit, ["# " + item["name"] for item in SPEC["explicit"]])
        self.assertEqual(generic, ["# ML-KEM", "# ML-DSA"])
        results = scan(str(HERE / "source"))
        self.assertEqual(len(results), SPEC["expected_algorithm_assets"])
        by_key = {finding.algo_key: finding for finding in results}
        self.assertEqual(set(by_key), {item["key"] for item in SPEC["explicit"] + SPEC["family_only"]})
        for item in SPEC["explicit"] + SPEC["family_only"]:
            with self.subTest(key=item["key"]):
                self.assertEqual(
                    [(o.path, o.line) for o in by_key[item["key"]].occurrences],
                    [(item["location"], item["line"])],
                )

    def test_cyclonedx_version_specific_evidence(self):
        results = scan(str(HERE / "source"))
        for version in ("1.6", "1.7"):
            with self.subTest(version=version):
                document = cbom.build(results, "core02-03-synthetic", spec_version=version)
                self.assertEqual(document["specVersion"], version)
                self.assertEqual(len(document["components"]), 8)
                self.assertNotIn("dependencies", document)
                components = {c["bom-ref"].split("/")[-1]: c for c in document["components"]}
                self.assertEqual(set(components), {item["key"] for item in SPEC["explicit"] + SPEC["family_only"]})
                for item in SPEC["explicit"] + SPEC["family_only"]:
                    c = components[item["key"]]
                    props = c["cryptoProperties"]["algorithmProperties"]
                    self.assertEqual(c["evidence"]["occurrences"],
                                     [{"location": item["location"], "line": item["line"]}])
                    self.assertEqual(props["primitive"], item["primitive"])
                    self.assertNotIn("oid", c["cryptoProperties"])  # Not yet emitted, even when a standard OID exists
                    self.assertNotIn("algorithmFamily", props) if version == "1.6" else self.assertEqual(
                        props["algorithmFamily"], item["family"])
                    if item in SPEC["explicit"]:
                        self.assertEqual(props["nistQuantumSecurityLevel"], item["nominal_nist_category"])
                        if version == "1.7":
                            self.assertEqual(props["parameterSetIdentifier"], item["parameter_set_identifier"])
                        else:
                            self.assertNotIn("parameterSetIdentifier", props)
                    else:
                        self.assertNotIn("parameterSetIdentifier", props)
                        self.assertNotIn("nistQuantumSecurityLevel", props)


if __name__ == "__main__":
    unittest.main()
