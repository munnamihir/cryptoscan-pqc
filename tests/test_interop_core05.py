"""Provisional CORE-05 interoperability baseline for the published v1.2.0 scanner.

This test checks source discovery only, not Qryptoe consumer interoperability
or independently verified cryptographic operational usage.
"""
import contextlib
import io
import json
import unittest

from jsonschema import Draft7Validator, FormatChecker
from cryptoscan.cli import main as cli_main
from pathlib import Path

from cryptoscan.scanner import scan

ROOT = Path(__file__).resolve().parents[1]
FIXTURE = ROOT / "interop" / "fixtures" / "v0.1" / "CORE-05"
SOURCE = FIXTURE / "source" / "example.py"


class Core05DiscoveryTests(unittest.TestCase):
    def test_exact_source_and_provisional_expectations(self):
        spec = json.loads((FIXTURE / "expected.semantic.json").read_text(encoding="utf-8"))
        lines = SOURCE.read_text(encoding="utf-8").splitlines()
        self.assertEqual(len(lines), 7)
        self.assertEqual(lines[0], "# rsa.generate_private_key is mentioned in a comment.")
        self.assertEqual(lines[1], "from cryptography.hazmat.primitives.asymmetric import rsa as unused_rsa")
        self.assertEqual(lines[2], "from cryptography.hazmat.primitives.asymmetric import rsa")
        self.assertEqual(lines[5], "    return rsa.generate_private_key(public_exponent=65537, key_size=2048)")
        self.assertEqual(lines[6], "# RSA alone is a generic reference.")
        self.assertEqual(spec["status"], "provisional_not_jointly_approved")
        self.assertEqual(spec["operational_usage"], "not_verified")

    def test_v1_2_0_lexical_discovery(self):
        spec = json.loads((FIXTURE / "expected.semantic.json").read_text(encoding="utf-8"))
        findings = scan(str(SOURCE))  # read-only scan; never imports/executes source
        self.assertEqual(len(findings), spec["expected_algorithm_assets"])
        self.assertEqual([f.algo_key for f in findings], [spec["expected_algorithm_key"]])
        occurrences = findings[0].occurrences
        self.assertEqual([o.line for o in occurrences], spec["expected_occurrence_lines"])
        self.assertEqual(len(occurrences), 4)
        self.assertTrue(all(o.path == "example.py" for o in occurrences))
        lines = SOURCE.read_text(encoding="utf-8").splitlines()
        self.assertEqual([o.evidence for o in occurrences],
                         [lines[n - 1].strip()[:160] for n in spec["expected_occurrence_lines"]])
        self.assertTrue(set(spec["expected_no_hit_lines"]).isdisjoint({o.line for o in occurrences}))

    def test_generated_cbom_round_trip_and_preserved_evidence(self):
        """Exercise the actual scanner CLI and JSON transport, not a fabricated CBOM."""
        expected = json.loads((FIXTURE / "expected.semantic.json").read_text(encoding="utf-8"))
        source_lines = SOURCE.read_text(encoding="utf-8").splitlines()
        schema_path = ROOT / "tests" / "schemas" / "bom-1.6.schema.json"
        schema = json.loads(schema_path.read_text(encoding="utf-8"))
        for spec_version in ("1.6", "1.7"):
            with self.subTest(spec_version=spec_version):
                output = io.StringIO()
                with contextlib.redirect_stdout(output):
                    exit_code = cli_main(["scan", str(SOURCE), "--format", "json",
                                          "--cyclonedx-version", spec_version])
                self.assertEqual(exit_code, 0)
                raw_output = output.getvalue()
                bom = json.loads(raw_output)
                self.assertEqual(bom["bomFormat"], "CycloneDX")
                self.assertEqual(bom["specVersion"], spec_version)
                self.assertEqual(len(bom["components"]), 1)
                component = bom["components"][0]
                self.assertEqual(component["bom-ref"], "crypto/algorithm/rsa")
                self.assertEqual(component["type"], "cryptographic-asset")
                self.assertEqual(component["cryptoProperties"]["assetType"], "algorithm")
                self.assertEqual(component["evidence"]["occurrences"],
                                 [{"location": "example.py", "line": n}
                                  for n in expected["expected_occurrence_lines"]])
                self.assertNotIn("dependencies", bom)
                self.assertNotIn("pedigree", component)
                self.assertNotIn("confidence", component)
                self.assertNotIn("operationalUsage", component)
                # The CBOM reports location/line, but deliberately omits code excerpts.
                for line in source_lines:
                    if line.strip():
                        self.assertNotIn(line.strip(), raw_output)
                self.assertEqual(
                    json.loads(json.dumps(bom))["components"][0]["evidence"]["occurrences"],
                    component["evidence"]["occurrences"])
                if spec_version == "1.6":
                    errors = list(Draft7Validator(schema, format_checker=FormatChecker())
                                  .iter_errors(bom))
                    self.assertEqual(errors, [], [e.message for e in errors])


if __name__ == "__main__":
    unittest.main()
