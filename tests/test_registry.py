"""Offline schema and regression tests for CycloneDX 1.7 registry-aligned output."""

import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

from jsonschema import Draft7Validator, FormatChecker
from referencing import Registry, Resource

from cryptoscan import cbom
from cryptoscan.knowledge import ALGORITHMS
from cryptoscan.registry import V17
from cryptoscan.scanner import Finding, Occurrence

SCHEMAS = Path(__file__).parent / "schemas"
FILES = [
    "bom-1.7.schema.json",
    "cryptography-defs.schema.json",
    "spdx.schema.json",
    "jsf-0.82.schema.json",
]


class TestRegistryAlignedCycloneDX17(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        registry = Registry()
        for filename in FILES:
            schema = json.loads((SCHEMAS / filename).read_text(encoding="utf-8"))
            Draft7Validator.check_schema(schema)
            registry = registry.with_resource(
                "http://cyclonedx.org/schema/" + filename,
                Resource.from_contents(schema),
            )
        cls.schema = json.loads((SCHEMAS / FILES[0]).read_text(encoding="utf-8"))
        cls.registry_family_enum = json.loads(
            (SCHEMAS / "cryptography-defs.schema.json").read_text(encoding="utf-8")
        )["definitions"]["algorithmFamiliesEnum"]["enum"]
        cls.validator = Draft7Validator(cls.schema, registry=registry, format_checker=FormatChecker())

    def assert_cdx17_valid(self, document):
        errors = list(self.validator.iter_errors(document))
        self.assertFalse(
            errors,
            "\n".join(f"{'/'.join(map(str, error.absolute_path))}: {error.message}" for error in errors),
        )

    def test_empty_and_all_algorithm_inventories_validate_offline(self):
        self.assert_cdx17_valid(cbom.build([], "empty", spec_version="1.7"))
        findings = [Finding(key, [Occurrence("src/example.py", 1, key)]) for key in ALGORITHMS]
        output = cbom.build(findings, "all-detectors", spec_version="1.7")
        self.assertEqual(output["specVersion"], "1.7")
        self.assert_cdx17_valid(output)
        for component in output["components"]:
            family = component["cryptoProperties"]["algorithmProperties"].get("algorithmFamily")
            if family is not None:
                self.assertIn(family, self.registry_family_enum)

    def test_curated_mappings_are_known_and_only_cover_known_keys(self):
        self.assertTrue(set(V17) <= set(ALGORITHMS))
        for key, designation in V17.items():
            with self.subTest(key=key):
                self.assertTrue(designation.name)
                if designation.family:
                    self.assertIn(designation.family, self.registry_family_enum)
                if designation.parameter_set_identifier:
                    self.assertTrue(designation.family)

    def test_registry_family_and_parameter_set_are_precise(self):
        keys = ["ml-kem-768", "ml-kem", "sha256", "aes-128", "aes", "ed25519", "x25519",
                "rsa", "ecc", "falcon", "argon2", "scrypt", "hqc"]
        findings = [Finding(k, [Occurrence("source.py", i, k)]) for i, k in enumerate(keys, 1)]
        components = cbom.build(findings, "precise", spec_version="1.7")["components"]
        by_key = {c["bom-ref"].split("/")[-1]: c for c in components}
        def props(key):
            return by_key[key]["cryptoProperties"]["algorithmProperties"]
        self.assertEqual(props("ml-kem-768")["algorithmFamily"], "ML-KEM")
        self.assertEqual(props("ml-kem-768")["parameterSetIdentifier"], "768")
        self.assertNotIn("parameterSetIdentifier", props("ml-kem"))
        self.assertEqual(props("sha256")["algorithmFamily"], "SHA-2")
        self.assertEqual(props("sha256")["parameterSetIdentifier"], "256")
        self.assertEqual(props("aes-128")["parameterSetIdentifier"], "128")
        self.assertNotIn("parameterSetIdentifier", props("aes"))
        self.assertEqual(props("ed25519")["algorithmFamily"], "EdDSA")
        self.assertEqual(props("x25519")["algorithmFamily"], "ECDH")
        for key in ["rsa", "ecc", "falcon", "argon2", "scrypt", "hqc"]:
            with self.subTest(key=key):
                self.assertNotIn("algorithmFamily", props(key))
                self.assertNotIn("parameterSetIdentifier", props(key))

    def test_default_16_output_remains_backward_compatible(self):
        for key in ALGORITHMS:
            with self.subTest(key=key):
                finding = [Finding(key, [Occurrence("code.py", 5, key)])]
                old = cbom.build(finding, "legacy")
                explicit = cbom.build(finding, "legacy", spec_version="1.6")
                self.assertEqual(old["specVersion"], "1.6")
                self.assertEqual(old["components"], explicit["components"])
                self.assertEqual(old["components"][0]["name"], ALGORITHMS[key].name)
                props = old["components"][0]["cryptoProperties"]["algorithmProperties"]
                self.assertNotIn("algorithmFamily", props)
                self.assertNotIn("parameterSetIdentifier", props)

    def test_rejects_unsupported_output_version(self):
        with self.assertRaisesRegex(ValueError, "Unsupported CycloneDX"):
            cbom.build([], "invalid", spec_version="2.0")

    def test_schema_rejects_unregistered_family(self):
        finding = Finding("aes-128", [Occurrence("x.py", 4, "AES-128")])
        output = cbom.build([finding], "family-tamper", spec_version="1.7")
        output["components"][0]["cryptoProperties"]["algorithmProperties"]["algorithmFamily"] = "RSA"
        self.assertFalse(self.validator.is_valid(output))

    def test_published_synthetic_registry_fixture_validates(self):
        demo = json.loads((Path(__file__).parent.parent / "site" / "registry-sample-1.7.json").read_text(encoding="utf-8"))
        self.assertEqual(demo["specVersion"], "1.7")
        self.assertEqual(len(demo["components"]), 7)
        self.assert_cdx17_valid(demo)
        by_ref = {c["bom-ref"]: c for c in demo["components"]}
        self.assertEqual(
            by_ref["crypto/algorithm/ml-kem-768"]["cryptoProperties"]["algorithmProperties"]["algorithmFamily"],
            "ML-KEM",
        )
        self.assertNotIn(
            "algorithmFamily",
            by_ref["crypto/algorithm/rsa"]["cryptoProperties"]["algorithmProperties"],
        )

    def test_cli_explicit_17_and_default_16(self):
        with tempfile.TemporaryDirectory() as directory:
            source = Path(directory) / "source.py"
            source.write_text("import hashlib; hashlib.sha256(b'x')\n", encoding="utf-8")
            for args, version in [
                (["--cyclonedx-version", "1.7"], "1.7"),
                (["--spec-version", "1.7"], "1.7"),
                ([], "1.6"),
            ]:
                output_path = Path(directory) / ("report-" + version + ".json")
                completed = subprocess.run(
                    [sys.executable, "-m", "cryptoscan", "scan", str(source), "-o", str(output_path)] + args,
                    capture_output=True, text=True, cwd=os.getcwd(),
                )
                self.assertEqual(completed.returncode, 0, completed.stderr)
                document = json.loads(output_path.read_text(encoding="utf-8"))
                self.assertEqual(document["specVersion"], version)
                if version == "1.7":
                    self.assert_cdx17_valid(document)
                    self.assertIn("SHA-2", [
                        c["cryptoProperties"]["algorithmProperties"].get("algorithmFamily")
                        for c in document["components"]
                    ])


if __name__ == "__main__":
    unittest.main()
