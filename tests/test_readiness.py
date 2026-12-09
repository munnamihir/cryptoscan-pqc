"""Regression coverage for the read-only enterprise assessment safety contract."""

import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

from jsonschema import Draft7Validator, FormatChecker

from cryptoscan import readiness
from cryptoscan.scanner import scan, scan_with_coverage

SCHEMA_PATH = Path(__file__).parent.parent / "docs" / "schemas" / "readiness-assessment-v1.schema.json"


def make_file(root, path, contents, binary=False):
    target = Path(root) / path
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_bytes(contents) if binary else target.write_text(contents, encoding="utf-8")
    return target


class ReadinessAssessmentTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.schema = json.loads(SCHEMA_PATH.read_text(encoding="utf-8"))
        Draft7Validator.check_schema(cls.schema)
        cls.validator = Draft7Validator(cls.schema, format_checker=FormatChecker())

    def valid(self, report):
        issues = sorted(self.validator.iter_errors(report), key=lambda e: list(map(str, e.path)))
        self.assertFalse(issues, "\n".join(e.message for e in issues))

    def test_empty_scope_is_never_migration_ready(self):
        with tempfile.TemporaryDirectory() as tmp:
            doc = readiness.assess(tmp)
            self.valid(doc)
            self.assertEqual(doc["summary"]["algorithmGroups"], 0)
            self.assertFalse(doc["summary"]["migrationReady"])
            self.assertEqual(doc["migrationAuthorization"]["status"], "blocked")
            self.assertEqual(doc["coverage"]["scopeCoverage"], "incomplete")
            self.assertEqual(doc["coverage"]["scannedFiles"], 0)

    def test_sample_coverage_contexts_and_no_source_snippets(self):
        with tempfile.TemporaryDirectory() as tmp:
            source = make_file(tmp, "src/login.py",
                               "hashlib.md5(SENSITIVE_SAMPLE_TEXT_DO_NOT_REPORT)\n"
                               "rsa.generate_private_key(key_size=2048)\n")
            make_file(tmp, "docs/guide.md", "hashlib.md5(b'not executable')\n")
            make_file(tmp, "tests/test_crypto.py", "hashlib.md5(b'test case')\n")
            make_file(tmp, "vendor/external.py", "hashlib.md5(b'vendored')\n")
            make_file(tmp, "node_modules/some_library/lib.py", "hashlib.md5(b'excluded')\n")
            make_file(tmp, "picture.png", b"\x89PNG\r\n", binary=True)
            original = source.read_bytes()
            doc = readiness.assess(tmp)
            self.valid(doc)
            self.assertEqual(source.read_bytes(), original, "Assessment must not alter customer source")
            self.assertEqual(doc["coverage"]["discoveredFiles"], 5)
            self.assertEqual(doc["coverage"]["scannedFiles"], 4)
            self.assertEqual(doc["coverage"]["skippedFiles"], 1)
            self.assertEqual(doc["coverage"]["excludedDirectories"], 1)
            self.assertEqual(doc["coverage"]["skipReasons"]["policy-excluded-directory"], 1)
            self.assertEqual(doc["coverage"]["skipReasons"]["unsupported-file-type"], 1)
            self.assertEqual(doc["coverage"]["scopeCoverage"], "incomplete")
            self.assertEqual(doc["summary"]["migrationReviewCandidates"], 2)
            by_name = {x["name"]: x for x in doc["findings"]}
            self.assertEqual(by_name["MD5"]["contexts"],
                             {"documentation": 1, "source": 1, "test": 1, "vendored": 1})
            self.assertEqual(by_name["RSA"]["evidenceConfidence"], "reference-only")
            self.assertFalse(by_name["RSA"]["activeUseVerified"])
            self.assertEqual(by_name["RSA"]["registryFamily"], None)
            self.assertNotIn("SENSITIVE_SAMPLE_TEXT_DO_NOT_REPORT", json.dumps(doc))
            self.assertNotIn("b'not executable'", json.dumps(doc))
            self.assertFalse(doc["summary"]["migrationReady"])
            self.assertEqual(doc["migrationAuthorization"]["status"], "blocked")
            self.assertEqual(doc["policy"]["kind"], "advisory-screening")
            self.assertFalse(doc["policy"]["nistCertified"])

    def test_full_scanned_local_scope_still_requires_approval(self):
        with tempfile.TemporaryDirectory() as tmp:
            make_file(tmp, "src/crypto.py", "hashlib.sha256(b'good')\n")
            doc = readiness.assess(tmp)
            self.valid(doc)
            self.assertEqual(doc["coverage"]["scopeCoverage"], "no-local-gaps-observed")
            self.assertTrue(any(g["id"] == "scope-coverage" and g["status"] == "passed"
                                for g in doc["migrationAuthorization"]["gates"]))
            self.assertTrue(all(g["status"] == "blocked" for g in
                                doc["migrationAuthorization"]["gates"] if g["id"] != "scope-coverage"))
            self.assertFalse(doc["summary"]["migrationReady"])
            self.assertFalse(doc["summary"]["automatedProductionChangesAllowed"])

    def test_bad_encoding_symlink_and_size_limit_are_reported_not_hidden(self):
        with tempfile.TemporaryDirectory() as tmp:
            make_file(tmp, "bad.py", b"\xffhashlib.md5(b'unknown')\n", binary=True)
            make_file(tmp, "too-large.py", "x" * 1024 + "hashlib.md5(b'X')\n")
            external = make_file(tmp, "actual.py", "hashlib.md5(b'ok')\n")
            symlink = Path(tmp) / "linked.py"
            try:
                symlink.symlink_to(external)
            except (OSError, NotImplementedError):
                pass
            result = readiness.assess(tmp, max_file_bytes=256)
            self.valid(result)
            reasons = result["coverage"]["skipReasons"]
            self.assertEqual(reasons["read-or-decode-error"], 1)
            self.assertEqual(reasons["file-size-limit"], 1)
            if symlink.is_symlink():
                self.assertEqual(reasons["symlink-file"], 1)
            self.assertEqual(result["coverage"]["scannedFiles"], 1)
            self.assertEqual(result["coverage"]["scopeCoverage"], "incomplete")
            self.assertFalse(result["summary"]["migrationReady"])

    def test_readiness_policy_references_are_explicit_and_not_claimed_as_certification(self):
        with tempfile.TemporaryDirectory() as tmp:
            make_file(tmp, "x.py", "hashlib.sha256(b'x')\n")
            doc = readiness.assess(tmp)
            ids = {x["id"] for x in doc["policy"]["references"]}
            self.assertTrue({"NIST-IR-8547", "NIST-CSWP-39-UPD1", "FIPS-203", "FIPS-204", "FIPS-205"} <= ids)
            self.assertFalse(doc["policy"]["complianceDetermination"])
            self.assertEqual(doc["migrationAuthorization"]["status"], "blocked")
            self.valid(doc)

    def test_assess_rejects_unrecognized_paths_and_bad_size_limits(self):
        with tempfile.TemporaryDirectory() as tmp:
            with self.assertRaises(ValueError):
                readiness.assess(os.path.join(tmp, "missing"))
            for size in (0, -1, 100 * 1024 * 1024 + 1):
                with self.assertRaises(ValueError):
                    readiness.assess(tmp, max_file_bytes=size)

    def test_cli_assess_json_stdout_and_output_file(self):
        with tempfile.TemporaryDirectory() as tmp:
            file_path = make_file(tmp, "app.py", "hashlib.md5(b'x')\n")
            before = file_path.read_bytes()
            runner = [sys.executable, "-m", "cryptoscan", "assess", str(file_path)]
            result = subprocess.run(runner, capture_output=True, text=True)
            self.assertEqual(result.returncode, 0, result.stderr)
            data = json.loads(result.stdout)
            self.valid(data)
            self.assertFalse(data["summary"]["migrationReady"])
            output = Path(tmp) / "assessment.json"
            result = subprocess.run(runner + ["--output", str(output)], capture_output=True, text=True)
            self.assertEqual(result.returncode, 0, result.stderr)
            self.valid(json.loads(output.read_text(encoding="utf-8")))
            self.assertEqual(before, file_path.read_bytes())

    def test_original_scanner_and_cbom_contract_unchanged(self):
        with tempfile.TemporaryDirectory() as tmp:
            file_path = make_file(tmp, "app.py", "hashlib.md5(b'x')\n")
            old = scan(str(file_path))
            audited, coverage = scan_with_coverage(str(file_path))
            self.assertEqual([(f.algo_key, len(f.occurrences)) for f in old],
                             [(f.algo_key, len(f.occurrences)) for f in audited])
            self.assertEqual(coverage["scopeCoverage"], "no-local-gaps-observed")

    def test_report_does_not_claim_specification_compliance_for_unknown_scope(self):
        with tempfile.TemporaryDirectory() as tmp:
            make_file(tmp, "unknown.dat", b"\x00\x01", binary=True)
            report = readiness.assess(tmp)
            self.assertEqual(report["coverage"]["scannedFiles"], 0)
            self.assertEqual(report["coverage"]["scopeCoverage"], "incomplete")
            self.assertEqual(report["migrationAuthorization"]["status"], "blocked")
            self.valid(report)


if __name__ == "__main__":
    unittest.main()
