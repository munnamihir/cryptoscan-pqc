"""Fail-closed versioned governance policy, bounded untrusted inputs and evidence."""

import copy
import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

from jsonschema import Draft7Validator, FormatChecker

from cryptoscan import readiness

ROOT = Path(__file__).resolve().parents[1]
SCHEMAS = ROOT / "docs" / "schemas"
EXAMPLES = ROOT / "examples"


class GovernancePolicyTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.policy_schema = json.loads((SCHEMAS / "enterprise-policy-v1.schema.json").read_text())
        cls.evidence_schema = json.loads((SCHEMAS / "enterprise-evidence-v1.schema.json").read_text())
        cls.old_schema = json.loads((SCHEMAS / "readiness-assessment-v1.schema.json").read_text())
        cls.new_schema = json.loads((SCHEMAS / "readiness-assessment-v1.1.schema.json").read_text())
        for schema in (cls.policy_schema, cls.evidence_schema, cls.old_schema, cls.new_schema):
            Draft7Validator.check_schema(schema)

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)
        self.source = self.root / "app.py"
        self.source.write_text("import hashlib\nhashlib.sha256(b'demo')\n", encoding="utf-8")
        self.policy = json.loads((EXAMPLES / "enterprise-policy.json").read_text())
        self.evidence = json.loads((EXAMPLES / "enterprise-evidence.json").read_text())

    def write(self, name, data):
        path = self.root / name
        path.write_text(json.dumps(data, indent=2), encoding="utf-8")
        return str(path)

    def assess(self):
        return readiness.assess(str(self.source), policy_path=self.write("policy.json", self.policy),
                                evidence_path=self.write("evidence.json", self.evidence))

    def valid(self, schema, report):
        issues = list(Draft7Validator(schema, format_checker=FormatChecker()).iter_errors(report))
        self.assertFalse(issues, "\n".join(e.message for e in issues))

    def test_example_documents_and_v11_report_validate(self):
        self.valid(self.policy_schema, self.policy)
        self.valid(self.evidence_schema, self.evidence)
        report = self.assess()
        self.valid(self.new_schema, report)
        self.assertEqual(report["schemaVersion"], "1.1.0")
        self.assertEqual(report["governance"]["policy"]["revision"], "1.0.0")
        self.assertRegex(report["governance"]["policy"]["sha256"], "^[0-9a-f]{64}$")
        self.assertRegex(report["governance"]["evidenceIndex"]["manifestSha256"], "^[0-9a-f]{64}$")
        self.assertFalse(report["governance"]["summary"]["migrationAuthorized"])
        self.assertFalse(report["summary"]["migrationReady"])
        self.assertFalse(report["summary"]["automatedProductionChangesAllowed"])
        self.assertEqual(report["migrationAuthorization"]["status"], "blocked")
        self.assertFalse(report["governance"]["system"]["ownershipVerified"])

    def test_default_assessment_stays_backward_compatible(self):
        report = readiness.assess(str(self.source))
        self.valid(self.old_schema, report)
        self.assertEqual(report["schemaVersion"], "1.0.0")
        self.assertNotIn("governance", report)
        self.assertEqual(report["migrationAuthorization"]["status"], "blocked")

    def test_any_approval_claim_is_unverified_and_cannot_bypass_safety(self):
        self.evidence["items"].extend([
            {"id": "ev-dependency", "kind": "dependency-compatibility",
             "artifactRef": "SEC-200", "recordedBy": "self-declared-reviewer"},
            {"id": "ev-recovery", "kind": "recovery-rehearsal",
             "artifactRef": "SEC-201", "recordedBy": "self-declared-reviewer"},
            {"id": "ev-approval", "kind": "change-approval",
             "artifactRef": "SEC-202", "recordedBy": "self-declared-approver"},
        ])
        self.policy["system"]["dataCriticality"] = "high"
        self.policy["exceptions"] = [
            {"id": "exc-pending", "requirementId": "recovery-rehearsal",
             "reasonCategory": "vendor-delay", "ticketRef": "CHG-45",
             "expiresOn": "2099-12-31", "reviewerId": "self-declared-approver"},
            {"id": "exc-expired", "requirementId": "change-approval",
             "reasonCategory": "other", "ticketRef": "CHG-12",
             "expiresOn": "2020-01-01"},
        ]
        report = self.assess()
        self.valid(self.new_schema, report)
        g = report["governance"]
        evaluations = {r["id"]: r for r in g["ruleEvaluations"]}
        for kind in ("usage-verification", "dependency-compatibility",
                     "recovery-rehearsal", "change-approval", "partner-interop-test"):
            self.assertEqual(evaluations[kind]["result"], "documented-unverified")
            self.assertFalse(evaluations[kind]["independentlyVerified"])
        self.assertEqual(evaluations["registered-owner"]["result"], "documented-unverified")
        self.assertEqual({x["id"]: x["result"] for x in g["exceptions"]},
                         {"exc-pending": "pending-independent-review", "exc-expired": "expired"})
        self.assertTrue(all(not x["waivesBaselineGate"] for x in g["exceptions"]))
        self.assertFalse(g["summary"]["exceptionsOverrideGates"])
        self.assertEqual(report["migrationAuthorization"]["status"], "blocked")
        self.assertFalse(report["summary"]["migrationReady"])
        self.assertNotIn("self-declared-approver", json.dumps(report),
                         "Reviewer identities are not exported from evidence records")
        self.assertNotIn("CHG-45", json.dumps(report),
                         "Exception tracking references are not exported")

    def test_missing_owner_unknown_criticality_and_absent_evidence_are_explicit(self):
        self.policy["system"]["ownerId"] = None
        self.policy["system"]["dataCriticality"] = "unknown"
        self.evidence["items"] = []
        report = self.assess()
        rows = {r["id"]: r for r in report["governance"]["ruleEvaluations"]}
        self.assertEqual(rows["registered-owner"]["result"], "missing")
        self.assertEqual(rows["known-criticality"]["result"], "missing")
        self.assertEqual(rows["recovery-rehearsal"]["result"], "missing")
        self.assertEqual(rows["change-approval"]["result"], "missing")
        self.assertEqual(rows["partner-interop-test"]["result"], "missing")
        self.assertEqual(rows["local-scope-coverage"]["result"], "observed-local-only")

    def test_additional_org_controls_never_replace_baseline_controls(self):
        self.policy["additionalRequiredEvidence"] = ["third-party-review"]
        report = self.assess()
        evaluations = {r["id"] for r in report["governance"]["ruleEvaluations"]}
        self.assertEqual(evaluations, {
            "registered-owner", "known-criticality", "local-scope-coverage",
            "usage-verification", "dependency-compatibility",
            "recovery-rehearsal", "change-approval", "third-party-review",
        })

    def test_policy_digest_changes_with_revision(self):
        original = self.assess()["governance"]["policy"]["sha256"]
        self.policy["revision"] = "1.0.1"
        changed = self.assess()["governance"]["policy"]["sha256"]
        self.assertNotEqual(original, changed)

    def test_evidence_manifest_is_optional_but_requires_policy(self):
        path = self.write("policy.json", self.policy)
        result = readiness.assess(str(self.source), policy_path=path)
        self.valid(self.new_schema, result)
        self.assertEqual(result["governance"]["evidenceIndex"]["itemsSupplied"], 0)
        self.assertIsNone(result["governance"]["evidenceIndex"]["manifestSha256"])
        with self.assertRaisesRegex(ValueError, "requires --policy"):
            readiness.assess(str(self.source), evidence_path=self.write("evidence.json", self.evidence))

    def test_strict_invalid_policies_fail_cleanly(self):
        invalid = []
        p = copy.deepcopy(self.policy);p["system"]["environment"] = ["production"];invalid.append(p)
        p = copy.deepcopy(self.policy);p["system"]["dataCriticality"] = {};invalid.append(p)
        p = copy.deepcopy(self.policy);p["additionalRequiredEvidence"] = [{}];invalid.append(p)
        p = copy.deepcopy(self.policy);p["additionalRequiredEvidence"] = ["partner-interop-test"] * 2;invalid.append(p)
        p = copy.deepcopy(self.policy);p["additionalRequiredEvidence"] = ["usage-verification"];invalid.append(p)
        p = copy.deepcopy(self.policy);p["unknownField"] = "hello";invalid.append(p)
        p = copy.deepcopy(self.policy);p["schemaVersion"] = "2.0.0";invalid.append(p)
        p = copy.deepcopy(self.policy);p["system"]["ownerId"] = "secret=abc words";invalid.append(p)
        p = copy.deepcopy(self.policy);p["exceptions"] = [{
            "id":"exc-1","requirementId":"recovery-rehearsal",
            "reasonCategory":[],"ticketRef":"SEC-1","expiresOn":"2027-01-01"}];invalid.append(p)
        p = copy.deepcopy(self.policy);p["exceptions"] = [{
            "id":"exc-1","requirementId":"recovery-rehearsal",
            "reasonCategory":"other","ticketRef":"SEC-1","expiresOn":"2027-02-31"}];invalid.append(p)
        for idx, doc in enumerate(invalid):
            with self.subTest(idx=idx):
                with self.assertRaises(ValueError):
                    readiness.assess(str(self.source), policy_path=self.write("policy.json", doc))

    def test_strict_invalid_evidence_fails_cleanly(self):
        invalid = []
        e = copy.deepcopy(self.evidence);e["items"][0]["kind"] = [];invalid.append(e)
        e = copy.deepcopy(self.evidence);e["items"][0]["kind"] = "unknown";invalid.append(e)
        e = copy.deepcopy(self.evidence);e["items"][0]["artifactRef"] = "private narrative text";invalid.append(e)
        e = copy.deepcopy(self.evidence);e["items"].append(copy.deepcopy(e["items"][0]));invalid.append(e)
        e = copy.deepcopy(self.evidence);e["items"][0]["status"] = "approved";invalid.append(e)
        e = copy.deepcopy(self.evidence);e["schemaVersion"] = "2.0.0";invalid.append(e)
        for idx, doc in enumerate(invalid):
            with self.subTest(idx=idx):
                self.evidence = doc
                with self.assertRaises(ValueError):
                    self.assess()

    def test_duplicate_json_keys_invalid_encoding_large_file_and_symlink(self):
        policy_path = self.root / "policy.json"
        policy_path.write_text('{"id":"ok","id":"dup"}', encoding="utf-8")
        with self.assertRaisesRegex(ValueError, "Duplicate JSON key"):
            readiness.assess(str(self.source), policy_path=str(policy_path))
        policy_path.write_bytes(b"\xff\xfe\xff")
        with self.assertRaisesRegex(ValueError, "strict UTF-8"):
            readiness.assess(str(self.source), policy_path=str(policy_path))
        policy_path.write_bytes(b" " * (256 * 1024 + 1))
        with self.assertRaisesRegex(ValueError, "256 KiB"):
            readiness.assess(str(self.source), policy_path=str(policy_path))
        target = self.write("valid.json", self.policy)
        shortcut = self.root / "linked.json"
        try:
            shortcut.symlink_to(target)
        except (NotImplementedError, OSError):
            return
        with self.assertRaisesRegex(ValueError, "not a symlink"):
            readiness.assess(str(self.source), policy_path=str(shortcut))

    def test_cli_produces_governed_report_without_mutations_and_rejects_invalid_input(self):
        original = self.source.read_bytes()
        pol = self.write("policy.json", self.policy)
        evidence = self.write("evidence.json", self.evidence)
        output = self.root / "governed.json"
        command=[sys.executable,"-m","cryptoscan","assess",str(self.source),
                 "--policy",pol,"--evidence",evidence,"--output",str(output)]
        result = subprocess.run(command, cwd=str(ROOT), capture_output=True,text=True)
        self.assertEqual(result.returncode,0,result.stderr)
        self.valid(self.new_schema, json.loads(output.read_text(encoding="utf-8")))
        self.assertEqual(self.source.read_bytes(), original)
        self.assertIn("written", result.stderr)
        error = subprocess.run(command[:-2]+["--policy",str(self.root/"missing.json")],
                               cwd=str(ROOT),capture_output=True,text=True)
        self.assertEqual(error.returncode,2)
        self.assertEqual(self.source.read_bytes(), original)


if __name__ == "__main__":
    unittest.main()
