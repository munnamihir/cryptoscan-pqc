"""Adversarial tests for signed review claims, separation of duties and audit."""

import base64
import copy
import hashlib
import json
import os
from pathlib import Path
import stat
import subprocess
import sys
import tempfile
import unittest

from jsonschema import Draft7Validator, FormatChecker
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives import serialization

from cryptoscan import assurance, readiness

ROOT = Path(__file__).resolve().parents[1]
SCHEMAS = ROOT / "docs" / "schemas"


class SignedAssuranceTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.schemas = {}
        for name in ("readiness-assessment-v1.2", "review-trust-v1",
                     "signed-reviews-v1", "review-audit-v1"):
            schema = json.loads((SCHEMAS / (name + ".schema.json")).read_text(encoding="utf-8"))
            Draft7Validator.check_schema(schema)
            cls.schemas[name] = schema

    def setUp(self):
        self.work = tempfile.TemporaryDirectory()
        self.addCleanup(self.work.cleanup)
        self.root = Path(self.work.name)
        self.source = self.root / "source.py"
        self.source.write_text("import hashlib\nhashlib.sha256(b'example')\n", encoding="utf-8")
        self.evidence_root = self.root / "evidence-docs"
        self.evidence_root.mkdir()
        self.policy = json.loads((ROOT / "examples" / "enterprise-policy.json").read_text())
        self.evidence = json.loads((ROOT / "examples" / "enterprise-evidence.json").read_text())
        self.evidence["items"].append({
            "id": "evidence-change-1", "kind": "change-approval",
            "artifactRef": "CHG-104", "recordedBy": "change-requester"
        })
        self.policy_path = self.root / "policy.json"
        self.evidence_path = self.root / "evidence.json"
        self.trust_path = self.root / "roster.json"
        self.signed_path = self.root / "signed.json"
        self.audit_path = self.root / "audit.json"
        self.private = {
            "reviewer-1": Ed25519PrivateKey.generate(),
            "approver-1": Ed25519PrivateKey.generate(),
            "recovery-1": Ed25519PrivateKey.generate(),
        }
        roles = {"reviewer-1": "evidence-reviewer",
                 "approver-1": "change-approver",
                 "recovery-1": "recovery-reviewer"}
        self.roster = {
            "format": "cryptoscan-review-trust", "schemaVersion": "1.0.0",
            "principals": [{
                "id": person, "role": role,
                "ed25519PublicKey": base64.b64encode(
                    self.private[person].public_key().public_bytes(
                        serialization.Encoding.Raw,
                        serialization.PublicFormat.Raw,
                    )
                ).decode("ascii")
            } for person, role in roles.items()]
        }
        self.docs = {}
        for eid, name in [
            ("evidence-usage-1", "usage/test-report.txt"),
            ("evidence-partner-1", "partner-test.txt"),
            ("evidence-change-1", "change-approval.txt"),
        ]:
            path = self.evidence_root / name
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text("Synthetic test evidence for " + eid + "\n", encoding="utf-8")
            self.docs[eid] = name
        self._seal()

    def _write(self, path, doc):
        path.write_text(json.dumps(doc, indent=2, sort_keys=True) + "\n", encoding="utf-8")
        return hashlib.sha256(path.read_bytes()).hexdigest()

    def _seal(self):
        policy_hash = self._write(self.policy_path, self.policy)
        evidence_hash = self._write(self.evidence_path, self.evidence)
        self.roster_hash = self._write(self.trust_path, self.roster)
        artifacts = [{
            "evidenceId": eid, "path": rel,
            "sha256": hashlib.sha256((self.evidence_root / rel).read_bytes()).hexdigest()
        } for eid, rel in self.docs.items()]
        self.signed = {
            "format": "cryptoscan-signed-reviews",
            "schemaVersion": "1.0.0", "policySha256": policy_hash,
            "evidenceSha256": evidence_hash, "systemId": self.policy["system"]["id"],
            "artifacts": artifacts,
            "reviews": [
                {"id": "review-usage-1", "action": "evidence-review",
                 "principalId": "reviewer-1", "evidenceIds": ["evidence-usage-1"],
                 "timestamp": "2026-12-09T13:00:00Z"},
                {"id": "review-change-1", "action": "change-review",
                 "principalId": "approver-1", "evidenceIds": ["evidence-change-1"],
                 "timestamp": "2026-12-09T13:05:00Z"},
            ],
        }
        self._sign()

    def _sign(self):
        indexed = {x["evidenceId"]: x for x in self.signed["artifacts"]}
        for review in self.signed["reviews"]:
            payload = assurance.signing_payload(self.signed, review, indexed)
            review["signature"] = base64.b64encode(
                self.private[review["principalId"]].sign(payload)
            ).decode("ascii")
        self._write(self.signed_path, self.signed)
        self.audit = assurance.build_audit(self.signed["reviews"])
        self._write(self.audit_path, self.audit)
        self.audit_head = self.audit["events"][-1]["hash"]

    def _kwargs(self, anchored=True):
        return dict(
            policy_path=str(self.policy_path), evidence_path=str(self.evidence_path),
            trust_roster_path=str(self.trust_path),
            trust_roster_sha256=self.roster_hash,
            signed_reviews_path=str(self.signed_path),
            evidence_root=str(self.evidence_root),
            audit_chain_path=str(self.audit_path) if anchored else None,
            expected_audit_head=self.audit_head if anchored else None,
        )

    def _assess(self, anchored=True):
        return readiness.assess(str(self.source), **self._kwargs(anchored))

    def _validate(self, report, kind):
        errs = list(Draft7Validator(self.schemas[kind], format_checker=FormatChecker()).iter_errors(report))
        self.assertFalse(errs, "\n".join(str(e.message) for e in errs))

    def test_signed_assurance_passes_and_never_authorizes_migration(self):
        report = self._assess()
        self._validate(report, "readiness-assessment-v1.2")
        self._validate(self.roster, "review-trust-v1")
        self._validate(self.signed, "signed-reviews-v1")
        self._validate(self.audit, "review-audit-v1")
        self.assertEqual(report["schemaVersion"], "1.2.0")
        a = report["assurance"]
        self.assertEqual(a["summary"]["signaturesVerified"], 2)
        self.assertEqual(a["artifactsMatched"], 3)
        self.assertTrue(a["summary"]["artifactIntegrityVerified"])
        self.assertTrue(a["summary"]["signerRolesVerifiedAgainstPinnedRoster"])
        self.assertFalse(a["summary"]["artifactTruthIndependentlyEstablished"])
        self.assertFalse(a["summary"]["organizationIdentityExternallyEstablished"])
        self.assertFalse(a["summary"]["migrationAuthorized"])
        self.assertFalse(a["summary"]["productionActionsAllowed"])
        self.assertEqual(a["audit"]["status"], "head-anchored-valid")
        self.assertTrue(a["audit"]["externallyAnchored"])
        self.assertEqual(a["audit"]["headSha256"], self.audit_head)
        self.assertFalse(report["summary"]["migrationReady"])
        self.assertEqual(report["migrationAuthorization"]["status"], "blocked")
        self.assertFalse(report["summary"]["automatedProductionChangesAllowed"])
        body = json.dumps(report)
        self.assertNotIn("Synthetic test evidence", body)
        self.assertNotIn("PRIVATE KEY", body)
        self.assertNotIn("change-requester", body)

    def test_no_assurance_inputs_keeps_previous_report_contract(self):
        base = readiness.assess(str(self.source),
                                policy_path=str(self.policy_path),
                                evidence_path=str(self.evidence_path))
        self.assertEqual(base["schemaVersion"], "1.1.0")
        self.assertNotIn("assurance", base)
        ungoverned = readiness.assess(str(self.source))
        self.assertEqual(ungoverned["schemaVersion"], "1.0.0")

    def test_signing_payload_is_deterministic_and_domain_separated(self):
        artifacts = {x["evidenceId"]: x for x in self.signed["artifacts"]}
        review = self.signed["reviews"][0]
        raw = assurance.signing_payload(self.signed, review, artifacts)
        self.assertTrue(raw.startswith(b'{"artifactDigests":'))
        self.assertIn(b"cryptoscan-pqc/offline-review/1.0.0", raw)
        self.assertNotIn(b"signature", raw)
        self.assertEqual(raw, assurance.signing_payload(self.signed, review, artifacts))

    def test_no_audit_is_explicitly_unverified(self):
        result = self._assess(anchored=False)
        self.assertEqual(result["assurance"]["audit"]["status"], "not-provided")
        self.assertFalse(result["assurance"]["audit"]["externallyAnchored"])
        self.assertFalse(result["summary"]["migrationReady"])

    def test_unanchored_chain_flag_is_not_misleading(self):
        args = self._kwargs()
        args["expected_audit_head"] = None
        report = readiness.assess(str(self.source), **args)
        self.assertEqual(report["assurance"]["audit"]["status"], "unanchored-chain-valid")
        self.assertFalse(report["assurance"]["audit"]["externallyAnchored"])

    def test_bad_trusted_roster_and_signatures_are_rejected(self):
        args = self._kwargs()
        args["trust_roster_sha256"] = "f" * 64
        with self.assertRaisesRegex(ValueError, "roster SHA-256 mismatch"):
            readiness.assess(str(self.source), **args)
        wrong = copy.deepcopy(self.signed)
        wrong["reviews"][0]["signature"] = base64.b64encode(b"x"*64).decode("ascii")
        self._write(self.signed_path, wrong)
        with self.assertRaisesRegex(ValueError, "failed Ed25519 verification"):
            self._assess()

    def test_artifact_mutation_is_detected(self):
        path = self.evidence_root / self.docs["evidence-usage-1"]
        path.write_text("changed after signing", encoding="utf-8")
        with self.assertRaisesRegex(ValueError, "digest mismatch"):
            self._assess()

    def test_policy_and_evidence_manifest_are_bound(self):
        self.policy["revision"] = "2.0"
        self._write(self.policy_path, self.policy)
        with self.assertRaisesRegex(ValueError, "do not match"):
            self._assess()
        self._write(self.policy_path, json.loads((ROOT/"examples"/"enterprise-policy.json").read_text()))
        # evidence is now changed, but the signatures remain unchanged.
        self.evidence["items"][0]["artifactRef"] = "other"
        self._write(self.evidence_path, self.evidence)
        with self.assertRaisesRegex(ValueError, "do not match"):
            self._assess()

    def test_role_mismatch_and_self_review_are_rejected(self):
        self.roster["principals"][0]["role"] = "change-approver"
        self.roster_hash = self._write(self.trust_path, self.roster)
        with self.assertRaisesRegex(ValueError, "not trusted for requested role"):
            self._assess()
        self.roster["principals"][0]["role"] = "evidence-reviewer"
        self.roster_hash = self._write(self.trust_path, self.roster)
        self.evidence["items"][0]["recordedBy"] = "reviewer-1"
        self._seal()
        with self.assertRaisesRegex(ValueError, "cannot verify their own"):
            self._assess()

    def test_review_evidence_action_has_to_match_kind(self):
        self.signed["reviews"][1]["evidenceIds"] = ["evidence-usage-1"]
        self._sign()
        with self.assertRaisesRegex(ValueError, "lacks required evidence kind"):
            self._assess()

    def test_missing_distinct_approver_and_no_empty_reviews(self):
        self.signed["reviews"] = self.signed["reviews"][:1]
        self._sign()
        with self.assertRaisesRegex(ValueError, "required"):
            self._assess()
        self.signed["reviews"] = []
        self._write(self.signed_path, self.signed)
        with self.assertRaises(ValueError):
            self._assess()

    def test_symlink_traversal_escape_and_invalid_artifact_ref_blocked(self):
        self.signed["artifacts"][0]["path"] = "../outside.txt"
        self._sign()
        with self.assertRaisesRegex(ValueError, "safe relative paths"):
            self._assess()
        self._seal()
        original = self.evidence_root / self.docs["evidence-usage-1"]
        alias = self.evidence_root / "usage" / "symlink.txt"
        try:
            alias.symlink_to(original)
        except (OSError, NotImplementedError):
            return
        self.signed["artifacts"][0]["path"] = "usage/symlink.txt"
        self._sign()
        with self.assertRaises(ValueError):
            self._assess()

    def test_chain_tampering_missing_event_or_wrong_head_is_rejected(self):
        original = copy.deepcopy(self.audit)
        self.audit["events"][0]["principalId"] = "other"
        self._write(self.audit_path, self.audit)
        with self.assertRaises(ValueError):
            self._assess()
        self.audit = copy.deepcopy(original)
        self.audit["events"].pop()
        self._write(self.audit_path, self.audit)
        with self.assertRaisesRegex(ValueError, "must cover all"):
            self._assess()
        self.audit = original
        self._write(self.audit_path, self.audit)
        args = self._kwargs()
        args["expected_audit_head"] = "a"*64
        with self.assertRaisesRegex(ValueError, "head does not match"):
            readiness.assess(str(self.source), **args)

    def test_audit_build_cli_creates_secure_non_overwriting_chain(self):
        output = self.root / "generated-audit.json"
        cmd = [
            sys.executable, "-m", "cryptoscan", "audit-build",
            "--policy", str(self.policy_path),
            "--evidence", str(self.evidence_path),
            "--trust-roster", str(self.trust_path),
            "--trust-roster-sha256", self.roster_hash,
            "--signed-reviews", str(self.signed_path),
            "--evidence-root", str(self.evidence_root),
            "-o", str(output),
        ]
        response = subprocess.run(cmd, cwd=str(ROOT), capture_output=True, text=True)
        self.assertEqual(response.returncode, 0, response.stderr)
        self.assertTrue(output.exists())
        self.assertIn(self.audit_head, response.stdout)
        generated = json.loads(output.read_text(encoding="utf-8"))
        self.assertEqual(generated, self.audit)
        self.assertEqual(stat.S_IMODE(output.stat().st_mode), 0o600)
        again = subprocess.run(cmd, cwd=str(ROOT), capture_output=True, text=True)
        self.assertEqual(again.returncode, 2)
        self.assertEqual(generated, json.loads(output.read_text(encoding="utf-8")))

    def test_invalid_partial_assurance_config_is_rejected(self):
        with self.assertRaisesRegex(ValueError, "requires a policy"):
            readiness.assess(str(self.source),
                             trust_roster_path=str(self.trust_path))
        args = self._kwargs()
        args["audit_chain_path"] = None
        with self.assertRaisesRegex(ValueError, "requires an audit chain"):
            readiness.assess(str(self.source), **args)


if __name__ == "__main__":
    unittest.main()
