"""Offline OIDC reviewer binding, key lifecycle and audit-witness regression.

All keys are ephemeral unit-test keys; no customer IdP or KMS is connected.
"""
import base64
import copy
import datetime
import hashlib
import json
import time
import unittest

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding, rsa, ed25519
from jsonschema import Draft7Validator, FormatChecker

import test_assurance  # reuse its synthetic, non-production assurance fixture
from cryptoscan import readiness, enterprise_trust

from pathlib import Path

SCHEMA = Path(__file__).resolve().parents[1] / "docs/schemas/readiness-assessment-v1.3.schema.json"


def b64(raw):
    return base64.urlsafe_b64encode(raw).decode("ascii").rstrip("=")


class EnterpriseIdentityTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.schema = json.loads(SCHEMA.read_text(encoding="utf-8"))
        Draft7Validator.check_schema(cls.schema)

    def setUp(self):
        self.fixture = test_assurance.SignedAssuranceTests(
            "test_signed_assurance_passes_and_never_authorizes_migration")
        self.fixture.setUp()
        self.addCleanup(self.fixture.doCleanups)
        f = self.fixture
        self.issuer = "https://idp.synthetic.example"
        self.audience = "cryptoscan-enterprise-review"
        self.identity_path = f.root / "identity-registry.json"
        self.idp_path = f.root / "oidc-trust.json"
        self.tokens_path = f.root / "oidc-assertions.json"
        self.witness_path = f.root / "witness-trust.json"
        self.receipt_path = f.root / "witness-receipt.json"
        self.idp_private = ed25519.Ed25519PrivateKey.generate()
        self.witness_private = ed25519.Ed25519PrivateKey.generate()
        self.alg = "EdDSA"
        self.kid = "synthetic-idp-key-1"
        self.registrations = []
        for person in sorted(f.private):
            pub = f.private[person].public_key().public_bytes(
                serialization.Encoding.Raw, serialization.PublicFormat.Raw)
            self.registrations.append({
                "principalId": person, "subject": "sub-" + person,
                "publicKeySha256": hashlib.sha256(pub).hexdigest(),
                "validFrom": "2026-01-01T00:00:00Z",
                "validUntil": "2099-12-31T00:00:00Z",
                "revokedAt": None
            })
        self.identity = {
            "format": "cryptoscan-identity-registry", "schemaVersion": "1.0.0",
            "issuer": self.issuer, "audience": self.audience,
            "registrations": self.registrations,
        }
        self.idp = {
            "format": "cryptoscan-oidc-offline-trust", "schemaVersion": "1.0.0",
            "issuer": self.issuer, "audience": self.audience,
            "kid": self.kid, "alg": self.alg,
            "publicKey": base64.b64encode(
                self.idp_private.public_key().public_bytes(
                    serialization.Encoding.Raw, serialization.PublicFormat.Raw)
            ).decode("ascii"),
        }
        self.witness = {
            "format": "cryptoscan-audit-witness-trust", "schemaVersion": "1.0.0",
            "witnessId": "synthetic-independent-witness",
            "ed25519PublicKey": base64.b64encode(
                self.witness_private.public_key().public_bytes(
                    serialization.Encoding.Raw, serialization.PublicFormat.Raw)
            ).decode("ascii"),
        }
        self.save_trust()
        self.generate_tokens()
        self.save_witness_receipt()

    def save_trust(self):
        self.registry_sha = self.fixture._write(self.identity_path, self.identity)
        self.idp_sha = self.fixture._write(self.idp_path, self.idp)
        self.witness_sha = self.fixture._write(self.witness_path, self.witness)

    def jwt(self, claims, header=None):
        head = {"alg": self.alg, "kid": self.kid, "typ": "JWT"} if header is None else header
        left = b64(json.dumps(head, separators=(",", ":"), sort_keys=True).encode("utf-8"))
        center = b64(json.dumps(claims, separators=(",", ":"), sort_keys=True).encode("utf-8"))
        raw = (left + "." + center).encode("ascii")
        if self.alg == "EdDSA":
            sig = self.idp_private.sign(raw)
        else:
            sig = self.idp_private.sign(raw, padding.PKCS1v15(), hashes.SHA256())
        return left + "." + center + "." + b64(sig)

    def generate_tokens(self, updates=None):
        now = int(time.time())
        challenge = hashlib.sha256(
            enterprise_trust.TOKEN_CHALLENGE
            + bytes.fromhex(self.fixture._write(self.fixture.signed_path, self.fixture.signed))
        ).hexdigest()
        rows = []
        for item in self.registrations:
            pid = item["principalId"]
            if pid not in {r["principalId"] for r in self.fixture.signed["reviews"]}:
                continue
            claims = {
                "iss": self.issuer, "aud": self.audience, "sub": item["subject"],
                "nonce": challenge, "iat": now - 15, "exp": now + 240
            }
            if updates and pid in updates:
                claims.update(updates[pid])
            rows.append({"principalId": pid, "token": self.jwt(claims)})
        self.tokens = {
            "format": "cryptoscan-oidc-assertions", "schemaVersion": "1.0.0",
            "tokens": rows,
        }
        self.fixture._write(self.tokens_path, self.tokens)

    def save_witness_receipt(self):
        now = datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
        self.receipt = {
            "format": "cryptoscan-audit-witness-receipt",
            "schemaVersion": "1.0.0",
            "systemId": self.fixture.policy["system"]["id"],
            "witnessId": self.witness["witnessId"],
            "auditHeadSha256": self.fixture.audit_head,
            "signedManifestSha256": hashlib.sha256(
                self.fixture.signed_path.read_bytes()).hexdigest(),
            "witnessedAt": now,
        }
        signature = self.witness_private.sign(
            enterprise_trust._signed_receipt_payload(self.receipt))
        self.receipt["signature"] = base64.b64encode(signature).decode("ascii")
        self.fixture._write(self.receipt_path, self.receipt)

    def kwargs(self):
        return dict(
            self.fixture._kwargs(),
            identity_registry_path=str(self.identity_path),
            identity_registry_sha256=self.registry_sha,
            oidc_trust_path=str(self.idp_path), oidc_trust_sha256=self.idp_sha,
            id_tokens_path=str(self.tokens_path),
            witness_roster_path=str(self.witness_path),
            witness_roster_sha256=self.witness_sha,
            witness_receipt_path=str(self.receipt_path),
        )

    def verify(self):
        return readiness.assess(str(self.fixture.source), **self.kwargs())

    def test_valid_identity_and_witness_still_block_migration(self):
        report = self.verify()
        errors = list(Draft7Validator(
            self.schema, format_checker=FormatChecker()).iter_errors(report))
        self.assertFalse(errors, "\n".join(e.message for e in errors))
        self.assertEqual(report["schemaVersion"], "1.3.0")
        e = report["enterpriseTrust"]
        self.assertEqual(e["reviewerIdentityBindingsVerified"], 2)
        self.assertTrue(e["keyValidityAndRevocationChecked"])
        self.assertEqual(e["subjectLevelSeparationOfDuties"], "verified")
        self.assertTrue(e["witnessReceiptSignatureVerified"])
        self.assertTrue(e["auditHeadMatchesSignedWitness"])
        self.assertFalse(e["migrationAuthorized"])
        self.assertFalse(e["productionActionsAllowed"])
        self.assertEqual(report["migrationAuthorization"]["status"], "blocked")
        self.assertFalse(report["summary"]["migrationReady"])
        self.assertFalse(report["summary"]["automatedProductionChangesAllowed"])
        serialized = json.dumps(report)
        self.assertNotIn(self.tokens["tokens"][0]["token"], serialized)
        self.assertNotIn("-----BEGIN PRIVATE KEY-----", serialized)

    def test_prior_v12_report_unmodified_without_new_inputs(self):
        args = self.fixture._kwargs()
        old = readiness.assess(str(self.fixture.source), **args)
        self.assertEqual(old["schemaVersion"], "1.2.0")
        self.assertNotIn("enterpriseTrust", old)

    def test_revoked_and_expired_signing_keys_rejected(self):
        self.registrations[0]["revokedAt"] = "2026-01-02T00:00:00Z"
        self.save_trust()
        with self.assertRaisesRegex(ValueError, "revoked"):
            self.verify()
        self.registrations[0]["revokedAt"] = None
        self.registrations[0]["validUntil"] = "2026-02-01T00:00:00Z"
        self.save_trust()
        with self.assertRaisesRegex(ValueError, "outside registered validity"):
            self.verify()

    def test_registered_key_fingerprint_must_match_reviewer_roster(self):
        self.registrations[0]["publicKeySha256"] = "e"*64
        self.save_trust()
        with self.assertRaisesRegex(ValueError, "does not match"):
            self.verify()

    def test_expired_id_token_rejected(self):
        self.generate_tokens({self.registrations[0]["principalId"]: {
            "exp": int(time.time()) - 1}})
        with self.assertRaisesRegex(ValueError, "stale.*expired"):
            self.verify()

    def test_wrong_audience_nonce_subject_and_issuer_rejected(self):
        pid = self.registrations[0]["principalId"]
        for change in (
            {"aud": "another-app"}, {"nonce": "incorrect"},
            {"sub": "other-subject"}, {"iss": "https://malicious.example"}
        ):
            with self.subTest(change=change):
                self.generate_tokens({pid: change})
                with self.assertRaisesRegex(ValueError, "subject/issuer/audience/challenge"):
                    self.verify()

    def test_forged_token_signature_and_unpinned_algorithm_rejected(self):
        self.tokens["tokens"][0]["token"] = self.tokens["tokens"][0]["token"][:-4] + "AAAA"
        self.fixture._write(self.tokens_path, self.tokens)
        with self.assertRaises(ValueError):
            self.verify()
        self.generate_tokens()
        row = self.tokens["tokens"][0]
        parts = row["token"].split(".")
        parts[0] = b64(json.dumps({"alg":"none","kid":self.kid}).encode("utf-8"))
        row["token"] = ".".join(parts)
        self.fixture._write(self.tokens_path, self.tokens)
        with self.assertRaisesRegex(ValueError, "pinned algorithm"):
            self.verify()

    def test_pin_mismatch_and_unregistered_subject_rejected(self):
        args = self.kwargs()
        args["identity_registry_sha256"] = "a"*64
        with self.assertRaisesRegex(ValueError, "Pinned identity registry"):
            readiness.assess(str(self.fixture.source), **args)
        self.registrations = self.registrations[0:1]
        self.identity["registrations"] = self.registrations
        self.save_trust()
        self.generate_tokens()
        with self.assertRaises(ValueError):
            self.verify()

    def test_same_oidc_subject_cannot_approve_own_review_with_two_keys(self):
        # Distinct signing keys and principal IDs are insufficient if the
        # same IdP subject holds both roles.
        by_id = {row["principalId"]: row for row in self.registrations}
        by_id["reviewer-1"]["subject"] = by_id["approver-1"]["subject"]
        self.save_trust()
        self.generate_tokens()
        with self.assertRaisesRegex(ValueError, "Same OIDC subject"):
            self.verify()

    def test_witness_signature_and_key_independence_rejected(self):
        self.receipt["signature"] = base64.b64encode(b"x" * 64).decode("ascii")
        self.fixture._write(self.receipt_path, self.receipt)
        with self.assertRaisesRegex(ValueError, "receipt signature invalid"):
            self.verify()
        self.save_witness_receipt()
        reviewer_pub = self.fixture.private["reviewer-1"].public_key().public_bytes(
            serialization.Encoding.Raw, serialization.PublicFormat.Raw)
        self.witness["ed25519PublicKey"] = base64.b64encode(reviewer_pub).decode("ascii")
        self.save_trust()
        with self.assertRaisesRegex(ValueError, "independent"):
            self.verify()

    def test_witness_receipt_is_bound_to_exact_audit(self):
        self.receipt["auditHeadSha256"] = "0" * 64
        self.fixture._write(self.receipt_path, self.receipt)
        with self.assertRaisesRegex(ValueError, "not bound"):
            self.verify()

    def test_partial_configuration_is_rejected(self):
        args = self.kwargs()
        args.pop("oidc_trust_path")
        with self.assertRaisesRegex(ValueError, "Enterprise trust requires"):
            readiness.assess(str(self.fixture.source), **args)

    def test_rs256_idp_trust_and_id_tokens_are_supported(self):
        self.alg = "RS256"
        self.idp_private = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        self.idp["alg"] = "RS256"
        self.idp["publicKey"] = self.idp_private.public_key().public_bytes(
            serialization.Encoding.PEM,
            serialization.PublicFormat.SubjectPublicKeyInfo).decode("ascii")
        self.save_trust()
        self.generate_tokens()
        report = self.verify()
        self.assertEqual(report["enterpriseTrust"]["reviewerIdentityBindingsVerified"], 2)
        self.assertFalse(report["summary"]["migrationReady"])


if __name__ == "__main__":
    unittest.main()
