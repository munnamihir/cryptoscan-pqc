"""Provider boundary tests: exported OIDC JWKS and mock AWS KMS.

Test clients hold temporary in-memory keys only, never access actual AWS or an
IdP. Live tenant and managed signing verification is NOT claimed by tests.
"""
import base64
import hashlib
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ed25519, rsa

from cryptoscan import provider_adapters

ROOT = Path(__file__).resolve().parents[1]
KMS_ARN = "arn:aws:kms:us-east-1:111122223333:key/12345678-1234-1234-1234-1234567890ab"


def b64u(data):
    return base64.urlsafe_b64encode(data).decode("ascii").rstrip("=")


class FakeKms:
    def __init__(self, key, public_der):
        self.key = key
        self.arn = KMS_ARN
        self.spec = "ECC_NIST_EDWARDS25519"
        self.state = "Enabled"
        self.public_der = public_der
        self.meta_reads = 0
        self.public_reads = 0
        self.sign_calls = []
        self.tamper_signature = False

    def describe_key(self, *, KeyId):
        self.meta_reads += 1
        return {"KeyMetadata": {
            "Arn": self.arn, "KeyUsage": "SIGN_VERIFY",
            "KeyState": self.state, "KeySpec": self.spec,
        }}

    def get_public_key(self, *, KeyId):
        self.public_reads += 1
        return {
            "KeyId": self.arn, "KeyUsage": "SIGN_VERIFY", "KeySpec": self.spec,
            "SigningAlgorithms": ["ED25519_SHA_512"],
            "PublicKey": self.public_der,
        }

    def sign(self, *, KeyId, Message, MessageType, SigningAlgorithm):
        self.sign_calls.append((Message, MessageType, SigningAlgorithm))
        signature = self.key.sign(Message)
        if self.tamper_signature:
            signature = b"\x00" * 64
        return {"KeyId": self.arn, "SigningAlgorithm": "ED25519_SHA_512",
                "Signature": signature}


class CustomerProviderPreflightTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(prefix="cryptoscan-provider-test-")
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.ed = ed25519.Ed25519PrivateKey.generate()
        self.raw = self.ed.public_key().public_bytes(
            serialization.Encoding.Raw, serialization.PublicFormat.Raw
        )
        self.der = self.ed.public_key().public_bytes(
            serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo
        )
        self.roster = {
            "format": "cryptoscan-review-trust", "schemaVersion": "1.0.0",
            "principals": [{
                "id": "reviewer-1", "role": "evidence-reviewer",
                "ed25519PublicKey": base64.b64encode(self.raw).decode("ascii"),
            }]
        }
        self.roster_path = self.root / "review-roster.json"
        self.roster_sha = self.save(self.roster_path, self.roster)
        self.idp = {
            "format": "cryptoscan-oidc-offline-trust", "schemaVersion": "1.0.0",
            "issuer": "https://tenant.invalid", "audience": "cryptoscan-review",
            "kid": "issuer-key-01", "alg": "EdDSA",
            "publicKey": base64.b64encode(self.raw).decode("ascii"),
        }
        self.idp_path = self.root / "oidc-trust.json"
        self.idp_sha = self.save(self.idp_path, self.idp)
        self.jwks = {"keys": [{
            "kid": "issuer-key-01", "kty": "OKP",
            "crv": "Ed25519", "use": "sig", "key_ops": ["verify"],
            "alg": "EdDSA", "x": b64u(self.raw),
        }]}
        self.jwks_path = self.root / "jwks.json"
        self.save(self.jwks_path, self.jwks)
        self.kms = FakeKms(self.ed, self.der)

    @staticmethod
    def save(path, data):
        path.write_text(json.dumps(data, indent=2) + "\n", encoding="utf-8")
        return hashlib.sha256(path.read_bytes()).hexdigest()

    def check_jwks(self):
        return provider_adapters.verify_exported_oidc_jwks(
            str(self.idp_path), self.idp_sha, str(self.jwks_path)
        )

    def check_kms(self, **overrides):
        args = {
            "key_arn": KMS_ARN, "region": "us-east-1",
            "roster_path": str(self.roster_path), "roster_sha256": self.roster_sha,
            "principal_id": "reviewer-1",
        }
        args.update(overrides)
        return provider_adapters.verify_aws_kms_managed_key(self.kms, **args)

    def test_public_ed25519_jwks_matches_only_pinned_trust(self):
        result = self.check_jwks()
        self.assertTrue(result["matchesPinnedIssuerKey"])
        self.assertEqual(result["algorithm"], "EdDSA")
        self.assertFalse(result["liveIdpLoginPerformed"])
        self.assertFalse(result["providerOriginIndependentlyEstablished"])
        self.assertFalse(result["identityVerificationAuthorizedMigration"])
        self.assertNotIn(self.raw.hex(), json.dumps(result))

    def test_nonmatching_untrusted_or_duplicate_jwks_fails_closed(self):
        self.jwks["keys"][0]["x"] = b64u(ed25519.Ed25519PrivateKey.generate().public_key().public_bytes(
            serialization.Encoding.Raw, serialization.PublicFormat.Raw
        ))
        self.save(self.jwks_path, self.jwks)
        with self.assertRaisesRegex(ValueError, "does not match"):
            self.check_jwks()
        self.jwks["keys"][0]["x"] = b64u(self.raw)
        self.jwks["keys"].append(dict(self.jwks["keys"][0]))
        self.save(self.jwks_path, self.jwks)
        with self.assertRaisesRegex(ValueError, "Duplicate"):
            self.check_jwks()
        self.jwks["keys"].pop()
        self.jwks["keys"][0]["d"] = b64u(b"\x01" * 32)
        self.save(self.jwks_path, self.jwks)
        with self.assertRaisesRegex(ValueError, "unsupported fields"):
            self.check_jwks()

    def test_invalid_jwks_permissions_and_pin_fail(self):
        self.jwks["keys"][0]["key_ops"] = ["sign"]
        self.save(self.jwks_path, self.jwks)
        with self.assertRaisesRegex(ValueError, "verify only"):
            self.check_jwks()
        self.jwks["keys"][0]["key_ops"] = ["verify"]
        self.save(self.jwks_path, self.jwks)
        with self.assertRaisesRegex(ValueError, "Pinned OIDC"):
            provider_adapters.verify_exported_oidc_jwks(
                str(self.idp_path), "a" * 64, str(self.jwks_path)
            )

    def test_rs256_jwks_conversion_matches_pinned_pem(self):
        rsa_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        public = rsa_key.public_key()
        self.idp["alg"] = "RS256"
        self.idp["publicKey"] = public.public_bytes(
            serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo
        ).decode("ascii")
        self.idp_sha = self.save(self.idp_path, self.idp)
        numbers = public.public_numbers()
        modulus = numbers.n.to_bytes((numbers.n.bit_length() + 7)//8, "big")
        exponent = numbers.e.to_bytes((numbers.e.bit_length() + 7)//8, "big")
        self.jwks = {"keys": [{
            "kid": "issuer-key-01", "kty": "RSA", "alg": "RS256",
            "n": b64u(modulus), "e": b64u(exponent),
        }]}
        self.save(self.jwks_path, self.jwks)
        result = self.check_jwks()
        self.assertEqual(result["algorithm"], "RS256")
        self.assertTrue(result["matchesPinnedIssuerKey"])
        self.jwks["keys"][0]["e"] = b64u(b"\x03")
        self.save(self.jwks_path, self.jwks)
        with self.assertRaisesRegex(ValueError, "does not match"):
            self.check_jwks()

    def test_kms_read_only_public_key_matches_roster(self):
        result = self.check_kms()
        self.assertEqual((self.kms.meta_reads, self.kms.public_reads), (1, 1))
        self.assertEqual(self.kms.sign_calls, [])
        self.assertTrue(result["matchesPinnedReviewerKey"])
        self.assertTrue(result["keyEnabledAtCheck"])
        self.assertFalse(result["syntheticSigningProbeVerified"])
        self.assertFalse(result["productionReviewSigned"])
        self.assertFalse(result["migrationAuthorized"])

    def test_kms_signing_is_only_possible_after_explicit_flag(self):
        result = self.check_kms(sign_synthetic_probe=True, challenge_bytes=b"x" * 32)
        self.assertTrue(result["syntheticSigningProbeVerified"])
        self.assertEqual(len(self.kms.sign_calls), 1)
        request = self.kms.sign_calls[0]
        self.assertTrue(request[0].startswith(provider_adapters.PROBE_CONTEXT))
        self.assertTrue(request[0].endswith(b"x" * 32))
        self.assertEqual(request[1], "RAW")
        self.assertEqual(request[2], "ED25519_SHA_512")
        self.assertFalse(result["productionReviewSigned"])

    def test_kms_invalid_signing_response_fails_closed(self):
        self.kms.tamper_signature = True
        with self.assertRaisesRegex(ValueError, "did not verify"):
            self.check_kms(sign_synthetic_probe=True, challenge_bytes=b"x" * 32)

    def test_kms_disabled_wrong_key_wrong_usage_or_roster_fail(self):
        self.kms.state = "Disabled"
        with self.assertRaisesRegex(ValueError, "disabled"):
            self.check_kms()
        self.kms.state = "Enabled"
        self.kms.spec = "RSA_2048"
        with self.assertRaisesRegex(ValueError, "not an Ed25519"):
            self.check_kms()
        self.kms.spec = "ECC_NIST_EDWARDS25519"
        rogue = ed25519.Ed25519PrivateKey.generate()
        self.kms.public_der = rogue.public_key().public_bytes(
            serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo
        )
        with self.assertRaisesRegex(ValueError, "does not match pinned"):
            self.check_kms()
        self.kms.public_der = self.der
        with self.assertRaises(ValueError):
            self.check_kms(roster_sha256="a" * 64)

    def test_full_key_arn_and_region_are_mandatory(self):
        for arn, region in [
            ("alias/staging-signer", "us-east-1"),
            (KMS_ARN, "us-west-2"),
            ("arn:aws:kms:us-east-1:111122223333:alias/current", "us-east-1"),
            ("invalid", "us-east-1"),
        ]:
            with self.subTest(arn=arn, region=region):
                with self.assertRaisesRegex(ValueError, "full UUID key ARN"):
                    self.check_kms(key_arn=arn, region=region)
        self.assertEqual(self.kms.sign_calls, [])

    def test_cli_jwks_only_and_no_overwrite(self):
        cmd = [
            sys.executable, "-m", "cryptoscan", "provider-preflight",
            "--oidc-trust", str(self.idp_path),
            "--oidc-trust-sha256", self.idp_sha,
            "--oidc-jwks-export", str(self.jwks_path),
        ]
        result = subprocess.run(cmd, cwd=str(ROOT), capture_output=True, text=True)
        self.assertEqual(result.returncode, 0, result.stderr)
        summary = json.loads(result.stdout)
        self.assertIsNone(summary["awsKms"])
        self.assertTrue(summary["oidcJwks"]["matchesPinnedIssuerKey"])
        self.assertFalse(summary["productionActionsAllowed"])
        output = self.root / "preflight.json"
        result = subprocess.run(cmd + ["-o", str(output)], cwd=str(ROOT),
                                capture_output=True, text=True)
        self.assertEqual(result.returncode, 0, result.stderr)
        before = output.read_bytes()
        result = subprocess.run(cmd + ["-o", str(output)], cwd=str(ROOT),
                                capture_output=True, text=True)
        self.assertEqual(result.returncode, 2)
        self.assertEqual(before, output.read_bytes())

    def test_cli_rejects_implicit_network_and_sign(self):
        cmd = [sys.executable, "-m", "cryptoscan", "provider-preflight"]
        for flags in ([], ["--kms-sign-probe"],
                      ["--kms-key-arn", KMS_ARN, "--kms-region", "us-east-1"]):
            with self.subTest(flags=flags):
                result = subprocess.run(cmd + flags, cwd=str(ROOT),
                                        capture_output=True, text=True)
                self.assertEqual(result.returncode, 2)
        # No boto3 credentials or AWS calls ever needed by this test.
        self.assertEqual((self.kms.meta_reads, self.kms.public_reads), (0, 0))


if __name__ == "__main__":
    unittest.main()
