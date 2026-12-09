"""Customer-controlled OIDC JWKS and AWS KMS preflight (never migrates data).

The JWKS adapter compares an administrator-exported public key snapshot to an
independently pinned issuer public key. It does not establish a login session
or prove how the snapshot was obtained.

The AWS KMS adapter uses only DescribeKey and GetPublicKey by default.
An operator may *explicitly* opt in to Sign a random synthetic challenge.
Signing is not a CryptoScan approval or evidence claim. No key is created,
exported, rotated, disabled, or used to touch customer data.
"""
import base64
import binascii
import hashlib
import json
import os
import re
from urllib.parse import urlsplit

from . import assurance, enterprise_trust, governance

FORMAT = "cryptoscan-provider-preflight"
VERSION = "1.0.0"
AWS_KEY_ARN = re.compile(
    r"^arn:(aws|aws-us-gov|aws-cn):kms:([a-z0-9-]{3,32}):([0-9]{12}):key/"
    r"([0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12})$"
)
PROBE_CONTEXT = b"cryptoscan-pqc/aws-kms-synthetic-signing-probe/1.0.0\n"
MAX_JWKS_KEYS = 100


def _b64url(value, label, limit=512):
    if not isinstance(value, str) or not value or len(value) > limit * 2:
        raise ValueError(label + " is not a bounded base64url string")
    if not re.fullmatch("[A-Za-z0-9_-]+", value):
        raise ValueError(label + " is not canonical base64url")
    try:
        raw = base64.urlsafe_b64decode(value + "=" * (-len(value) % 4))
    except (ValueError, binascii.Error) as exc:
        raise ValueError(label + " is not base64url") from exc
    if len(raw) > limit or base64.urlsafe_b64encode(raw).decode("ascii").rstrip("=") != value:
        raise ValueError(label + " base64url is not canonical")
    return raw


def verify_exported_oidc_jwks(oidc_trust_path, oidc_trust_sha256, jwks_path):
    """Compare a **local**, non-sensitive public JWKS export with pinned trust.

    Does not access a URL, fetch discovery documents or accept private JWK
    components. The operator must separately verify which issuer exported it.
    """
    pinned, _ = enterprise_trust._load_pinned(
        oidc_trust_path, oidc_trust_sha256, "OIDC public-key trust"
    )
    issuer = pinned.get("issuer")
    audience = pinned.get("audience")
    enterprise_trust._field(issuer, "OIDC issuer")
    enterprise_trust._field(audience, "OIDC audience")
    parts = urlsplit(issuer)
    if parts.scheme != "https" or not parts.hostname or parts.username or parts.password:
        raise ValueError("Pinned OIDC issuer must be HTTPS with no userinfo")
    kid, alg, pinned_key, _ = enterprise_trust._load_idp(
        oidc_trust_path, oidc_trust_sha256, issuer, audience
    )
    jwks, snapshot_sha = governance._read_manifest(jwks_path, "OIDC JWKS export")
    governance._keys(jwks, ("keys",), label="OIDC JWKS export")
    keys = governance._list(jwks["keys"], "OIDC JWKS keys", MAX_JWKS_KEYS)
    if not keys:
        raise ValueError("OIDC JWKS has no public keys")
    match = None
    seen = set()
    # Reject any private key or symmetric JWK fields in the entire snapshot,
    # not only in the selected key. This avoids accidentally processing
    # confidential key material supplied by an administrator.
    for key in keys:
        governance._keys(key, ("kid", "kty"), (
            "use", "key_ops", "alg", "crv", "x", "n", "e"
        ), label="OIDC public JWK")
        current_kid = governance._id(key["kid"], "JWK kid")
        if current_kid in seen:
            raise ValueError("Duplicate OIDC JWK kid")
        seen.add(current_kid)
        if key["kty"] not in ("OKP", "RSA"):
            raise ValueError("Only public Ed25519/RSA JWKs are accepted")
        if key.get("use", "sig") != "sig":
            raise ValueError("OIDC JWK must be for signatures")
        ops = key.get("key_ops", ["verify"])
        if not isinstance(ops, list) or ops != ["verify"]:
            raise ValueError("OIDC public JWK key_ops must be verify only")
        if key.get("alg", alg) not in ("EdDSA", "RS256"):
            raise ValueError("Unsupported JWK signing algorithm")
        if current_kid == kid:
            match = key
    if match is None:
        raise ValueError("Pinned OIDC kid not found in JWKS snapshot")
    if match.get("alg", alg) != alg:
        raise ValueError("JWK algorithm does not match independently pinned trust")
    if alg == "EdDSA":
        if match["kty"] != "OKP" or match.get("crv") != "Ed25519":
            raise ValueError("Pinned EdDSA key is not an Ed25519 public JWK")
        if "n" in match or "e" in match:
            raise ValueError("Mixed JWK representations are rejected")
        raw = _b64url(match.get("x"), "Ed25519 public key", limit=32)
        if len(raw) != 32 or raw != pinned_key:
            raise ValueError("OIDC JWKS public key does not match pinned issuer key")
        key_material = raw
    else:
        if match["kty"] != "RSA" or any(f in match for f in ("x", "crv")):
            raise ValueError("Pinned RS256 key is not a public RSA JWK")
        from cryptography.hazmat.primitives.asymmetric import rsa
        from cryptography.hazmat.primitives import serialization
        n_raw = _b64url(match.get("n"), "RSA modulus", limit=512)
        e_raw = _b64url(match.get("e"), "RSA exponent", limit=8)
        if not n_raw or n_raw[0] == 0 or not e_raw or e_raw[0] == 0:
            raise ValueError("Nonminimal RSA JWK integer encoding")
        exponent = int.from_bytes(e_raw, "big")
        modulus = int.from_bytes(n_raw, "big")
        if exponent < 3 or exponent % 2 == 0 or modulus.bit_length() < 2048:
            raise ValueError("RSA JWK parameters are unsupported")
        try:
            key = rsa.RSAPublicNumbers(exponent, modulus).public_key()
        except ValueError as exc:
            raise ValueError("Invalid RSA public key parameters") from exc
        if key.public_numbers() != pinned_key.public_numbers():
            raise ValueError("OIDC JWKS public key does not match pinned issuer key")
        key_material = key.public_bytes(
            serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo
        )
    return {
        "format": "cryptoscan-oidc-jwks-preflight",
        "schemaVersion": VERSION,
        "jwksSnapshotSha256": snapshot_sha,
        "pinnedTrustSha256": oidc_trust_sha256,
        "kid": kid,
        "algorithm": alg,
        "publicKeySha256": hashlib.sha256(key_material).hexdigest(),
        "matchesPinnedIssuerKey": True,
        "liveIdpLoginPerformed": False,
        "providerOriginIndependentlyEstablished": False,
        "identityVerificationAuthorizedMigration": False,
    }


def _kms_key_arn(key_arn, region):
    if not isinstance(key_arn, str) or not isinstance(region, str):
        raise ValueError("KMS key ARN and region are mandatory strings")
    match = AWS_KEY_ARN.fullmatch(key_arn)
    if match is None or region != match.group(2):
        raise ValueError("KMS key must be a full UUID key ARN in its requested region")
    return key_arn, region


def verify_aws_kms_managed_key(
    client, *, key_arn, region, roster_path, roster_sha256, principal_id,
    sign_synthetic_probe=False, challenge_bytes=None
):
    """Check an actual KMS signing key against a pinned reviewer public key.

    The caller injects a boto3 KMS client or fake client. This function cannot
    create/update/delete any AWS resources; only one synthetic Sign call is
    permitted when explicitly requested. Signatures are checked locally.
    """
    key_arn, region = _kms_key_arn(key_arn, region)
    governance._id(principal_id, "reviewer principal ID")
    roster, _ = assurance._load_roster(roster_path, roster_sha256)
    signer = roster.get(principal_id)
    if signer is None:
        raise ValueError("Reviewer principal is not in pinned trusted roster")
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

    try:
        metadata = client.describe_key(KeyId=key_arn)["KeyMetadata"]
        public = client.get_public_key(KeyId=key_arn)
    except Exception as exc:
        # Do not include AWS error strings: they may contain account data.
        raise ValueError("AWS KMS metadata lookup failed: " + exc.__class__.__name__) from exc
    if not isinstance(metadata, dict) or not isinstance(public, dict):
        raise ValueError("AWS KMS response metadata is invalid")
    if (metadata.get("Arn") != key_arn
            or metadata.get("KeyState") != "Enabled"
            or metadata.get("KeyUsage") != "SIGN_VERIFY"
            or metadata.get("KeySpec") != "ECC_NIST_EDWARDS25519"):
        raise ValueError("KMS key is disabled, untrusted, or not an Ed25519 signing key")
    if (public.get("KeyId") != key_arn
            or public.get("KeyUsage") != "SIGN_VERIFY"
            or public.get("KeySpec") != "ECC_NIST_EDWARDS25519"
            or "ED25519_SHA_512" not in public.get("SigningAlgorithms", [])):
        raise ValueError("KMS returned an unsupported public key or algorithm")
    try:
        key = serialization.load_der_public_key(public["PublicKey"])
    except (KeyError, ValueError, TypeError) as exc:
        raise ValueError("KMS returned an invalid DER public key") from exc
    if not isinstance(key, Ed25519PublicKey):
        raise ValueError("KMS key is not an Ed25519 public key")
    raw = key.public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
    if raw != signer["public"]:
        raise ValueError("KMS key does not match pinned reviewer public key")
    tested = False
    if sign_synthetic_probe:
        challenge = challenge_bytes if challenge_bytes is not None else os.urandom(32)
        if not isinstance(challenge, bytes) or len(challenge) != 32:
            raise ValueError("Synthetic challenge must contain exactly 32 random bytes")
        message = PROBE_CONTEXT + challenge
        try:
            response = client.sign(
                KeyId=key_arn, Message=message,
                MessageType="RAW", SigningAlgorithm="ED25519_SHA_512"
            )
        except Exception as exc:
            raise ValueError("AWS KMS synthetic signature probe failed: "
                             + exc.__class__.__name__) from exc
        if (response.get("KeyId") != key_arn
                or response.get("SigningAlgorithm") != "ED25519_SHA_512"):
            raise ValueError("KMS synthetic signature is from unexpected key/algorithm")
        try:
            key.verify(response["Signature"], message)
        except (KeyError, TypeError, ValueError) as exc:
            raise ValueError("KMS signature invalid or malformed") from exc
        except Exception as exc:
            raise ValueError("KMS synthetic signature did not verify") from exc
        tested = True
    return {
        "format": "cryptoscan-aws-kms-preflight",
        "schemaVersion": VERSION,
        "keyArn": key_arn,
        "region": region,
        "principalId": principal_id,
        "algorithm": "ED25519_SHA_512",
        "publicKeySha256": hashlib.sha256(raw).hexdigest(),
        "matchesPinnedReviewerKey": True,
        "keyEnabledAtCheck": True,
        "syntheticSigningProbeVerified": tested,
        "productionReviewSigned": False,
        "migrationAuthorized": False,
    }


def live_aws_kms_preflight(*, key_arn, region, roster_path, roster_sha256,
                           principal_id, sign_synthetic_probe=False):
    """Explicit live call only; no credentials are read or printed by CryptoScan.

    Credentials are resolved *by boto3* from the customer's configured SDK
    provider chain. The caller's IAM policy should allow DescribeKey and
    GetPublicKey, and optionally Sign for the synthetic-only probe.
    """
    _kms_key_arn(key_arn, region)
    try:
        import boto3
        from botocore.config import Config
    except ImportError as exc:
        raise ValueError("Install AWS integration: pip install -e '.[aws]'") from exc
    try:
        client = boto3.client(
            "kms", region_name=region,
            config=Config(connect_timeout=3, read_timeout=5,
                          retries={"total_max_attempts": 1})
        )
    except Exception as exc:
        raise ValueError("Cannot initialize AWS KMS client: " + exc.__class__.__name__) from exc
    return verify_aws_kms_managed_key(
        client, key_arn=key_arn, region=region, roster_path=roster_path,
        roster_sha256=roster_sha256, principal_id=principal_id,
        sign_synthetic_probe=sign_synthetic_probe
    )
