"""Offline, fail-closed enterprise identity and reviewer-key lifecycle checks.

OIDC proof binds a trusted issuer subject to an independently pinned lifecycle
registration. It does not implement an OIDC login flow, KMS/HSM signing,
independent organizational identity enrollment, or permission to migrate.
Audit witness receipts are separately signed; never assume local storage is WORM.
"""
import base64
import binascii
import datetime
import hashlib
import json
import re

from . import assurance, governance

VERSION = "1.0.0"
MAX_ASSERTION_BYTES = 8192
MAX_TOKEN_AGE = 600
MAX_SKEW = 60
HEX64 = re.compile(r"^[0-9a-f]{64}$")
TOKEN_CHALLENGE = b"cryptoscan-pqc/identity-challenge/1\n"
RECEIPT_DOMAIN = "cryptoscan-pqc/audit-witness/1.0.0"


def _hash(value):
    return hashlib.sha256(value).hexdigest()


def _strict_object(data, label):
    if not isinstance(data, dict):
        raise ValueError(label + " must be a JSON object")
    return data


def _field(value, label):
    if not isinstance(value, str) or not value or len(value) > 256:
        raise ValueError(label + " must be a bounded nonempty string")
    return value


def _hash_field(value, label):
    if not isinstance(value, str) or not HEX64.fullmatch(value):
        raise ValueError(label + " must be SHA-256 lowercase hex")
    return value


def _utc(value, label):
    assurance._timestamp(value)
    return datetime.datetime.strptime(value, "%Y-%m-%dT%H:%M:%SZ").replace(
        tzinfo=datetime.timezone.utc
    )


def _b64decode(value, label, max_bytes=MAX_ASSERTION_BYTES):
    if not isinstance(value, str) or not value or len(value) > max_bytes * 2:
        raise ValueError(label + " invalid size")
    if not re.fullmatch(r"[A-Za-z0-9_-]+", value):
        raise ValueError(label + " must use unpadded base64url")
    try:
        raw = base64.urlsafe_b64decode(value + "=" * (-len(value) % 4))
    except (binascii.Error, ValueError) as exc:
        raise ValueError(label + " invalid base64url") from exc
    if len(raw) > max_bytes or base64.urlsafe_b64encode(raw).decode("ascii").rstrip("=") != value:
        raise ValueError(label + " invalid canonical encoding")
    return raw


def _jsonb(raw, label):
    if len(raw) > MAX_ASSERTION_BYTES:
        raise ValueError(label + " exceeds JWT size limit")
    try:
        doc = json.loads(raw.decode("utf-8"),
                         object_pairs_hook=governance._pairs_unique,
                         parse_constant=governance._reject_constant)
    except (UnicodeError, json.JSONDecodeError) as exc:
        raise ValueError(label + " is not valid JSON") from exc
    return _strict_object(doc, label)


def _signed_receipt_payload(receipt):
    return assurance.canonical({
        "domain": RECEIPT_DOMAIN, "systemId": receipt["systemId"],
        "auditHeadSha256": receipt["auditHeadSha256"],
        "signedManifestSha256": receipt["signedManifestSha256"],
        "witnessedAt": receipt["witnessedAt"],
        "witnessId": receipt["witnessId"],
    })


def _load_pinned(path, digest, kind):
    _hash_field(digest, kind + " pin")
    doc, actual = governance._read_manifest(path, kind)
    if actual != digest:
        raise ValueError("Pinned " + kind + " SHA-256 mismatch")
    return doc, actual


def _load_registrations(path, trusted_sha, reviewer_roster):
    doc, digest = _load_pinned(path, trusted_sha, "identity registry")
    governance._keys(doc, ("format", "schemaVersion", "issuer", "audience",
                           "registrations"), label="identity registry")
    if doc["format"] != "cryptoscan-identity-registry" or doc["schemaVersion"] != VERSION:
        raise ValueError("Unsupported identity registry version")
    issuer = _field(doc["issuer"], "identity issuer")
    audience = _field(doc["audience"], "identity audience")
    if not issuer.startswith("https://"):
        raise ValueError("OIDC issuer must be HTTPS")
    registrations = {}
    active_keys = set()
    for item in governance._list(doc["registrations"], "identity registrations", 100):
        governance._keys(item, ("principalId", "subject", "publicKeySha256",
                                "validFrom", "validUntil"), ("revokedAt",),
                        label="key registration")
        pid = governance._id(item["principalId"], "principalId")
        subject = _field(item["subject"], "OIDC subject")
        fingerprint = _hash_field(item["publicKeySha256"], "public key fingerprint")
        start = _utc(item["validFrom"], "validFrom")
        finish = _utc(item["validUntil"], "validUntil")
        if finish <= start:
            raise ValueError("Invalid reviewer key lifetime")
        revoked = _utc(item["revokedAt"], "revokedAt") if item.get("revokedAt") is not None else None
        if pid in registrations or fingerprint in active_keys:
            raise ValueError("Duplicate reviewer principal or signing key")
        trust = reviewer_roster.get(pid)
        if trust is None or _hash(trust["public"]) != fingerprint:
            raise ValueError("Registered key does not match separately trusted reviewer roster")
        registrations[pid] = {
            "subject": subject, "start": start, "finish": finish,
            "revoked": revoked, "fingerprint": fingerprint, "role": trust["role"],
        }
        active_keys.add(fingerprint)
    if not registrations:
        raise ValueError("Identity registry has no registrations")
    return issuer, audience, registrations, digest


def _load_idp(path, trusted_sha, issuer, audience):
    doc, digest = _load_pinned(path, trusted_sha, "OIDC public-key trust")
    governance._keys(doc, ("format", "schemaVersion", "issuer", "audience",
                           "kid", "alg", "publicKey"), label="OIDC trust")
    if doc["format"] != "cryptoscan-oidc-offline-trust" or doc["schemaVersion"] != VERSION:
        raise ValueError("Unsupported OIDC trust")
    if doc["issuer"] != issuer or doc["audience"] != audience:
        raise ValueError("OIDC trust issuer/audience mismatch")
    governance._id(doc["kid"], "OIDC kid")
    if doc["alg"] not in ("EdDSA", "RS256"):
        raise ValueError("OIDC JWT algorithm must be explicitly pinned EdDSA or RS256")
    if doc["alg"] == "EdDSA":
        public_bytes = assurance._decode_base64(doc["publicKey"], 32, "OIDC Ed25519 key")
        return doc["kid"], doc["alg"], public_bytes, digest
    # Only accept trusted PEM SubjectPublicKeyInfo, never execute or fetch URLs.
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric import rsa
    key_text = doc["publicKey"]
    if not isinstance(key_text, str) or not key_text.startswith("-----BEGIN PUBLIC KEY-----") or len(key_text) > 4096:
        raise ValueError("OIDC RSA public key must be a bounded PEM SubjectPublicKeyInfo")
    try:
        key = serialization.load_pem_public_key(key_text.encode("ascii"))
    except (ValueError, UnicodeError) as exc:
        raise ValueError("Invalid OIDC RSA public key") from exc
    if not isinstance(key, rsa.RSAPublicKey) or key.key_size < 2048:
        raise ValueError("OIDC RSA public key must be RSA >= 2048 bits")
    return doc["kid"], doc["alg"], key, digest


def _verify_id_token(encoded, kid, alg, idp_key, issuer, audience, subject,
                     nonce, now):
    if not isinstance(encoded, str) or len(encoded) > MAX_ASSERTION_BYTES:
        raise ValueError("OIDC ID token is too large or missing")
    pieces = encoded.split(".")
    if len(pieces) != 3:
        raise ValueError("OIDC ID token must be a compact JWS")
    header = _jsonb(_b64decode(pieces[0], "JWT header", 2048), "JWT header")
    governance._keys(header, ("alg", "kid"), ("typ",), label="OIDC JWT header")
    if header["alg"] != alg or header["kid"] != kid or header.get("typ", "JWT") != "JWT":
        raise ValueError("OIDC JWT header does not match pinned algorithm and key")
    payload = _jsonb(_b64decode(pieces[1], "JWT payload"), "OIDC JWT claims")
    signature = _b64decode(pieces[2], "JWT signature", 1024)
    msg = (pieces[0] + "." + pieces[1]).encode("ascii")
    try:
        from cryptography.exceptions import InvalidSignature
        if alg == "EdDSA":
            from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
            Ed25519PublicKey.from_public_bytes(idp_key).verify(signature, msg)
        else:
            from cryptography.hazmat.primitives import hashes
            from cryptography.hazmat.primitives.asymmetric import padding
            idp_key.verify(signature, msg, padding.PKCS1v15(), hashes.SHA256())
    except (InvalidSignature, ValueError) as exc:
        raise ValueError("OIDC ID token signature invalid") from exc

    if any(payload.get(field) != expected for field, expected in [
        ("iss", issuer), ("aud", audience), ("sub", subject), ("nonce", nonce)
    ]):
        raise ValueError("OIDC ID token subject/issuer/audience/challenge mismatch")
    issued = payload.get("iat")
    expires = payload.get("exp")
    if (not isinstance(issued, int) or isinstance(issued, bool)
            or not isinstance(expires, int) or isinstance(expires, bool)
            or issued > now + MAX_SKEW or issued < now - MAX_TOKEN_AGE
            or expires <= now or expires > issued + MAX_TOKEN_AGE):
        raise ValueError("OIDC ID token is stale, future-dated, or expired")
    nbf = payload.get("nbf")
    if nbf is not None and (not isinstance(nbf, int) or isinstance(nbf, bool) or nbf > now + MAX_SKEW):
        raise ValueError("OIDC ID token not yet valid")
    return True


def verify_identity_and_witness(
    *, policy_path, evidence_path, trust_roster_path, trust_roster_sha256,
    signed_reviews_path, evidence_root, audit_chain_path, expected_audit_head,
    identity_registry_path, identity_registry_sha256,
    oidc_trust_path, oidc_trust_sha256, id_tokens_path,
    witness_roster_path, witness_roster_sha256, witness_receipt_path,
):
    """Verify current key lifecycle and OIDC subject bindings plus audit witness.

    This function calls the existing assurance verifier first and does NOT
    modify any data. All trust roots must be separately pinned by the operator.
    """
    fields = (policy_path, evidence_path, trust_roster_path, trust_roster_sha256,
              signed_reviews_path, evidence_root, audit_chain_path,
              expected_audit_head, identity_registry_path, identity_registry_sha256,
              oidc_trust_path, oidc_trust_sha256, id_tokens_path,
              witness_roster_path, witness_roster_sha256, witness_receipt_path)
    if not all(fields):
        raise ValueError("Enterprise trust requires all reviewer, identity, OIDC, audit and witness inputs")
    existing = assurance.verify(
        policy_path, evidence_path, trust_roster_path, trust_roster_sha256,
        signed_reviews_path, evidence_root, audit_chain_path, expected_audit_head,
    )
    if existing["audit"]["status"] != "head-anchored-valid":
        raise ValueError("Enterprise trust requires a trusted audit head")
    roster, _ = assurance._load_roster(trust_roster_path, trust_roster_sha256)
    issuer, audience, registrations, reg_sha = _load_registrations(
        identity_registry_path, identity_registry_sha256, roster)
    kid, alg, idp_key, oidc_sha = _load_idp(
        oidc_trust_path, oidc_trust_sha256, issuer, audience)
    signed, signed_sha = governance._read_manifest(signed_reviews_path, "signed reviews")
    doc, tokens_sha = governance._read_manifest(id_tokens_path, "OIDC ID token assertions")
    governance._keys(doc, ("format", "schemaVersion", "tokens"), label="OIDC assertions")
    if doc["format"] != "cryptoscan-oidc-assertions" or doc["schemaVersion"] != VERSION:
        raise ValueError("Unsupported OIDC ID token manifest")
    token_list = governance._list(doc["tokens"], "OIDC ID tokens", 100)
    indexed = {}
    for row in token_list:
        governance._keys(row, ("principalId", "token"), label="OIDC assertion")
        pid = governance._id(row["principalId"], "OIDC principal ID")
        if pid in indexed:
            raise ValueError("Duplicate OIDC ID token for reviewer")
        indexed[pid] = row["token"]
    signers = {row["principalId"] for row in signed["reviews"]}
    if set(indexed) != signers:
        raise ValueError("OIDC claims must cover exactly every signed review principal")
    challenge = _hash(TOKEN_CHALLENGE + bytes.fromhex(signed_sha))
    current = datetime.datetime.now(datetime.timezone.utc)
    subjects = {}
    for pid in sorted(signers):
        reg = registrations.get(pid)
        if reg is None:
            raise ValueError("Missing trusted lifecycle registration for signed reviewer")
        if current < reg["start"] or current >= reg["finish"]:
            raise ValueError("Reviewer key outside registered validity interval")
        if reg["revoked"] is not None and reg["revoked"] <= current:
            raise ValueError("Reviewer key has been revoked")
        _verify_id_token(
            indexed[pid], kid, alg, idp_key, issuer, audience,
            reg["subject"], challenge, int(current.timestamp()))
        subjects.setdefault(reg["subject"], set()).add(reg["role"])
    for roles in subjects.values():
        if "change-approver" in roles and (
                "evidence-reviewer" in roles or "recovery-reviewer" in roles):
            raise ValueError("Same OIDC subject cannot both review and approve")
    # A public key is not an immutable storage service. Witness receipt must
    # be independently signed, and pinned to a distinct audit-witness key.
    witness_roster, witness_sha = _load_pinned(
        witness_roster_path, witness_roster_sha256, "audit witness trust")
    governance._keys(witness_roster, ("format", "schemaVersion", "witnessId",
                                     "ed25519PublicKey"), label="witness trust")
    if witness_roster["format"] != "cryptoscan-audit-witness-trust" or witness_roster["schemaVersion"] != VERSION:
        raise ValueError("Unsupported audit witness trust")
    witness_id = governance._id(witness_roster["witnessId"], "witness ID")
    witness_key = assurance._decode_base64(
        witness_roster["ed25519PublicKey"], 32, "audit witness public key")
    if any(witness_key == r["public"] for r in roster.values()):
        raise ValueError("Audit witness key must be independent of review signers")
    receipt, receipt_sha = governance._read_manifest(witness_receipt_path, "audit witness receipt")
    governance._keys(receipt, ("format", "schemaVersion", "systemId", "witnessId",
                              "auditHeadSha256", "signedManifestSha256",
                              "witnessedAt", "signature"), label="witness receipt")
    if receipt["format"] != "cryptoscan-audit-witness-receipt" or receipt["schemaVersion"] != VERSION:
        raise ValueError("Unsupported audit witness receipt")
    policy, _ = governance._load_policy(policy_path)
    if (receipt["systemId"] != policy["system"]["id"] or receipt["witnessId"] != witness_id
            or receipt["auditHeadSha256"] != expected_audit_head
            or receipt["signedManifestSha256"] != signed_sha):
        raise ValueError("Witness receipt is not bound to this system and audit")
    witnessed = _utc(receipt["witnessedAt"], "witnessedAt")
    if witnessed > current + datetime.timedelta(seconds=MAX_SKEW):
        raise ValueError("Witness receipt is future-dated")
    if witnessed < _utc(signed["reviews"][-1]["timestamp"], "review timestamp"):
        raise ValueError("Witness timestamp predates last signed review")
    from cryptography.exceptions import InvalidSignature
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
    try:
        Ed25519PublicKey.from_public_bytes(witness_key).verify(
            assurance._decode_base64(receipt["signature"], 64, "audit witness signature"),
            _signed_receipt_payload(receipt))
    except (InvalidSignature, ValueError) as exc:
        raise ValueError("Audit witness receipt signature invalid") from exc

    return {
        "format": "cryptoscan-enterprise-trust-verification",
        "schemaVersion": VERSION,
        "identityRegistrySha256": reg_sha,
        "oidcTrustSha256": oidc_sha,
        "oidcAssertionManifestSha256": tokens_sha,
        "reviewerIdentityBindingsVerified": len(signers),
        "keyValidityAndRevocationChecked": True,
        "subjectLevelSeparationOfDuties": "verified",
        "witnessTrustSha256": witness_sha,
        "witnessReceiptSha256": receipt_sha,
        "witnessReceiptSignatureVerified": True,
        "auditHeadMatchesSignedWitness": True,
        "limitations": [
            "OIDC ID token verification is offline: no interactive SSO, introspection, live key refresh or IdP session establishment.",
            "Reviewer registration, signer-to-subject binding and trust-pin freshness must be independently administered by the customer.",
            "An external witness signature is not proof of durable WORM storage or a trusted timestamp service.",
            "Cryptographic identity and evidence integrity do not validate the factual truth of migration reviews.",
        ],
        "migrationAuthorized": False,
        "productionActionsAllowed": False,
    }
