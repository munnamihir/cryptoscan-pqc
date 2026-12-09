"""Offline Ed25519 review verification, trusted roles and anchored audit chains.

All verified signatures are *claims about evidence*, not a verification of
cryptographic deployments or an authorization to change any customer system.
Public-key trust must be provisioned and SHA-256-pinned outside the repo.
"""

import base64
import binascii
import datetime
import hashlib
import json
import os
import re
import stat
from pathlib import PurePosixPath

from . import governance

FORMAT_ROSTER = "cryptoscan-review-trust"
FORMAT_ATTESTATIONS = "cryptoscan-signed-reviews"
FORMAT_AUDIT = "cryptoscan-review-audit"
VERSION = "1.0.0"
DIGEST = re.compile(r"^[0-9a-f]{64}$")
ZERO = "0" * 64
ROLES = {
    "evidence-review": "evidence-reviewer",
    "recovery-review": "recovery-reviewer",
    "change-review": "change-approver",
}
REQUIRED_KIND = {
    "evidence-review": None,
    "recovery-review": "recovery-rehearsal",
    "change-review": "change-approval",
}
MAX_ARTIFACT_BYTES = 16 * 1024 * 1024
MAX_ARTIFACTS = 200
MAX_REVIEWS = 200


def canonical(value):
    """Fixed UTF-8 JSON encoding for signers and verifiers, without floats."""
    return json.dumps(value, sort_keys=True, separators=(",", ":"),
                      ensure_ascii=True, allow_nan=False).encode("utf-8")


def _digest(text, label):
    if not isinstance(text, str) or not DIGEST.fullmatch(text):
        raise ValueError(label + " must be lowercase SHA-256 hex")
    return text


def _decode_base64(value, size, label):
    if not isinstance(value, str) or len(value) > 160:
        raise ValueError(label + " must be bounded base64")
    try:
        decoded = base64.b64decode(value, validate=True)
    except (binascii.Error, ValueError) as exc:
        raise ValueError("Invalid " + label + " encoding") from exc
    if len(decoded) != size:
        raise ValueError("Unexpected " + label + " length")
    return decoded


def _timestamp(value):
    if not isinstance(value, str) or len(value) > 40 or not value.endswith("Z"):
        raise ValueError("Review timestamp must be canonical UTC RFC3339")
    try:
        dt = datetime.datetime.strptime(value, "%Y-%m-%dT%H:%M:%SZ")
    except ValueError as exc:
        raise ValueError("Review timestamp must be UTC seconds") from exc
    if dt.strftime("%Y-%m-%dT%H:%M:%SZ") != value:
        raise ValueError("Noncanonical review timestamp")
    return value


def _artifact_bytes(root, relative):
    """Read a local, bounded regular evidence document, never following symlinks.

    Uses directory-relative O_NOFOLLOW traversal on POSIX; without
    O_NOFOLLOW, reject verification instead of trusting potentially moving
    symlinks. Opening the root itself does not follow a symlink.
    """
    if not isinstance(relative, str) or len(relative) > 350:
        raise ValueError("Artifact path is invalid")
    parts = relative.split("/")
    if (not parts or any(p in ("", ".", "..") for p in parts)
            or relative.startswith("/") or "\\" in relative
            or any("\x00" in p or ":" in p for p in parts)):
        raise ValueError("Artifact paths must be safe relative paths")
    if not hasattr(os, "O_NOFOLLOW") or not hasattr(os, "O_DIRECTORY"):
        raise ValueError("Secure artifact traversal is unsupported on this platform")
    if not isinstance(root, str) or not root:
        raise ValueError("An evidence root is required")
    opened = []
    try:
        dir_fd = os.open(root, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
        opened.append(dir_fd)
        for segment in parts[:-1]:
            dir_fd = os.open(segment, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=dir_fd)
            opened.append(dir_fd)
        file_fd = os.open(parts[-1], os.O_RDONLY | os.O_NOFOLLOW | getattr(os, "O_NONBLOCK", 0), dir_fd=dir_fd)
        opened.append(file_fd)
        info = os.fstat(file_fd)
        if not stat.S_ISREG(info.st_mode):
            raise ValueError("Evidence artifact must be a regular file")
        if info.st_size > MAX_ARTIFACT_BYTES:
            raise ValueError("Evidence artifact is larger than 16 MiB")
        with os.fdopen(os.dup(file_fd), "rb") as stream:
            data = stream.read(MAX_ARTIFACT_BYTES + 1)
        if len(data) > MAX_ARTIFACT_BYTES:
            raise ValueError("Evidence artifact exceeds 16 MiB")
        return data
    except OSError as exc:
        raise ValueError("Cannot read evidence artifact securely: " + exc.__class__.__name__) from exc
    finally:
        for fd in reversed(opened):
            os.close(fd)


def _load_roster(path, expected_sha):
    _digest(expected_sha, "trusted roster SHA-256")
    roster, actual_sha = governance._read_manifest(path, "trusted public-key roster")
    if actual_sha != expected_sha:
        raise ValueError("Trusted public-key roster SHA-256 mismatch")
    governance._keys(roster, ("format", "schemaVersion", "principals"), label="trusted roster")
    if roster["format"] != FORMAT_ROSTER or roster["schemaVersion"] != VERSION:
        raise ValueError("Unsupported trusted public-key roster")
    entries = governance._list(roster["principals"], "trusted principals", 100)
    principals = {}
    for entry in entries:
        governance._keys(entry, ("id", "role", "ed25519PublicKey"), label="trusted principal")
        identifier = governance._id(entry["id"], "trusted principal.id")
        role = entry["role"]
        if not isinstance(role, str) or role not in ROLES.values():
            raise ValueError("Unsupported trusted principal role")
        if identifier in principals:
            raise ValueError("Duplicate trusted principal")
        public = _decode_base64(entry["ed25519PublicKey"], 32, "Ed25519 public key")
        principals[identifier] = {"role": role, "public": public}
    if not principals:
        raise ValueError("Trusted public-key roster is empty")
    return principals, actual_sha


def _validate_reviews(path, policy_sha, evidence_sha, system_id, evidence_items):
    doc, manifest_sha = governance._read_manifest(path, "signed reviews")
    governance._keys(doc, ("format", "schemaVersion", "policySha256", "evidenceSha256",
                           "systemId", "artifacts", "reviews"), label="signed reviews")
    if doc["format"] != FORMAT_ATTESTATIONS or doc["schemaVersion"] != VERSION:
        raise ValueError("Unsupported signed-review manifest")
    if doc["policySha256"] != policy_sha or doc["evidenceSha256"] != evidence_sha or doc["systemId"] != system_id:
        raise ValueError("Signed reviews do not match current system/policy/evidence")
    ids = {entry["id"]: entry for entry in evidence_items}
    artifacts = {}
    for item in governance._list(doc["artifacts"], "signed-review artifacts", MAX_ARTIFACTS):
        governance._keys(item, ("evidenceId", "path", "sha256"), label="review artifact")
        eid = governance._id(item["evidenceId"], "artifact.evidenceId")
        if eid not in ids or eid in artifacts:
            raise ValueError("Unknown or duplicate evidence artifact ID")
        _digest(item["sha256"], "artifact digest")
        if not isinstance(item["path"], str) or not item["path"]:
            raise ValueError("Artifact path must be a relative path")
        artifacts[eid] = item
    seen = set()
    reviews = governance._list(doc["reviews"], "signed reviews", MAX_REVIEWS)
    for review in reviews:
        governance._keys(review, ("id", "action", "principalId", "evidenceIds", "timestamp", "signature"),
                         label="signed review")
        governance._id(review["id"], "review.id")
        governance._id(review["principalId"], "review.principalId")
        if review["id"] in seen:
            raise ValueError("Duplicate signed review")
        seen.add(review["id"])
        if not isinstance(review["action"], str) or review["action"] not in ROLES:
            raise ValueError("Unrecognized review action")
        _timestamp(review["timestamp"])
        referenced = governance._list(review["evidenceIds"], "review.evidenceIds", 100)
        if not referenced or any(not isinstance(v, str) or v not in artifacts for v in referenced) or len(set(referenced)) != len(referenced):
            raise ValueError("Signed review must reference unique verified evidence artifacts")
        if REQUIRED_KIND[review["action"]] and not any(
            ids[eid]["kind"] == REQUIRED_KIND[review["action"]] for eid in referenced
        ):
            raise ValueError("Signed review lacks required evidence kind")
        _decode_base64(review["signature"], 64, "Ed25519 signature")
    return doc, artifacts, manifest_sha


def signing_payload(doc, review, artifacts):
    """Public, deterministic format for an independently implemented signer."""
    claim = {k: review[k] for k in ("id", "action", "principalId", "evidenceIds", "timestamp")}
    digests = [{"evidenceId": eid, "sha256": artifacts[eid]["sha256"]}
               for eid in sorted(review["evidenceIds"])]
    return canonical({
        "domain": "cryptoscan-pqc/offline-review/1.0.0",
        "policySha256": doc["policySha256"],
        "evidenceSha256": doc["evidenceSha256"],
        "systemId": doc["systemId"],
        "review": claim,
        "artifactDigests": digests,
    })


def audit_payload(sequence, previous_hash, review):
    return {
        "sequence": sequence,
        "previousHash": previous_hash,
        "reviewId": review["id"],
        "principalId": review["principalId"],
        "action": review["action"],
        "timestamp": review["timestamp"],
        "signatureSha256": hashlib.sha256(
            _decode_base64(review["signature"], 64, "signature")
        ).hexdigest(),
    }


def audit_hash(payload):
    return hashlib.sha256(b"cryptoscan-audit/1.0.0\n" + canonical(payload)).hexdigest()


def build_audit(reviews):
    """Deterministically build an audit chain tied to signed review records.

    It must be anchored externally to detect whole-history replacement.
    """
    events = []
    head = ZERO
    for sequence, review in enumerate(reviews, 1):
        event = audit_payload(sequence, head, review)
        event["hash"] = audit_hash(event)
        head = event["hash"]
        events.append(event)
    return {"format": FORMAT_AUDIT, "schemaVersion": VERSION, "events": events}


def _check_audit(path, reviews, expected_head):
    chain, chain_sha = governance._read_manifest(path, "audit chain")
    governance._keys(chain, ("format", "schemaVersion", "events"), label="audit chain")
    if chain["format"] != FORMAT_AUDIT or chain["schemaVersion"] != VERSION:
        raise ValueError("Unsupported audit chain")
    events = governance._list(chain["events"], "audit events", MAX_REVIEWS)
    if len(events) != len(reviews):
        raise ValueError("Audit chain must cover all signed review records")
    head = ZERO
    for idx, (event, review) in enumerate(zip(events, reviews), 1):
        governance._keys(event, ("sequence", "previousHash", "reviewId", "principalId",
                                 "action", "timestamp", "signatureSha256", "hash"),
                         label="audit event")
        expected = audit_payload(idx, head, review)
        if any(event.get(k) != v for k, v in expected.items()):
            raise ValueError("Audit event does not match signed reviews / chain order")
        _digest(event["hash"], "audit event hash")
        if event["hash"] != audit_hash(expected):
            raise ValueError("Audit chain integrity verification failed")
        head = event["hash"]
    if expected_head:
        _digest(expected_head, "expected trusted audit head")
        if expected_head != head:
            raise ValueError("Trusted audit head does not match current chain")
    return {"status": "head-anchored-valid" if expected_head else "unanchored-chain-valid",
            "headSha256": head, "chainSha256": chain_sha,
            "events": len(events), "externallyAnchored": bool(expected_head),
            "note": "External head must be held independently to detect rollback/replacement. "
                    "A locally editable chain alone is not an immutable audit log."}


def verify(policy_path, evidence_path, trust_path, trust_sha,
           signed_path, evidence_root, audit_path=None, expected_head=None):
    """Verify signatures, artifact digests and role separation. Never authorize."""
    if not all([policy_path, evidence_path, trust_path, trust_sha, signed_path, evidence_root]):
        raise ValueError("Signed verification requires policy, evidence, trusted roster/hash, signed reviews and evidence root")
    if expected_head and not audit_path:
        raise ValueError("An expected audit head requires an audit chain")
    try:
        from cryptography.exceptions import InvalidSignature
        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
    except ImportError as exc:
        raise ValueError("Install CryptoScan with the enterprise extra: pip install -e '.[enterprise]'") from exc
    policy, policy_sha = governance._load_policy(policy_path)
    evidence, evidence_sha = governance._load_evidence(evidence_path)
    if evidence_sha is None:
        raise ValueError("A non-empty evidence manifest is required for signed verification")
    roster, roster_sha = _load_roster(trust_path, trust_sha)
    doc, artifacts, manifest_sha = _validate_reviews(
        signed_path, policy_sha, evidence_sha, policy["system"]["id"], evidence)
    indexed = {item["id"]: item for item in evidence}
    checked = {}
    for eid, artifact in artifacts.items():
        actual = hashlib.sha256(_artifact_bytes(evidence_root, artifact["path"])).hexdigest()
        if actual != artifact["sha256"]:
            raise ValueError("Artifact digest mismatch for evidence ID " + eid)
        checked[eid] = actual
    results = []
    signers = {}
    for review in doc["reviews"]:
        signer = roster.get(review["principalId"])
        if signer is None or signer["role"] != ROLES[review["action"]]:
            raise ValueError("Review signer not trusted for requested role")
        if review["principalId"] in {
            indexed[eid]["recordedBy"] for eid in review["evidenceIds"]
        }:
            raise ValueError("Reviewer cannot verify their own submitted evidence")
        sig = _decode_base64(review["signature"], 64, "Ed25519 signature")
        try:
            Ed25519PublicKey.from_public_bytes(signer["public"]).verify(
                sig, signing_payload(doc, review, artifacts)
            )
        except (InvalidSignature, ValueError) as exc:
            raise ValueError("Signed review failed Ed25519 verification") from exc
        signers.setdefault(review["action"], set()).add(review["principalId"])
        results.append({
            "id": review["id"], "principalId": review["principalId"],
            "role": signer["role"], "action": review["action"],
            "evidenceIds": sorted(review["evidenceIds"]),
            "signatureValid": True, "roleVerifiedAgainstRoster": True,
            "evidenceArtifactDigestsMatched": True,
            "claimContentIndependentlyValidated": False,
        })
    reviewers = signers.get("evidence-review", set()) | signers.get("recovery-review", set())
    approvers = signers.get("change-review", set())
    if reviewers & approvers:
        raise ValueError("Separation of duties violated by reviewer and approver")
    if not reviewers or not approvers:
        raise ValueError("Independent reviewer and change-approver signatures are both required")
    if not doc["reviews"]:
        raise ValueError("Signed-review manifest contains no reviews")
    audit = _check_audit(audit_path, doc["reviews"], expected_head) if audit_path else {
        "status": "not-provided", "headSha256": None,
        "chainSha256": None, "events": 0, "externallyAnchored": False,
        "note": "No audit chain was provided. Signature verification alone cannot detect review-record deletion."
    }
    return {
        "format": "cryptoscan-review-assurance",
        "schemaVersion": VERSION,
        "trustedRosterSha256": roster_sha,
        "signedManifestSha256": manifest_sha,
        "artifactsMatched": len(checked),
        "signedReviews": results,
        "separationOfDuties": "verified-by-distinct-trusted-keys",
        "audit": audit,
        "summary": {
            "signaturesVerified": len(results),
            "artifactIntegrityVerified": True,
            "signerRolesVerifiedAgainstPinnedRoster": True,
            "organizationIdentityExternallyEstablished": False,
            "artifactTruthIndependentlyEstablished": False,
            "migrationAuthorized": False,
            "productionActionsAllowed": False,
        }
    }
