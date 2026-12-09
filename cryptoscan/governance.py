"""Strict, local-only policy/evidence index for non-authorizing readiness reviews.

Policy and evidence manifests are customer-authored claims, NOT independently
verified attestations or authorization to migrate. No external calls, secrets,
arbitrary file paths, Python expressions, plugins, or production changes.
"""

import datetime
import hashlib
import json
import os
import re
import stat
from collections import Counter

FORMAT_POLICY = "cryptoscan-governance-policy"
FORMAT_EVIDENCE = "cryptoscan-governance-evidence"
VERSION = "1.0.0"
MAX_BYTES = 256 * 1024
ID_PATTERN = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._:/#-]{0,127}$")

BASELINE_EVIDENCE = (
    "usage-verification",
    "dependency-compatibility",
    "recovery-rehearsal",
    "change-approval",
)
ADDITIONAL_EVIDENCE = (
    "key-custody-review",
    "crypto-module-attestation",
    "third-party-review",
    "partner-interop-test",
)
EVIDENCE_KINDS = frozenset(BASELINE_EVIDENCE + ADDITIONAL_EVIDENCE)
REQUIREMENTS = frozenset(("registered-owner", "known-criticality", "local-scope-coverage") + BASELINE_EVIDENCE + ADDITIONAL_EVIDENCE)
ENVIRONMENTS = frozenset(("production", "staging", "development", "unknown"))
CRITICALITIES = frozenset(("high", "moderate", "low", "unknown"))
EXCEPTION_REASONS = frozenset(("vendor-delay", "compatibility", "business-dependency", "other"))


def _pairs_unique(pairs):
    result = {}
    for key, val in pairs:
        if key in result:
            raise ValueError("Duplicate JSON key is not permitted")
        result[key] = val
    return result


def _reject_constant(value):
    raise ValueError("Non-finite JSON number is not permitted: " + value)


def _read_manifest(path, kind):
    if not isinstance(path, str) or not path:
        raise ValueError(kind + " path must be provided")
    try:
        info = os.lstat(path)
        if not stat.S_ISREG(info.st_mode):
            raise ValueError(kind + " must be a local regular file (not a symlink)")
        if info.st_size > MAX_BYTES:
            raise ValueError(kind + " exceeds 256 KiB limit")
        # Use O_NOFOLLOW where available to reduce symlink swap risks.
        flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0)
        fd = os.open(path, flags)
        try:
            with os.fdopen(fd, "rb") as stream:
                fd = None
                data = stream.read(MAX_BYTES + 1)
        finally:
            if fd is not None:
                os.close(fd)
    except OSError as exc:
        raise ValueError("Cannot read " + kind + " file: " + str(exc.__class__.__name__)) from exc
    if len(data) > MAX_BYTES:
        raise ValueError(kind + " exceeds 256 KiB limit")
    try:
        doc = json.loads(data.decode("utf-8"), object_pairs_hook=_pairs_unique,
                         parse_constant=_reject_constant)
    except (UnicodeError, json.JSONDecodeError) as exc:
        raise ValueError(kind + " must be strict UTF-8 JSON") from exc
    if not isinstance(doc, dict):
        raise ValueError(kind + " root must be a JSON object")
    return doc, hashlib.sha256(data).hexdigest()


def _keys(obj, required, optional=(), label="object"):
    if not isinstance(obj, dict):
        raise ValueError(label + " must be an object")
    required, allowed = set(required), set(required) | set(optional)
    missing = required - set(obj)
    extra = set(obj) - allowed
    if missing:
        raise ValueError(label + " missing fields: " + ", ".join(sorted(missing)))
    if extra:
        raise ValueError(label + " contains unsupported fields: " + ", ".join(sorted(extra)))


def _id(value, label):
    if not isinstance(value, str) or not ID_PATTERN.fullmatch(value):
        raise ValueError(label + " must be a non-empty bounded identifier (no free text/secrets)")
    return value


def _list(value, label, limit):
    if not isinstance(value, list) or len(value) > limit:
        raise ValueError(label + " must be an array of no more than " + str(limit))
    return value


def _date(value):
    if not isinstance(value, str) or not re.fullmatch(r"\d{4}-\d{2}-\d{2}", value):
        raise ValueError("exception expiry must be a YYYY-MM-DD date")
    try:
        if datetime.date.fromisoformat(value).isoformat() != value:
            raise ValueError("noncanonical expiry")
    except ValueError as exc:
        raise ValueError("exception expiry must be a valid date") from exc
    return value


def _load_policy(path):
    doc, digest = _read_manifest(path, "policy")
    _keys(doc, ("format", "schemaVersion", "id", "revision", "system"),
          ("additionalRequiredEvidence", "exceptions"), "policy")
    if doc["format"] != FORMAT_POLICY or doc["schemaVersion"] != VERSION:
        raise ValueError("Unsupported governance policy format or schemaVersion")
    _id(doc["id"], "policy.id")
    _id(doc["revision"], "policy.revision")
    system = doc["system"]
    _keys(system, ("id", "ownerId", "environment", "dataCriticality"), label="policy.system")
    _id(system["id"], "system.id")
    if system["ownerId"] is not None:
        _id(system["ownerId"], "system.ownerId")
    if not isinstance(system["environment"], str) or system["environment"] not in ENVIRONMENTS:
        raise ValueError("system.environment has an unsupported value")
    if not isinstance(system["dataCriticality"], str) or system["dataCriticality"] not in CRITICALITIES:
        raise ValueError("system.dataCriticality has an unsupported value")

    extra = _list(doc.get("additionalRequiredEvidence", []), "additionalRequiredEvidence", 20)
    if (not all(isinstance(v, str) and v in ADDITIONAL_EVIDENCE for v in extra)
            or len(set(extra)) != len(extra)):
        raise ValueError("Additional evidence kinds must be unique and in the supported allowlist")

    exceptions = _list(doc.get("exceptions", []), "exceptions", 100)
    seen = set()
    for item in exceptions:
        _keys(item, ("id", "requirementId", "reasonCategory", "ticketRef", "expiresOn"),
              ("reviewerId",), "exception")
        _id(item["id"], "exception.id")
        _id(item["requirementId"], "exception.requirementId")
        _id(item["ticketRef"], "exception.ticketRef")
        if item.get("reviewerId") is not None:
            _id(item["reviewerId"], "exception.reviewerId")
        _date(item["expiresOn"])
        if (not isinstance(item["reasonCategory"], str) or item["reasonCategory"] not in EXCEPTION_REASONS
                or item["requirementId"] not in REQUIREMENTS):
            raise ValueError("Unsupported exception control or reason")
        if item["id"] in seen:
            raise ValueError("Duplicate exception identifier")
        seen.add(item["id"])
    return doc, digest


def _load_evidence(path):
    if path is None:
        return [], None
    doc, digest = _read_manifest(path, "evidence")
    _keys(doc, ("format", "schemaVersion", "items"), label="evidence manifest")
    if doc["format"] != FORMAT_EVIDENCE or doc["schemaVersion"] != VERSION:
        raise ValueError("Unsupported evidence manifest format or schemaVersion")
    entries = _list(doc["items"], "evidence.items", 1000)
    seen = set()
    for entry in entries:
        _keys(entry, ("id", "kind", "artifactRef", "recordedBy"), label="evidence item")
        for field in ("id", "artifactRef", "recordedBy"):
            _id(entry[field], "evidence." + field)
        if not isinstance(entry["kind"], str) or entry["kind"] not in EVIDENCE_KINDS:
            raise ValueError("Unsupported evidence.kind")
        if entry["id"] in seen:
            raise ValueError("Duplicate evidence item identifier")
        seen.add(entry["id"])
    return entries, digest


def evaluate(policy_path, evidence_path, report):
    """Evaluate document completeness, not trustworthiness.

    All externally submitted records remain 'documented-unverified'. Exceptions
    do not waive any baseline policy or existing migrationAuthorization gate.
    """
    policy, policy_sha = _load_policy(policy_path)
    items, evidence_sha = _load_evidence(evidence_path)
    system = policy["system"]
    indexed = {}
    for item in items:
        indexed.setdefault(item["kind"], []).append(item["id"])

    evaluations = []
    def check(rule, result, rationale, evidence_ids=()):
        evaluations.append({
            "id": rule,
            "result": result,
            "basis": rationale,
            "evidenceIds": sorted(evidence_ids),
            "independentlyVerified": False,
        })

    if system["ownerId"]:
        check("registered-owner", "documented-unverified", "A system owner is declared by the policy author. Identity and authority were not verified.")
    else:
        check("registered-owner", "missing", "No system owner was declared.")
    if system["dataCriticality"] != "unknown":
        check("known-criticality", "documented-unverified", "Criticality is self-declared; business impact and protection requirements need independent review.")
    else:
        check("known-criticality", "missing", "Data criticality was not established.")
    if report["coverage"]["scopeCoverage"] == "no-local-gaps-observed":
        check("local-scope-coverage", "observed-local-only", "No local traversal gaps were detected; external/runtime inventory remains out of scope.")
    else:
        check("local-scope-coverage", "not-met", "File exclusions, read failures, or an empty scan prevent even local traversal coverage.")

    for kind in BASELINE_EVIDENCE + tuple(policy.get("additionalRequiredEvidence", [])):
        ids = indexed.get(kind, [])
        check(kind, "documented-unverified" if ids else "missing",
              "Evidence identifiers were supplied by the manifest; content, authorship, approvals, and authenticity were not independently validated."
              if ids else "No evidence record supplied for this required verification area.", ids)

    now = datetime.datetime.now(datetime.timezone.utc).date()
    listed_exceptions = []
    for exc in policy.get("exceptions", []):
        expires = datetime.date.fromisoformat(exc["expiresOn"])
        listed_exceptions.append({
            "id": exc["id"],
            "requirementId": exc["requirementId"],
            "expiresOn": exc["expiresOn"],
            "result": "expired" if expires < now else "pending-independent-review",
            "waivesBaselineGate": False,
        })

    counts = Counter(e["result"] for e in evaluations)
    return {
        "format": "cryptoscan-governance-evaluation",
        "schemaVersion": VERSION,
        "policy": {
            "id": policy["id"], "revision": policy["revision"],
            "schemaVersion": policy["schemaVersion"],
            "sha256": policy_sha,
        },
        "system": {
            "id": system["id"], "ownerId": system["ownerId"],
            "environment": system["environment"],
            "dataCriticality": system["dataCriticality"],
            "ownershipVerified": False,
        },
        "evidenceIndex": {
            "manifestSha256": evidence_sha,
            "itemsSupplied": len(items),
            "independentlyVerified": False,
        },
        "ruleEvaluations": evaluations,
        "exceptions": listed_exceptions,
        "summary": {
            "results": dict(sorted(counts.items())),
            "verificationRequired": True,
            "migrationAuthorized": False,
            "exceptionsOverrideGates": False,
        },
    }
