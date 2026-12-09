#!/usr/bin/env python3
"""Synthetic, non-destructive end-to-end enterprise assurance pilot.

No customer data, production systems, network requests, private-key files or
persistent pilot artifacts. Three role-separated Ed25519 test keys live only
in memory; they do NOT establish independent enterprise key custody.
"""
import argparse
import base64
import hashlib
import json
from pathlib import Path
import re
import subprocess
import sys
import tempfile

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from jsonschema import Draft7Validator, FormatChecker
from cryptoscan.assurance import signing_payload

ROOT = Path(__file__).resolve().parents[1]
SCHEMA = ROOT / "docs/schemas/readiness-assessment-v1.2.schema.json"


def save(path, data):
    path.write_text(json.dumps(data, indent=2, sort_keys=True) + "\n", encoding="utf-8")


def digest(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def require(condition, message):
    if not condition:
        raise RuntimeError(message)


def cli(*args, expected=0):
    result = subprocess.run([sys.executable, "-m", "cryptoscan"] +
                            list(map(str, args)), cwd=str(ROOT),
                            capture_output=True, text=True, check=False, timeout=60)
    require(result.returncode == expected, "Unexpected CLI exit status for " + str(args[0]))
    return result


def run_pilot():
    with tempfile.TemporaryDirectory(prefix="cryptoscan-synthetic-") as tmp:
        root = Path(tmp)
        source = root / "sample.py"
        source.write_text("import hashlib\nhashlib.sha256(b'illustrative')\n"
                          "# No real RSA key exists in this project\n"
                          "rsa.generate_private_key(key_size=2048)\n", encoding="utf-8")
        source_hash = digest(source)
        evidence_root = root / "evidence-files"
        evidence_root.mkdir()
        policy_file, evidence_file = root / "policy.json", root / "evidence.json"
        roster_file, signed_file = root / "roster.json", root / "signed.json"
        audit_file, report_file = root / "audit.json", root / "report.json"
        policy = {
            "format": "cryptoscan-governance-policy", "schemaVersion": "1.0.0",
            "id": "pilot/readiness", "revision": "1.0.0",
            "system": {"id": "synthetic-app", "ownerId": "pilot-owner",
                       "environment": "staging", "dataCriticality": "high"},
            "additionalRequiredEvidence": ["partner-interop-test"],
            "exceptions": [{"id": "ex-1", "requirementId": "dependency-compatibility",
                            "reasonCategory": "compatibility", "ticketRef": "DEMO-1",
                            "expiresOn": "2099-12-31"}],
        }
        entries = [
            ("usage-1", "usage-verification"),
            ("dependency-1", "dependency-compatibility"),
            ("recovery-1", "recovery-rehearsal"),
            ("approval-1", "change-approval"),
            ("interop-1", "partner-interop-test"),
        ]
        evidence = {
            "format": "cryptoscan-governance-evidence", "schemaVersion": "1.0.0",
            "items": [{"id": eid, "kind": kind, "artifactRef": "DEMO-" + eid,
                       "recordedBy": "pilot-author"} for eid, kind in entries],
        }
        save(policy_file, policy)
        save(evidence_file, evidence)
        artifacts = []
        for eid, kind in entries:
            filename = eid + ".txt"
            file = evidence_root / filename
            file.write_text("SYNTHETIC CLAIM ONLY: " + kind +
                            "\nNo real verification or production action occurred.\n",
                            encoding="utf-8")
            artifacts.append({"evidenceId": eid, "path": filename, "sha256": digest(file)})

        # Role-specific, independently generated keys, but in one simulator
        # process. No private key is serialized or provisioned in the repo.
        principals = {
            "security-reviewer": ("evidence-reviewer", Ed25519PrivateKey.generate()),
            "recovery-reviewer": ("recovery-reviewer", Ed25519PrivateKey.generate()),
            "change-approver": ("change-approver", Ed25519PrivateKey.generate()),
        }
        roster = {"format": "cryptoscan-review-trust", "schemaVersion": "1.0.0",
                  "principals": [{
                      "id": uid, "role": role,
                      "ed25519PublicKey": base64.b64encode(
                          key.public_key().public_bytes(
                              serialization.Encoding.Raw,
                              serialization.PublicFormat.Raw)).decode("ascii")
                  } for uid, (role, key) in principals.items()]}
        save(roster_file, roster)
        pinned_hash = digest(roster_file)  # simulates out-of-band trust pin
        signed = {
            "format": "cryptoscan-signed-reviews", "schemaVersion": "1.0.0",
            "systemId": policy["system"]["id"],
            "policySha256": digest(policy_file),
            "evidenceSha256": digest(evidence_file),
            "artifacts": artifacts,
            "reviews": [
                {"id": "review-security", "action": "evidence-review",
                 "principalId": "security-reviewer",
                 "evidenceIds": ["usage-1", "dependency-1", "interop-1"],
                 "timestamp": "2026-12-09T13:00:00Z"},
                {"id": "review-recovery", "action": "recovery-review",
                 "principalId": "recovery-reviewer", "evidenceIds": ["recovery-1"],
                 "timestamp": "2026-12-09T13:01:00Z"},
                {"id": "review-change", "action": "change-review",
                 "principalId": "change-approver", "evidenceIds": ["approval-1"],
                 "timestamp": "2026-12-09T13:02:00Z"},
            ],
        }
        index = {a["evidenceId"]: a for a in artifacts}
        for review in signed["reviews"]:
            key = principals[review["principalId"]][1]
            review["signature"] = base64.b64encode(
                key.sign(signing_payload(signed, review, index))
            ).decode("ascii")
        save(signed_file, signed)
        common = [
            "--policy", policy_file, "--evidence", evidence_file,
            "--trust-roster", roster_file, "--trust-roster-sha256", pinned_hash,
            "--signed-reviews", signed_file, "--evidence-root", evidence_root,
        ]
        audit_result = cli("audit-build", *common, "--output", audit_file)
        matches = re.findall(r"\b[0-9a-f]{64}\b", audit_result.stdout)
        require(len(matches) == 1, "Expected exactly one audit head")
        head = matches[0]  # separate in-memory anchor for this simulated pilot
        audit = json.loads(audit_file.read_text(encoding="utf-8"))
        require(audit["events"][-1]["hash"] == head, "Wrong audit head")
        verification = [
            "assess", source, *common, "--audit-chain", audit_file,
            "--expected-audit-head", head, "--output", report_file,
        ]
        cli(*verification)
        assessment = json.loads(report_file.read_text(encoding="utf-8"))
        schema = json.loads(SCHEMA.read_text(encoding="utf-8"))
        errors = list(Draft7Validator(schema, format_checker=FormatChecker()).iter_errors(assessment))
        require(not errors, "Assessment schema validation failed")
        summary = assessment["assurance"]
        require(summary["summary"]["signaturesVerified"] == 3, "Signature count mismatch")
        require(summary["artifactsMatched"] == 5, "Evidence count mismatch")
        require(summary["audit"]["status"] == "head-anchored-valid", "Anchor missing")
        require(summary["separationOfDuties"] == "verified-by-distinct-trusted-keys",
                "Separation of duties did not verify")
        require(not summary["summary"]["organizationIdentityExternallyEstablished"],
                "Real-world identity cannot be inferred")
        require(not summary["summary"]["artifactTruthIndependentlyEstablished"],
                "Synthetic evidence cannot be called externally verified")
        require(assessment["migrationAuthorization"]["status"] == "blocked"
                and not assessment["summary"]["migrationReady"]
                and not assessment["summary"]["automatedProductionChangesAllowed"]
                and not assessment["governance"]["summary"]["migrationAuthorized"],
                "Migration authorization must stay blocked")
        require(all(not x["waivesBaselineGate"]
                    for x in assessment["governance"]["exceptions"]),
                "A policy exception waived a safety gate")

        # Each negative test must exit 2; restore original fixtures afterward.
        checks = {}
        def rejects(name, mutate, restore, args=None):
            try:
                mutate()
                request = args if args is not None else verification
                result = cli(*request, expected=2)
                checks[name] = result.returncode == 2
            finally:
                restore()

        document = evidence_root / "usage-1.txt"
        original = document.read_bytes()
        rejects("tampered-evidence",
                lambda: document.write_text("tampered\n", encoding="utf-8"),
                lambda: document.write_bytes(original))
        original = signed_file.read_bytes()
        def forge():
            broken = json.loads(original.decode("utf-8"))
            broken["reviews"][0]["signature"] = base64.b64encode(bytes(64)).decode("ascii")
            save(signed_file, broken)
        rejects("forged-signature", forge, lambda: signed_file.write_bytes(original))
        original_roster = roster_file.read_bytes()
        rejects("untrusted-roster",
                lambda: roster_file.write_text('{"format":"replaced"}', encoding="utf-8"),
                lambda: roster_file.write_bytes(original_roster))
        original_audit = audit_file.read_bytes()
        def truncate():
            modified = json.loads(original_audit.decode("utf-8"))
            modified["events"].pop()
            save(audit_file, modified)
        rejects("truncated-audit", truncate,
                lambda: audit_file.write_bytes(original_audit))
        rejects("wrong-audit-head", lambda: None, lambda: None,
                ["assess", source, *common, "--audit-chain", audit_file,
                 "--expected-audit-head", "f" * 64,
                 "--output", root / "rejected-head.json"])
        original_policy = policy_file.read_bytes()
        def revise():
            amended = json.loads(original_policy.decode("utf-8"))
            amended["revision"] = "2.0.0"
            save(policy_file, amended)
        rejects("modified-policy", revise,
                lambda: policy_file.write_bytes(original_policy))
        # Re-pin a tampered roster to ensure the role check (not just pin
        # mismatch) rejects an unauthorized reviewer role.
        altered_roster = json.loads(original_roster.decode("utf-8"))
        altered_roster["principals"][0]["role"] = "change-approver"
        save(roster_file, altered_roster)
        altered_pin = digest(roster_file)
        roster_file.write_bytes(original_roster)
        changed = list(common)
        pin_index = changed.index("--trust-roster-sha256") + 1
        changed[pin_index] = altered_pin
        rejects("role-mismatch",
                lambda: save(roster_file, altered_roster),
                lambda: roster_file.write_bytes(original_roster),
                ["assess", source, *changed, "--audit-chain", audit_file,
                 "--expected-audit-head", head,
                 "--output", root / "rejected-role.json"])
        checks["audit-overwrite-refused"] = cli(
            "audit-build", *common, "--output", audit_file, expected=2
        ).returncode == 2
        require(audit_file.read_bytes() == original_audit, "Original audit overwritten")
        require(len(checks) == 8 and all(checks.values()), "Negative checks incomplete")
        cli(*verification)  # confirm integrity restored
        require(digest(source) == source_hash, "Source was unexpectedly modified")
        require(not any(p.suffix in (".key", ".pem") for p in root.rglob("*")),
                "A test private key was serialized")
        return {
            "format": "cryptoscan-synthetic-enterprise-pilot",
            "status": "passed",
            "syntheticDataOnly": True,
            "ephemeralInMemorySigningKeys": True,
            "realIndependentKeyCustodyVerified": False,
            "trustRosterPinSimulated": True,
            "auditHeadPersistedExternally": False,
            "signedReviewsVerified": 3,
            "artifactDigestsVerified": 5,
            "auditHeadValidated": True,
            "schemaValidated": True,
            "negativeChecks": checks,
            "negativeChecksPassed": len(checks),
            "sourceUnchanged": True,
            "migrationAuthorization": "blocked",
            "migrationReady": False,
            "productionActionsAllowed": False,
            "customerDataAccessed": False,
            "productionSystemsTouched": False,
            "limitation": "Simulator of cryptographic and approval checks, NOT real independent identity, evidence truth, or operational approval.",
        }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--json", action="store_true")
    options = parser.parse_args()
    try:
        result = run_pilot()
    except Exception as exc:
        print("Synthetic enterprise pilot failed: " + str(exc), file=sys.stderr)
        return 1
    if options.json:
        print(json.dumps(result, indent=2, sort_keys=True))
    else:
        print("Synthetic pilot passed: 3 signed reviews, 5 evidence files, "
              "8 rejection checks; production migration remains blocked.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
