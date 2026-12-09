"""Read-only, evidence-led cryptographic migration readiness assessment.

A screening artifact, NOT NIST compliance certification, migration approval, or
evidence that a system is quantum-safe. Never reads, modifies, or rotates keys.
"""

import datetime
from collections import Counter
from pathlib import PurePosixPath

from . import __version__
from .knowledge import lookup
from .registry import registry_name
from .scanner import scan_with_coverage

POLICY_ID = "cryptoscan-pqc/enterprise-readiness-baseline"
POLICY_VERSION = "0.1.0"
REPORT_VERSION = "1.0.0"

REFERENCES = [
    {
        "id": "NIST-IR-8547",
        "title": "Transition to Post-Quantum Cryptography Standards",
        "url": "https://csrc.nist.gov/pubs/ir/8547/final",
        "role": "migration-transition-context",
    },
    {
        "id": "NIST-CSWP-39-UPD1",
        "title": "Considerations for Achieving Crypto Agility: Strategies and Practices",
        "url": "https://csrc.nist.gov/pubs/cswp/39/upd1/considerations-for-achieving-crypto-agility/final",
        "role": "crypto-agility-context",
    },
    {
        "id": "FIPS-203",
        "title": "Module-Lattice-Based Key-Encapsulation Mechanism Standard",
        "url": "https://csrc.nist.gov/pubs/fips/203/final",
        "role": "ML-KEM-terminology",
    },
    {
        "id": "FIPS-204",
        "title": "Module-Lattice-Based Digital Signature Standard",
        "url": "https://csrc.nist.gov/pubs/fips/204/final",
        "role": "ML-DSA-terminology",
    },
    {
        "id": "FIPS-205",
        "title": "Stateless Hash-Based Digital Signature Standard",
        "url": "https://csrc.nist.gov/pubs/fips/205/final",
        "role": "SLH-DSA-terminology",
    },
]

SOURCE_EXTENSIONS = {
    ".py", ".js", ".ts", ".jsx", ".tsx", ".java", ".go", ".c", ".h",
    ".cpp", ".cc", ".cs", ".rb", ".php", ".rs",
}
CONFIG_EXTENSIONS = {".pem", ".crt", ".cer", ".conf", ".cfg", ".ini", ".yaml", ".yml"}
DEPENDENCY_FILES = {
    "package.json", "package-lock.json", "yarn.lock", "pnpm-lock.yaml",
    "poetry.lock", "pipfile.lock", "requirements.txt", "go.mod", "go.sum",
    "cargo.lock", "composer.lock", "pom.xml", "packages.lock.json",
}
TEST_MARKERS = {"test", "tests", "__tests__", "fixtures", "spec", "specs"}
VENDOR_MARKERS = {"vendor", "third_party", "third-party", "external"}
DOCUMENTATION_MARKERS = {"docs", "doc", "documentation"}


def evidence_context(relative_path: str) -> str:
    """Classify textual references conservatively; this is NOT usage evidence."""
    path = relative_path.replace("\\", "/").lower()
    parts = PurePosixPath(path).parts
    name = PurePosixPath(path).name
    if any(p in VENDOR_MARKERS for p in parts):
        return "vendored"
    if any(p in TEST_MARKERS for p in parts) or name.startswith(("test_", "spec_")) or name.endswith(("_test.py", ".test.js", ".spec.ts")):
        return "test"
    if name in DEPENDENCY_FILES or name.endswith((".lock", ".deps.json")):
        return "dependency"
    if any(p in DOCUMENTATION_MARKERS for p in parts) or PurePosixPath(path).suffix in {".md", ".rst", ".txt"}:
        return "documentation"
    if PurePosixPath(path).suffix in SOURCE_EXTENSIONS:
        return "source"
    if PurePosixPath(path).suffix in CONFIG_EXTENSIONS:
        return "configuration"
    return "unknown"


def _review_actions(algo_key, status):
    """Decision support only; never a replacement deployment prescription."""
    actions = [
        "Confirm whether the reference is executed, deployed, or historical.",
        "Identify the owning service and the cryptographic purpose (signing, key exchange, storage, etc.).",
        "Verify the actual algorithm variant, key parameters, libraries, and data lifetime.",
        "Validate integration dependencies, client compatibility, and applicable cryptographic-module requirements.",
        "Prepare an approved change plan with tested data recovery, rollback, and post-cutover verification.",
    ]
    if status in ("vulnerable", "broken_classical"):
        actions.insert(0, "Prioritize manual investigation of this potential migration candidate.")
    if algo_key in ("rsa", "ecc", "aes", "ml-kem", "ml-dsa", "slh-dsa"):
        actions.insert(1, "The detected token is underspecified; do not infer a replacement scheme or parameter set.")
    return actions


def assess(target: str, max_file_bytes: int = 2 * 1024 * 1024,
           policy_path=None, evidence_path=None,
           trust_roster_path=None, trust_roster_sha256=None,
           signed_reviews_path=None, evidence_root=None,
           audit_chain_path=None, expected_audit_head=None,
           identity_registry_path=None, identity_registry_sha256=None,
           oidc_trust_path=None, oidc_trust_sha256=None, id_tokens_path=None,
           witness_roster_path=None, witness_roster_sha256=None,
           witness_receipt_path=None):
    """Generate a report with all migration-authorization gates blocked.

    The current product has no verification, customer-policy approval,
    interoperability testing, key management or rollback execution controls.
    Therefore the assessment must NEVER mark a target migration-ready.
    """
    if evidence_path and not policy_path:
        raise ValueError("An evidence manifest requires --policy")
    enterprise_requested = any([
        identity_registry_path, identity_registry_sha256,
        oidc_trust_path, oidc_trust_sha256, id_tokens_path,
        witness_roster_path, witness_roster_sha256, witness_receipt_path,
    ])
    if enterprise_requested and not all([
        policy_path, evidence_path, trust_roster_path, trust_roster_sha256,
        signed_reviews_path, evidence_root, audit_chain_path,
        expected_audit_head, identity_registry_path, identity_registry_sha256,
        oidc_trust_path, oidc_trust_sha256, id_tokens_path,
        witness_roster_path, witness_roster_sha256, witness_receipt_path,
    ]):
        raise ValueError("Enterprise trust requires all pinned identity, OIDC, review and audit-witness inputs")
    assurance_requested = any([trust_roster_path, trust_roster_sha256, signed_reviews_path,
                               evidence_root, audit_chain_path, expected_audit_head])
    if assurance_requested and not all([policy_path, evidence_path, trust_roster_path,
                                        trust_roster_sha256, signed_reviews_path, evidence_root]):
        raise ValueError("Signed assurance requires a policy, evidence manifest, trust roster and SHA, signed reviews, and evidence root")
    findings, coverage = scan_with_coverage(target, max_file_bytes=max_file_bytes)
    records = []
    all_contexts = Counter()
    risk_candidates = 0
    for finding in findings:
        algo = lookup(finding.algo_key)
        status = algo.quantum_status if algo else "unknown"
        designation = registry_name(finding.algo_key)
        context_counts = Counter(evidence_context(o.path) for o in finding.occurrences)
        all_contexts.update(context_counts)
        if status in ("vulnerable", "broken_classical"):
            risk_candidates += 1
        records.append({
            "id": "crypto/algorithm/" + finding.algo_key,
            "name": algo.name if algo else finding.algo_key,
            "primitive": algo.primitive if algo else "unknown",
            "registryFamily": designation.family if designation else None,
            "parameterSetIdentifier": designation.parameter_set_identifier if designation else None,
            "classification": status,
            "candidateForReview": status in ("vulnerable", "broken_classical", "review", "unknown"),
            "evidenceConfidence": "reference-only",
            "activeUseVerified": False,
            "implementationVerified": False,
            "occurrenceCount": len(finding.occurrences),
            "contexts": dict(sorted(context_counts.items())),
            # No snippets: only relative paths and line numbers leave the scanner.
            "locations": [{"path": o.path, "line": o.line,
                           "context": evidence_context(o.path)} for o in finding.occurrences],
            "requiredVerification": _review_actions(finding.algo_key, status),
        })

    scope_ok = coverage["scopeCoverage"] == "no-local-gaps-observed"
    gates = [
        {
            "id": "scope-coverage",
            "status": "passed" if scope_ok else "blocked",
            "reason": "All reachable discovered files were processed, but external runtime/dependency coverage remains unverified."
            if scope_ok else "Requested local traversal has skipped, excluded, unreadable, or zero scanned files.",
        },
        {
            "id": "active-cryptographic-use",
            "status": "blocked",
            "reason": "Source pattern matching cannot confirm runtime use, key custody, cryptographic purpose, or actual deployment.",
        },
        {
            "id": "asset-dependencies-and-compatibility",
            "status": "blocked",
            "reason": "No verified application owner, protocol negotiation, downstream clients, or partner compatibility evidence.",
        },
        {
            "id": "key-and-data-recovery",
            "status": "blocked",
            "reason": "No validated key lifecycle, recoverable backups, integrity checks, or rollback/recovery tests.",
        },
        {
            "id": "authorized-change-approval",
            "status": "blocked",
            "reason": "No customer-owned human authorization or approved production change window.",
        },
    ]
    assessment = {
        "format": "cryptoscan-readiness-assessment",
        "schemaVersion": REPORT_VERSION,
        "createdAt": datetime.datetime.now(datetime.timezone.utc).isoformat(timespec="seconds"),
        "tool": {"name": "cryptoscan-pqc", "version": __version__},
        "policy": {
            "id": POLICY_ID,
            "version": POLICY_VERSION,
            "kind": "advisory-screening",
            "references": REFERENCES,
            "nistCertified": False,
            "complianceDetermination": False,
        },
        "scope": {
            "type": coverage["targetKind"],
            "coverageLimitations": [
                "Only the supplied local path is scanned; runtime traffic, external KMS/HSM, cloud resources, and unprovided repositories are out of scope.",
                "Scanner matches algorithm references, not provable implementation behavior.",
                "Directory exclusions, unsupported files, and decoding failures affect completeness.",
            ],
        },
        "coverage": coverage,
        "summary": {
            "algorithmGroups": len(records),
            "migrationReviewCandidates": risk_candidates,
            "evidenceContexts": dict(sorted(all_contexts.items())),
            "migrationReady": False,
            "status": "manual-verification-required",
            "automatedProductionChangesAllowed": False,
        },
        "migrationAuthorization": {
            "status": "blocked",
            "reason": "CryptoScan cannot authorize cryptographic migration, changes to keys, or customer data.",
            "gates": gates,
        },
        "findings": records,
    }
    if policy_path:
        from .governance import evaluate
        assessment["governance"] = evaluate(policy_path, evidence_path, assessment)
        assessment["schemaVersion"] = "1.1.0"
    if assurance_requested:
        from .assurance import verify
        assessment["assurance"] = verify(
            policy_path, evidence_path, trust_roster_path, trust_roster_sha256,
            signed_reviews_path, evidence_root, audit_chain_path, expected_audit_head)
        assessment["schemaVersion"] = "1.2.0"
    if enterprise_requested:
        from .enterprise_trust import verify_identity_and_witness
        assessment["enterpriseTrust"] = verify_identity_and_witness(
            policy_path=policy_path, evidence_path=evidence_path,
            trust_roster_path=trust_roster_path,
            trust_roster_sha256=trust_roster_sha256,
            signed_reviews_path=signed_reviews_path, evidence_root=evidence_root,
            audit_chain_path=audit_chain_path, expected_audit_head=expected_audit_head,
            identity_registry_path=identity_registry_path,
            identity_registry_sha256=identity_registry_sha256,
            oidc_trust_path=oidc_trust_path, oidc_trust_sha256=oidc_trust_sha256,
            id_tokens_path=id_tokens_path, witness_roster_path=witness_roster_path,
            witness_roster_sha256=witness_roster_sha256,
            witness_receipt_path=witness_receipt_path,
        )
        assessment["schemaVersion"] = "1.3.0"
    return assessment
