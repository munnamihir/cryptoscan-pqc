# CryptoScan Enterprise Readiness Assessment — advisory preview

**Availability:** `main` development branch only until the next published release. The GitHub Action `@v1.2.0` and PyPI package `0.1.2` are unchanged.

This is a deliberately **read-only, fail-closed** discovery and migration-screening capability. It **cannot approve, execute, or validate a production cryptographic migration**. It does not migrate, re-encrypt, rotate, export, or alter cryptographic keys or customer data.

## Quick start

```bash
git clone https://github.com/munnamihir/cryptoscan-pqc.git
cd cryptoscan-pqc
python -m pip install -e '.[test]'
python -m cryptoscan assess sample_vulnerable_app -o readiness-assessment.json
```

The report contains `coverage`, `findings`, `migrationAuthorization.gates`, versioned policy metadata, and next verification actions. It can be validated offline with `docs/schemas/readiness-assessment-v1.schema.json`.

**A successful command exit code means the report was generated, NOT that a migration is ready or approved.** Every report sets `migrationAuthorization.status="blocked"`, `migrationReady=false`, and `automatedProductionChangesAllowed=false`.

## Discovery coverage: transparent, not comprehensive

The assessment walks the requested source directory. It records:

- Number of discovered, scanned, and skipped files.
- Excluded subdirectories, including `node_modules`, `.git`, build outputs, and standard scanner exclusions; note that their contents were **not scanned**.
- Unsupported extensions, symlink files/directories, invalid UTF-8, unreadable files, and files over the default 2 MiB size cap.
- Up to 100 example relative paths for exclusions. An `examplesTruncated` indicator prevents silent loss of warning counts.
- `scopeCoverage="no-local-gaps-observed"` only if no local exclusions or read errors occur; this **never** means the application's cryptography was fully inventoried.

This scan **does not** inspect application runtime behavior, endpoints, external services, platform secrets, third-party infrastructure, cloud KMS/HSM, or keys outside the supplied path. For source files the report uses relative path + line references; no raw matched code snippets or key material are exported. File paths still deserve confidential handling.

Evidence contexts are heuristic labels: `source`, `dependency`, `documentation`, `test`, `vendored`, `configuration`, and `unknown`. A source match is **reference-only evidence**, not verified usage or exposure.

## Policy and standards references

The policy `cryptoscan-pqc/enterprise-readiness-baseline@0.1.0` is an **advisory screening policy created by CryptoScan**, not a NIST-endorsed control set. Its purpose is to prevent an inventory from being mistaken for proof that migration is safe.

References used to inform the human verification checklist:

| Reference | Relevance |
| --- | --- |
| [NIST IR 8547 (2026)](https://csrc.nist.gov/pubs/ir/8547/final) | Transition planning, inventory and algorithm considerations |
| [NIST CSWP 39upd1 (2026)](https://csrc.nist.gov/pubs/cswp/39/upd1/considerations-for-achieving-crypto-agility/final) | Crypto agility and risk-aware modernization |
| [FIPS 203](https://csrc.nist.gov/pubs/fips/203/final) | ML-KEM terminology and secure implementation requirements |
| [FIPS 204](https://csrc.nist.gov/pubs/fips/204/final) | ML-DSA signature standard |
| [FIPS 205](https://csrc.nist.gov/pubs/fips/205/final) | SLH-DSA signature standard |

**This output is NOT a compliance assessment, a FIPS 140-3 validation, a NIST certification, a vulnerability scan attestation, or a determination of regulatory obligations.** Scanner knowledge entries may contain broad priority hints and algorithm strengths that require human verification against actual implementation and key parameters.

## Safety gates

The report states whether its local traversal had recorded gaps and deliberately blocks all change-authorization gates for:

1. Runtime cryptographic usage / implementation verification.
2. Owner, component dependency, client/partner and protocol compatibility.
3. Key custody, data recovery, backups, rollback and integrity testing.
4. Authorized change approval.

Even when every discovered local source file is scanned without error, the migration remains **blocked**. These gates are not user-toggleable in this preview.

## Enterprise roadmap

Before production use, add explicit per-application ownership/approval evidence, trusted plugin adapters for KMS/HSM/certificate inventories, verified dependency mapping, application compatibility requirements, protected access controls, audit logging, reproducible recovery rehearsal, and independent security review. Any eventual migration execution should be separately scoped and opt-in, behind customer-owned credentials and multi-party approvals, with staged rollout and measured rollback tests.

## Privacy and threat model

- No remote API calls or cloud upload; reports are local.
- Neither private key values nor source code excerpts are emitted.
- Relative paths, algorithm names, and assessment reports may still be sensitive.
- File extensions and regex patterns provide incomplete coverage; do not make production decisions from this report alone.
- Never upload customers' reports to public issue trackers or the public demo.

See [SECURITY.md](../SECURITY.md) for vulnerability reporting.


## Versioned governance policy and evidence indexing (P1, advisory)

This optional extension accepts **organization-authored JSON**, records policy identity/revision and SHA-256 content digests, and produces explainable rule evaluations. It **never turns externally supplied claims into verified facts**, even when they are labeled `change-approval` or include a reviewer identity.

```bash
python -m cryptoscan assess sample_vulnerable_app \
  --policy examples/enterprise-policy.json \
  --evidence examples/enterprise-evidence.json \
  -o readiness-governed.json
```

The governed report uses `schemaVersion: 1.1.0`, validated with [readiness-assessment-v1.1.schema.json](schemas/readiness-assessment-v1.1.schema.json). With no `--policy`, the original v1.0.0 report remains unchanged. Inputs are described by [enterprise-policy-v1.schema.json](schemas/enterprise-policy-v1.schema.json) and [enterprise-evidence-v1.schema.json](schemas/enterprise-evidence-v1.schema.json).

**Governance rules:** System ownership, data criticality, local scan coverage, and mandatory evidence types for runtime usage, dependencies, recovery rehearsal, and change approval. Organizations can add allowlisted requirements for crypto-module attestations, key custody, third-party review, or partner interoperability. The mandatory controls cannot be disabled through the file. Additional controls are *additive only*.

**Evidence files are indices, not evidence verification.** Each entry provides a small ID, a kind, an external tracking reference, and a submitter ID. CryptoScan **never reads the referenced documents**, verifies their authenticity, checks electronic signatures, or connects to a change-management system. The output intentionally excludes detailed notes and attachments; even provided entries remain `documented-unverified`.

**Exceptions:** Optional, dated policy exception records include a requirement, reason category and tracking reference. They are shown as `pending-independent-review` or `expired`. An exception **never bypasses a safety gate** or authorizes production changes. Missing controls remain missing.

**Safety:** Input files must be regular local files (no symlinks), strict JSON with unique keys and constrained identifiers, no more than 256 KiB each. Extra keys, unknown policy versions, unsupported evidence types and invalid dates are rejected. Private identifiers/paths/digests may be sensitive. Store the files and outputs in controlled locations; do not upload customer governance files to the public demo.

**Operational boundary:** No production credential, key, customer plaintext, deployment, migration or re-encryption is requested or modified. This is a **pre-migration review aid**, not an approved authorization service or attestation against NIST or industry standards. Independent control verification, signed records, RBAC, separation of duties and immutable audit logging are future requirements.
