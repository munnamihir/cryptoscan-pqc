# Offline Signed Reviews and Audit Verification

This is a pre-migration governance preview, not a production authorization service. The implementation follows separation-of-duties and audit-protection concepts such as NIST SP 800-53 AC-5 and AU-9; it does not establish compliance or NIST certification.

## Security boundaries
- The normal scan and readiness assessment remain dependency-free. Signed assurance requires the optional cryptography package: run pip install -e '.[enterprise,test]'.
- CryptoScan verifies Ed25519 signatures, evidence-document SHA-256 digests, signer roles from a separately trusted public-key roster, and a sequential hash-chained audit if supplied. It NEVER creates or stores private signing keys.
- The exact public-key roster file must match a SHA-256 digest acquired out of band and supplied via --trust-roster-sha256. A user who trusts an attacker-controlled roster and its hash is not protected from forged reviewer identities.
- Evidence-reviewer and change-approver must be different principals. A reviewer cannot review their own submitted evidence. These checks establish role separation within the declared roster, not independently proven real-world identities or executive authority.
- Signatures authenticate a claim and bind the claim to exact policy, evidence-manifest and evidence-document bytes. They cannot prove that source evidence or a change-management ticket is truthful, comprehensive or applicable to production. Thus all migration approval gates remain blocked.
- Evidence documents must be within a customer-controlled directory, no symlinks, no parent-directory traversal, and at most 16 MiB each. Only digests leave the verification routine; do not place customer plaintext or private keys in the evidence directory.

## Command-line verification

    python -m cryptoscan assess ./sample_vulnerable_app \
      --policy ./policy.json --evidence ./evidence.json \
      --evidence-root ./review-documents \
      --trust-roster ./trusted/roster.json \
      --trust-roster-sha256 "<trusted-sha256>" \
      --signed-reviews ./signed-reviews.json \
      -o reviewed-readiness.json

The resulting report uses readiness schemaVersion 1.2.0 and includes a signed assurance summary. Every result retains migrationReady=false, migrationAuthorization.status=blocked, and automatedProductionChangesAllowed=false. The absence of the signed-review inputs keeps the previously released 1.0.0 / 1.1.0 output formats unchanged.

Input schemas: review-trust-v1.schema.json, signed-reviews-v1.schema.json. Output schema: readiness-assessment-v1.2.schema.json.

## How to prepare signed reviews

The customer provisions 32-byte Ed25519 public keys, encoded with standard base64, in a local trusted roster. Each principal has exactly one role: evidence-reviewer, recovery-reviewer, or change-approver. Keep the private keys in customer-owned signing software or HSM/KMS. Never commit keys or transmit them to CryptoScan.

Create a signed-reviews manifest whose policySha256 and evidenceSha256 values are SHA-256 digests of the exact manifest file bytes, and whose systemId matches the policy. Each artifact has evidenceId, a relative path and a SHA-256 digest of the artifact bytes. Each review includes id, action (evidence-review, recovery-review or change-review), principalId, a nonempty list of evidenceIds, canonical UTC timestamp, and base64 signature.

Call cryptoscan.assurance.signing_payload(manifest, review_without_signature, artifacts_index) to produce the canonical message to sign. The message contains domain cryptoscan-pqc/offline-review/1.0.0, policy SHA-256, evidence SHA-256, system ID, review identifiers and timestamps, and SHA-256 digests of referenced artifacts. Exact serialization: sorted JSON object keys, no spaces, ASCII JSON escaping, UTF-8, no floating-point NaN values. Sign with Ed25519 in customer-controlled signing software. The signature is 64 raw bytes, base64 encoded.

The reviewer role must match the signed action, recovery review must contain a recovery-rehearsal item, and change review must contain a change-approval item. All evidence document digests must match. Signature failures or unknown roles cause a nonzero exit.

## Build and verify local audit hashes

After signed reviews have passed verification, build a new local audit chain:

    python -m cryptoscan audit-build \
      --policy ./policy.json --evidence ./evidence.json \
      --trust-roster ./trusted/roster.json \
      --trust-roster-sha256 "<trusted-sha256>" \
      --signed-reviews ./signed-reviews.json \
      --evidence-root ./review-documents \
      -o ./audit-chain.json

This command refuses to overwrite existing files and prints a head SHA-256. Store the head independently, outside the editable chain directory. Then verify the chain during assessment:

    --audit-chain ./audit-chain.json --expected-audit-head "<independently-saved-head>"

Without an independently retained audit head, it is impossible to detect coordinated replacement or rollback of both the review records and the audit file. A hash chain alone is NOT an immutable audit log, trusted timestamp or nonrepudiation guarantee.

## Operational limitations

For production-grade identity governance and auditability we still need independently administered identities, managed key rotation and revocation, SSO/OIDC, immutable/WORM storage, trusted timestamps, policy publication controls, and independent security review. No customer data or cryptographic keys are migrated, changed or rotated by these commands.
