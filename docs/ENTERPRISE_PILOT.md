# Controlled Synthetic Enterprise Assurance Pilot

CryptoScan provides a repeatable local integration pilot with synthetic evidence and temporary Ed25519 signing keys. This is a test of the program's controls, NOT a production pilot, independent reviewer identity proof, HSM-backed key custody, compliance certification, or authorization to migrate customer data.

## How to run

From a reviewed checkout of the repository:

    python -m pip install -e '.[test]'
    python scripts/run_enterprise_pilot.py --json

The pilot runs in an automatically deleted temporary directory. It never connects to a remote API, touches production systems, writes private keys to disk, or saves customer data.

## What happens

1. A synthetic Python application and organization policy are created.
2. Five plain-text synthetic evidence documents represent algorithm usage, dependencies, recovery, change approval and partner interoperability. Their content does NOT prove any of those procedures occurred in a real environment.
3. Three separately generated, role-assigned Ed25519 keypairs exist in RAM for security, recovery and change reviewers. Only public keys enter the trust roster. A single simulator holds all three ephemeral keys; this is NOT real independent custody.
4. The simulator captures an exact trusted-roster SHA-256 in a separate in-memory variable. In a real enterprise, a trust authority would need to independently provision and distribute that value.
5. The simulator signs three domain-separated review statements binding the policy, evidence manifest, system ID, timestamps and artifact hashes.
6. The actual CryptoScan audit-build CLI is executed and the audit-chain head is separately retained in RAM. This simulates external anchoring but does not provide durable tamper protection.
7. The actual CryptoScan assess CLI checks signatures, evidence digests, role separation and the audit anchor. It validates the assessment against the v1.2 JSON schema and checks that all migration authorization gates remain blocked.
8. Eight adversarial checks must fail: tampered evidence document, forged signature, untrusted roster, truncated audit chain, incorrect audit head, modified policy, reviewer-role mismatch even after changing the roster hash, and an attempt to overwrite an existing audit file.
9. A final valid assessment must still pass and the original synthetic source file must remain unchanged.

## Expected summary

The --json output reports: status = passed, 3 signed reviews, 5 matched evidence artifacts, 8 rejected attack cases, migrationAuthorization = blocked, migrationReady = false and productionActionsAllowed = false.

Additional explicit flags state realIndependentKeyCustodyVerified = false and auditHeadPersistedExternally = false. The pilot must never claim otherwise.

GitHub CI runs this same pilot on Python 3.9 and 3.12. It publishes no reviewer private keys, artifacts or example tenant records. The test directory and ephemeral public-key roster are deleted after the test.

## Remaining enterprise safety gaps

Real organizations require separately administered reviewer identities, managed key registration/revocation, customer-owned HSM/KMS signing, proof of actual approval authority, independently anchored immutable audit logs, trustworthy timestamps, change-management integrations, real interoperability tests and recovery drills. This pilot validates test scaffolding only. It does not make CryptoScan safe to execute migrations or decrypt/re-encrypt customer information.

See docs/REVIEW_ASSURANCE.md for signing format, trust assumptions and security boundaries.
