# Enterprise Identity, Reviewer Key Lifecycle and Audit Witness — Offline Preview

This module adds a **read-only verification boundary**, not a customer SSO product, interactive OpenID Connect login flow, managed KMS/HSM signing, regulatory determination, or external immutable audit service.

The implementation is informed by OpenID Connect Core ID-token validation (issuer, audience, subject, nonce, signature and expiry) and NIST SP 800-57 key-lifecycle guidance. It does **not** claim NIST conformance or enterprise production readiness.

## Install

From reviewed CryptoScan main source:

    python -m pip install -e '.[enterprise,test]'

Use the normal assessment with all previous signed-review flags **plus** the following flags:

    --identity-registry ./customer-trust/identity-registrations.json
    --identity-registry-sha256 "<SHA256 PIN PROVIDED BY TRUST ADMIN>"
    --oidc-trust ./customer-trust/oidc-issuer-key.json
    --oidc-trust-sha256 "<SHA256 PIN PROVIDED BY IDP ADMIN>"
    --oidc-tokens ./private-session/oidc-assertions.json
    --witness-trust ./independent-audit/witness-key.json
    --witness-trust-sha256 "<SHA256 PIN FROM INDEPENDENT WITNESS>"
    --witness-receipt ./independent-audit/signed-receipt.json

All previous flags are required: --policy, --evidence, --trust-roster, --trust-roster-sha256, --signed-reviews, --evidence-root, --audit-chain, --expected-audit-head.

**Do not commit OIDC ID tokens.** They are short-lived bearer-like authentication credentials even when the payload only contains identifiers. The files are read locally and never included in the readiness report. No keys, source plaintext or customer records are transferred.

The resulting report uses readiness schema 1.3.0, with an enterpriseTrust section. Even when all signatures verify, migrationReady remains **false** and migrationAuthorization.status remains **blocked**.

## Identity registration and key lifecycle

The identity registration document is a 256 KiB limited, strictly parsed JSON object:

    {
      "format": "cryptoscan-identity-registry",
      "schemaVersion": "1.0.0",
      "issuer": "https://idp.example.invalid",
      "audience": "cryptoscan-enterprise-review",
      "registrations": [
        {
          "principalId": "security-reviewer-1",
          "subject": "stable-subject-from-idp",
          "publicKeySha256": "<SHA-256 of exact 32-byte Ed25519 public key>",
          "validFrom": "2026-01-01T00:00:00Z",
          "validUntil": "2027-12-31T00:00:00Z",
          "revokedAt": null
        }
      ]
    }

The registry must match the **separately pinned** reviewer public-key roster already used by CryptoScan. A key with an expired validity interval or with a revocation timestamp at or before verification is rejected. Duplicate public keys or principal IDs are rejected. A new key can be registered under a new principal ID while keeping the same OIDC subject, but all approvals must still pass separation of duties.

**Current-state revocation only:** The verifier must receive the latest independently approved registry hash. Supplying an old but valid pinned registry cannot reveal a later revocation. There is no online revocation fetch, IdP session logout or managed key rotation. Registration and revocation are controlled by the customer; CryptoScan cannot create or revoke signing keys.

## OIDC ID token assertion adapter

The pinned OIDC trust document is a strict JSON object with format cryptoscan-oidc-offline-trust, schemaVersion 1.0.0, issuer, audience, kid, alg, and publicKey. The supported signature algorithms are **EdDSA with a base64-encoded Ed25519 32-byte public key** and **RS256 with RSA >= 2048-bit SubjectPublicKeyInfo PEM**. Unknown algorithms and unpinned discovery/JWKS URLs are rejected.

The private OIDC assertion document has format cryptoscan-oidc-assertions, schemaVersion 1.0.0, tokens array, and one record per signed-review principal: {"principalId": "...", "token": "<compact JWT>"}.

Token validation requires:

- Signed JWS with explicitly pinned kid/alg and public key, including valid signature. No alg=none, no network discovery and no dynamic key URLs.
- Exact iss, aud, sub matching the pinned issuer, audience and registered subject.
- Nonce matching SHA-256 of bytes of the signed-review manifest digest prefixed with the domain string "cryptoscan-pqc/identity-challenge/1\n". This prevents reuse against an unrelated review manifest.
- Integer iat/exp, token age <= 600 seconds, expiry <= iat+600 seconds, and clock skew <= 60 seconds. Optional nbf must not be in the future beyond skew.
- Exactly one assertion for every signer in the review manifest.
- The *same* OIDC issuer subject must not be both an evidence/recovery reviewer and a change approver, even if that human has separate signing keys or principal IDs.

A legitimate production OpenID Connect broker would need to request the required nonce through an authorization flow, verify the ID token and securely transfer it as a short-lived local assertion. **CryptoScan does not implement that broker**, and successful offline token verification does not establish real-world human identity proofing or reviewer corporate authorization.

## Separate audit witness receipt

A second, separately pinned **Ed25519 audit witness public key** authenticates a signed receipt. It MUST NOT equal any review signer key.

Example receipt fields:

    {
      "format": "cryptoscan-audit-witness-receipt",
      "schemaVersion": "1.0.0",
      "systemId": "example-application",
      "witnessId": "independent-audit-witness",
      "auditHeadSha256": "<externally pinned audit chain head>",
      "signedManifestSha256": "<signed reviews manifest digest>",
      "witnessedAt": "2026-12-09T14:00:00Z",
      "signature": "<base64 64-byte Ed25519 signature>"
    }

Sign the canonical bytes of the JSON object {"domain":"cryptoscan-pqc/audit-witness/1.0.0", "systemId": ..., "auditHeadSha256": ..., "signedManifestSha256": ..., "witnessedAt": ..., "witnessId": ...} using sorted keys, no spacing and ASCII escaping, exactly as cryptoscan.enterprise_trust._signed_receipt_payload() produces.

The witness receipt binds system, review manifest and exact audit head. The verifier checks its signature, independent key, and timestamp ordering. This is **not** proof that the witness stored the log durably, independently or immutably, or that the timestamp comes from an accredited time service. The organization must independently provision the witness signing authority, retain signed receipts externally and protect the pins. True WORM storage remains an external integration milestone.

## Separation of duties, revocation and limitations

- CryptoScan verifies whether the current reviewer key matches the pinned registration and is unexpired/unrevoked.
- The IdP issuer and subject must match the separately trusted identity binding; signer role checks still use the independently pinned reviewer trust roster.
- Same-person reviewer/approver conflicts are checked using the OIDC subject (not only distinct signing keys).
- Any tampered manifest, invalid signature, expired token, revoked key, incorrect audit receipt or stale/untrusted root fails assessment without writing a valid result.
- This is not an authorization engine; automatedProductionChangesAllowed remains false.

**Enterprise deployment still needs:** external IdP login/broker, enterprise identity provisioning and attested key registration, KMS/HSM-backed signing, real-time revocation synchronization, audit service with immutable retention and access policies, monitoring/alerts, integration tests with actual customer systems, independent security review, and explicit customer change authorization.

Do not put private signing keys, plaintext sensitive customer records, or live OIDC tokens into public GitHub issues, CI logs, or the public dashboard.
