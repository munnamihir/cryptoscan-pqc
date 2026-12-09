# Customer-Controlled OIDC & AWS KMS Provider Preflight

**Status: integration preview, not a connected customer staging environment.** No organization has supplied a test IdP tenant, AWS account/key, or credentials in this project. CI uses synthetic JWKS exports and a fake KMS client; it does NOT connect to a real external IdP or AWS service.

CryptoScan does not provision identities, perform interactive SSO login, authenticate enterprise approval authority, create or modify AWS keys, sign production approvals, or migrate customer data. The migration authorization gates remain blocked.

## 1. Verify an IdP public JWKS export

An authorized customer identity administrator supplies the exact pinned CryptoScan OIDC trust document used for enterprise identity verification and its separately trusted SHA-256. Supply an exported public JWKS snapshot as a local JSON file. **Never include private JWK fields, access/ID tokens, client secrets, passwords, or certificates with private keys.**

This operation makes **no network request**. It compares public key attributes of the selected kid, algorithm and key material against the independently pinned trust document. It does not establish how the JWKS snapshot was obtained. The customer must authenticate the export's provenance through a separate trusted channel.

Run from a reviewed source checkout:

    python -m pip install -e '.[enterprise]'
    python -m cryptoscan provider-preflight \
      --oidc-trust ./trusted-oidc-issuer.json \
      --oidc-trust-sha256 "<independently established sha256>" \
      --oidc-jwks-export ./public-jwks-export.json

Supports pinned EdDSA/Ed25519 OKP public JWK and RS256 RSA public JWK. Unknown/private key JWK fields, duplicate key IDs, nonmatching keys, malformed encodings and non-verify key permissions fail closed.

## 2. Verify a real AWS KMS managed signing key (customer-controlled, opt in)

AWS supports asymmetric signing keys and the GetPublicKey API, which returns a public key without exposing private signing material. Use an authorized customer-controlled staging account and an Ed25519 SIGN_VERIFY test key. The KMS key must be recorded in a separately pinned reviewer roster under the target principal ID.

Install the optional integration (requires the customer's own configured AWS credentials):

    python -m pip install -e '.[aws]'

Run the explicit live, **read-only** preflight with only kms:DescribeKey and kms:GetPublicKey permissions:

    python -m cryptoscan provider-preflight \
      --live-kms \
      --kms-key-arn "arn:aws:kms:us-east-1:111122223333:key/12345678-1234-1234-1234-1234567890ab" \
      --kms-region us-east-1 \
      --trust-roster ./reviewer-public-roster.json \
      --trust-roster-sha256 "<independently trusted hash>" \
      --principal-id security-reviewer-1

The key ARN is illustrative. CryptoScan refuses aliases and requires a full UUID key ARN in the matching region. It checks that the key is enabled, is exactly ECC_NIST_EDWARDS25519 with SIGN_VERIFY usage, advertises ED25519_SHA_512, and returns the same Ed25519 public key registered for that reviewer.

A customer may **explicitly** add --kms-sign-probe to request one KMS Sign call for a domain-separated random 32-byte synthetic challenge only. KMS receives neither reviewer approval text nor customer data; CryptoScan verifies the signature locally. This is NOT an enterprise approval signature, a real audit attestation, or a customer-data encryption operation.

IAM guidance: grant only kms:DescribeKey and kms:GetPublicKey on an exact staging test key ARN. If a synthetic signing probe is approved, grant kms:Sign to a separately scoped staging role or time-limited principal. Do not grant CryptoScan CreateKey, PutKeyPolicy, RotateKey, ScheduleKeyDeletion, Decrypt, GenerateDataKey, or production-account permissions. An AWS SDK credential chain is used; CryptoScan never requests or stores AWS access keys.

The live option will send metadata requests to AWS. The optional Sign call can incur service charges. No AWS request is made by the default JWKS-export mode or automated CI.

## 3. What results mean

A preflight result may show:
- Public JWKS key matches a separately pinned IdP issuer key (no live login, no assertion that export provenance was independently verified).
- Live KMS key is enabled and its public key matches the independently pinned reviewer principal.
- A separate synthetic signing probe was or was not requested, and whether it verified.
- migrationAuthorized=false and productionActionsAllowed=false in every result.

A successful preflight does NOT prove an actual reviewer authenticated to an IdP, that the person's organizational authority is established, that keys are certified or under production HSM policies, that audit storage is immutable, or that a data migration can safely proceed. Reports may contain account and key identifiers; handle as potentially sensitive internal asset metadata. Output to a new local file is non-overwriting with restrictive permissions.

## 4. Local, no-network integration tests

    python -m pip install -e '.[test]'
    python -m unittest discover -s tests -p 'test_provider_preflight.py' -v

Tests use temporary in-memory Ed25519/RSA keys, a synthetic public JWKS snapshot, and a fake AWS KMS client. They exercise incorrect public keys, forged signatures, disabled keys, unauthorized algorithms, mismatched key ARNs/regions, untrusted snapshots, no-overwrite output, and proof that KMS Sign is never invoked without the explicit flag.

A green CI result is a validation of the provider adapter logic, **not evidence a real AWS or IdP test tenant was connected**.

## 5. Customer-owned staging acceptance checklist

1. An authorized customer administrator sets up a dedicated OIDC staging client with review-only test accounts; independently verifies issuer, audience, nonce capability and stable subject assignments.
2. The administrator exports a public JWKS from that actual issuer, and independently pins the exact intended key/issuer before invoking CryptoScan.
3. An AWS administrator provisions an asymmetric Ed25519 staging KMS key under a nonproduction account and independently verifies reviewer-principal registration and lifecycle state.
4. The customer configures narrow IAM role permissions without exposing AWS secrets to CryptoScan, then explicitly runs --live-kms to verify public-key equivalence. Only after a separate approval should they run --kms-sign-probe.
5. The customer validates reviewer key revocation, IdP key rotation, trust pin refresh, external audit witness retention, real access-control behavior and operational incident/rollback procedures.
6. Independent security review checks the provider contract, audit retention and key-custody policies. The actual identity/login broker, signing of genuine reviews, and WORM storage must be designed and evaluated separately before an enterprise pilot is described as production-ready.

**These real-tenant acceptance steps are NOT complete.** They require customer-controlled account/tenant access, configured public trust material and an authorized staging test.

References:
- AWS KMS GetPublicKey: https://docs.aws.amazon.com/kms/latest/APIReference/API_GetPublicKey.html
- AWS KMS Sign: https://docs.aws.amazon.com/kms/latest/APIReference/API_Sign.html
- OpenID Connect Core 1.0: https://openid.net/specs/openid-connect-core-1_0.html
- NIST SP 800-57 Part 1 Rev 5: https://csrc.nist.gov/pubs/sp/800/57/pt1/r5/final
