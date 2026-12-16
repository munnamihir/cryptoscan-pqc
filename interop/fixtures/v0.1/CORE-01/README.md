# CORE-01 — classical cryptographic identity interoperability (provisional)

**Status:** Independent CryptoScan proposal, not the jointly frozen fixture. No production samples, confirmed operation, licensing agreement or contract acceptance.

## Two distinct inputs

1. `source/identity.cs` has **two deliberately synthetic comments** using recognisable `RSA.Create()` and `ECDsa.Create()` patterns. The CryptoScan scanner can identify generic RSA/ECDSA lexical references and preserve file/line evidence, but **cannot confirm** RSA key size (2048) or ECDSA curve (P-256). It must not manufacture those parameters.
2. `hand-authored-1.6.json` and `hand-authored-1.7.json` are **manual structural probes** representing externally *reported* labels `RSA-2048` and `ECDSA P-256`. Display names and `interop:reportedKeyBits`/`interop:reportedCurve` are unverified producer-supplied claims—not scanner-discovered facts, independently verified parameters, runtime usage or standardized `parameterSetIdentifier` fields. A canonical joint contract may choose a different schema-valid representation.

Both forms are tested independently. A hand-authored identity must not be confused with source-scanner detection.

## Proposed assertions

- Exact two distinct logical algorithm assets and two total source occurrences, with correct per-line provenance.
- Reported RSA key-bit and ECDSA curve labels remain attached to the hand-authored assets, without interpreting the size/curve as a NIST quantum security category.
- Producer-generated documents retain only generic RSA and ECDSA names and never invent missing key-size/curve fields, dependencies or operational-usage claims.
- CycloneDX 1.6/1.7 document validation runs using an official CLI pinned by SHA-256, independently from the pinned Qryptoe consumer schema validator.
- The consumer's opt-in reported-values evidence representation is **reported, not validated**: it may carry the exact names/properties without proving the cryptographic values are true.

## Future acceptance gates

- Discuss canonical source bytes and precise identity representation with Hansel; the Qryptoe PR #3 CORE-01 expectations specify two logical assets `rsa-2048` and `ecdsa-p256`, rather than prescribing these particular fixture bytes.
- Freeze separately authored expected assertions, manifest SHA-256s, version-specific fields, exact implementation commits and validator output.
- Agree contribution authority, fixture license and change control before declaring shared v0.1 acceptance.

Reference: https://github.com/Qryptoe/cbom-toolkit/pull/3
