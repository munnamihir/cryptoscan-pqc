# CryptoScan-PQC × Qryptoe — Shared Cryptographic Evidence Interoperability Contract

**Proposed v0.1 — revision 2 after Hansel's feedback; not jointly accepted**

**Prepared by:** CryptoScan-PQC project maintainer for independent review by Qryptoe  
**Reference specification:** [Qryptoe draft PR #3](https://github.com/Qryptoe/cbom-toolkit/pull/3)  
**Producer evidence:** [CryptoScan PR #23](https://github.com/munnamihir/cryptoscan-pqc/pull/23), [PR #24](https://github.com/munnamihir/cryptoscan-pqc/pull/24)  
**Status:** Open technical proposal. No agreement, merge, certification, migration authority, employment, or commercial relationship implied.

## 1. Goal and non-goals

Define a reproducible, versioned interchange contract for source-observed cryptographic evidence in CycloneDX CBOMs. A conforming test run must preserve what input evidence supports, report fields that cannot be preserved, and **never upgrade a lexical reference to verified operational use**.

This contract is not a vulnerability certification, runtime-usage measurement, dependency discovery promise, production migration approval, or confirmation that any deployed system uses an observed algorithm.

## 2. Independent responsibilities

**CryptoScan-PQC (producer):** identify supported lexical source references; retain file/line occurrence evidence; emit a standards-valid CBOM with only evidence-supported cryptographic identity; declare unsupported fields and source-scan coverage limitations. Its published `@v1.2.0` Action emits CycloneDX 1.6; optional 1.7 emission is available on development code but not asserted for that tagged release.

**Qryptoe (consumer):** validate accepted CBOM formats, record the reported cryptographic identity/provenance, distinguish reported evidence from heuristic conclusions, maintain directed relationship types, and explicitly mark loss of field-presence distinctions where its current output cannot represent them.

Both implementations remain independently maintained. Any fixture acceptance must be based on recorded executable evidence, not a license or marketing claim.

## 3. Profiles and version rules

- **Baseline 1.6:** accept a schema-valid CycloneDX 1.6 document with exact algorithm display identity, supported primitive, and recorded source occurrences. Do not require a producer to emit a field it does not currently support; record absence as a **known capability gap**, not a schema limitation or evidence that the value does not exist.
- **Extended 1.7:** accept CycloneDX 1.7 registry-aligned structured family/parameter metadata *when actually evidenced and emitted*. A generic family match must not acquire an invented parameter set, OID, or NIST category.
- **Cross-version:** compare **representable semantics**, not byte-for-byte JSON equality. Record 1.6 and 1.7 field placement and omissions independently. `algorithmFamily` is structured in 1.7; `parameterSetIdentifier`, `oid`, and `primitive` can be represented in both specifications where schema-valid and evidenced.
- **Known current producer gaps:** CryptoScan's development 1.6 emitter does not currently serialize PQC `parameterSetIdentifier`; the tested producer does not emit the proposed six standardized PQC OIDs in either version. These are implementation limitations, **not** prohibitions in CycloneDX 1.6.

## 4. Initial fixture scope and acceptance assertions

The proposed initial fixture batch includes **CORE-01, CORE-02, CORE-03, CORE-05, CORE-06, CORE-07 and CORE-08**, consistent with Qryptoe draft PR #3. CORE-04 and CORE-09 remain deferred. This is a proposed roster rather than a frozen, agreed set of input bytes.

| Case | Test input | Acceptance requirement |
|---|---|---|
| CORE-01 | Hand-authored RSA-2048 and ECDSA P-256 classical-identity references | Preserve two distinct logical assets and two source occurrences where supplied; report parameters only where evidence-backed and version-representable. Do not infer a NIST PQC category from curve size or infer operational use. |
| CORE-02 | Six explicit ML-KEM-512/768/1024 and ML-DSA-44/65/87 references | Preserve six distinct reported names and source occurrences; keep known supported metadata, while separately declaring non-emitted OIDs and 1.6 parameter fields. No operational use implied. |
| CORE-03 | Family-only ML-KEM and ML-DSA references | Preserve two distinct family-level identities; **do not invent** parameter sets, OIDs, security categories, or usage. |
| CORE-05 | Seven-line synthetic RSA lexical sample | Exactly one RSA asset, four expected occurrences on lines 1, 2, 3, 6; none on lines 4, 5, 7; no runtime-use conclusion. |
| CORE-06 | Hand-authored application `dependsOn` library; library `provides` cryptographic algorithm | Exactly one directed edge of each type; zero unresolved references; no fabricated application-to-algorithm `dependsOn` edge and no misuse of `provides` as execution proof. |
| CORE-07 | Hand-authored dependency cases: nonempty, entry missing, ref-only, and explicit empty | Retain all four **raw input distinctions**. A consumer that reports only entry presence/edge counts must document inability to separately output ref-only versus explicit-empty field state; do **not** claim full round-trip until addressed. |
| CORE-08 | Corresponding 1.6 and 1.7 documents | Validate both independently; retain a logical identifier crosswalk and field-loss/omission inventory; do not demand identical bytes or fields invalid for a version. |

CORE-02 and CORE-03 are separately named canonical cases: the CryptoScan draft PR #23 currently tests a **combined eight-reference** producer suite; that successful run is additional evidence, not yet proof of execution of a jointly frozen six-asset/two-asset fixture roster. CORE-06/07 currently use **hand-authored** documents; CryptoScan's source scanner does not infer those dependency edges.

These fixtures do not assert completeness of production source coverage or actual absence of dependencies. An explicitly empty `dependsOn: []` is a statement within a document, not independently verified deployment evidence.

## 5. Shared decisions from maintainer feedback (provisional pending fixture sign-off)

Hansel has expressed support for the overall v0.1 direction: CycloneDX 1.6 as the initial published-producer baseline, with 1.7 as an extended development profile. These are **agreed technical directions**, not approval of the frozen contract or licensing terms.

1. **Six standardized PQC mappings:** use the pinned CycloneDX registry / NIST CSOR review to agree exact six ML-KEM/ML-DSA mappings in v0.1. **Producer emission of OIDs and structured parameter IDs is optional in the initial baseline.** If valid, supported identifiers are present, the consumer **must preserve** them or report a failing assertion; omission by the current producer must be disclosed as a capability gap. No fabricated OIDs, parameter sets, security levels or usage for family-only matches.
2. **CORE-07 complete output preservation:** a consumer structured result must ultimately distinguish all four states: (a) missing dependency entry, (b) entry with omitted `dependsOn`, (c) explicit empty `dependsOn: []`, and (d) nonempty `dependsOn`. Because the pinned Qryptoe summary currently collapses (b) and (c), **full CORE-07 conformance is blocked**, although interim compatible input/graph results may be reported with explicit limitation.
3. **Canonical freeze:** agree SHA-256 manifests for exact bytes, independent expected outcomes, pinned producer/consumer commits, version-specific field representations and official CLI evidence before executing the **frozen** suite and accepting v0.1.
4. **Fixture rights:** Apache-2.0 for newly authored, deliberately shared artifacts is **proposed but not agreed**; confirm both maintainers' authority to contribute/license assets first. Existing project licenses remain unchanged.
5. **CORE-01 and release profiles:** include CORE-01 in the initial proposed batch and explicitly separate the released `@v1.2.0` CycloneDX 1.6 producer behavior from development-only 1.7 features.

## 6. Executable evidence required for acceptance

For every canonical fixture and supported specification version, record:

1. Case ID, canonical file bytes, SHA-256 digest, fixture license, and expected semantic assertions (including negative assertions).
2. Exact producer and consumer commit SHAs and the command line for each run; identify whether an input was **scanner-generated** or **hand-authored**.
3. Local schema validation results and **independent official CycloneDX CLI** version, executable digest, invocation and exit code.
4. Extracted algorithm identities, field presence/absence, source occurrence records, and (where applicable) directed graph edges, unresolved references, and unsupported semantics.
5. A pass/fail result **per assertion**, not just a green workflow badge; retain reproducible CI links/logs.

Passing schema validation establishes document structure only; it does not establish standards-registry identity, runtime use, migration readiness or shared contractual acceptance.

## 7. Evidence integrity and uncertainty rules

- Source-code comments/imports and lexical matches remain **observations**, not verified operational use.
- Never synthesize dependencies from common file paths, component names or algorithm mentions.
- Never silently convert an absent field into a negative claim, a guessed value or an explicitly empty statement.
- Preserve differences between an entirely missing dependency entry, a ref-only entry missing `dependsOn`, an explicit `dependsOn: []`, and reported nonempty dependencies.
- Treat **consumer representation loss** as a measurable limitation or failed requirement depending on the profile; do not relabel it as verified preservation.

## 8. Remaining decisions for both maintainers

1. **Identifier detail:** Freeze the independently reviewed six mapping rows and agree the exact field-level expected outcomes when an optional OID/parameter set is supplied versus omitted, for both supported specification versions.
2. **CORE-07 implementation gate:** Qryptoe's consumer structured output needs independent implementation and regression tests for all four states before **full** CORE-07 conformance is claimed. Existing interim results remain qualified.
3. **Fixture freeze:** Confirm exact CORE-01/02/03/05/06/07/08 canonical files, individually authored expected assertions, SHA-256 manifest, pinned revisions, and allowed 1.6/1.7 differences.
4. **Ownership and license:** Confirm contributor authority and the permissive license for *newly authored, deliberately shared* fixture artifacts. Apache-2.0 is a proposal, not accepted; existing CryptoScan MIT and Qryptoe Apache-2.0 projects remain unchanged.
5. **Change control:** Define revision naming, independent approval, frozen commit/tag/runner baselines, reproducible validation evidence, and procedure for contract changes.

## 9. Acceptance gate and boundaries

**No joint contract acceptance** occurs until both maintainers explicitly approve the final fixture bytes, expected assertions, license/contribution terms, validation baselines and versioned change-control process. Acceptance of one test case or profile does not imply universal interoperability.

Each maintainer retains control of its independent code, CI, PR merges and releases. Nothing here requires services or creates employment, payment, exclusivity, a partnership, redistribution rights over third-party materials, or a commitment to perform future work. All technical contributions remain subject to applicable rights and permissions.

## 10. Current supporting evidence (not final acceptance)

- [CORE-02/03 producer-to-consumer draft PR #23](https://github.com/munnamihir/cryptoscan-pqc/pull/23): successful independent synthetic source tests, official CLI schema validation of actual generated 1.6/1.7 outputs, and pinned consumer checks.
- [CORE-06/07 independent draft PR #24](https://github.com/munnamihir/cryptoscan-pqc/pull/24): hand-authored graph and field-state fixtures, official CLI and pinned Qryptoe consumption checks; documents the existing consumer field-presence gap.
- [Qryptoe proposed shared specification PR #3](https://github.com/Qryptoe/cbom-toolkit/pull/3): existing v0.1 contract and six hand-authored structural probes, with separate official CLI validation and pending licensing/joint approval.
- [CryptoScan interoperability tracking issue #20](https://github.com/munnamihir/cryptoscan-pqc/issues/20).

**Proposed next action:** jointly review and freeze the canonical fixture roster and per-assertion manifest. Keep full CORE-07 acceptance blocked until Qryptoe independently closes its structured-output field-presence gap. Agree licensing and contributor authority before marking the shared v0.1 contract accepted. Do not confuse earlier green draft CI with execution of the frozen jointly approved suite.
