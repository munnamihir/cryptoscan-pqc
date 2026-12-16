# CORE-02/03 and CORE-08 — producer-side draft contract review

**Status: independent CryptoScan review; no joint contract acceptance, license
agreement, or change to the Qryptoe specification.** Reviewed against Qryptoe
draft PR #3 head `07cf6dbf9bf5d96700f4f3878b5340cfb768f669`.
Producer draft PR #23 head at time of review:
`52bef3830348877f5c7fd546454a89dc736befd5`.
Pinned consumer: `a3830a6ba7d0b218479e4b90cd9cf5228c394e36`.

## Verified on CryptoScan PR #23

- CORE-02: six exact ML-KEM/ML-DSA variant **source references** in six
  synthetic comment lines, producing six distinguishable assets and preserving
  all six occurrences.
- CORE-03: two additional family-only references in a *separate* synthetic
  file; their categories/parameter sets remain unspecified. The combined
  producer test contains **eight** assets, not the CORE-02 six-asset fixture
  alone.
- For both 1.6 and 1.7: actual generated CBOMs pass the pinned official
  CycloneDX CLI v0.33.1 and Qryptoe's local schema validation. Their parsed
  source occurrences and producer-reported uncertainty survive the pinned
  consumer. This does not prove runtime use or full discovery recall.
- Six nominal NIST categories match the explicit names (ML-KEM 1/3/5 and
  ML-DSA 2/3/5). No category is assigned to unspecified family references.

## Version-specific field comparison

| Field | Proposed v0.1 specification representation | Observed producer behavior | Disposition |
|---|---|---|---|
| Explicit variant name | 1.6 and 1.7 | Name retained in both | Tested |
| Primitive | 1.6 and 1.7 | Emitted in both | Tested |
| `algorithmFamily` | Structured in 1.7 only | Emitted in 1.7 only | Tested |
| `parameterSetIdentifier` | **Schema supports 1.6 and 1.7** | CryptoScan emits in **1.7 only** | **Producer capability gap in 1.6**, NOT a 1.6 schema restriction |
| `cryptoProperties.oid` | Schema supports both, if evidenced | CryptoScan emits none for these PQC findings | **Producer capability gap**, not OID preservation |
| Source occurrences | Per synthetic fixture | Preserved through pinned consumer | Tested |
| Family-only uncertainty | No parameter set or invented security category | Preserved | Tested |

The six proposed OIDs match the Qryptoe draft mapping table, but the
current producer does not serialize them. Any future implementation should
be separately reviewed and tested against pinned registry, FIPS and NIST
CSOR references before being claimed as interoperable.

The v0.1 CORE-02/03 *hand-authored* structural probes are not the same
artifacts as the CryptoScan *scanner-produced* fixtures. Both can be useful,
but must retain different provenance and expected assertions.

## Not closed by passing CI

1. Jointly approve exact canonical fixture bytes, file hashes, field-level
   expected semantics, and version-specific omission/loss lists.
2. Agree whether 1.6 emission of evidence-supported structured parameter
   sets and standardized OIDs is required for the producer's first supported
   contract version. Treat omission as `unsupported` with rationale until
   implemented and independently tested.
3. Run the **agreed** fixtures on independently pinned producer and consumer
   versions, with explicit per-assertion outcomes. Existing branch CI is
   reproducible evidence, not final joint acceptance.
4. Record license, contributor rights, fixture revisioning, and change
   control before shared attribution or reuse.

No changes to Qryptoe, no publication claims, and no migration authorization
are implied.
