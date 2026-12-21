# CORE-08 — paired CycloneDX 1.6 / 1.7 representation probe

**Status: producer-authored provisional fixture and local semantic test only. Not frozen, jointly approved, or released.**

- Qryptoe's draft PR #3 remains pinned at commit `07cf6dbf9bf5d96700f4f3878b5340cfb768f669`.
- Uses three *synthetic hand-authored* cryptographic assets: exact ML-KEM-768, exact ML-DSA-65 and family-only ML-KEM. These are not outputs from the released CryptoScan v1.2.0 scanner.
- All three have an explicit logical ID crosswalk: the raw `bom-ref` values intentionally differ between 1.6 and 1.7.
- Both representations preserve name, primitive, evidence-backed reported OID and parameter set where supplied.
- `algorithmFamily` is present for 1.7 only; its absence in 1.6 is an expected representational difference. No synthetic property is added to fake the 1.6 structured field.
- The family-only record has no parameter set, no OID, and no security category; neither version invents them.
- No source occurrence or operational-use claim, source scanner recall, release support for 1.7 or consumer round-trip is established.

## Running provisional checks

```sh
python -m unittest discover -s tests -p 'test_interop_core08.py' -v
python scripts/verify_interop_manifest.py --offline
```

The CORE-08 tests contain positive comparison and negative mutations (wrong schema, missing 1.7 family, dropped parameter identifier, invented OID or parameter and incorrect crosswalk). **These are custom semantic checks, not official CycloneDX schema validation.** Official versioned schema/CLI validation and independently pinned Qryptoe consumer round-trip are future gates before joint approval.

## Reconciliation with candidate manifest

The existing **19-file** candidate manifest remains unchanged, intentionally. Qryptoe's R3 draft head still matches the manifest's Qryptoe pin and its seven-case first-batch roster. CORE-08 is an **unapproved addition** and is not silently appended to the existing byte-hash set. The reviewer must decide which CORE-08 inputs and expected assertions are canonical, capture SHA-256 hashes at pinned commits, establish rights/licensing and regenerate the new frozen manifest revision. Do **not** promote this synthetic probe to a jointly accepted fixture on the strength of the local checks.
