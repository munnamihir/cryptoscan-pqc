# Provisional CORE-05 producer-to-consumer evidence test

This fixture contains the seven-line synthetic Python source proposed in
[Qryptoe PR #3](https://github.com/Qryptoe/cbom-toolkit/pull/3).
It is **not an agreed or jointly licensed shared fixture contract**.

The source is scanned as text, not imported or executed. CryptoScan detects a
single RSA algorithm with four occurrences at lines 1, 2, 3, and 6. Lines 4,
5, and 7 have no hits. The occurrences include a comment and imports: the
scanner does not establish that the cryptography executes in production.

## Producer regression

Run locally from the repository root:

```bash
python -m unittest discover -s tests -p test_interop_core05.py -v
```

Tests cover the exact fixture source, detection/line results, CBOM generation
through the scanner CLI for CycloneDX 1.6 and 1.7, and preservation of evidence
through JSON serialization. The generated CBOM reports a file path and line
numbers but does not include source excerpts. It omits the top-level
`dependencies` field; this **does not imply that runtime dependencies are absent**.
The local regression test checks CycloneDX 1.6 against the repository's pinned
1.6 JSON schema, and checks 1.7 producer serialization structurally.

## Cross-project check

A separate [interop workflow](../../../../.github/workflows/interop-core05.yml)
generates fresh CBOMs using CryptoScan and passes them into the **pinned**
Qryptoe consumer at commit `a3830a6ba7d0b218479e4b90cd9cf5228c394e36`.
It exercises consumer validation and opt-in evidence preservation for both
CycloneDX 1.6 and 1.7. Its assertions cover:

- Exactly one RSA cryptographic asset with stable `bom-ref`.
- All four producer-reported source occurrences survive consumer processing.
- Qryptoe retains `producer_reported_not_verified` and
  `operational_usage: not_verified` (no claim of runtime usage).
- No dependency edges or provides edges are invented from an absent dependency
  section. The empty graph is **not** a complete dependency inventory.

**Verified milestone:** the synthetic producer-to-consumer check passed in
[GitHub Actions run 49619904299](https://github.com/munnamihir/cryptoscan-pqc/actions/runs/49619904299).
This is limited CORE-05 interoperability evidence, not complete CBOM
interoperability, production verification, joint acceptance, security
certification, or migration authorization. If the pinned consumer changes,
the validation needs to be rerun and assessed.

See [CryptoScan issue #20](https://github.com/munnamihir/cryptoscan-pqc/issues/20)
and [Qryptoe issue #2](https://github.com/Qryptoe/cbom-toolkit/issues/2).
