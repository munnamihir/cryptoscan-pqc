# Provisional CORE-02/03 producer-to-consumer check

**Status: independent CryptoScan test, NOT jointly accepted fixture contract.**
This is synthetic, source-comment-only input; no module is imported or executed.
Source files and expected semantics were authored on the CryptoScan side before
running the producer/consumer workflow. No customer data is involved.

- CORE-02: six explicit FIPS 203/204 variants, once each: ML-KEM-512/768/1024
  and ML-DSA-44/65/87.
- CORE-03: two family-only names, ML-KEM and ML-DSA. They must not receive
  fabricated parameter identifiers, OIDs or security categories.
- Separate source files contain all eight observations. The generic family
  references are on separate lines from explicit variants so no false
  deduction about same-line suppression is required.
- Each CBOM must preserve eight distinct algorithm assets and source locations,
  with **no inferred operational usage** and **no invented dependencies**.

## CycloneDX version-specific expectations

| Field | 1.6 producer | 1.7 producer |
|---|---|---|
| Explicit variant display name | Yes | Yes |
| `primitive` | Yes | Yes |
| `nistQuantumSecurityLevel` for six exact variants | Yes, nominal category | Yes, nominal category |
| `algorithmFamily` | Not emitted | Emitted |
| `parameterSetIdentifier` | Not emitted | Emitted for exact variants |
| `cryptoProperties.oid` | **Not emitted** | **Not emitted** |
| `evidence.occurrences` | Path and line | Path and line |
| Family-only category / parameter | Omitted | Omitted |

The six proposed OIDs are kept in `expected.semantic.json` only as
**reviewed-source candidates for future mapping discussion**. They are not
currently emitted by CryptoScan and this experiment must **not claim OID
preservation**. A nominal NIST category is metadata about the named variant,
not evidence of operational use, cryptographic assurance, or deployment.

The separate GitHub Actions workflow uses CryptoScan's real scanner/CLI and
Qryptoe at pinned commit
`a3830a6ba7d0b218479e4b90cd9cf5228c394e36`; it asks Qryptoe's
pinned local schema validator to inspect both outputs and independently
asserts semantic preservation in its parsed consumer results.

The workflow additionally runs official CycloneDX CLI v0.33.1 (verified
SHA-256) against each **actual generated producer CBOM**, independently of
Qryptoe's local-schema validation. This is document/schema validation, not
independent registry certification, runtime usage verification or full
interoperability acceptance.
Neither repo's broader joint contract is approved or amended here.

To run producer assertions locally:

```bash
python -m unittest discover -s tests -p test_interop_core0203.py -v
```

See [CryptoScan #20](https://github.com/munnamihir/cryptoscan-pqc/issues/20)
and [Qryptoe PR #3](https://github.com/Qryptoe/cbom-toolkit/pull/3).
