# Provisional CORE-05 producer baseline

This folder contains the **exact seven-line synthetic Python fixture** from
[Qryptoe specification PR #3](https://github.com/Qryptoe/cbom-toolkit/pull/3)
for CORE-05 source-observation-vs-usage. It is a proposed expectation, **not
a jointly approved fixture contract or a measured Qryptoe consumer result**.

- Producer reference: CryptoScan-PQC v1.2.0, commit
  `112685ec8e8a77c84329c05eb7cef223d3cb452c`.
- Expected producer-only result: one RSA algorithm finding; four source
  occurrences at lines **1, 2, 3 and 6**; no hits at lines **4, 5 and 7**.
- Detection is textual/heuristic. The source is **never executed or imported**;
  a comment, unused import or uncalled function does not verify operational use.
- The regression test uses the scanner's `scan()` API to make assertions against
  the source file, not a hand-authored CBOM. Consumer-side CBOM evidence preservation
  requires separate independent tests.
- Expected mapping must be re-reviewed if code diverges from the pinned release.

## Run locally

From the CryptoScan-PQC repository root:

```bash
python -m unittest discover -s tests -p test_interop_core05.py -v
```

See [CryptoScan issue #20](https://github.com/munnamihir/cryptoscan-pqc/issues/20)
and [Qryptoe issue #2](https://github.com/Qryptoe/cbom-toolkit/issues/2).

This is a safe provisional engineering check: no production changes, deployment,
migration execution, or claim of jointly validated interoperability.

## Producer CBOM serialization check (draft)

The regression suite also calls CryptoScan's actual `scan` CLI with `--format json`
and both `--cyclonedx-version 1.6` and `1.7`. It parses the emitted
JSON and asserts:

- One `crypto/algorithm/rsa` cryptographic asset.
- Four `evidence.occurrences` with `location: example.py` and lines 1/2/3/6.
- No source-code excerpts in the CBOM; only source path and line survive.
- No top-level `dependencies` entries. **Omitted dependency information is
  not evidence that actual runtime dependencies are absent.**
- No claim of executed/operational cryptographic usage or finding confidence.
- The emitted CycloneDX **1.6** document passes the repository's pinned
  1.6 JSON schema. The 1.7 serialization assertions do not independently
  validate against an official 1.7 schema or CLI.

The test JSON round-trip demonstrates producer serialization preservation,
**not Qryptoe consumer ingestion**. The next cross-project experiment must
run a pinned Qryptoe consumer against a freshly generated CryptoScan CBOM
and separately document preserved or missing fields. Test output is generated
in memory; no frozen output is misrepresented as real execution.
