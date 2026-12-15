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
