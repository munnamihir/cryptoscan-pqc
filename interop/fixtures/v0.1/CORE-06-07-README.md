# CORE-06/07 — independent synthetic graph evidence checks

**Status:** Draft, independent CryptoScan-side fixture validation. NOT a jointly
accepted contract, scanner-produced dependency discovery, or a production
migration-planning claim.

These four **hand-authored** CycloneDX 1.6/1.7 documents exercise the pinned
Qryptoe consumer without editing Qryptoe code or inventing CryptoScan scanner
functionality.

- CORE-06: application `dependsOn` crypto-library; crypto-library
  `provides` crypto-algorithm. Exactly one edge of each type, no inferred
  application-to-algorithm dependency, no unresolved references. A `provides`
  relationship does **not** establish cryptographic operational use.
- CORE-07: five logical entities with four distinct **raw document** states:
  reported nonempty `dependsOn`, no dependency entry, ref-only entry with
  omitted `dependsOn`, and explicitly empty `dependsOn: []`. The consumer
  currently reports entry presence and edge counts, but does **not** expose
  a separate structured label for ref-only versus explicitly empty fields.
  Our raw-input assertions preserve that distinction; we **do not claim** the
  consumer preserves the exact field-presence state in its summary.

GitHub Actions validate each hand-authored document using pinned official
CycloneDX CLI v0.33.1 (SHA-256 verified) and Qryptoe's pinned local schema
validator, then assert Qryptoe's parsed graph semantics at commit
`a3830a6ba7d0b218479e4b90cd9cf5228c394e36`.

**Limitations:** A synthetic `dependsOn: []` does not verify that real-world
dependencies are absent. No new scan-based graph discovery, external registry
certification, authenticated usage evidence, licensing decision, contract
approval, or production migration authorization is represented.

Contract cross-reference:
- https://github.com/Qryptoe/cbom-toolkit/pull/3
- https://github.com/munnamihir/cryptoscan-pqc/issues/20
