# CORE-06/07 — independent v0.1 draft contract review

**Status: producer-side review, not joint sign-off.** Compared with Qryptoe
shared specification PR #3 at
`07cf6dbf9bf5d96700f4f3878b5340cfb768f669` and
pinned Qryptoe consumer `a3830a6ba7d0b218479e4b90cd9cf5228c394e36`.

The four **hand-authored**, synthetic CycloneDX 1.6/1.7 CBOM documents
validate with official CycloneDX CLI v0.33.1 and the pinned consumer.
These documents are not produced by a CryptoScan source-code scan.
The scanner **does not discover dependency graphs**.

## CORE-06 — agreed-direction draft expectations

- `application dependsOn crypto-library` is a directed dependency.
- `crypto-library provides crypto-algorithm` is a different relationship.
- Both are represented as exactly one declared edge; no unresolved refs.
- No implicit application-to-algorithm edge is created, and `provides` is
  not traversed as `dependsOn`.
- A library providing an algorithm does **not** prove the algorithm is used
  at runtime.
- The pinned Qryptoe consumer preserves these graph counts/semantics in
  its structured report, within the tested synthetic case.

## CORE-07 — four source-document states

| Source-document state | Canonical input encoding | Pinned consumer summary |
|---|---|---|
| Reported nonempty dependency | `{"ref":"reported","dependsOn":["target"]}` | Edge count reflects reported dependency |
| No dependency entry | `omitted` has no entry | `entry_not_reported` / missing-entry enumeration |
| Ref-only dependency entry | `{"ref":"field_omitted"}` | Entry exists; **field presence not separately exposed** |
| Explicit empty dependency field | `{"ref":"empty","dependsOn":[]}` | Entry exists; **explicit emptiness not separately exposed** |

The raw fixtures independently assert each distinct field-presence state.
The pinned consumer reports edge counts and entity entry presence, but
the summary collapses the ref-only versus explicit-empty states. Therefore
CORE-07 **full semantic round-trip remains a known consumer gap**; do not
call the four states fully preserved downstream.

An explicit empty array is a claim about the supplied document, never
independent proof that real deployed dependencies are absent.

## Work still pending

1. Agree canonical fixture names, expected assertions, content hashes and
   versioned change control with Qryptoe's maintainer.
2. Decide whether the consumer's **structured output** must explicitly
   distinguish omitted `dependsOn` from an explicit empty array. If yes,
   an independently owned Qryptoe implementation/test change is required;
   do not silently change expectations or fabricate provenance.
3. Add real producer graph discovery only as a separately scoped future
   capability, not as part of this hand-authored contract probe.
4. Agree newly shared fixture licensing/contribution rights before joint
   acceptance, merge or joint publication.

This review is intentionally a read-only consumer comparison: no Qryptoe
repository change, contract acceptance, commercial agreement or security
certification is implied.
