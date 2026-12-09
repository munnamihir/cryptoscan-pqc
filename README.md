# CryptoScan PQC

[![Release](https://img.shields.io/github/v/release/munnamihir/cryptoscan-pqc)](https://github.com/munnamihir/cryptoscan-pqc/releases/tag/v1.2.0)
[![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE)

![ci](https://github.com/munnamihir/cryptoscan-pqc/actions/workflows/ci.yml/badge.svg)
[![PyPI](https://img.shields.io/pypi/v/cryptoscan-pqc.svg)](https://pypi.org/project/cryptoscan-pqc/)

**Discover the cryptography in a codebase and emit a CycloneDX CBOM with post-quantum risk classification.**

### Try CryptoScan before installing it

**[🌐 Try the live interactive demo](https://cryptoscan-pqc-demo.vercel.app/)** · **[Download example CBOM](https://cryptoscan-pqc-demo.vercel.app/sample-cbom.json)** · **[Give structured feedback](https://github.com/munnamihir/cryptoscan-pqc/issues/new/choose)**

The interactive preview opens with **illustrative data from the intentionally vulnerable sample app**, not a live scan or real user's repository. You can import your own CycloneDX 1.6 CBOM locally in the browser; no application backend receives the uploaded file. The static site is available via Vercel, and the committed [viewer snapshot](site/index.html) can also be opened offline. Imported CBOMs are processed locally by the viewer. The hosting platform may still log ordinary web requests; no CBOM content is sent by the viewer.

**60-second GitHub Actions setup:** Copy [`examples/pqc-scan.yml`](examples/pqc-scan.yml) to `.github/workflows/pqc-scan.yml` in a repository you control, commit, then download `cryptoscan-cbom` and `cryptoscan-cbom-dashboard` from the Actions run. The first scan is inventory-only and doesn't fail your CI.

**[See a verified consumer repository run](https://github.com/munnamihir/QuantumMail-v2/actions/runs/46708744699)** · **[Report a false positive](https://github.com/munnamihir/cryptoscan-pqc/issues/new/choose)** · **[Contributor guide](CONTRIBUTING.md)**

You cannot migrate cryptography you cannot see. The [June 22, 2026 U.S. Executive Order](https://www.whitehouse.gov/presidential-actions/2026/06/securing-the-nation-against-advanced-cryptographic-attacks/) directs a post-quantum migration strategy for federal systems, targets high-value and high-impact federal assets for 2030/2031 transitions, calls for proposed contractor rules, and directs CISA and NIST to develop minimum CBOM guidance. A source-code inventory is a practical **first step** toward understanding migration work; it is not a compliance assessment.

`cryptoscan-pqc` is a small, fast first step: point it at a repository and it produces (1) a prioritized, human-readable inventory and (2) a machine-readable CycloneDX 1.6 CBOM, with every asset classified by its resistance to a cryptographically relevant quantum computer and mapped to its NIST PQC replacement.

## New: Investigation workspace (v1.3 development)

The [interactive demo](https://cryptoscan-pqc-demo.vercel.app/) now supports **CycloneDX 1.6 and 1.7 viewing**, **earlier-versus-current CBOM comparison**, and **local review decisions** with export/import. Review statuses include needs review, confirmed use, false positive, accepted risk and resolved.

**Important:** GitHub Action release `@v1.2.0` and the PyPI CLI still emit **CycloneDX 1.6**. The newer workspace is on the repository's development branch and hosted demonstration; no `v1.3.0` release is claimed until it is separately tagged and tested. Missing evidence in a later CBOM does not prove that a risk is remediated. Source paths and review notes should be treated as sensitive.

## Explicit cryptographic asset relationship explorer (v1.3 development)

The latest [live demo](https://cryptoscan-pqc-demo.vercel.app/) now includes a **relationship map** for CBOMs that explicitly declare component dependencies, library implementations, protocol/cipher-suite references, and certificate or key asset references. Navigate inbound and outbound links, filter by relationship type, inspect unresolved bom-refs, and export a CSV inventory of declared links.

**Important:** The published `@v1.2.0` scanner does **not** identify these relationships; its source scans only emit algorithm inventories. The demo includes **illustrative relationships assembled by hand** to demonstrate interoperability with richer CBOMs. A `provides` edge signals implementation, not verified use. No links are invented from shared file paths or algorithm names.

## Explore the CBOM in an interactive dashboard

**Don't stop at a JSON download.** The [CBOM Intelligence Dashboard](dashboard/README.md) turns the generated CycloneDX 1.6 file into a visual review queue with quantum-risk groupings, file-context triage, evidence locations, migration recommendations and CSV export.

**[Open the offline dashboard viewer](dashboard/index.html)** (download/open HTML, then import your CBOM). Or run:

```bash
python3 dashboard/build_dashboard.py cbom.json -o cryptoscan-dashboard.html
```

Open the resulting HTML in a browser: it contains the selected CBOM and needs **no server**. The **Scan public GitHub repository** and **PQC demo** workflows in this repository generate an additional downloadable dashboard HTML artifact. The **published `@v1.2.0` GitHub Action** now uploads two artifacts automatically: your original CycloneDX JSON (`cbom`) and a ready-to-open HTML report (`cbom-dashboard`), named from your `artifact-name` input. Dashboard generation is enabled by default; set `dashboard: "false"` to opt out or `dashboard-output` to choose the HTML output path. Reports remain within your repository's GitHub Actions artifacts—no dashboard server is involved. See the [v1.2.0 release notes](https://github.com/munnamihir/cryptoscan-pqc/releases/tag/v1.2.0).

## Scan your GitHub repository — no local installation

**What cryptography is referenced in your code?** Add [this ready-made workflow](examples/pqc-scan.yml) to your own repository at `.github/workflows/pqc-scan.yml`. On the next push, GitHub Actions will generate a **CycloneDX 1.6 cryptographic bill of materials (CBOM)** **and an interactive HTML dashboard** as downloadable artifacts.

- **Input:** your repository's source files
- **Output:** CBOM JSON plus an HTML dashboard with algorithm findings, file/line evidence and potential migration recommendations
- **Setup:** one workflow file; Python runs in GitHub Actions, not on your laptop

The first scan is inventory-only and **does not block CI**. Detected algorithm names are not confirmed vulnerabilities. Review the findings before enabling enforcement.

**[Copy the workflow](examples/pqc-scan.yml)** · **[See sample findings](docs/DEMO.md)** · **[View a successful demo run](https://github.com/munnamihir/cryptoscan-pqc/actions/runs/45247523530)**

## Install

```bash
python -m pip install cryptoscan-pqc
```

The CLI is released to PyPI separately. The GitHub Action uses the scanner bundled with the selected Action tag by default; `@v1.2.0` contains the tested scanner and offline dashboard builder. The separate PyPI package version remains `0.1.2`.

## Quick start

```bash
# scan a repo, print a prioritized report
pqscan scan ./my-project

# write a CycloneDX 1.6 CBOM
pqscan scan ./my-project -o cbom.json

# markdown report (for a PR comment or ticket)
pqscan scan ./my-project -f md

# gate a CI pipeline: non-zero exit if quantum-vulnerable crypto is present
pqscan scan ./my-project --fail-on-vulnerable
```

(The same entry point is available as `python -m cryptoscan scan ...`.)

## Run a reproducible demo

```bash
git clone https://github.com/munnamihir/cryptoscan-pqc.git
cd cryptoscan-pqc
python -m pip install -e .
pqscan scan sample_vulnerable_app --no-color
pqscan scan sample_vulnerable_app -f md
pqscan scan sample_vulnerable_app -o cbom.json
```

The bundled sample intentionally contains insecure and post-quantum cryptography. You can [view a completed demo run](https://github.com/munnamihir/cryptoscan-pqc/actions/runs/45247523530) and read the [annotated findings](docs/DEMO.md). Repository maintainers can run the [manual PQC demo workflow](.github/workflows/demo.yml); other developers should use the [copyable integration example](examples/pqc-scan.yml) in a repository they control.

## Scan any public GitHub repository — no local setup

Repository maintainers can use [**Scan public GitHub repository**](.github/workflows/scan-repository.yml) under **Actions → Run workflow**. Enter `owner/repo` or a `https://github.com/owner/repo` URL to scan the default branch and download a CycloneDX CBOM. **GitHub requires write access to trigger someone else's manual workflow**. To scan your own project without local Python, add [this workflow](examples/pqc-scan.yml) in your own repository instead.

[Step-by-step guide and limitations](docs/SCAN_GITHUB_REPOSITORIES.md). This on-demand workflow scans public repositories only; for private repositories, install the Action in a workflow you control.

## Use it in GitHub Actions

```yaml
name: Cryptography inventory
on: [push, pull_request]

permissions:
  contents: read

jobs:
  scan:
    runs-on: ubuntu-24.04
    steps:
      - uses: actions/checkout@v4
      - uses: munnamihir/cryptoscan-pqc@v1.2.0
        with:
          path: .
          output: cbom.json
          artifact-name: cbom
          dashboard: "true"
          fail-on-vulnerable: "true"
```

**Note:** `fail-on-vulnerable: "true"` deliberately fails the job on detected risks; both JSON and HTML reports are still uploaded under **Actions → run → Artifacts** when a valid CBOM was produced. Start with `"false"` to inventory without gating. Use published `@v1.2.0` rather than the older `@v1` compatibility tag.

The Action installs the **scanner bundled with the referenced Action commit/tag** by default, scans the target, and uploads the CycloneDX CBOM plus a standalone, interactive HTML dashboard. With `fail-on-vulnerable: "true"`, the job fails on quantum-vulnerable or classically broken cryptography **while still attempting both report uploads**.

| Action input | Default | Meaning |
|---|---|---|
| `path` | `.` | File or directory to scan |
| `output` | `cbom.json` | CBOM output filename |
| `artifact-name` | `cbom` | Unique artifact name within a workflow run |
| `fail-on-vulnerable` | `false` | Return a nonzero exit code for vulnerable/broken cryptography |
| `version` | *(empty)* | Optional exact PyPI version instead of bundled source |
| `dashboard` | `true` | Generate and upload offline HTML dashboard as `<artifact-name>-dashboard` |
| `cyclonedx-version` | `1.6` | **On `main` only:** opt in to CycloneDX 1.7 registry-aligned CBOM output |
| `dashboard-output` | `cryptoscan-dashboard.html` | HTML report output path |

**Scope:** Cryptography discovery is heuristic. Findings require human review; matches in comments, configuration or dependencies do not prove exploitability. The CBOM artifact includes detected algorithm names and source file/line locations. See the [Marketplace release checklist](docs/MARKETPLACE_RELEASE.md).

## What it finds

| Class | Examples | Verdict |
|---|---|---|
| Classical public-key | RSA, ECDSA, ECDH, DSA, Ed25519, X25519, DH | **Quantum-vulnerable** — broken by Shor's algorithm |
| Weakened symmetric | AES-128 | **Review** — halved by Grover; prefer AES-256 |
| Already broken | MD5, SHA-1, 3DES, RC4, DES | **Broken** — remove regardless of quantum |
| Post-quantum | ML-KEM (Kyber), ML-DSA (Dilithium), SLH-DSA, Falcon, HQC | **Quantum-safe** — migration targets |

Detectors cover Python, JavaScript/TypeScript, Java, Go, C/C++/OpenSSL, .NET/C#, and PEM/TLS config. Detection is rule-based and extensible — add a `Rule` in `detectors.py`, not code.

## Enterprise readiness assessment — read-only preview

CryptoScan can now generate a **fail-closed cryptographic readiness assessment** that reports scan coverage gaps, distinguishes reference evidence from confirmed usage, and lists human-verification gates before migration. It performs **no data migration, key rotation, encryption changes, or production actions**.

```bash
python -m cryptoscan assess ./my-project -o readiness-assessment.json
```

Every assessment returns `migrationAuthorization.status="blocked"` until future independently verified workflows exist. The report references NIST IR 8547, CSWP 39upd1, and FIPS 203/204/205 as **contextual technical guidance**, not a NIST certification or automated compliance determination.

[Assessment limitations, controls, and report format](docs/ENTERPRISE_READINESS.md) · [JSON Schema](docs/schemas/readiness-assessment-v1.schema.json)

**Release notice:** This feature is on `main`; published `@v1.2.0` Action and PyPI `0.1.2` are unchanged.

### Versioned organizational policy and evidence index (advisory)

```bash
python -m cryptoscan assess ./my-project \
  --policy examples/enterprise-policy.json \
  --evidence examples/enterprise-evidence.json \
  -o governed-readiness.json
```

Policy revisions, organization-defined **additional** evidence requirements, system owner IDs, exception expirations, and self-reported reviewer records now appear in an explainable JSON governance evaluation. **Evidence submissions are not independently verified and cannot clear migration authorization gates.** No production data or keys are changed. [Governance model](docs/ENTERPRISE_READINESS.md#versioned-governance-policy-and-evidence-indexing-p1-advisory).

### Independent signed-review verification and audit (enterprise preview)

The local assessment can now **verify customer-owned Ed25519 review signatures**, check review-document SHA-256 digests, enforce separation between evidence reviewers and change approvers, and check a hash-chained audit against an independently retained head.

This is **evidence integrity and reviewer-key verification**, not proof that a migration was approved or is technically safe. The trusted roster must be independently provisioned and SHA-256-pinned. Source scans, plaintext customer data, and cryptographic keys are never modified.

[Signing protocol, CLI usage and limitations](docs/REVIEW_ASSURANCE.md) · [Versioned schema](docs/schemas/readiness-assessment-v1.2.schema.json)

**Release notice:** Available in the repo development code only; published Action/PyPI versions are unchanged. The default scan and existing assessment formats remain backward compatible.

### Synthetic enterprise signing and audit pilot

The repository includes a reproducible, non-destructive enterprise-style pilot using five synthetic evidence documents, three temporary role-separated Ed25519 signer keys, a test roster pin, signed attestations, and a simulated external audit-head anchor. The actual CLI is exercised end to end, with **eight negative tampering and role-security checks**.

Run from a reviewed checkout with test dependencies:

    python scripts/run_enterprise_pilot.py --json

This demonstrates **only the integrity-check implementation**. Real independent key custody, real change authority, external immutable audit storage, and customer migrations have NOT been tested or approved. No production credentials, keys, or customer data are used.

[Enterprise pilot method and limitations](docs/ENTERPRISE_PILOT.md)

### Offline enterprise reviewer identity, key revocation and signed audit witnesses

An **opt-in, read-only** enterprise readiness format can now verify current public-key registration and revocation status against independently pinned files, bind signed reviewers to short-lived **offline-validated OIDC ID tokens** (issuer, audience, subject and nonce), reject same-subject reviewer/approver conflicts, and validate a separately signed audit witness receipt.

This does **not** provision an organization's SSO, sign through a real HSM/KMS, synchronize IdP revocation, provide durable WORM storage, establish identity truth, or authorize cryptographic changes. It still requires externally provided trust material and independent operational approval. No customer data is migrated.

[Protocol and trust requirements](docs/ENTERPRISE_IDENTITY.md) · [Assessment 1.3 schema](docs/schemas/readiness-assessment-v1.3.schema.json)

### Customer-controlled IdP / AWS KMS preflight (staging integration)

CryptoScan can now compare an **administrator-exported public OIDC JWKS snapshot** to a separately pinned issuer key, and optionally check an **AWS KMS Ed25519 signing key** using explicit live, read-only DescribeKey/GetPublicKey calls. A distinct opt-in synthetic signing probe can check a random challenge (without creating any production approval).

No external services are contacted by default; the AWS KMS adapter uses the customer's own AWS SDK credentials **only if explicitly enabled**. Passing this check is not SSO login, approval authority, independent key custody assurance, migration authorization, or evidence of customer data safety.

[Staging preflight guide and live-tenant acceptance checklist](docs/PROVIDER_PREFLIGHT.md)

## Registry-aligned CycloneDX 1.7 CBOMs (opt-in on `main`)

Following feedback from CycloneDX contributors, CryptoScan now supports **opt-in CycloneDX 1.7 output** with registry-aligned names, the `algorithmFamily` enumeration, and a parameter-set identifier *only when the detection establishes it*.

```bash
# New: emit CycloneDX 1.7 with registry families
pqscan scan ./my-project --cyclonedx-version 1.7 -o cbom-1.7.json

# Existing integrations keep their historical 1.6 output by default
pqscan scan ./my-project -o cbom-1.6.json
```

For a checkout of `main`, you can also set the GitHub Action input `cyclonedx-version: "1.7"`. The **published v1.2.0 Action and PyPI 0.1.2 remain unchanged**; the option above is part of the code on `main`, **not an announced v1.3.0 or new PyPI release**.

The mapping follows the official [CycloneDX Cryptography Registry](https://cyclonedx.org/registry/cryptography/) and is verified against the **tagged 1.7** schema. Generic **RSA** matches do *not* prove whether RSAES or RSASSA is in use and receive **no invented family**. Generic AES, ML-KEM and ML-DSA references do not receive an invented key size, mode or variant; where the source lacks sufficient detail, a family is left unset. A family is not proof of correct or active runtime use. See [Registry mapping notes](docs/CRYPTOGRAPHY_REGISTRY.md).

## Why CycloneDX

CycloneDX 1.6 models cryptographic assets within a standardized BOM. CryptoScan generates this format and runs schema checks against the official CycloneDX 1.6.2 JSON schema. This helps downstream inventory workflows ingest the results; it does **not** mean every detection is verified or that a project is compliant with a regulation.

## Architecture

```
detectors.py   rule set: regex -> normalized algorithm key
knowledge.py   algorithm intelligence: quantum status, NIST level, replacement
scanner.py     walk files, apply rules, collapse + dedupe -> findings
cbom.py        findings -> CycloneDX 1.6 CBOM
report.py      findings -> terminal / markdown
cli.py         `pqscan scan <path>`
```

## Honest limitations

This is rule-based static discovery, not a substitute for a validated commercial inventory platform. It finds *named* crypto in source and config; it does not resolve crypto reached only through deep dependency chains, dynamically selected algorithms, or compiled binaries without source. It reports where cryptography *is*, not where it is missing. Treat the report as a review queue: inspect each finding, confirm whether the algorithm is actually used in a security-sensitive context, and prioritize remediation.

## Roadmap

- `--ignore` paths and comment/string awareness to cut false positives
- Dependency-aware detection (parse lockfiles; flag crypto libraries by version)
- Key/parameter extraction from PEM and X.509 (sizes, signature algorithms)
- SARIF output for code-scanning UIs
- Optional hosted dashboard for tracking CBOM changes over time (beyond the existing offline HTML viewer)

## Get involved

Start with our [structured feedback forms](https://github.com/munnamihir/cryptoscan-pqc/issues/new/choose) for incorrect matches, missing algorithms and dashboard/CBOM interoperability, or read [CONTRIBUTING.md](CONTRIBUTING.md). Security issues should be reported privately as described in [SECURITY.md](SECURITY.md).

Try the [live demo workflow](.github/workflows/demo.yml), check the [sample report](docs/DEMO.md), and [open an issue](https://github.com/munnamihir/cryptoscan-pqc/issues) with false positives, missing algorithms or integration questions. Feedback and reproductions are more useful than unverified security claims.

If you want to help grow the project, see the [community launch kit](docs/LAUNCH_KIT.md) and [version-tag guidance](docs/VERSIONING.md). This is an open-source heuristic scanner, not a certification or vulnerability exploit detector.

## License

[MIT](LICENSE).
