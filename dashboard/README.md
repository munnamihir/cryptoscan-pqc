# CryptoScan PQC — CBOM Intelligence Dashboard

A local-first, no-backend interactive viewer for **CycloneDX 1.6 or 1.7** CBOM JSON.

## What it does

- Distinguishes quantum-vulnerable, classically broken, review, informational and quantum-safe algorithm detections.
- Shows file contexts (application source, dependency metadata, documentation, vendor, tests), file locations and a review-first triage queue.
- Explores algorithm recommendations and potential migration replacements.
- Searches, filters and sorts findings by source evidence, risk, review status or number of references. Search and filter every evidence file with incremental **show more** controls.
- Optional `owner/repo` text box links file and line references to GitHub for manual review.
- **Baseline comparison:** Import an earlier CBOM to see new/missing references, algorithm inventory changes and classification differences. Inspect changed file/line locations and export the full evidence changes to CSV. Results are comparisons of scan evidence—not proof of migration or remediation.
- **Investigation decisions:** Mark each algorithm as needs review, confirmed usage, false positive, accepted risk or resolved; add reviewer notes, filter by decision, export CSV/JSON and a Markdown investigation summary, and restore a matching JSON decision export.
- **CycloneDX 1.6 / 1.7 viewer compatibility:** Both JSON versions are accepted for browsing. For 1.7, show registry `algorithmFamily` and `parameterSetIdentifier` when supplied, filter findings by family, and include them in CSV and Markdown exports. The scanner CLI still **emits 1.6**; this does not claim 1.7 producer support or comprehensive parsing of all 1.7 crypto asset relationships.
- **Cryptographic relationship explorer:** Browse explicit `dependencies[].dependsOn`, `dependencies[].provides`, protocol cipher-suite references, certificate/key references, and `relatedCryptographicAssets` links from CycloneDX 1.6 or 1.7. Inspect inbound/outbound links for each component, search and filter, and export relationships CSV. Missing targets are marked unresolved.
- **Algorithm inventory scope:** The risk summary only counts cryptographic **algorithm** components; certificate, key, protocol, and library components may appear in the relationship explorer but do not receive inferred quantum-risk classifications. Third-party algorithms without CryptoScan-specific properties remain "Unclassified".
- No telemetry, hosted APIs, or external JavaScript. JSON and review decisions stay in your browser tab until you export them.

**Important:** Algorithm references are heuristic matches, **not confirmed vulnerabilities, compliance determinations, or proof of effective deployment**. A CBOM is a snapshot, not a trend or security score.

## Open a CBOM locally

Open [index.html](index.html) in Chrome, Firefox or Safari, then choose **Load CBOM JSON** and select a report.

Or build an HTML file that already includes a CBOM:

```bash
python3 dashboard/build_dashboard.py cbom.json -o cryptoscan-dashboard.html
```

Open the generated HTML in any browser. The HTML is self-contained, can be archived, and needs no network access. The original CBOM remains unchanged.

## GitHub Actions

When you run this repository's **Scan public GitHub repository** workflow after this change is merged, you receive two artifacts:

- `github-repository-cbom` — the original machine-readable CycloneDX 1.6 JSON.
- `github-repository-dashboard` — the self-contained `github-repository-dashboard.html` that opens directly in a browser.

The repository's **PQC demo** workflow also uploads a self-contained dashboard.

The **published Marketplace Action `@v1.2.0`** automatically uploads `<artifact-name>` (CycloneDX JSON) and `<artifact-name>-dashboard` (self-contained interactive HTML) for third-party repositories. Use `dashboard: "false"` to disable dashboard generation or `dashboard-output: "custom-name.html"` to customize the output path. The HTML contains the same CBOM evidence and source paths as the JSON. GitHub Actions artifact access and retention follow the consuming repository's settings.

## Privacy

Opening a dashboard locally does not send the CBOM or review notes to a server. Review decisions are only held in browser tab memory; export them before closing or reloading. However, generated HTML **contains the source CBOM inline**, including file names and line references. Do not publish or forward it if those paths are sensitive. The viewer only builds GitHub links if a user types an optional repository identifier.

## Export privacy

Downloaded evidence-diff CSVs and investigation summary Markdown files may include sensitive paths and investigator notes. They are generated in-browser. Treat them as confidential where appropriate. A missing file/line reference does **not** prove the underlying cryptography was removed or fixed.

## Relationship mapping limits

Relationships are shown **only when explicitly declared** in the imported CBOM. `dependsOn` means a declared dependency; `provides` means an implementation capability, **not evidence of active runtime usage**. An unresolved bom-ref indicates that the report references an asset without defining that asset. The source-code scanner currently emits algorithm inventories without relationship links; it does not identify certificate chains or application call graphs. The public demo's relationship fixtures are **curated, illustrative examples**, not findings recovered from a real running application.
