# CryptoScan PQC Action v1.2.0 — published release

**Status: published on December 1, 2026.** [GitHub release](https://github.com/munnamihir/cryptoscan-pqc/releases/tag/v1.2.0) · Tagged commit `112685ec8e8a77c84329c05eb7cef223d3cb452c` (verified passing CI).

## Customer-facing improvement

The published v1.2.0 Action automatically produces:

- `cbom` (or the custom `artifact-name`) — original CycloneDX 1.6 JSON
- `cbom-dashboard` (or `<artifact-name>-dashboard`) — a self-contained interactive HTML report for browsing evidence and reviewing migration recommendations

Dashboard processing is offline; the Action performs **no data upload to a dashboard server**. GitHub Actions artifacts are stored in the consumer repository according to that repository's permissions/retention policy.

### New inputs in published `v1.2.0`

| Input | Default | Description |
| --- | --- | --- |
| `dashboard` | `true` | Generate and upload HTML alongside JSON |
| `dashboard-output` | `cryptoscan-dashboard.html` | Output HTML file path |

The dashboard artifact name is automatically derived from the JSON artifact name, with `-dashboard`.

### Example with published release

```yaml
- uses: munnamihir/cryptoscan-pqc@v1.2.0
  with:
    path: .
    artifact-name: cbom
    dashboard: "true"
    fail-on-vulnerable: "false"
```

Even with `fail-on-vulnerable: "true"`, the Action attempts to upload the JSON and HTML **after scanner returns exit status 1 due to findings**. A missing/invalid CBOM is a build error and may prevent dashboard output.

## Release checks

- [x] CI: tests pass on Python 3.9 and 3.12
- [x] CI: Action integration succeeds with HTML embedded from the exact CBOM
- [x] CI: failing vulnerability gate still uploads both JSON and dashboard
- [x] CI: no-dashboard setting still uploads JSON but no dashboard
- [x] CI: potentially hostile file paths cannot become shell commands
- [x] CI: all expected GitHub Actions artifacts visible
- [x] Verify automatic dashboard generation works from Action source via integration workflow
- [x] Verify new release tag targets the tested `main` commit
- [ ] Review new source code, permissions and privacy implications
- [x] Release `v1.2.0` published by maintainer; Marketplace listing presence should be verified separately
- [x] Update README and copyable workflow to `@v1.2.0` after release publication
- [ ] Manual smoke test on an outside repository using the tagged version

Do not move legacy `v1` (an earlier published release) or rewrite the immutable `v1.1.0` tag.
