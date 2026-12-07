# Public CryptoScan PQC Demo

**Live sample viewer:** https://cryptoscan-pqc-demo.vercel.app/

- `index.html` is a generated, standalone copy of the offline dashboard with **illustrative sample CBOM data** preloaded. It is not a verified live scan and contains no private application findings.
- `sample-cbom.json` is the downloadable illustrative fixture. Its seven algorithm findings refer to checked-in intentionally vulnerable sample files. It also includes **hand-curated example asset and dependency relationships** for exercising the graph view; they are NOT inferred or discovered by the current source scanner.
- `sample-baseline.json` is an illustrative, deliberately different earlier snapshot to exercise comparison. It is not a historical scan.
- `registry-sample-1.7.json` is a standalone **illustrative CycloneDX 1.7** CBOM with registry-aligned family names and explicit parameter sets for seven algorithm references. It is a curated demonstration fixture, not output from a real application.
- The demo is static and has no backend for CBOM uploads. When users load their own CBOM, the dashboard reads it in the browser; the hosting provider can still record normal page requests.

## Regenerate sample demo

```bash
python scripts/build_public_demo.py
python scripts/build_public_demo.py --check
python -m unittest discover -s tests -v
```

Then commit the updated `site/index.html` and `site/sample-cbom.json` and `site/sample-baseline.json` as needed.

## Hosting and maintenance

The first public deployment was created through the Vercel API on December 3, 2026, from the tested `site/index.html` and `site/sample-cbom.json` files.

**Important:** Automatic Git-triggered Vercel deployments are **not** configured for this repository yet. Editing `main` does not automatically update the hosted demo. After reviewing a new change and re-running CI, a maintainer must redeploy the two static files to the Vercel `cryptoscan-pqc-demo` project or connect the repo through Vercel's GitHub integration.

The repository's GitHub Pages feature was not enabled at the time of the initial rollout. The site is plain HTML/JSON and can also be hosted on Pages after enabling that service.

For vulnerability reports, see [SECURITY.md](../SECURITY.md). Never replace this public synthetic data with a private CBOM.
