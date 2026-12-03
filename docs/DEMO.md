# CryptoScan PQC — live demo and report guide

Use the checked-in deliberately vulnerable code, not a real production secret, to see how cryptographic findings are reported.

## 1. View the public demo, or run it in a repository you control

- **Anyone:** [View a successful demo run](https://github.com/munnamihir/cryptoscan-pqc/actions/runs/45247523530) and the [sample findings below](#3-example-findings-from-sample_vulnerable_app).
- **Repository maintainers:** Open [Actions → PQC demo](../.github/workflows/demo.yml), select **Run workflow**, and view the Markdown report in the workflow Summary. This workflow is manual-only.
- **Other developers:** Copy [the example workflow](../examples/pqc-scan.yml) to `.github/workflows/pqc-scan.yml` in your own repository, where you have write access. It starts on push and pull requests without installing local Python.

GitHub requires write access to manually trigger a workflow in a repository. The demo runs with the pinned `@v1.1.0` Action and uploads a CBOM artifact. The scanner reports references, not confirmed vulnerabilities.

## 2. Try the public interactive example

The [live interactive demo](https://cryptoscan-pqc-demo.vercel.app/) (or [offline viewer snapshot](../site/index.html)) contains only illustrative example findings from intentionally vulnerable fixture code. It is not a live scan and should not be interpreted as measured project security. Import your own CycloneDX report locally in the browser or download the [example CBOM](../site/sample-cbom.json). The site requires no account; custom CBOMs are parsed locally in your browser rather than sent to a dashboard server.

## 3. Run it locally

```bash
git clone https://github.com/munnamihir/cryptoscan-pqc.git
cd cryptoscan-pqc
python -m pip install -e .
pqscan scan sample_vulnerable_app/auth.py --no-color
pqscan scan sample_vulnerable_app -f md
pqscan scan sample_vulnerable_app -o cbom.json
```

To try CI gating:

```bash
pqscan scan sample_vulnerable_app --fail-on-vulnerable -o cbom.json
# Expected: exit code 1 because the sample intentionally includes vulnerable crypto.
# The CBOM is written before the nonzero exit.
```

## 4. Example findings from `sample_vulnerable_app`

| Sample | Detected algorithm | Classification | Why review it |
| --- | --- | --- | --- |
| `auth.py` | RSA | Quantum-vulnerable | Classical public-key algorithm |
| `auth.py` | ECDSA | Quantum-vulnerable | Classical elliptic-curve signature algorithm |
| `auth.py` | MD5 | Broken (classical) | Collision attacks are practical |
| `tokens.js` | SHA-1 | Broken (classical) | Insecure for collision-resistant signatures/integrity |
| `nextgen.go` | ML-KEM-768 | Quantum-safe category in scanner | Example post-quantum key encapsulation algorithm |

The scanner reports algorithm occurrences, **not a confirmed exploitable vulnerability**. A rule may match a string, comment, or unused code. Results are a triage aid and require human confirmation.

## 5. What is in a CBOM?

The emitted CycloneDX 1.6 JSON includes a BOM identifier, tool information, cryptographic-asset components, normalized algorithm names, the algorithm primitive, a quantum-status property and occurrence locations.

For the actual schema, see [CycloneDX 1.6.2](https://github.com/CycloneDX/specification/blob/1.6.2/schema/bom-1.6.schema.json). CI validates the package output against this schema.

## 6. Try it in your own repository

Copy [`examples/pqc-scan.yml`](../examples/pqc-scan.yml) into `.github/workflows/pqc-scan.yml` on your own repository. On its next push or PR, you will get a CycloneDX JSON artifact and an interactive HTML dashboard artifact. Keep `fail-on-vulnerable: "false"` until you've reviewed the findings.

If the scanner misses an algorithm or flags a false positive, please [open an issue](https://github.com/munnamihir/cryptoscan-pqc/issues) with a small non-sensitive example and the expected result.
