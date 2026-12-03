# Contributing to CryptoScan PQC

Thanks for considering improvements! CryptoScan is a heuristic cryptographic-reference discovery tool. Accuracy, reproducibility and reviewer trust matter more than inflating detection counts.

## Before filing an issue

- For an incorrect hit, use the [false-positive report](.github/ISSUE_TEMPLATE/false-positive.yml).
- For missing cryptography detection, use the [missed-algorithm report](.github/ISSUE_TEMPLATE/missed-algorithm.yml).
- For the HTML viewer or CycloneDX interoperability, use the [dashboard feedback report](.github/ISSUE_TEMPLATE/dashboard-feedback.yml).
- Reproduce with **public or synthetic code only**. Remove secrets, private repository paths, and confidential file contents.
- Do not report a security vulnerability publicly. See [SECURITY.md](SECURITY.md).

## Local development

```bash
git clone https://github.com/munnamihir/cryptoscan-pqc.git
cd cryptoscan-pqc
python -m pip install -e '.[test]'
python -m unittest discover -s tests -v
python -m cryptoscan scan sample_vulnerable_app --no-color
python scripts/build_public_demo.py --check
```

Recommended: Python 3.9 or 3.12 (CI tests both), with a supported Node runtime for the optional dashboard JS syntax check.

## Detection rule changes

1. Add/modify the smallest necessary pattern in `cryptoscan/detectors.py` and its metadata in `cryptoscan/knowledge.py`, if appropriate.
2. Include a test with a minimal public/synthetic example (positive and negative cases when possible).
3. Ensure CycloneDX CBOM fields remain schema-valid and findings remain explainable.
4. Keep limitations explicit: a matched name is not proof that a cryptographic primitive is used or vulnerable.

## Dashboard changes

The offline HTML viewer is `dashboard/index.html`. The curated demo is generated into `site/index.html` from `site/sample-cbom.json`.

After editing the viewer or sample fixture:

```bash
python scripts/build_public_demo.py
python scripts/build_public_demo.py --check
python -m unittest discover -s tests -v
```

The demo intentionally uses illustrative findings based on checked-in sample source; never commit real users' CBOM data.

## Pull requests

Describe the motivation, test commands/results and limitations. Keep changes focused. Do not rewrite published release tags or edit historical release metadata. Security fixes should go through confidential reporting where possible. 
