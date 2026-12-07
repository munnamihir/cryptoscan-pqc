"""Produce the public, synthetic, entirely static CryptoScan CBOM demo.

The generated HTML embeds a curated sample from sample_vulnerable_app.
It never imports a real user or application CBOM and has no analytics backend.
"""
import argparse
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
TEMPLATE = ROOT / "dashboard" / "index.html"
SAMPLE = ROOT / "site" / "sample-cbom.json"
OUTPUT = ROOT / "site" / "index.html"
MARKER = '<script id="bootstrap-data" type="application/json">null</script>'

STYLE = "<style id=\"demo-style\">\n.demo-banner{display:flex;align-items:center;justify-content:space-between;gap:16px;flex-wrap:wrap;padding:14px clamp(20px,3.2vw,58px);border-bottom:1px solid #35584d;background:linear-gradient(95deg,#102c29,#132536);color:#d5fbea;font-size:13px}\n.demo-banner strong{font-weight:800;color:#78f1cc}.demo-banner a{border:1px solid #3e6c63;background:#193b39;border-radius:8px;padding:8px 11px;color:#e6fff6;text-decoration:none;font-weight:650;display:inline-block}.demo-banner a:hover{background:#27514a}\n.demo-links{display:flex;align-items:center;gap:8px;flex-wrap:wrap}\n</style>\n<meta name=\"description\" content=\"Explore a synthetic CycloneDX 1.6 CBOM and a local-first CryptoScan PQC interactive dashboard. Import your own report without uploading it.\">"
BANNER = "<div class=\"demo-banner\" role=\"region\" aria-label=\"Public sample dashboard\">\n  <div><strong>LIVE DEMO · ILLUSTRATIVE FIXTURE</strong> — Explore sample findings from intentionally vulnerable example code. This is not a scan of a real application.</div>\n  <div class=\"demo-links\"><a href=\"./sample-cbom.json\" download>Download sample CBOM</a><a href=\"./sample-baseline.json\" download>Download sample baseline</a><a href=\"./registry-sample-1.7.json\" download>Download 1.7 sample</a><a href=\"https://github.com/munnamihir/cryptoscan-pqc/blob/main/examples/pqc-scan.yml\" rel=\"noopener noreferrer\" target=\"_blank\">Install GitHub Action</a><a href=\"https://github.com/munnamihir/cryptoscan-pqc/issues/new/choose\" rel=\"noopener noreferrer\" target=\"_blank\">Share feedback</a></div>\n</div>"

def render(template, sample):
    if sample.get("bomFormat") != "CycloneDX" or sample.get("specVersion") != "1.6":
        raise ValueError("Invalid sample CBOM")
    if not isinstance(sample.get("components"), list) or not sample["components"]:
        raise ValueError("Sample must contain cryptographic-asset components")
    if template.count(MARKER) != 1:
        raise ValueError("Viewer bootstrap marker not found exactly once")
    content = template.replace(
        "<title>CryptoScan PQC — CBOM Intelligence</title>",
        "<title>CryptoScan PQC — Interactive CBOM Demo</title>",
        1,
    )
    content = content.replace("</head>", STYLE + "\n</head>", 1)
    content = content.replace(
        '<body>\n<div class="app" id="dropzone">',
        '<body>\n' + BANNER + '\n<div class="app" id="dropzone">',
        1,
    )
    safe_json = json.dumps(sample, ensure_ascii=True, separators=(",", ":")).replace("<", "\\u003c")
    content = content.replace(
        MARKER, '<script id="bootstrap-data" type="application/json">' + safe_json + '</script>', 1
    )
    if 'LIVE DEMO · ILLUSTRATIVE FIXTURE' not in content:
        raise ValueError("Public demo label not present")
    return content

def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--check", action="store_true", help="Ensure checked-in site/index.html is up to date")
    args = parser.parse_args()
    output = render(TEMPLATE.read_text(encoding="utf-8"), json.loads(SAMPLE.read_text(encoding="utf-8")))
    if args.check:
        if not OUTPUT.exists() or OUTPUT.read_text(encoding="utf-8") != output:
            sys.exit("Public demo HTML needs regeneration: python scripts/build_public_demo.py")
        print("Public demo snapshot is up to date")
    else:
        OUTPUT.parent.mkdir(parents=True, exist_ok=True)
        OUTPUT.write_text(output, encoding="utf-8")
        print("Wrote", OUTPUT)

if __name__ == "__main__":
    main()
