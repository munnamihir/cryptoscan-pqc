"""Public sample viewer must remain deterministic, synthetic and private-by-design."""

import importlib.util
import json
import subprocess
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SCRIPT = ROOT / "scripts" / "build_public_demo.py"
spec = importlib.util.spec_from_file_location("build_public_demo", SCRIPT)
demo = importlib.util.module_from_spec(spec)
spec.loader.exec_module(demo)


class PublicDemoTests(unittest.TestCase):
    def test_sample_is_synthetic_and_contains_readable_evidence(self):
        sample = json.loads((ROOT / "site" / "sample-cbom.json").read_text())
        self.assertEqual(sample["bomFormat"], "CycloneDX")
        self.assertEqual(sample["specVersion"], "1.6")
        self.assertIn("illustrative", sample["metadata"]["component"]["name"])
        self.assertGreaterEqual(len(sample["components"]), 5)
        algorithms = [c for c in sample["components"] if c.get("cryptoProperties", {}).get("assetType") == "algorithm"]
        self.assertEqual(len(algorithms), 7)
        self.assertTrue(sample.get("dependencies"), "Illustrative graph dependencies must be present")
        self.assertEqual(sample["metadata"]["component"]["bom-ref"], "demo/sample-application")
        for component in algorithms:
            self.assertEqual(component["type"], "cryptographic-asset")
            self.assertTrue(component["evidence"]["occurrences"])
            for occurrence in component["evidence"]["occurrences"]:
                self.assertTrue(occurrence["location"].startswith("sample_vulnerable_app/"))
                self.assertGreater(occurrence["line"], 0)
        self.assertTrue(all(
            c.get("name", "").startswith("Illustrative")
            for c in sample["components"] if c.get("cryptoProperties", {}).get("assetType") in
            ("certificate", "protocol", "related-crypto-material")
        ))

    def test_generated_html_matches_version_controlled_html(self):
        sample = json.loads((ROOT / "site" / "sample-cbom.json").read_text())
        template = (ROOT / "dashboard" / "index.html").read_text()
        committed = (ROOT / "site" / "index.html").read_text()
        self.assertEqual(demo.render(template, sample), committed)
        self.assertIn("LIVE DEMO · ILLUSTRATIVE FIXTURE", committed)
        self.assertIn("Import your own", committed) if "Import your own" in committed else self.assertIn("Load CBOM JSON", committed)
        self.assertNotIn("https://cdn.", committed)

    def test_embedded_json_is_same_as_downloadable_fixture(self):
        sample = json.loads((ROOT / "site" / "sample-cbom.json").read_text())
        html = (ROOT / "site" / "index.html").read_text()
        start = '<script id="bootstrap-data" type="application/json">'
        payload = html.split(start, 1)[1].split("</script>", 1)[0]
        self.assertEqual(json.loads(payload), sample)

    def test_script_termination_is_escaped(self):
        sample = {"bomFormat": "CycloneDX", "specVersion": "1.6",
                  "components": [{"name": "</script><script>alert(1)</script>"}]}
        html = demo.render((ROOT / "dashboard" / "index.html").read_text(), sample)
        self.assertNotIn("</script><script>alert(1)</script>", html)
        self.assertIn("\\u003c/script>", html)

    def test_check_command(self):
        result = subprocess.run([sys.executable, str(SCRIPT), "--check"],
                                cwd=str(ROOT), capture_output=True, text=True)
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)


if __name__ == "__main__":
    unittest.main()
