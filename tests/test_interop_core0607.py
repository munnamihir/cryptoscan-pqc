"""Independent draft CORE-06/07 synthetic graph contract checks.

Source scanner does not emit graph edges. Inputs here are hand-authored, not
CryptoScan source-scan outputs and not jointly approved shared fixtures.
"""
import json
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1] / "interop/fixtures/v0.1"

def load(case, version):
    return json.loads((ROOT / case / ("synthetic-" + version + ".json")).read_text())

class Core0607FixtureTests(unittest.TestCase):
    def test_core06_edges_are_directional_and_disjoint(self):
        for version in ("1.6", "1.7"):
            with self.subTest(version=version):
                d = load("CORE-06", version)
                self.assertEqual(d["specVersion"], version)
                refs = {c["bom-ref"] for c in d["components"]}
                self.assertEqual(refs, {"application", "crypto-library", "crypto-algorithm"})
                entries = {e["ref"]: e for e in d["dependencies"]}
                self.assertEqual(entries["application"]["dependsOn"], ["crypto-library"])
                self.assertNotIn("provides", entries["application"])
                self.assertEqual(entries["crypto-library"]["provides"], ["crypto-algorithm"])
                self.assertNotIn("dependsOn", entries["crypto-library"])
                self.assertEqual(sum(len(e.get("dependsOn",[])) for e in d["dependencies"]), 1)
                self.assertEqual(sum(len(e.get("provides",[])) for e in d["dependencies"]), 1)
                self.assertNotIn("crypto-algorithm", entries["application"]["dependsOn"])

    def test_core07_preserves_four_distinct_raw_states(self):
        for version in ("1.6", "1.7"):
            with self.subTest(version=version):
                d = load("CORE-07", version)
                self.assertEqual({c["bom-ref"] for c in d["components"]},
                                 {"reported", "omitted", "field_omitted", "empty", "target"})
                entries = {e["ref"]: e for e in d["dependencies"]}
                self.assertNotIn("omitted", entries)
                self.assertNotIn("target", entries)
                self.assertEqual(entries["reported"]["dependsOn"], ["target"])
                self.assertNotIn("dependsOn", entries["field_omitted"])
                self.assertIn("dependsOn", entries["empty"])
                self.assertEqual(entries["empty"]["dependsOn"], [])
                self.assertEqual(len(d["dependencies"]), 3)

if __name__ == "__main__":
    unittest.main()
