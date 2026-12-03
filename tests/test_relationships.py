"""Explicit CycloneDX asset relationships: no fabricated graph edges."""

import json
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


class RelationshipExplorerTests(unittest.TestCase):
    def test_demo_has_explicit_and_illustrative_relationships(self):
        demo = json.loads((ROOT / "site" / "sample-cbom.json").read_text(encoding="utf-8"))
        self.assertTrue(demo["dependencies"])
        self.assertEqual(demo["metadata"]["component"]["bom-ref"], "demo/sample-application")
        self.assertEqual(len([c for c in demo["components"]
                              if c.get("cryptoProperties", {}).get("assetType") == "algorithm"]), 7)
        self.assertTrue(any(d.get("provides") for d in demo["dependencies"]))

    def test_graph_parser_does_not_infer_links(self):
        node = shutil.which("node")
        if not node:
            self.skipTest("Node is not installed")
        html = (ROOT / "dashboard" / "index.html").read_text(encoding="utf-8")
        begin = html.index("function buildRelationshipGraph(")
        end = html.index("function stats(){", begin)
        source = html[begin:end]
        demo = json.loads((ROOT / "site" / "sample-cbom.json").read_text(encoding="utf-8"))
        script = ("const demo = " + json.dumps(demo, ensure_ascii=True, separators=(",", ":")) + ";\n"
                  + source + r"""
const assert=require('node:assert/strict');
const graph=buildRelationshipGraph(demo);
const has=(from,to,kind)=>graph.edges.some(e=>e.from===from&&e.to===to&&e.kind===kind);
assert.equal(graph.unresolved,0,'demo graph should have no unresolved references');
assert.ok(has('demo/sample-application','demo/crypto-library','dependsOn'));
assert.ok(has('demo/crypto-library','crypto/algorithm/rsa','provides'));
assert.ok(has('demo/tls12-protocol','demo/example-certificate','protocol'));
assert.ok(has('demo/example-certificate','demo/public-key','certificate'));
assert.ok(has('demo/public-key','crypto/algorithm/rsa','key'));
assert.ok(has('demo/tls12-protocol','crypto/algorithm/aes-128','protocol'));
assert.ok(graph.nodes.get('demo/example-certificate').type==='certificate');
assert.ok(matchingRelationshipEdges(graph,'illustrative certificate','all').length);
assert.ok(matchingRelationshipEdges(graph,'','provides').every(x=>x.kind==='provides'));
const rawScannerCBOM={bomFormat:'CycloneDX',specVersion:'1.6',
  components:[{type:'cryptographic-asset','bom-ref':'crypto/algorithm/rsa',
    name:'RSA',cryptoProperties:{assetType:'algorithm'},evidence:{occurrences:[{location:'src/a.py',line:2}]}}]};
assert.equal(buildRelationshipGraph(rawScannerCBOM).edges.length,0,
  'source-code file matches never imply asset dependencies');
const future={bomFormat:'CycloneDX',specVersion:'1.7',
  components:[
    {type:'cryptographic-asset','bom-ref':'cert/1',name:'Certificate',
      cryptoProperties:{assetType:'certificate',certificateProperties:{
        relatedCryptographicAssets:[{type:'algorithm',ref:'algo/a'}]}}},
    {type:'cryptographic-asset','bom-ref':'algo/a',name:'Signature',
      cryptoProperties:{assetType:'algorithm'}}]
};
assert.ok(buildRelationshipGraph(future).edges.some(e=>e.kind==='related'));
const unresolved=buildRelationshipGraph({dependencies:[
  {ref:'a',dependsOn:['b','b'],provides:['missing-asset']}],components:[]});
assert.equal(unresolved.edges.length,2,'duplicates are not reported twice');
assert.equal(unresolved.unresolved,3);
const unfiltered=matchingRelationshipEdges(unresolved,'','all');
assert.equal(unfiltered.length,2);
console.log('Explicit CBOM relationships test passed');
""")
        with tempfile.TemporaryDirectory() as folder:
            file = Path(folder) / "relationship-test.js"
            file.write_text(script, encoding="utf-8")
            result = subprocess.run([node, str(file)], text=True, capture_output=True)
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)


if __name__ == "__main__":
    unittest.main()
