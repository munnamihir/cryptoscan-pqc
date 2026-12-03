"""Focused regression tests for pure CBOM investigation comparison logic."""

import json
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


class InvestigationWorkspaceTests(unittest.TestCase):
    def test_synthetic_baseline_differs_from_sample(self):
        sample = json.loads((ROOT / "site" / "sample-cbom.json").read_text(encoding="utf-8"))
        baseline = json.loads((ROOT / "site" / "sample-baseline.json").read_text(encoding="utf-8"))
        self.assertIn("illustrative", baseline["metadata"]["component"]["name"])
        self.assertNotEqual(sample["serialNumber"], baseline["serialNumber"])
        self.assertLess(len(baseline["components"]), len(sample["components"]))
        self.assertEqual(sample["specVersion"], "1.6")

    def test_extended_investigation_tools(self):
        node = shutil.which("node")
        if not node:
            self.skipTest("Node is not available")
        html = (ROOT / "dashboard" / "index.html").read_text(encoding="utf-8")

        # Evaluate the pure functions outside the browser DOM.
        begin = html.index("function kind(path){")
        end = html.index("function stats(){", begin)
        base = html[begin:end]
        a = html.index("function orderedFindings(")
        b = html.index("function renderFindings(){", a)
        ordering = html[a:b]
        c = html.index("function filteredFiles(")
        d = html.index("function renderFiles(){", c)
        filefilter = html[c:d]
        e = html.index("function markdownCell(")
        f = html.index("function exportCsv(){", e)
        memo = html[e:f]
        js = """
const statuses={vulnerable:{label:'Quantum-vulnerable'},broken_classical:{label:'Classically broken'},review:{label:'Review'},safe:{label:'Quantum-safe'},informational:{label:'Informational'},unknown:{label:'Unclassified'}};
""" + base + "\n" + ordering + "\n" + filefilter + "\n" + memo + r"""
const assert=require('node:assert/strict');
const record=(name,status,path,line=3)=>({id:'crypto/algorithm/'+name.toLowerCase(),name,status,primitive:'signature',occurrences:[{path,line,kind:kind(path)}],recommendation:'Review usage',replacement:''});
const old=[record('RSA','vulnerable','src/auth.py',5),record('Ed25519','vulnerable','docs/architecture.md',3)];
const now=[record('RSA','vulnerable','src/auth.py',6),record('AES-256','safe','src/crypto.py',2),record('Ed25519','vulnerable','docs/architecture.md',3)];
const changes=evidenceDeltas(old,now);
assert.equal(changes.filter(x=>x.change==='added').length,2);
assert.equal(changes.filter(x=>x.change==='missing').length,1);
const diff=compareReports(old,now);
assert.equal(diff.evidenceChanges.length,3);
const rank=orderedFindings([now[1],now[2],now[0]],'priority',()=> 'unreviewed');
assert.equal(rank[0].name,'RSA');
assert.equal(orderedFindings(now,'name',()=> 'unreviewed')[0].name,'AES-256');
const f=(path,count,vulnerable=0)=>({path,kind:kind(path),occurrences:count,vulnerable,algorithms:new Set(['RSA'])});
const ff=[f('docs/test.md',10),f('src/security.py',3,1),f('src/api.py',2,1)];
assert.equal(filteredFiles(ff,'src/','source','priority').length,2);
assert.equal(filteredFiles(ff,'','all','references')[0].path,'docs/test.md');
const notes=new Map([['crypto/algorithm/rsa',{decision:'confirmed',note:'Reviewed\nNeeds migration'}]]);
const memoContent=buildMemo({specVersion:'1.7',metadata:{component:{name:'Test'}}},now,{},diff,notes);
assert.ok(memoContent.includes('Investigation Summary'));
assert.ok(memoContent.includes('Confirmed')===false);
assert.ok(memoContent.includes('confirmed'));
assert.ok(!memoContent.includes('Reviewed\nNeeds migration'));
console.log('Extended investigation tools passed');
"""
        with tempfile.TemporaryDirectory() as folder:
            f = Path(folder) / "extended-workspace.js"
            f.write_text(js, encoding="utf-8")
            result = subprocess.run([node, str(f)], text=True, capture_output=True)
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)

    def test_js_normalizer_and_compare_semantics(self):
        node = shutil.which("node")
        if not node:
            self.skipTest("Node is not available")
        viewer = (ROOT / "dashboard" / "index.html").read_text(encoding="utf-8")
        start = viewer.index("function kind(path){")
        end = viewer.index("function stats(){", start)
        pure = viewer[start:end]
        javascript = """
const statuses={vulnerable:{},broken_classical:{},review:{},safe:{},informational:{},unknown:{}};
""" + pure + """
const assert=require('node:assert/strict');
const make=(v,components)=>({bomFormat:'CycloneDX',specVersion:v,components});
const algo=(id,name,status,path,line)=>({type:'cryptographic-asset','bom-ref':id,name,
  cryptoProperties:{assetType:'algorithm',algorithmProperties:{primitive:'pke'}},
  properties:status?[{name:'cryptoscan:quantumStatus',value:status}]:[],
  evidence:{occurrences:path?[{location:path,line}]:[]}});
const old=normalize(make('1.6',[algo('crypto/algorithm/rsa','RSA','vulnerable','src/a.py',10)]));
const next=normalize(make('1.7',[
  algo('crypto/algorithm/rsa','RSA','vulnerable','src/a.py',11),
  algo('crypto/algorithm/ml-kem','ML-KEM','safe','src/b.py',3),
  {type:'cryptographic-asset','bom-ref':'cert/1',name:'Cert',cryptoProperties:{assetType:'certificate'}}
]));
assert.equal(next.length,2,'Certificates are not algorithms');
assert.equal(next[0].status,'vulnerable');
const diff=compareReports(old,next);
assert.equal(diff.addedAlgorithms,1);
assert.equal(diff.missingAlgorithms,0);
assert.equal(diff.newReferences,2);
assert.equal(diff.removedReferences,1);
assert.equal(diff.index.get('crypto/algorithm/rsa').delta,'changed');
const unknown=normalize(make('1.7',[algo('third-party/foo','Special algorithm',null,'README.md',8)]));
assert.equal(unknown[0].status,'unknown','Never invent third-party risk classifications');
assert.equal(unknown[0].occurrences[0].kind,'documentation');
assert.throws(()=>normalize(make('1.5',[])),/1.6 or 1.7/);
console.log('CBOM 1.6/1.7 and baseline diff tests passed');
"""
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / "workspace-test.js"
            path.write_text(javascript, encoding="utf-8")
            result = subprocess.run([node, str(path)], text=True, capture_output=True)
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)


if __name__ == "__main__":
    unittest.main()
