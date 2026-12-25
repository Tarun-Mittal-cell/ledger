import {test} from 'node:test';
import assert from 'node:assert/strict';
import {compare,render} from './drift.mjs';

const repo='example/payments',baseSha='1'.repeat(40),headSha='2'.repeat(40);
const opts={repo,baseSha,headSha};
const fixture=(headSha,findings=[])=>({
  repository:repo,headSha,certusVersion:'2.2.5',score:18,
  summary:{totalFindings:findings.length,controlsTotal:1},
  controlMappings:[{framework:'SOC-2',controlId:'CC3.2',status:'partial',enforceable:true}],
  scanners:Object.fromEntries(['test','sast','sbom','iac','secrets'].map(name=>[name,{
    status:'passed',metadata:{semgrepScanSucceeded:true},findings:findings.filter(f=>f.scanner===name)
  }]))
});
const old={scanner:'secrets',title:'Database URL',location:'fixture.go:2',severity:'critical'};
const finding={scanner:'test',title:'Test file has no assertions: internal/demo/transfer_test.go',location:'internal/demo/transfer_test.go',severity:'medium'};
test('inherited critical remains visible and clean delta passes',()=>{
 const d=compare(fixture(baseSha,[old]),fixture(headSha,[old]),opts);
 assert.equal(d.inherited,1);assert.equal(d.blocked,false);assert.equal(d.points,0);
});
test('missing balance assertion links to function and explains verification',()=>{
 const a=fixture(baseSha,[old]),b=fixture(headSha,[old,finding]);
 const d=compare(a,b,opts);
 assert.equal(d.points,2);assert.equal(d.blocked,false);
 const body=render(d,a,b,repo,()=> '\n'.repeat(5)+'func TestTransferBalances(t *testing.T) {\n debitCents, creditCents := 100, 99\n // demo\n t.Logf("amounts", debitCents, creditCents)\n}');
 assert.match(body,/#L6-L10/);assert.match(body,/99¢ fails and 100¢ passes/);assert.doesNotMatch(body,/Hash Verified|Merge blocked/);
});
test('equal totals cannot conceal a new critical',()=>{
 const d=compare(fixture(baseSha,[old]),fixture(headSha,[{...old,location:'other.go:7'}]),opts);
 assert.equal(d.resolved,1);assert.equal(d.critical,true);assert.equal(d.blocked,true);
});
test('same title with INFO severity stays informational',()=>{
 const d=compare(fixture(baseSha,[old]),fixture(headSha,[old,{...old,severity:'info',location:'fixture.go:4'}]),opts);
 assert.equal(d.blocked,false);assert.equal(d.points,0);assert.equal(d.counts.at(-1)[3],1);
});
test('duplicate counts, tolerance boundary and degraded control',()=>{
 const a=fixture(baseSha),b=fixture(headSha,Array(5).fill(finding));
 assert.equal(compare(a,b,opts).blocked,false);
 b.controlMappings[0].status='failed';
 const d=compare(a,b,opts);assert.equal(d.points,13);assert.equal(d.blocked,true);
});
test('corrupt, cross-repo, stale and incomplete inputs fail closed',()=>{
 for(const change of [r=>r.repository='a/b',r=>r.headSha=headSha,r=>delete r.scanners.test,
 r=>r.summary.totalFindings=99,r=>r.scanners.sast.metadata.semgrepScanSucceeded=false]){
 const a=fixture(baseSha);change(a);assert.throws(()=>compare(a,fixture(headSha),opts));
 }
});
