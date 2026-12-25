import {strict as assert} from 'node:assert';

const weights = {critical:10, high:5, medium:2, low:1, info:0};
const ranks = {passed:2, partial:1, failed:0};
const scanners = ['test','sast','secrets','sbom','iac'];
const key = x => JSON.stringify(x);
const plain = s => String(s ?? '').replace(/[^a-zA-Z0-9_ .:/§()-]/g,' ').slice(0,140);
const checkKey = c => key([c.framework,c.controlId]);

function normalize(report, repo, sha) {
  assert.equal(report.repository.toLowerCase(),repo.toLowerCase(),'Repository mismatch');
  assert.match(sha,/^[a-f0-9]{40}$/);
  assert.equal(report.headSha,sha,'Commit mismatch');
  assert.equal(report.certusVersion,'2.2.5','Unexpected scanner version');
  const rows = [];
  for (const name of scanners) {
    const scan = report.scanners[name];
    assert(scan && ['passed','failed','warning'].includes(scan.status) &&
      Array.isArray(scan.findings), 'Missing or incomplete scanner: '+name);
    if (name==='sast') assert(scan.metadata?.semgrepScanSucceeded===true,'Semgrep unavailable');
    if (scan.findingCount !== undefined) assert.equal(scan.findingCount,scan.findings.length);
    const advisory = name==='iac' && scan.metadata?.engineMode!=='authoritative';
    for(const f of scan.findings){
      assert(Object.hasOwn(weights,f.severity) && typeof f.title==='string','Invalid finding');
      const location=String(f.location||'');
      // Count repeated findings individually. Avoid ordinal scanner IDs.
      const identity=key([name,f.ruleId || '',f.title,location,f.severity]);
      rows.push({name,identity,location,title:f.title,severity:f.severity,advisory});
    }
  }
  assert.equal(rows.length, report.summary.totalFindings,'Incomplete finding list');
  assert(report.controlMappings?.length>0 && report.controlMappings.length===report.summary.controlsTotal,'Missing control coverage');
  const controls=new Map(report.controlMappings.map(c=>[checkKey(c),c]));
  assert.equal(controls.size,report.controlMappings.length,'Ambiguous control IDs');
  return {rows, controls};
}

export function compare(base,head,{repo,baseSha,headSha}) {
  const a=normalize(base,repo,baseSha), b=normalize(head,repo,headSha);
  const bag=new Map(), added=[];
  for(const f of a.rows) bag.set(f.identity,(bag.get(f.identity)||0)+1);
  for(const f of b.rows){
    const count=bag.get(f.identity)||0;
    if(count) bag.set(f.identity,count-1);
    else added.push(f);
  }
  const degraded=[];
  assert.equal(a.controls.size,b.controls.size,'Control set changed');
  for(const [id,c] of a.controls){
    const next=b.controls.get(id);
    assert(next,'Control missing from head');
    if(c.enforceable && !next.enforceable && next.status!==c.status)
      throw Error('Control coverage changed: '+plain(c.controlId));
    if(!next.enforceable) continue;
    if(next.status===c.status) continue;
    assert(Object.hasOwn(ranks,c.status)&&Object.hasOwn(ranks,next.status),'Incomparable control states');
    if(ranks[next.status]<ranks[c.status]) degraded.push({...next,was:c.status});
  }
  const scored=added.filter(f=>!f.advisory && weights[f.severity]>0);
  const points=scored.reduce((n,f)=>n+weights[f.severity],0)+3*degraded.length;
  const critical=scored.some(f=>f.severity==='critical');
  const blocked=critical || points>10;
  const inherited=b.rows.length-added.length, resolved=a.rows.length-inherited;
  const counts=Object.keys(weights).map(s=>{
    const count=arr=>arr.filter(f=>f.severity===s).length;
    return [s,count(a.rows),count(b.rows),count(added)];
  });
  return {points,critical,blocked,added,inherited,resolved,degraded,counts};
}

function detail(f,repo,sha,source) {
  const match=f.location.match(/^(.+?)(?::(\d+)(?::\d+)?)?$/);
  const path=match?.[1]||'';
  const line=Number(match?.[2]);
  const label=plain(f.severity).toUpperCase()+(f.advisory?' (advisory)':'');
  const link=(from,to)=>'['+plain(path)+(from?' · L'+from+(to?'–'+to:''):'')+'](https://github.com/'+repo+'/blob/'+sha+'/'+path.split('/').map(encodeURIComponent).join('/')+(from?'#L'+from+(to?'-L'+to:''):'')+')';
  if(f.name==='test' && /no assertions/i.test(f.title) && /_test\.go$/.test(path)){
    const lines=source(path).split('\n');
    const tests=lines.flatMap((l,i)=>/^func Test\w+\s*\(/.test(l)?[i]:[]);
    if(tests.length===1){
      const start=tests[0], end=lines.findIndex((l,i)=>i>start && /^}\s*$/.test(l));
      const name=lines[start].match(/^func (Test\w+)/)[1];
      const body=lines.slice(start,end+1).join('\n');
      const pair=body.match(/\bdebitCents,\s*creditCents\s*:=\s*(\d+),\s*(\d+)\b/);
      if(end>start && pair && /t\.Logf\(/.test(body) && pair[1]!==pair[2])
        return '**'+label+' · '+name+'** · '+link(start+1,end+1)+'\n\nThe test logs a '+pair[1]+'¢ debit and a '+pair[2]+'¢ credit without checking equality. Add an equality assertion. Verify that '+pair[2]+'¢ fails and '+pair[1]+'¢ passes.';
    }
    return '**'+label+' · Missing test assertion** · '+link(line)+'\n\nAdd an assertion and verify the test fails when the expected result changes.';
  }
  const title=f.name==='secrets'?'Potential exposed credential':plain(f.title);
  return '**'+label+' · '+title+'**'+(path && /^[\w./-]+$/.test(path)?' · '+link(line):'');
}

export function render(result,base,head,repo,source=()=> '') {
  const {added,counts,inherited,resolved,points,degraded,blocked,critical}=result;
  const labels=counts.filter(c=>c[3]).map(([s,,,n])=>'+'+n+' '+s).join(', ')||'No new findings';
  const lines=['<!-- certus-drift-report -->','## Certus drift · '+labels+' · '+degraded.length+' degraded controls','',
    '**'+(blocked?'BLOCK':'PASS')+'** · '+points+'/10 drift points'+(critical?' · New critical finding requires review':'')+' · '+inherited+' inherited · '+resolved+' resolved',''];
  for(const f of [...added].sort((a,b)=>weights[b.severity]-weights[a.severity]).slice(0,5))
    lines.push(detail(f,repo,head.headSha,source),'');
  if(added.length>5) lines.push('Showing the first 5 of '+added.length+' new findings.','');
  for(const c of degraded.slice(0,10)) lines.push('- '+plain(c.framework)+' '+plain(c.controlId)+' · '+plain(c.was)+' → '+plain(c.status));
  lines.push('','| Severity | Base '+base.headSha.slice(0,12)+' | PR '+head.headSha.slice(0,12)+' | New | Net |','|---|---:|---:|---:|---:|');
  const signed=n=>n>0?'+'+n:String(n);
  for(const [s,a,b,n] of [...counts,['Total',base.summary.totalFindings,head.summary.totalFindings,added.length]])
    if(a||b||s!=='info') lines.push('| '+s+' | '+a+' | '+b+' | '+n+' | '+signed(b-a)+' |');
  lines.push('','Repository score '+Number(base.score)+' → '+Number(head.score)+'/100 · Inherited findings are report-only.');
  return lines.join('\n');
}
