import {execFileSync} from 'node:child_process';
import {mkdtempSync,rmSync,readFileSync,lstatSync,realpathSync} from 'node:fs';
import {tmpdir} from 'node:os';
import {join,resolve,sep} from 'node:path';
import {fileURLToPath} from 'node:url';
import {strict as assert} from 'node:assert';
import {compare,render} from './drift.mjs';

const [repo,number,mode,...extra]=process.argv.slice(2);
assert(!extra.length && (!mode || mode==='--dry-run'),'Unsupported arguments');
const preview=mode==='--dry-run';
assert(/^[\w.-]+\/[\w.-]+$/.test(repo) && /^[1-9]\d*$/.test(number),'Supply owner/repo and PR number');
const dir=fileURLToPath(new URL('.',import.meta.url));
const temp=mkdtempSync(join(tmpdir(),'certus-'));
function exec(cmd,args,opts={}){
  return execFileSync(cmd,args,{encoding:'utf8',maxBuffer:64*1024*1024,timeout:900000,stdio:['pipe','pipe','inherit'],...opts});
}
function api(path,method='GET',data,more=[]){
  const out=exec('gh',['api',path,'-X',method,...more,...(data?['--input','-']:[])],{input:data?JSON.stringify(data):undefined});
  return JSON.parse(out);
}
const root='repos/'+repo;
const readPR=()=>api(root+'/pulls/'+number);
const pr=readPR();
assert.equal(pr.state,'open');
const baseSha=pr.base.sha, headSha=pr.head.sha;
for(const sha of [baseSha,headSha]) assert.match(sha,/^[0-9a-f]{40}$/);
const status=(state,description)=>!preview && api(root+'/statuses/'+headSha,'POST',{state,description,context:'certus/drift'});
const current=()=>{
  const fresh=readPR();
  assert(fresh.state==='open' && fresh.head.sha===headSha && fresh.base.sha===baseSha,'Stale scan. Rerun on the latest pair.');
};
function scan(side,sha){
  const path=join(temp,side);
  exec('git',['init','-q',path]);
  const git=(...args)=>exec('git',['-C',path,...args]);
  git('remote','add','origin','https://github.com/'+repo+'.git');
  git('-c','credential.helper=','-c','credential.helper=!gh auth git-credential','fetch','--no-tags','--depth=1','origin',side==='head'?'refs/pull/'+number+'/head':sha);
  assert.equal(git('rev-parse','FETCH_HEAD').trim(),sha);
  git('checkout','--quiet','--detach',sha);
  // Deliberately keep the project, credentials and host runner separate.
  console.log('Scanning '+side+' '+sha.slice(0,12));
  const data=exec('docker',['run','--rm','--network=none','--cap-drop=ALL','--security-opt=no-new-privileges',
    '--pids-limit=512','--memory=4g','--read-only','--tmpfs','/tmp:rw,exec,nosuid,size=2g',
    '-v',path+':/repo:ro','certus-drift:2.2.5']);
  return JSON.parse(data);
}
function source(path){
  const root=realpathSync(join(temp,'head'))+sep;
  const file=resolve(root,path);
  if(!file.startsWith(root)||!file.endsWith('_test.go')) return '';
  try{
    if(realpathSync(file)!==file || !lstatSync(file).isFile() || lstatSync(file).size>500000) return '';
    return readFileSync(file,'utf8');
  }catch{return '';}
}
try{
  status('pending','Comparing base and PR findings');
  exec('docker',['build','-q','-t','certus-drift:2.2.5','-f',join(dir,'Dockerfile'),dir]);
  const base=scan('base',baseSha), head=scan('head',headSha);
  const result=compare(base,head,{repo,baseSha,headSha});
  const body=render(result,base,head,repo,source);
  console.log('Certus drift: '+(result.blocked?'BLOCK':'PASS')+' | '+result.points+'/10 | '+result.added.length+' new | '+result.inherited+' inherited | '+result.degraded.length+' degraded controls');
  current();
  if(preview){
    console.log(body);
  }else{
    const owner=process.env.GITHUB_ACTIONS==='true'?'github-actions[bot]':api('user').login;
    const comments=api(root+'/issues/'+number+'/comments?per_page=100','GET',null,['--paginate','--slurp']).flat();
    const existing=comments.find(c=>c.user.login===owner && c.body.startsWith('<!-- certus-drift-report -->'));
    const saved=existing?api(root+'/issues/comments/'+existing.id,'PATCH',{body}):api(root+'/issues/'+number+'/comments','POST',{body});
    assert.equal(saved.body,body);
    console.log(saved.html_url);
    current();
    status(result.blocked?'failure':'success',result.points+'/10 points, '+result.added.length+' new, '+result.degraded.length+' degraded controls'+(result.critical?', critical regression':''));
  }
  if(result.blocked) process.exitCode=1;
}catch(e){
  try {if(readPR().head.sha===headSha) status('error','Comparison unavailable. Check scanner execution and base revision.');}catch{}
  console.error('Drift evaluation failed:',e.code || e.name,e.code==='ERR_ASSERTION'? e.message.slice(0,110):'');
  process.exitCode=2;
}finally{rmSync(temp,{recursive:true,force:true});}
