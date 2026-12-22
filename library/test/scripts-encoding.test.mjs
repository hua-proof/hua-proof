// Windows PowerShell 5.1 reads a script without byte order mark in the local code page: any non-ASCII character in
// a UTF-8 file without BOM is shown garbled (a build script once printed its license instructions that way).
import {test} from 'node:test';
import assert from 'node:assert/strict';
import {readdirSync,readFileSync,statSync,existsSync} from 'node:fs';
import {join} from 'node:path';
import {fileURLToPath} from 'node:url';

const library=fileURLToPath(new URL('..',import.meta.url));
const skip=new Set(['node_modules','target','bin','obj','out','build','.gradle','__pycache__']);
function scripts(dir,depth=0) {
  if(!existsSync(dir)) return [];
  return readdirSync(dir).flatMap(name=>{
    const p=join(dir,name);
    if(statSync(p).isDirectory()) return depth<5&&!skip.has(name)&&!name.startsWith('.')?scripts(p,depth+1):[];
    return name.endsWith('.ps1')?[p]:[];
  });
}
test('every PowerShell script is pure ASCII or starts with a UTF-8 byte order mark',()=>{
  const found=[...scripts(library),...scripts(join(library,'..','ports'))];
  assert.ok(found.length>=2,'scripts discovered: '+found.length);
  for(const p of found) {
    const b=readFileSync(p);
    const bom=b[0]===0xef&&b[1]===0xbb&&b[2]===0xbf;
    assert.ok(bom||b.every(x=>x<0x80),'non-ASCII PowerShell script without BOM: '+p);
  }
});

// A file rewritten by a tool in the local code page (an ellipsis became the single byte 0x85 in the bridge) still
// runs, and no other test notices: every text file of the project must read as strict UTF-8.
const TEXT=/\.(mjs|js|ts|mts|json|md|py|go|rs|cs|java|kt|swift|toml|yml|yaml|txt|ps1|sh|html|css|csproj|xml|gradle)$/;
function texts(dir,depth=0) {
  if(!existsSync(dir)) return [];
  return readdirSync(dir).flatMap(name=>{
    const p=join(dir,name);
    if(statSync(p).isDirectory()) return depth<6&&!skip.has(name)&&!name.startsWith('.')?texts(p,depth+1):[];
    return TEXT.test(name)?[p]:[];
  });
}
const strictUtf8=bytes=>{try {new TextDecoder('utf-8',{fatal:true}).decode(bytes);return true;} catch {return false;}};
test('every text file of the project is strict UTF-8',()=>{
  assert.equal(strictUtf8(Buffer.from([0x7b,0x85,0x7d])),false,'the check sees a code-page byte');
  assert.equal(strictUtf8(Buffer.from('{…}')),true);
  const found=[...texts(library),...texts(join(library,'bin')),...texts(join(library,'..','ports'))];
  assert.ok(found.length>=100&&found.some(p=>p.endsWith('bridge.mjs')),'files discovered: '+found.length);
  const bad=found.filter(p=>!strictUtf8(readFileSync(p)));
  assert.deepEqual(bad,[]);
});

// A script started by its first line ("#!") fails on Linux and macOS when that line ends with a carriage return: the
// system looks for an interpreter named "node" followed by that character. The bridge once had one; an installer repaired it silently.
test('no script starts with an interpreter line ending in a carriage return',()=>{
  const found=[...texts(library),...texts(join(library,'bin')),...texts(join(library,'..','ports'))]
    .filter(p=>readFileSync(p).subarray(0,2).toString('latin1')==='#!');
  assert.ok(found.length>=5,'scripts with an interpreter line discovered: '+found.length);
  assert.ok(found.some(p=>p.endsWith('bridge.mjs')),'the bridge is not among them');
  for(const p of found) {
    const b=readFileSync(p), end=b.indexOf(0x0a);
    assert.ok(end>0&&b[end-1]!==0x0d,'interpreter line ends with a carriage return: '+p);
  }
});

// A clone made with Git's line-ending conversion (the default of Git for Windows) rewrote the vectors and the scripts:
// five tests failed on a fresh clone. The repository now tells Git to leave every file as it is.
test('the repository tells Git never to convert line endings',async()=>{
  const {readFileSync}=await import('node:fs');
  const rules=readFileSync(new URL('../../.gitattributes',import.meta.url),'utf8').split(/\r?\n/).filter(l=>l&&!l.startsWith('#'));
  assert.deepEqual(rules,['* -text']);
});
