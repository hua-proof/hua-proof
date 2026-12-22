// The release gate must be seen failing on each kind of private trace, and passing on a clean tree.
import {test} from 'node:test';
import assert from 'node:assert/strict';
import {mkdirSync,writeFileSync,readdirSync,readFileSync,statSync} from 'node:fs';
import {spawnSync} from 'node:child_process';
import {join,dirname} from 'node:path';
import {fileURLToPath} from 'node:url';
import {privateTestDir} from './helpers.mjs';

const tool=fileURLToPath(new URL('../tools/check-publication.mjs',import.meta.url));
function tree(t,files) {
  const {dir}=privateTestDir(t);
  for(const [name,text] of Object.entries({LICENSE:'x',NOTICE:'x','THIRD-PARTY-NOTICES.txt':'x','README.md':'# x','README.fr.md':'# x',...files})) {
    mkdirSync(dirname(join(dir,name)),{recursive:true});writeFileSync(join(dir,name),text);
  }
  return dir;
}
const check=(dir,...more)=>spawnSync(process.execPath,[tool,dir,...more],{encoding:'utf8'});

test('a clean tree passes',t=>{
  // A test project that is never packed and a module version written after "@" are not private traces.
  const r=check(tree(t,{'README.md':'# Clean\nContact: noreply@example.com\ngo get example.com/x/ports/go@v0.5.0-rc.0\n','src/a.mjs':'export const a=1;\n',
    'tests/Lib.Tests.csproj':'<IsPackable>'+'false</IsPackable>\n'}));
  assert.equal(r.status,0,r.stdout);
  assert.match(r.stdout,/7 files checked.*0 finding/);
  // A vector file has lines of several hundred thousand characters: the gate reads them in seconds, not minutes.
  const started=Date.now(), long=check(tree(t,{'vectors.json':'{"token": "'+'eyJhbGciOiJFZDI1NTE5'.repeat(30000)+'"}\n'}));
  assert.equal(long.status,0,long.stdout);
  assert.ok(Date.now()-started<30_000,'a line of 600 000 characters took '+(Date.now()-started)+' ms');
});
test('every kind of private trace is refused',t=>{
  const drive='C:'+'\\Users\\someone\\project\\file.txt', home='/ho'+'me/someone/project/';
  const cases={
    '_prive/notes.md':['notes','private notes folder'],
    'node_modules/x/index.js':['x','build or dependency folder'],
    '.env':['A=1','environment file'],
    'keys/signing.pem':['x','key material'],
    'a.md':['see '+drive,'path of a workstation'],
    'b.md':['see '+home,'home folder of an account'],
    'c.md':['# Lib — private'+' candidate 1.0','private-stage wording'],
    'package.json':['{\n  "private"'+': true\n}','package marked private'],
    'Cargo.toml':['publish '+'= false','package marked unpublishable'],
    'pyproject.toml':['classifiers = [\n    "Private :: '+'Do Not Upload",\n]','package marked unpublishable'],
    'Lib.csproj':['<PackageId>Lib</PackageId>\n<IsPackable>'+'false</IsPackable>','package marked unpublishable'],
    'd.md':['Report to the project'+' owner','private-stage wording'],
    'e.md':['write to someone'+'@corp.io','e-mail address not declared as public'],
    // An address hidden at the end of a very long line is still found.
    'long.json':['"'+'eyJhbGciOiJFZDI1NTE5'.repeat(15000)+'" someone'+'@corp.io','e-mail address not declared as public'],
    'f.mjs':['// TO'+'DO later','unfinished-work marker'],
    'g.mjs':['che'+'ck(tr'+'ue||ready);','guard neutralised by an interrupted mutation check'],
  };
  for(const [name,[text,expected]] of Object.entries(cases)) {
    const r=check(tree(t,{[name]:text}));
    assert.equal(r.status,1,name+'\n'+r.stdout);
    assert.ok(r.stdout.includes(expected),name+' should report: '+expected+'\n'+r.stdout);
  }
});
test('the copy of this tool inside the checked tree is not reported, an altered copy is',t=>{
  const own=readFileSync(tool,'utf8');
  assert.equal(check(tree(t,{'library/tools/check-publication.mjs':own})).status,0);
  const r=check(tree(t,{'library/tools/check-publication.mjs':own+'// see /ho'+'me/someone/project/\n'}));
  assert.equal(r.status,1,r.stdout);assert.ok(r.stdout.includes('home folder of an account'),r.stdout);
});
test('a declared contact address is accepted, a missing licence file is not',t=>{
  const address='contact'+'@project.org', dir=tree(t,{'SECURITY.md':'Report to '+address+'\n'});
  assert.equal(check(dir).status,1);
  assert.equal(check(dir,'--allow-email',address).status,0);
  const {dir:bare}=privateTestDir(t);writeFileSync(join(bare,'README.md'),'# x\n');
  const r=check(bare);
  assert.equal(r.status,1);assert.match(r.stdout,/NOTICE: missing at the root/);
  // The front page in both languages is required too: this bare tree has the English one only.
  assert.match(r.stdout,/README\.fr\.md: missing at the root/);assert.doesNotMatch(r.stdout,/README\.md: missing at the root/);
});
// A mutation check killed half-way leaves one guard switched off in a source file: it happened once, and nothing said so.
test('no source file holds a guard neutralised by an interrupted mutation check',t=>{
  const roots=['../src','../bin','../../ports'].map(p=>fileURLToPath(new URL(p,import.meta.url)));
  const skip=new Set(['node_modules','target','bin','obj','out','build','lib','.gradle','__pycache__']);
  const sources=dir=>readdirSync(dir).flatMap(name=>{
    const p=join(dir,name);
    if(statSync(p).isDirectory()) return skip.has(name)?[]:sources(p);
    return /\.(mjs|js|py|java|cs|go|rs)$/.test(name)?[p]:[];
  });
  const neutralised=/\b[A-Za-z_$][\w$]*\(true\|\|/;
  const found=roots.flatMap(sources);
  assert.ok(found.length>=60,'sources discovered: '+found.length);
  for(const p of found) assert.ok(!neutralised.test(readFileSync(p,'utf8')),'neutralised guard left in '+p);
  // The mutation tool itself refuses to start from such a file.
  const {dir}=privateTestDir(t), file=join(dir,'a.mjs');
  writeFileSync(file,'function check(x){}\nche'+'ck(tr'+'ue||1);\n');
  const r=spawnSync(process.execPath,[fileURLToPath(new URL('../tools/mutation-check.mjs',import.meta.url)),file,'check',file],{encoding:'utf8'});
  assert.equal(r.status,2,r.stderr);assert.match(r.stderr,/already holds a neutralised guard/);
});

// A mutation run that finds no call of the guard has checked nothing: it must fail, never report "0 never seen
// failing". A guard name holding "$" (a legal JavaScript name) must be searched as written, not read as a pattern.
test('the mutation tool fails when it finds no guard, and reads a guard name literally',t=>{
  const tool=fileURLToPath(new URL('../tools/mutation-check.mjs',import.meta.url));
  const {dir}=privateTestDir(t), source=join(dir,'g.mjs'), probe=join(dir,'g.test.mjs');
  writeFileSync(source,'export function guard$(x){if(!x) throw new Error("refused");}\nexport const use=v=>{guard$(v>0);return v;};\n');
  writeFileSync(probe,"import {test} from 'node:test';import assert from 'node:assert/strict';import {use} from './g.mjs';\n"+
    "test('refuses',()=>assert.throws(()=>use(-1)));\n");
  const none=spawnSync(process.execPath,[tool,source,'absent',probe],{encoding:'utf8'});
  assert.equal(none.status,2,none.stdout+none.stderr);assert.match(none.stderr,/no call of absent/);
  const dollar=spawnSync(process.execPath,[tool,source,'guard$',probe],{encoding:'utf8'});
  assert.equal(dollar.status,0,dollar.stdout+dollar.stderr);assert.match(dollar.stdout,/1 guards, 0 never seen failing/);
  assert.equal(readFileSync(source,'utf8').includes('guard$('+'true||'),false,'the source is restored');
});

// The demonstrations are a package that lives in the repository and is never sent to a registry: its private mark is
// a protection to keep. The exception names one file; it covers no other package and cannot stay behind unused.
test('a package declared never published keeps its private mark, and only that one',t=>{
  const mark='{\n  "private"'+': true\n}';
  const dir=tree(t,{'demos/package.json':mark,'README.md':'# x\n'});
  assert.equal(check(dir).status,1);
  assert.equal(check(dir,'--never-published','demos/package.json').status,0);
  const both=tree(t,{'demos/package.json':mark,'library/package.json':mark});
  const r=check(both,'--never-published','demos/package.json');
  assert.equal(r.status,1,r.stdout);assert.match(r.stdout,/library\/package\.json:2: package marked private/);
  const unused=check(tree(t,{'demos/package.json':'{}'}),'--never-published','demos/package.json');
  assert.equal(unused.status,1,unused.stdout);assert.match(unused.stdout,/declared never published/);
});
