// What a stranger needs to install the library must be written, and must be true where they read it: in the source
// repository, and inside the installed package, where only the shipped files exist. Each rule below was added after
// following the guides word for word in a fresh copy and in an empty project showed a gap that the tests did not see.
import {test} from 'node:test';
import assert from 'node:assert/strict';
import {readdirSync,readFileSync,existsSync,statSync} from 'node:fs';
import {join,dirname,resolve,relative,sep} from 'node:path';
import {fileURLToPath} from 'node:url';

const library=fileURLToPath(new URL('..',import.meta.url));
const root=join(library,'..');
const pkg=JSON.parse(readFileSync(join(library,'package.json'),'utf8'));
const read=p=>readFileSync(p,'utf8').replace(/\r\n/g,'\n');
const unix=p=>p.split(sep).join('/');
const skip=new Set(['node_modules','target','bin','obj','out','build','artifacts','.gradle','__pycache__','vectors-real','.venv','.git','_prive']);
function markdown(dir,depth=0) {
  return readdirSync(dir).flatMap(name=>{
    const p=join(dir,name);
    if(statSync(p).isDirectory()) return depth<3&&!skip.has(name)&&!name.startsWith('.')?markdown(p,depth+1):[];
    return name.endsWith('.md')?[p]:[];
  });
}
const documents=[...readdirSync(root).filter(n=>n.endsWith('.md')).map(n=>join(root,n)),...markdown(library),...markdown(join(root,'ports'))];
const links=text=>[...text.matchAll(/\]\(([^)\s]+)\)/g)].map(m=>m[1]).filter(l=>!/^(https?:|mailto:|#)/.test(l)).map(l=>l.split('#')[0]);
// A path quoted in the text: at least one folder, then a file name with an extension.
const quotedPaths=text=>[...text.matchAll(/`((?:\.\.\/)*(?:[\w.-]+\/)+[\w.*-]+\.[a-z0-9]+)`/g)].map(m=>m[1]);
function found(p) {
  if(!p.includes('*')) return existsSync(p);
  const pattern=new RegExp('^'+p.split(/[\\/]/).at(-1).split('*').map(s=>s.replace(/[\\^$.*+?()[\]{}|]/g,'\\$&')).join('.*')+'$');
  return existsSync(dirname(p))&&readdirSync(dirname(p)).some(n=>pattern.test(n));
}

test('every link of every document leads to a file that exists',()=>{
  assert.ok(documents.length>=40,'documents discovered: '+documents.length);
  const broken=[];let checked=0;
  for(const doc of documents) for(const link of links(read(doc))) {
    checked++;
    if(!existsSync(resolve(dirname(doc),link))) broken.push(unix(relative(root,doc))+' -> '+link);
  }
  assert.ok(checked>=90,'links checked: '+checked);
  assert.deepEqual(broken,[]);
});

// The package holds only the entries of "files". A guide shipped in it must not send its reader to a file that is not
// there, unless the sentence (or the title of its section) says that the file is in the source repository.
const shippedEntries=pkg.files;
const isShipped=rel=>rel==='package.json'||shippedEntries.some(e=>rel===e||rel.startsWith(e+'/'));
const saysSource=text=>/source repository|dépôt source/.test(text);
function unshippedReferences(name) {
  const hits=[];let section='';
  for(const line of read(join(library,name)).split('\n')) {
    if(line.startsWith('#')) section=line;
    for(const ref of [...links(line),...quotedPaths(line)]) {
      if(ref.startsWith('node_modules/')) continue;
      const rel=unix(relative(library,resolve(library,ref)));
      if(rel.startsWith('..')||!isShipped(rel)) {if(!saysSource(line)&&!saysSource(section)) hits.push(name+': '+ref);}
      else if(!found(join(library,rel))) hits.push(name+': '+ref+' (shipped but missing)');
    }
  }
  return hits;
}
test('a document shipped in the package cites only shipped files, or says the file is in the source repository',()=>{
  const shippedDocs=shippedEntries.filter(e=>e.endsWith('.md'));
  assert.ok(shippedDocs.includes('README.md')&&shippedDocs.includes('BRIDGE.md')&&shippedDocs.length>=24,'shipped documents: '+shippedDocs.length);
  for(const entry of shippedEntries) assert.ok(existsSync(join(library,entry)),'entry of "files" that does not exist: '+entry);
  assert.deepEqual(shippedDocs.flatMap(unshippedReferences),[]);
});
test('every file that a guide tells the reader to open inside the installed package is shipped',()=>{
  const cited=new Set();
  for(const doc of documents) for(const m of read(doc).matchAll(/node_modules\/hua-proof\/([\w./-]+\.[a-z]+)/g)) cited.add(m[1]);
  assert.ok(cited.has('examples/getting-started.mjs')&&cited.has('bin/bridge.mjs')&&cited.has('src/browser.mjs'),[...cited].join(', '));
  for(const rel of cited) assert.ok(isShipped(rel)&&existsSync(join(library,rel)),'cited inside the installed package but not shipped: '+rel);
});
test('the shipped examples import the library by its package name, so they run wherever it is installed',()=>{
  const examples=readdirSync(join(library,'examples')).filter(n=>n.endsWith('.mjs')&&!n.startsWith('.'));
  assert.deepEqual(examples.sort(),['getting-started.mjs','linked-systems.mjs','migration.mjs','tampering.mjs']);
  for(const name of examples) {
    const text=read(join(library,'examples',name));
    const specifiers=[...text.matchAll(/\bfrom\s*['"]([^'"]+)['"]/g),...text.matchAll(/\bimport\s*\(\s*['"]([^'"]+)['"]/g)].map(m=>m[1]);
    assert.ok(specifiers.includes('hua-proof'),name+' does not import hua-proof');
    for(const s of specifiers) assert.ok(s==='hua-proof'||s==='hua-proof/browser'||s.startsWith('node:'),name+' imports '+s);
  }
});
test('the guide says the package is not published exactly as long as it is marked private',()=>{
  for(const [name,sentence] of [['README.md','not published on the npm registry yet'],['README.fr.md',"n'est pas encore publié sur le registre npm"]]) {
    const says=read(join(library,name)).includes(sentence);
    assert.equal(says,pkg.private===true,name+': the sentence "'+sentence+'" must be there while the package is private, and gone once it is not');
    // Any other way of saying it counts too: once the package is public, no sentence of its guide may still say it is not.
    const anywhere=read(join(library,name)).split(/\r?\n/).filter(line=>/not (yet )?published|pas encore publié/i.test(line)).length;
    assert.equal(anywhere>0,pkg.private===true,name+': '+anywhere+' line(s) say the package is not published, while "private" is '+(pkg.private===true));
  }
});
test('the installation section says what a first user trips on',()=>{
  const text=read(join(library,'README.md'));
  const start=text.indexOf('## Install in your project'), end=text.indexOf('## Work from the source repository');
  assert.ok(start>0&&end>start,'installation section not found');
  const section=text.slice(start,end);
  for(const needed of ['Node.js '+pkg.engines.node.replace('>=','').replace(/\.0$/,''),'npm install','"type": "module"','await import(\'hua-proof\')','ExperimentalWarning','EBADENGINE','@types/node','"types": ["node"]','hua-proof/browser','move:station-3'])
    assert.ok(section.includes(needed),'the installation section no longer mentions: '+needed);
});
// A function that no document names is found only by reading the types: 31 of 104 were in that case. The reference
// page lists every exported name once, in both languages, and nothing that is not exported.
test('the reference page has one line for every exported name, and no line for a name that is not exported',async()=>{
  const exported=[...Object.keys(await import('../src/index.mjs')),...Object.keys(await import('../src/browser.mjs'))].sort();
  assert.ok(exported.length>=100&&exported.includes('verifyPacket')&&exported.includes('openBrowserIdentityVault'),'exported names: '+exported.length);
  for(const name of ['API.md','API.fr.md']) {
    const rows=read(join(library,name)).split('\n').map(line=>/^\| `([A-Za-z_]+)` \| (.+) \|$/.exec(line)).filter(Boolean);
    assert.deepEqual(rows.map(r=>r[1]).sort(),exported,name+': the lines of the reference and the exported names differ');
    for(const r of rows) assert.ok(r[2].trim().length>=20,name+': no explanation for '+r[1]);
  }
});
// Found while building a first application with the package and its guides only: the guide said that enrollFromProofs
// "enrolls the candidate" and not what an accepted verdict carries, so the application read a field that does not exist.
// Every exported function whose verdict carries more than a status and a reason names those fields on its line.
function verdictFields() {
  const text=read(join(library,'index.d.ts'));
  const aliases=new Map([...text.matchAll(/^export type (\w+)=(.+);$/gm)].map(m=>[m[1],m[2]]));
  const closing=(from,open,close)=>{let depth=0;for(let i=from;i<text.length;i++){if(text[i]===open) depth++;else if(text[i]===close&&--depth===0) return i;}throw new Error('unbalanced type');};
  const fields=type=>type.split('&').flatMap(part=>{
    part=part.trim();
    if(aliases.has(part)) return fields(aliases.get(part));
    if(!part.startsWith('{')) return [];
    const found=[];let depth=0,start=1;
    for(let i=0;i<part.length;i++) {
      if('{<('.includes(part[i])) depth++;else if('}>)'.includes(part[i])) depth--;
      if((part[i]===';'&&depth===1)||(part[i]==='}'&&depth===0)) {const key=/^\s*(\w+)\??:/.exec(part.slice(start,i));if(key) found.push(key[1]);start=i+1;}
    }
    return found;
  });
  const result=new Map();
  for(const m of text.matchAll(/^export function (\w+)\(/gm)) {
    const end=closing(m.index+m[0].length-1,'(',')');
    const returned=/^:\s*(?:Promise<)?Verdict</.exec(text.slice(end+1,end+40));
    if(!returned) continue;
    const open=end+1+returned[0].length-1, inner=text.slice(open+1,closing(open,'<','>')).replace(/\s+/g,'');
    const split=[];let depth=0,start=0;
    for(let i=0;i<=inner.length;i++) {
      if('{<('.includes(inner[i])) depth++;else if('}>)'.includes(inner[i])) depth--;
      if(i===inner.length||(inner[i]==='&'&&depth===0)) {split.push(inner.slice(start,i));start=i+1;}
    }
    const names=[...new Set(split.flatMap(fields))];
    if(names.length) result.set(m[1],names);
  }
  return result;
}
test('the reference page names what an accepted verdict carries, for every function whose verdict carries something',()=>{
  const carried=verdictFields();
  assert.ok(carried.size>=15,'functions with a verdict that carries fields: '+carried.size);
  assert.deepEqual(carried.get('enrollFromProofs'),['identity']);
  assert.deepEqual(carried.get('verifyPacket'),['subject','role','purpose','audience','id','body']);
  for(const name of ['API.md','API.fr.md']) {
    const rows=new Map(read(join(library,name)).split('\n').map(line=>/^\| `([A-Za-z_]+)` \| (.+) \|$/.exec(line)).filter(Boolean).map(r=>[r[1],r[2]]));
    for(const [fn,names] of carried) {
      const missing=names.filter(field=>!rows.get(fn)?.includes('`'+field+'`'));
      assert.deepEqual(missing,[],name+': the line of '+fn+' does not say that an accepted verdict carries '+missing.join(', '));
    }
  }
});
test('a port guide that runs the reference implementation says to install its dependencies first',()=>{
  const guides=['python','java','csharp','go','rust'].flatMap(l=>['README.md','README.fr.md'].map(n=>join(root,'ports',l,n)));
  for(const guide of guides) {
    const text=read(guide);
    assert.ok(/verify-port-output\.mjs/.test(text),unix(relative(root,guide))+' no longer shows the cross-check');
    assert.ok(text.includes('npm ci --ignore-scripts'),unix(relative(root,guide))+' runs the reference implementation without saying to install its dependencies');
    // Before a port is published its guide says so and shows the way from the source; afterwards it shows the registry command.
    assert.ok(/not published|pas encore publié|pip install hua-proof==|dotnet add package HuaProof --version |^hua_proof = "|go get github\.com\/hua-proof\/hua-proof\/ports\/go@v/m.test(text),unix(relative(root,guide))+' does not say how to use the port from another project');
  }
});
// An image is a link the other rules do not see: it is written in HTML, not in Markdown. A missing one shows as a
// broken picture at the very top of the page.
const images=text=>[...text.matchAll(/(?:src|srcset)="([^"]+)"/g)].map(m=>m[1]).filter(l=>!/^https?:/.test(l));
test('every image of every document exists, and an image of a shipped document is shipped',()=>{
  let seen=0;
  for(const doc of documents) for(const image of images(read(doc))) {
    seen++;
    const target=resolve(dirname(doc),image);
    assert.ok(existsSync(target),unix(relative(root,doc))+' shows an image that does not exist: '+image);
    const rel=unix(relative(library,doc));
    if(!rel.startsWith('..')&&isShipped(rel)) assert.ok(isShipped(unix(relative(library,target))),rel+' is shipped, its image is not: '+image);
  }
  assert.ok(seen>=8,'images found in the documents: '+seen);
});
test('the logo is the same picture in every home page, in both languages, with a variant for dark screens',()=>{
  for(const name of ['README.md','README.fr.md','library/README.md','library/README.fr.md']) {
    const found=images(read(join(root,name))).map(i=>i.split('/').at(-1));
    assert.deepEqual(found,['hua-proof-logo-dark.svg','hua-proof-logo.svg'],name);
  }
  for(const name of ['hua-proof-logo.svg','hua-proof-logo-dark.svg','hua-proof-icon.svg']) {
    const svg=read(join(library,'assets','logo',name));
    assert.ok(svg.startsWith('<svg ')&&svg.includes('<title>HUA Proof</title>'),name+' has no title for a screen reader');
    assert.ok(!/<text|<image|<script|href=|font-family/.test(svg),name+' depends on a font, a script or another file');
  }
});
