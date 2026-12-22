// What two AI agents that had never seen the library tripped on, when asked to build a small project from the
// installed package alone. Each finding is held here by a test.
import {test} from 'node:test';
import assert from 'node:assert/strict';
import {readFileSync,writeFileSync,rmSync,existsSync} from 'node:fs';
import {spawnSync} from 'node:child_process';
import {tmpdir} from 'node:os';
import {join} from 'node:path';
import {fileURLToPath} from 'node:url';
import {IdentityStore,createIdentity,configureTrustRealm,makeTrustSnapshot,applyTrustSnapshot,signManagedPacket,verifyManagedPacket,REASONS} from '../src/index.mjs';

const read=p=>readFileSync(new URL(p,import.meta.url),'utf8').replace(/\r\n/g,'\n');
const pkg=JSON.parse(read('../package.json'));

function realm() {
  const store=new IdentityStore(':memory:'), name='test-realm', now=Date.now();
  const authorities=['authority-a','authority-b'].map(id=>createIdentity({id,role:'service'}));
  configureTrustRealm(store,{realm:name,authorities,threshold:2});
  const sensor=createIdentity({id:'sensor-1',role:'device'});
  applyTrustSnapshot(store,{realm:name,tokens:makeTrustSnapshot(authorities,{realm:name,sequence:1,entries:[sensor],now}),now});
  return {store,name,now,authorities,sensor};
}

// The verdict said "verified_with_fresh_trust" and the journal line of the same decision said "verified": a reader
// who compares the two must find one word.
test('in managed mode the journal line carries the reason the verdict gave',()=>{
  const {store,name,now,sensor}=realm();
  const token=signManagedPacket(sensor,{realm:name,audience:'backend',purpose:'reading',body:Buffer.from('21.5'),now});
  const verdict=verifyManagedPacket(store,token,{realm:name,subject:'sensor-1',role:'device',purpose:'reading',audience:'backend'},{now});
  assert.equal(verdict.status,'accepted');
  const line=store.journal.entries().find(e=>e.kind==='managed');
  assert.equal(line.reason,verdict.reason);
  assert.ok(REASONS.includes(line.reason));
  store.close();
});

// "invalid trust lifetime" gave neither the value nor the limit: the agent copied a number from an example without
// knowing the rule. A refusal of a number says the number and the range.
test('a trust lifetime out of range is refused with the value and the range',()=>{
  const {name,authorities,sensor}=realm();
  assert.throws(()=>makeTrustSnapshot(authorities,{realm:name,sequence:2,entries:[sensor],ttlMs:3_600_000}),
    e=>e instanceof TypeError&&/invalid trust lifetime/.test(e.message)&&e.message.includes('3600000')&&e.message.includes('1000')&&e.message.includes('1800000'));
});

// The same slip existed for firmware manifests, media chains and the newer profiles: wherever a function records the
// inner verdict and then answers with another reason, the two differ. Held on the source: after "note(v);" the only
// reason a function may answer is the one the inner verdict already carries.
test('no function records one accepted reason in the journal and answers with another',()=>{
  for(const file of ['proof','trust','agility','artifact','media','new-profile','pq','presence','recovery','recovery-pq','enrollment']) {
    const lines=read('../src/'+file+'.mjs').split('\n');
    lines.forEach((l,i)=>{
      if(!/^\s*note\(v\);/.test(l)) return;
      const answer=/result\('accepted','([a-z0-9_]+)'/.exec(lines.slice(i+1,i+3).join(' '));
      assert.ok(answer&&answer[1]==='verified',file+'.mjs line '+(i+1)+': the journal gets the inner reason, the caller gets '+(answer?answer[1]:'a computed one'));
    });
  }
});

// The same silence in the three mistakes a newcomer makes first: a text given as body ("invalid body size" for a
// string of 5 characters), a lifetime too long, an identifier with a space. Each refusal now says the rule. The value
// of an identifier is not echoed: it may come from outside.
test('the first mistakes of a newcomer are refused with the rule, not with a bare word',async()=>{
  const {signPacket}=await import('../src/index.mjs');
  const a=createIdentity({id:'a',role:'agent'}), base={purpose:'p',audience:'b'};
  assert.throws(()=>signPacket(a,{...base,body:'text'}),e=>e instanceof TypeError&&/Uint8Array or Buffer/.test(e.message)&&e.message.includes('65536'));
  assert.throws(()=>signPacket(a,{...base,body:Buffer.from('x'),ttlMs:90_000_000}),e=>e instanceof TypeError&&e.message.includes('86400000'));
  assert.throws(()=>createIdentity({id:'Has Space',role:'agent'}),e=>e instanceof TypeError&&/letters, digits/.test(e.message)&&!e.message.includes('Has Space'));
});

// The page an agent reads first. It is shipped, all four recipes run as written, and it says the things the two agents
// had to guess.
const guide=read('../AGENTS.md');
const recipes=[...guide.matchAll(/^```js\n([\s\S]*?)^```$/gm)].map(m=>m[1]);
function runRecipe(code) {
  const file=fileURLToPath(new URL('../examples/.agents-recipe-'+process.pid+'-'+Math.random().toString(16).slice(2)+'.mjs',import.meta.url));
  const cwd=join(tmpdir(),'hua-proof-recipe-'+process.pid+'-'+Math.random().toString(16).slice(2));
  writeFileSync(file,code);
  try {
    spawnSync(process.execPath,['-e','require("node:fs").mkdirSync(process.argv[1],{recursive:true})',cwd]);
    return spawnSync(process.execPath,['--no-warnings',file],{encoding:'utf8',timeout:60_000,cwd});
  } finally {rmSync(file,{force:true});rmSync(cwd,{recursive:true,force:true});}
}
// Each line of a recipe that prints is followed by a comment giving what it prints: the output must match it.
const promised=code=>code.split('\n').filter(l=>/console\.log\(/.test(l)&&/\/\/ /.test(l)).map(l=>l.slice(l.lastIndexOf('// ')+3).split(':')[0].trim());
test('the guide for agents is shipped, in both languages, and the home guides lead to it',()=>{
  for(const f of ['AGENTS.md','AGENTS.fr.md']) assert.ok(pkg.files.includes(f)&&existsSync(new URL('../'+f,import.meta.url)),f+' is not shipped');
  assert.ok(read('../README.md').includes('(AGENTS.md)')&&read('../README.fr.md').includes('(AGENTS.fr.md)'));
  assert.ok(read('../../README.md').includes('library/AGENTS.md')&&read('../../AGENTS.md').includes('library/AGENTS.md'));
  for(const word of ['ai-agents','signed-commands','replay-protection']) assert.ok(pkg.keywords.includes(word),'keyword missing: '+word);
});
test('the four recipes of the guide for agents run as written and print what their comments promise',()=>{
  assert.equal(recipes.length,4);
  for(const code of recipes) {
    const run=runRecipe(code);
    assert.equal(run.status,0,run.stderr);
    const lines=run.stdout.trimEnd().split(/\r?\n/), want=promised(code);
    assert.ok(want.length>=6,'promised lines: '+want.length);
    // The last printed line of recipe 1 is an explanation in plain words: it is checked for being there, not word for word.
    want.forEach((w,i)=>{if(!/plain words/.test(w)) assert.ok(lines[i]?.startsWith(w.replace(/^(accepted, then denied by policy)$/,'$1')),'line '+(i+1)+': promised "'+w+'", printed "'+lines[i]+'"');});
    assert.equal(lines.length,want.length,run.stdout);
  }
});
test('the guide for agents says what the two agents had to guess',()=>{
  const defaults={packet:'300,000',packetMax:'86,400,000',trustMax:'1,800,000',maxAge:'900,000',body:'65,536'};
  for(const needed of ["status !== 'accepted'",'not an authorisation','not_established','already_received','unknown_signer','trust_state_missing_or_stale',
    'Only a `service`','nothing has to be configured again','createTrustDocument','signTrustDocument','WithProvider','explainReason','verifyJournalExport','signArtifactManifest','unexpected_identity','43 characters','exportEncryptedKey','Never send the text of `explainReason`','`intact`, `broken`','Node.js '+pkg.engines.node.replace('>=','').replace(/\.0$/,''),...Object.values(defaults)])
    assert.ok(guide.includes(needed),'the guide for agents no longer says: '+needed);
  // Every reason the guide names is one the library can give.
  for(const m of guide.matchAll(/^\| `(?:accepted|refused|not_established)` `([a-z_]+)` \|/gm)) assert.ok(REASONS.includes(m[1])||m[1]==='malformed',m[1]);
});
// index.d.ts is what an agent opens for the parameters: no exported function is left without a line saying what it does.
test('every exported function of the type declarations has a comment',()=>{
  for(const file of ['../index.d.ts','../browser.d.ts']) {
    const lines=read(file).split('\n'); const bare=[];
    lines.forEach((l,i)=>{const m=/^export (?:declare )?function (\w+)/.exec(l); if(!m) return;
      const overload=new RegExp('^export (?:declare )?function '+m[1]+'\\b').test(lines[i-1]||'');
      if(!overload&&!(lines[i-1]||'').trimEnd().endsWith('*/')) bare.push(m[1]);});
    assert.deepEqual(bare,[],file);
  }
});

// Second round, two other agents on the completed package. One gave the SHA-256 of a firmware in hexadecimal, as
// most tools print it, and was answered "invalid base64url" with no field and no rule.
test('a digest given in hexadecimal is refused with the name of the field and the form expected',async()=>{
  const {signArtifactManifest}=await import('../src/index.mjs');
  const publisher=createIdentity({id:'publisher',role:'service'});
  const hex='a'.repeat(64);
  assert.throws(()=>signArtifactManifest(publisher,{realm:'r',audience:'robot-1',artifactId:'firmware',version:'2.0.0',sha256:hex}),
    e=>e instanceof TypeError&&/sha256/.test(e.message)&&/base64url/.test(e.message)&&/43/.test(e.message));
});

// An outside audit of the published package: the guide announced "two complete recipes" when the page holds four,
// and two links of the README pointed above the package, to a file npm does not ship.
test('the README announces the number of recipes the guide for agents really holds',()=>{
  const words={en:['zero','one','two','three','four','five','six','seven','eight'],fr:['zéro','une','deux','trois','quatre','cinq','six','sept','huit']};
  for(const [guide,readme,heading,lang,noun] of [['../AGENTS.md','../README.md','## Recipe ','en',' complete recipes'],['../AGENTS.fr.md','../README.fr.md','## Recette ','fr',' recettes complètes']]) {
    const count=read(guide).split('\n').filter(line=>line.startsWith(heading)).length;
    assert.ok(count>=1&&count<words[lang].length,guide+': '+count+' recipes');
    const announced=read(readme).split('\n').find(line=>line.includes('](AGENTS'));
    assert.ok(announced.includes(words[lang][count]+noun),readme+' must announce "'+words[lang][count]+noun+'": '+announced);
  }
});
test('no link of a shipped document points outside the package',()=>{
  const shipped=pkg.files.filter(file=>file.endsWith('.md'));
  assert.ok(shipped.includes('README.md')&&shipped.includes('AGENTS.md')&&shipped.length>=20);
  const outside=[];
  for(const file of shipped) for(const [,target] of read('../'+file).matchAll(/\]\(([^)\s]+)\)/g))
    if(target.startsWith('../')||target.startsWith('/')) outside.push(file+' -> '+target);
  assert.deepEqual(outside,[],'a reader of the installed package cannot follow these links');
});
