// Shared attestation rules, each seen failing on its own: the Node layer must refuse with its own label, before the
// independent OpenSSL check is even reached; the OpenSSL layer must refuse alone what the Node layer lets through.
import {test} from 'node:test';
import assert from 'node:assert/strict';
import {tmpdir} from 'node:os';
import {mkdirSync,mkdtempSync,rmSync,writeFileSync} from 'node:fs';
import {delimiter,isAbsolute,join} from 'node:path';
import {pinnedRoots,revocationSource,chainToPinnedRoot,opensslExecutable,findOnPath,opensslLoad} from '../src/hardware-common.mjs';
import {makeCA,makeCert,issue,ec} from './support/certs.mjs';

const LABEL='test evidence rejected';
const exact=e=>e instanceof Error&&e.message===LABEL;
const b64=c=>c.toString('base64url');
function pki() {
  const root=makeCA('root'), ik=ec();
  const inter={cert:issue(root,[['2.5.4.3','inter']],ik,{ca:true}),key:ik.privateKey,publicKey:ik.publicKey};
  const leafKey=ec(), leaf=issue(inter,[['2.5.4.3','leaf']],leafKey);
  return {root,inter,leaf,anchors:pinnedRoots([root.pem],LABEL)};
}

test('pinned roots: a list of one to eight distinct self-signed authorities, nothing else',()=>{
  const a=makeCA('a'), b=makeCA('b');
  assert.equal(pinnedRoots([a.pem,b.pem],LABEL).length,2);
  for(const roots of [undefined,[],a.pem,[a.pem,1],Array(9).fill(a.pem),['x'.repeat(16_385)]])
    assert.throws(()=>pinnedRoots(roots,LABEL),exact);
  assert.throws(()=>pinnedRoots([a.pem,a.pem],LABEL),exact);
  const k=ec(), selfLeaf=makeCert({subject:[['2.5.4.3','leaf']],publicKey:k.publicKey,privateKey:k.privateKey,ca:false});
  const ik=ec(), notSelf=issue(a,[['2.5.4.3','inter']],ik,{ca:true});
  for(const der of [selfLeaf,notSelf])
    assert.throws(()=>pinnedRoots(['-----BEGIN CERTIFICATE-----\n'+der.toString('base64')+'\n-----END CERTIFICATE-----\n'],LABEL),exact);
});

test('revocation status: required source, fresh, bounded, serial not listed, evidence not expired',async ()=>{
  assert.throws(()=>revocationSource(undefined,LABEL),exact);
  const now=1_900_000_000_000, evidence={serials:['a1'],validUntil:now+1000};
  const status=x=>revocationSource(async()=>x,LABEL);
  assert.equal(await status({fetchedAt:now-1,expiresAt:now+10,entries:{}})(evidence,now),now+10);
  for(const s of [null,{fetchedAt:now+1,expiresAt:now+10,entries:{}},{fetchedAt:now-1,expiresAt:now,entries:{}},
    {fetchedAt:now-1,expiresAt:now+86_400_000,entries:{}},{fetchedAt:now-1,expiresAt:now+10,entries:[]},
    {fetchedAt:now-1,expiresAt:now+10,entries:{a1:'REVOKED'}}])
    await assert.rejects(status(s)(evidence,now),exact);
  await assert.rejects(status({fetchedAt:now-1,expiresAt:now+10,entries:{}})({serials:[],validUntil:now},now),exact);
});

test('chain: bounded, no duplicates, known root, only the leaf may be a non-authority, all valid now and in order',async ()=>{
  const {root,inter,leaf,anchors}=pki(), now=Date.now()+60_000;
  const ok=await chainToPinnedRoot([b64(leaf),b64(inter.cert)],anchors,now,{label:LABEL});
  assert.equal(ok.serials.length,3);
  assert.equal((await chainToPinnedRoot([b64(leaf),b64(inter.cert),b64(root.cert)],anchors,now,{label:LABEL})).serials.length,3);
  const fail=(encoded,at=now,opts={})=>assert.rejects(chainToPinnedRoot(encoded,anchors,at,{label:LABEL,...opts}),exact);
  await fail([]);
  await fail(Array(9).fill(b64(leaf)));
  await fail([b64(leaf),b64(inter.cert),b64(inter.cert)]);
  await fail([b64(leaf),b64(inter.cert),b64(root.cert),b64(root.cert)]);  // the root repeated: only the duplicate rule sees it
  await fail([b64(leaf),b64(inter.cert)].map(()=>b64(makeCA('alien').cert)).slice(0,1));
  await fail([b64(leaf)]);                                        // intermediate missing: no known root above it
  await fail([b64(inter.cert),b64(leaf)]);                        // out of order
  await fail([b64(inter.cert)]);                                  // an authority presented as the device key
  const k=ec(), plain={cert:issue(root,[['2.5.4.3','plain']],k),key:k.privateKey,publicKey:k.publicKey};
  await fail([b64(issue(plain,[['2.5.4.3','leaf2']],ec())),b64(plain.cert)]); // a non-authority issuing certificates
  await fail([b64(leaf),b64(inter.cert)],Date.now()+3*86_400_000);            // expired at decision time
  await fail([b64(issue(inter,[['2.5.4.3','later']],ec(),{notBefore:Date.now()+86_400_000})),b64(inter.cert)]); // not yet valid
});

test('the independent OpenSSL check refuses alone what the Node checks accept',async ()=>{
  const root=makeCA('root'), ik=ec();
  const inter={cert:issue(root,[['2.5.4.3','inter']],ik,{ca:true}),key:ik.privateKey,publicKey:ik.publicKey};
  // A leaf without authority key identifier: Node links it to its issuer, strict OpenSSL refuses it.
  const leaf=issue(inter,[['2.5.4.3','leaf']],ec(),{omit:['2.5.29.35']});
  const err=await chainToPinnedRoot([b64(leaf),b64(inter.cert)],pinnedRoots([root.pem],LABEL),Date.now()+60_000,{label:LABEL}).then(()=>null,e=>e);
  assert.ok(err&&!exact(err)&&/openssl verify/.test(err.message),'OpenSSL must be the layer that refuses');
  // The reason is kept for diagnosis, but never the command line: it holds temporary paths (and so the account name).
  assert.equal(err.message,LABEL+' (openssl verify: Missing Authority Key Identifier)');
  assert.ok(!err.message.includes(tmpdir())&&!/device-attestation-|\.pem/.test(err.message),'no temporary path in the message');
});

test('leaf without key identifier: only the leaf is spared strict mode, never the authorities, never a lone leaf',async ()=>{
  const root=makeCA('root'), ik=ec(), at=Date.now()+60_000, anchors=pinnedRoots([root.pem],LABEL);
  const inter={cert:issue(root,[['2.5.4.3','inter']],ik,{ca:true}),key:ik.privateKey,publicKey:ik.publicKey};
  const bare=issue(inter,[['2.5.4.3','leaf']],ec(),{omit:['2.5.29.35']});
  assert.ok(await chainToPinnedRoot([b64(bare),b64(inter.cert)],anchors,at,{label:LABEL,leafWithoutKeyId:true}));
  const lone=issue(root,[['2.5.4.3','lone']],ec(),{omit:['2.5.29.35']});
  await assert.rejects(chainToPinnedRoot([b64(lone)],anchors,at,{label:LABEL,leafWithoutKeyId:true}),exact);
  const ik2=ec(), bareCA={cert:issue(root,[['2.5.4.3','bare CA']],ik2,{ca:true,omit:['2.5.29.35']}),key:ik2.privateKey,publicKey:ik2.publicKey};
  const err=await chainToPinnedRoot([b64(issue(bareCA,[['2.5.4.3','leaf']],ec(),{omit:['2.5.29.35']})),b64(bareCA.cert)],anchors,at,
    {label:LABEL,leafWithoutKeyId:true}).then(()=>null,e=>e);
  assert.ok(err&&/openssl verify/.test(err.message)&&/Missing Authority/.test(err.message),'an authority without key identifier is refused');
});

test('leaf issued by the pinned root itself: accepted only when asked for, and the root is still held to strict mode',async ()=>{
  const root=makeCA('root'), at=Date.now()+60_000, anchors=pinnedRoots([root.pem],LABEL);
  const lone=issue(root,[['2.5.4.3','lone']],ec(),{omit:['2.5.29.35','2.5.29.14','2.5.29.15']});
  const both={label:LABEL,leafWithoutKeyId:true,leafUnderRoot:true};
  const ok=await chainToPinnedRoot([b64(lone)],anchors,at,both);
  assert.equal(ok.serials.length,2);
  // Each option alone opens nothing.
  await assert.rejects(chainToPinnedRoot([b64(lone)],anchors,at,{label:LABEL,leafWithoutKeyId:true}),exact);
  const alone=await chainToPinnedRoot([b64(lone)],anchors,at,{label:LABEL,leafUnderRoot:true}).then(()=>null,e=>e);
  assert.equal(alone?.message,LABEL+' (openssl verify: Missing Authority Key Identifier)');
  // A root that strict mode refuses is refused, even though the path without strict mode would pass.
  const weak=makeCA('weak root',ec(),{omit:['2.5.29.15']}), weakLeaf=issue(weak,[['2.5.4.3','lone']],ec(),{omit:['2.5.29.35']});
  await assert.rejects(chainToPinnedRoot([b64(weakLeaf)],pinnedRoots([weak.pem],LABEL),at,both),exact);
  const noId=makeCA('root without identifier',ec(),{omit:['2.5.29.14']});
  await assert.rejects(chainToPinnedRoot([b64(issue(noId,[['2.5.4.3','lone']],ec(),{omit:['2.5.29.35']}))],pinnedRoots([noId.pem],LABEL),at,both),exact);
  // The same holds for the authority just above a spared leaf, which OpenSSL alone would not hold to these rules.
  const ik=ec(), loose={cert:issue(root,[['2.5.4.3','loose authority']],ik,{ca:true,omit:['2.5.29.15']}),key:ik.privateKey,publicKey:ik.publicKey};
  await assert.rejects(chainToPinnedRoot([b64(issue(loose,[['2.5.4.3','leaf']],ec(),{omit:['2.5.29.35']})),b64(loose.cert)],anchors,at,
    {label:LABEL,leafWithoutKeyId:true}),exact);
  // Everything else still applies: another root, an expired leaf, a leaf that is itself an authority.
  await assert.rejects(chainToPinnedRoot([b64(lone)],pinnedRoots([makeCA('other').pem],LABEL),at,both),exact);
  await assert.rejects(chainToPinnedRoot([b64(lone)],anchors,Date.now()+3*86_400_000,both),exact);
  await assert.rejects(chainToPinnedRoot([b64(issue(root,[['2.5.4.3','ca']],ec(),{ca:true,omit:['2.5.29.35']}))],anchors,at,both),exact);
});

test('OpenSSL is started by an absolute path, never found in the current directory',t=>{
  const base=mkdtempSync(join(tmpdir(),'openssl-lookup-'));t.after(()=>rmSync(base,{recursive:true,force:true}));
  const planted=join(base,'current'), system=join(base,'system');
  for(const dir of [planted,system]) {mkdirSync(dir);writeFileSync(join(dir,'tool.exe'),'');}
  mkdirSync(join(system,'folder.exe'));
  assert.equal(findOnPath('tool.exe',[planted,'.','relative',system].join(delimiter),planted),join(system,'tool.exe'),
    'the current directory and relative entries are skipped, even when PATH names them first');
  assert.equal(findOnPath('tool.exe',[planted,'.'].join(delimiter),planted),null);
  assert.equal(findOnPath('folder.exe',system,planted),null,'a directory is not an executable');
  assert.equal(findOnPath('tool.exe',undefined,planted),null);
  assert.ok(isAbsolute(opensslExecutable()),'the executable used by default is an absolute path');
  assert.equal(opensslExecutable(join(system,'tool.exe')),join(system,'tool.exe'));
  for(const bad of ['openssl','./openssl',join(system,'absent.exe'),system,42,null])
    assert.throws(()=>opensslExecutable(bad),/opensslPath must be the absolute path/);
});
test('a revocation list in a shape that would revoke nothing is refused whole',async ()=>{
  const now=1_900_000_000_000, evidence={serials:['3ea'],validUntil:now+1000};
  const status=entries=>revocationSource(async()=>({fetchedAt:now-1,expiresAt:now+10,entries}),LABEL)(evidence,now);
  await assert.rejects(status({'3ea':1}),exact,'the documented form revokes');
  const unrelated={serials:['77'],validUntil:now+1000};
  const other=entries=>revocationSource(async()=>({fetchedAt:now-1,expiresAt:now+10,entries}),LABEL)(unrelated,now);
  assert.equal(await other({'3ea':1,'0':1}),now+10);
  // The form OpenSSL prints (capitals, leading zero), a Map, a class instance: none of them is silently accepted.
  class List {constructor() {this['3ea']=1;}}
  for(const entries of [{'03EA':1},{'03ea':1},{'3EA':1},{'0x3ea':1},{'3ea':1,'':1},new Map([['3ea',1]]),new List()])
    await assert.rejects(other(entries),/revocation list malformed/);
});
test('OpenSSL processes are bounded: a burst waits its turn, and beyond the waiting line it is refused',async ()=>{
  const {root,inter,leaf,anchors}=pki(), chain=[b64(leaf),b64(inter.cert)];
  const once=()=>chainToPinnedRoot(chain,anchors,Date.now()+60_000,{label:LABEL}).then(()=>'ok',e=>e.message);
  assert.equal(await once(),'ok');
  // The bound is watched while the burst runs, at every turn of the event loop. Counting the served checks alone would
  // depend on the load of the machine: a check that ends early frees a place for a late one, and one more is served.
  const peak={running:0,waiting:0}; let watching=true;
  const watch=()=>{const now=opensslLoad();peak.running=Math.max(peak.running,now.running);peak.waiting=Math.max(peak.waiting,now.waiting);
    if(watching) setImmediate(watch);};
  watch();
  const burst=await Promise.all(Array.from({length:400},once));
  watching=false;
  const refused=burst.filter(x=>x!=='ok');
  assert.equal(peak.running,8,'never more than eight processes, and the eight places are used');
  assert.equal(peak.waiting,256,'never more than 256 waiting, and the line fills');
  assert.ok(refused.length>0&&refused.length<=400-264,'beyond the line the checks are refused: '+refused.length);
  assert.ok(burst.length-refused.length>=264,'eight running and 256 waiting are all served');
  assert.ok(refused.every(x=>x===LABEL+' (too many certificate checks at once)'),JSON.stringify(refused.slice(0,2)));
  assert.deepEqual(opensslLoad(),{running:0,waiting:0},'nothing is left running or waiting');
  assert.equal(await once(),'ok','the line empties');
});
