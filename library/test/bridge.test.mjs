import {test} from 'node:test';
import assert from 'node:assert/strict';
import {spawn} from 'node:child_process';
import {createInterface} from 'node:readline';
import {generateKeyPairSync,sign} from 'node:crypto';

// Drives the bridge exactly as a program written in another language would: JSON lines over pipes.
function openBridge(t,callbacks={}) {
  const child=spawn(process.execPath,['--no-warnings',new URL('../bin/bridge.mjs',import.meta.url).pathname.replace(/^\/([A-Za-z]:)/,'$1')],{stdio:['pipe','pipe','inherit']});
  t.after(()=>child.stdin.end());
  const waiting=new Map(); let ready, id=0;
  const hello=new Promise(r=>{ready=r;});
  createInterface({input:child.stdout}).on('line',line=>{
    const m=JSON.parse(line);
    if(m.ready) return ready(m);
    if(m.callback!==undefined) {
      Promise.resolve(callbacks[m.name](...m.args)).then(result=>child.stdin.write(JSON.stringify({callbackResult:m.callback,result})+'\n'),
        error=>child.stdin.write(JSON.stringify({callbackResult:m.callback,error:String(error)})+'\n'));
      return;
    }
    waiting.get(m.id)?.(m); waiting.delete(m.id);
  });
  const send=message=>new Promise(resolve=>{const n=++id;waiting.set(n,resolve);child.stdin.write(JSON.stringify({id:n,...message})+'\n');});
  const ok=async message=>{const r=await send(message);if(r.error) throw new Error(r.error.message);return r.result;};
  return {hello,send,ok};
}
const bytes=s=>({$bytes:Buffer.from(s).toString('base64url')});

test('any language can enroll, sign, verify and refuse a replay through the bridge',async t=>{
  const b=openBridge(t);
  const hello=await b.hello;
  assert.equal(hello.ready,'hua-proof-bridge-v1');
  assert.ok(hello.functions.includes('verifyManagedPacket')&&hello.functions.includes('createAndroidPresence'));
  for(const name of ['createTpmPresence','createAppleAttestPresence','createHardwarePresence','tpmPolicy','appleAttestPolicy','androidPolicy'])
    assert.ok(hello.functions.includes(name),name);
  const store=await b.ok({new:'IdentityStore',args:[]});
  const machine=await b.ok({call:'createIdentity',args:[{id:'machine-17',role:'service'}]});
  assert.ok(machine.privateKey.$ref&&machine.publicKey.$ref,'keys are references, never key material');
  await b.ok({invoke:store,method:'enroll',args:[{id:machine.id,role:machine.role,publicKey:machine.publicKey}]});
  const context={subject:'machine-17',role:'service',purpose:'command',audience:'robot-arm-2'};
  const token=await b.ok({call:'signPacket',args:[machine,{purpose:'command',audience:'robot-arm-2',body:bytes('move:home')}]});
  const first=await b.ok({call:'verifyPacket',args:[store,token,context]});
  assert.equal(first.status,'accepted');
  assert.equal(Buffer.from(first.body.$bytes,'base64url').toString(),'move:home');
  assert.equal((await b.ok({call:'verifyPacket',args:[store,token,context]})).reason,'already_received');
});

test('the traceability journal is reachable from any language through the bridge',async t=>{
  const b=openBridge(t); await b.hello;
  const store=await b.ok({new:'IdentityStore',args:[]});
  // A property is not a method: the journal is obtained by a function of the library, never by reading the store.
  assert.match((await b.send({invoke:store,method:'journal',args:[]})).error.message,/unknown method/);
  const journal=await b.ok({call:'journalOf',args:[store]});
  assert.ok(journal.$ref,'the journal is a reference');
  const machine=await b.ok({call:'createIdentity',args:[{id:'machine-17',role:'service'}]});
  const holder=await b.ok({call:'createIdentity',args:[{id:'ledger-holder',role:'service'}]});
  await b.ok({invoke:store,method:'enroll',args:[{id:machine.id,role:machine.role,publicKey:machine.publicKey}]});
  const context={subject:'machine-17',role:'service',purpose:'command',audience:'robot-arm-2'};
  const token=await b.ok({call:'signPacket',args:[machine,{purpose:'command',audience:'robot-arm-2',body:bytes('move:home')}]});
  await b.ok({call:'verifyPacket',args:[store,token,context]});
  await b.ok({call:'verifyPacket',args:[store,token,context]});
  const issued=await b.ok({invoke:journal,method:'recordIssued',args:[token]});
  const lines=await b.ok({invoke:journal,method:'entries',args:[{subject:'machine-17'}]});
  assert.deepEqual(lines.map(e=>[e.direction,e.status,e.reason]),
    [['received','accepted','verified'],['received','refused','already_received'],['issued','issued','signed']]);
  assert.ok(lines.every(e=>e.proof===issued.proof),'the three lines name the same proof');
  assert.equal(JSON.stringify(lines).includes(Buffer.from('move:home').toString('base64url')),false,'the content is never in the journal');
  assert.equal((await b.ok({invoke:journal,method:'verify',args:[]})).status,'not_evaluated');
  const checkpoint=await b.ok({invoke:journal,method:'checkpoint',args:[holder]});
  const anchor={checkpoint,publicKey:holder.publicKey};
  const state=await b.ok({invoke:journal,method:'verify',args:[anchor]});
  assert.deepEqual([state.status,state.reason,state.entries,state.signer],['intact','matches_checkpoint',3,'ledger-holder']);
  // The export crosses the bridge as plain data and is verified again, with or without the store.
  const exported=await b.ok({invoke:journal,method:'export',args:[]});
  assert.equal((await b.ok({call:'verifyJournalExport',args:[exported,anchor]})).status,'intact');
  exported.entries[1].status='accepted';exported.entries[1].reason='verified';
  const altered=await b.ok({call:'verifyJournalExport',args:[exported,anchor]});
  assert.deepEqual([altered.status,altered.reason,altered.seq],['broken','line_altered',2]);
  assert.equal((await b.ok({call:'readCheckpoint',args:[checkpoint]})).seq,3);
  assert.match((await b.send({call:'journalOf',args:[{id:'not-a-store'}]})).error.message,/IdentityStore/);
});

test('the bridge never hands out a private key in clear and refuses anything outside the library',async t=>{
  const b=openBridge(t); await b.hello;
  const id=await b.ok({call:'createIdentity',args:[{id:'k',role:'service'}]});
  for(const method of ['export','toCryptoKey','constructor','__proto__'])
    assert.match((await b.send({invoke:id.privateKey,method,args:[{format:'pem',type:'pkcs8'}]})).error.message,/no methods|invalid method/);
  assert.match((await b.send({call:'readFileSync',args:['/etc/passwd']})).error.message,/unknown function/);
  assert.match((await b.send({new:'Function',args:['return 1']})).error.message,/unknown class/);
  assert.match((await b.send({call:'verifyPacket',args:[{$ref:'r999999'}]})).error.message,/unknown reference/);
  const pem=await b.ok({call:'exportEncryptedKey',args:[id.privateKey,'a long synthetic test passphrase']});
  assert.equal(JSON.parse(pem).format,'hua-proof-key-v1','only the documented encrypted export exists');
});

test('a key kept by the host (HSM, secure element, other language) signs through a callback',async t=>{
  const held=generateKeyPairSync('ed25519');
  const b=openBridge(t,{hsm:message=>({$bytes:sign(null,Buffer.from(message.$bytes,'base64url'),held.privateKey).toString('base64url')})});
  await b.hello;
  const raw=held.publicKey.export({format:'jwk'}).x;
  const publicKey=await b.ok({call:'toPublicKey',args:[{$bytes:raw}]});
  const store=await b.ok({new:'IdentityStore',args:[]});
  await b.ok({invoke:store,method:'enroll',args:[{id:'gate-controller',role:'service',publicKey}]});
  const token=await b.ok({call:'signPacketWithProvider',args:[{id:'gate-controller',role:'service',publicKey,sign:{$callback:'hsm'}},
    {purpose:'open',audience:'gate-4',body:bytes('open')}]});
  const v=await b.ok({call:'verifyPacket',args:[store,token,{subject:'gate-controller',role:'service',purpose:'open',audience:'gate-4'}]});
  assert.equal(v.status,'accepted');
});

// A host that misbehaves: raw lines, answers read as they come, the process watched until it ends.
function rawBridge(t,onCallback=()=>{}) {
  const child=spawn(process.execPath,['--no-warnings',new URL('../bin/bridge.mjs',import.meta.url).pathname.replace(/^\/([A-Za-z]:)/,'$1')],{stdio:['pipe','pipe','pipe']});
  t.after(()=>child.kill());
  child.stdin.on('error',()=>{});
  let stderr='';child.stderr.on('data',d=>{stderr+=d;});
  const answers=[], wake=[];
  createInterface({input:child.stdout}).on('line',line=>{
    const m=JSON.parse(line);
    if(m.callback!==undefined) onCallback(m,child); else answers.push(m);
    wake.splice(0).forEach(f=>f());
  });
  const next=async match=>{
    for(;;) {
      const i=answers.findIndex(match);
      if(i>=0) return answers.splice(i,1)[0];
      await new Promise((resolve,reject)=>{wake.push(resolve);child.once('exit',()=>reject(new Error('bridge ended: '+stderr)));});
    }
  };
  const exited=new Promise(resolve=>child.on('exit',code=>resolve(code)));
  const line=text=>child.stdin.write(text+'\n');
  const ask=async message=>{line(JSON.stringify(message));return next(m=>m.id===message.id);};
  return {child,line,ask,next,exited,stderr:()=>stderr};
}

test('a reference is called only as itself: an extra key or an inherited method opens nothing',async t=>{
  const b=rawBridge(t); await b.next(m=>m.ready);
  const store=(await b.ask({id:1,new:'IdentityStore',args:[]})).result;
  const key=(await b.ask({id:2,call:'createIdentity',args:[{id:'k',role:'service'}]})).result.privateKey;
  // The store offers methods; with one more key the value used to be decoded as an ordinary object whose members
  // were other references: a private key could then be reached as "a method of the store".
  for(const invoke of [{...store,export:key},{...key,$bytes:'AA'},{$ref:store.$ref,toString:store},[store],store.$ref,null])
    assert.match((await b.ask({id:3,invoke,method:'export',args:[{format:'pem',type:'pkcs8'}]})).error.message,/no methods|invalid request/);
  for(const method of ['hasOwnProperty','valueOf','toString','isPrototypeOf','propertyIsEnumerable'])
    assert.match((await b.ask({id:4,invoke:store,method,args:[]})).error.message,/unknown method|invalid method/,method);
  assert.equal((await b.ask({id:5,invoke:store,method:'enroll',args:{id:'k'}})).error.message,'arguments must be a list');
  assert.equal((await b.ask({id:6,invoke:store,method:'clockState',args:[]})).error,undefined,'the store still answers');
});

test('no request can end the bridge: hostile names, a refused callback, a line beyond the bound',async t=>{
  const b=rawBridge(t,(m,child)=>{if(m.name==='clock') child.stdin.write(JSON.stringify({callbackResult:m.callback,error:'clock unavailable'})+'\n');});
  await b.next(m=>m.ready);
  // The name of a request is copied into the answer: a deeply nested or impossible one used to end the process.
  const deep='['.repeat(20_000)+']'.repeat(20_000);
  for(const id of [deep,'{"a":{"b":1}}','1e999','1.5','"'+'x'.repeat(129)+'"','true']) {
    b.line(`{"id":${id},"call":"createIdentity","args":[{"id":"k","role":"service"}]}`);
    assert.deepEqual(await b.next(m=>m.id===null),{id:null,error:{message:'invalid request id'}});
  }
  const nested=depth=>{b.line(`{"id":"n${depth}","call":"createIdentity","args":${'['.repeat(depth)+']'.repeat(depth)}}`);return b.next(m=>m.id==='n'+depth);};
  assert.equal((await nested(5_000)).error.message,'value nested too deeply');
  assert.equal((await nested(66)).error.message,'value nested too deeply');
  assert.notEqual((await nested(64)).error.message,'value nested too deeply','64 levels are served');
  // A callback handed where the library does not wait for its answer, then refused by the host.
  const store=(await b.ask({id:1,new:'IdentityStore',args:[]})).result;
  const presence=await b.ask({id:2,call:'createPresence',args:[store,{rpID:'example.org',origin:'https://example.org',audience:'aud',now:{$callback:'clock'}}]});
  assert.ok((await b.ask({id:3,invoke:presence.result,method:'beginRegistration',args:[{account:'a',device:'d'}]})).error);
  await new Promise(resolve=>setTimeout(resolve,500));
  // A line beyond the bound is refused while it is read, and the next line is served.
  const piece=Buffer.alloc(8*1024*1024,0x20);
  for(let i=0;i<13;i++) if(!b.child.stdin.write(piece)) await new Promise(resolve=>b.child.stdin.once('drain',resolve));
  b.line('');
  assert.deepEqual(await b.next(m=>m.id===null),{id:null,error:{message:'message too large'}});
  assert.equal((await b.ask({id:'still-here',invoke:store,method:'clockState',args:[]})).error,undefined);
  assert.equal(b.child.exitCode,null,'the bridge is alive: '+b.stderr());
});

test('when the host goes away in the middle of a callback, the bridge answers and leaves',async t=>{
  let asked;
  const seen=new Promise(resolve=>{asked=resolve;});
  const b=rawBridge(t,m=>asked(m));          // the host never answers the callback
  await b.next(m=>m.ready);
  const raw=generateKeyPairSync('ed25519').publicKey.export({format:'jwk'}).x;
  const publicKey=(await b.ask({id:1,call:'toPublicKey',args:[{$bytes:raw}]})).result;
  b.line(JSON.stringify({id:2,call:'signPacketWithProvider',args:[{id:'gate',role:'service',publicKey,sign:{$callback:'hsm'}},
    {purpose:'open',audience:'g',body:bytes('open')}]}));
  await seen;
  b.child.stdin.end();
  const code=await Promise.race([b.exited,new Promise(resolve=>setTimeout(()=>resolve('still running'),20_000))]);
  assert.equal(code,0);
  assert.match((await b.next(m=>m.id===2).catch(e=>({error:{message:String(e)}}))).error.message,/input closed before the callback was answered/);
});

test('an error answer says what failed without naming a folder of this machine',async t=>{
  const b=rawBridge(t); await b.next(m=>m.ready);
  const here=process.cwd();
  const answers=[
    await b.ask({id:1,new:'IdentityStore',args:['no-such-folder-for-this-test/store.db']}),
    await b.ask({id:2,new:'IdentityStore',args:[here+'/no-such-folder-for-this-test/store.db']}),
    await b.ask({id:3,call:'createPrivateDirectory',args:['\0bad']}),
  ];
  for(const a of answers) {
    assert.ok(a.error,'refused');
    assert.equal(a.error.message.includes(here)||a.error.message.includes(here.replaceAll('\\','/')),false,a.error.message);
    assert.doesNotMatch(a.error.message,/[A-Za-z]:[\\/]|EncodedCommand|\n/,a.error.message);
    assert.ok(a.error.message.length<=300);
  }
});

// The Python client is exercised for real, warnings as errors (an unclosed pipe once went unnoticed).
// Without Python the test is skipped, never passed.
test('the Python client drives the bridge with no warning',async t=>{
  const {spawnSync}=await import('node:child_process');
  const python=['python3','python'].find(p=>spawnSync(p,['--version']).status===0);
  if(!python) {t.skip('Python not installed: not evaluated');return;}
  const cwd=new URL('../../ports/bridge/python/',import.meta.url);
  const r=spawnSync(python,['-W','error','-X','dev','-B','-m','unittest','test_bridge'],
    {cwd,encoding:'utf8',env:{...process.env,PYTHONDONTWRITEBYTECODE:'1'},timeout:120_000});
  assert.equal(r.status,0,r.stderr);
  assert.match(r.stderr,/Ran 4 tests[\s\S]*\nOK\s*$/);
  assert.doesNotMatch(r.stderr,/Warning/);
});

test('the health check and the explained reasons are reachable from any language through the bridge',async t=>{
  const b=openBridge(t); const hello=await b.hello;
  assert.ok(hello.functions.includes('checkHealth')&&hello.functions.includes('explainReason'));
  const store=await b.ok({new:'IdentityStore',args:[]});
  const holder=await b.ok({call:'createIdentity',args:[{id:'ledger-holder',role:'service'}]});
  const journal=await b.ok({call:'journalOf',args:[store]});
  // Without a checkpoint the journal is not proven, so the whole is not called healthy.
  const unproven=await b.ok({call:'checkHealth',args:[store]});
  assert.equal(unproven.status,'not_evaluated');
  assert.deepEqual(unproven.points.map(p=>[p.name,p.status,p.reason]),[['clock','healthy','clock_consistent'],
    ['storage','not_evaluated','memory_store'],['journal','not_evaluated','no_checkpoint'],['journal_budget','healthy','refusals_within_budget']]);
  // The checkpoint and its key cross the bridge: the key as a reference, never as material.
  const checkpoint=await b.ok({invoke:journal,method:'checkpoint',args:[holder]});
  const proven=await b.ok({call:'checkHealth',args:[store,{checkpoint:{checkpoint,publicKey:holder.publicKey},language:'fr'}]});
  assert.deepEqual(proven.points.find(p=>p.name==='journal').reason,'matches_checkpoint');
  assert.match(proven.points.find(p=>p.name==='storage').meaning,/magasin vit en m/);
  // A store whose recorded time is ahead of the time given is to correct, and the answer says so in plain data.
  const late=await b.ok({call:'checkHealth',args:[store,{now:1}]});
  assert.equal(late.status,'to_correct');
  assert.equal(late.points[0].reason,'clock_behind_recorded_time');
  const told=await b.ok({call:'explainReason',args:['already_received',{language:'fr'}]});
  assert.deepEqual([told.reason,told.known,told.attention],['already_received',true,'refusal']);
  assert.ok(told.meaning.length>20&&told.action.length>10);
  const verdict=await b.ok({call:'explainReason',args:[{status:'refused',reason:'<script>'}]});
  assert.deepEqual([verdict.reason,verdict.known,verdict.attention],[null,false,'unknown']);
  assert.equal(JSON.stringify(verdict).includes('script'),false,'a hostile reason is never copied back');
  assert.match((await b.send({call:'checkHealth',args:[{id:'not-a-store'}]})).error.message,/IdentityStore/);
  assert.match((await b.send({call:'explainReason',args:['verified',{language:'de'}]})).error.message,/language/);
});

test('the alerts before expiry and the start-up control are reachable from any language through the bridge',async t=>{
  const b=openBridge(t); const hello=await b.hello;
  for(const name of ['upcomingExpirations','checkConfiguration','assertConfiguration']) assert.ok(hello.functions.includes(name),name);
  const store=await b.ok({new:'IdentityStore',args:[]});
  const nothing=await b.ok({call:'upcomingExpirations',args:[store,{within:86_400_000}]});
  assert.deepEqual([nothing.status,nothing.items,nothing.examined],['not_evaluated',[],{pinnedRoots:null,attestedKeys:0,scheduledSwitchOvers:0}]);
  assert.match((await b.send({call:'upcomingExpirations',args:[store,{roots:['not a certificate']}]})).error.message,/roots must be/);
  const report=await b.ok({call:'checkConfiguration',args:[store,{language:'fr'}]});
  assert.deepEqual(report.points.map(p=>[p.name,p.status,p.reason]),[['store','to_correct','memory_store_in_production'],
    ['journal','healthy','journal_on'],['identities','not_evaluated','nothing_enrolled_yet']]);
  assert.match(report.points[0].meaning,/magasin vit en m/);
  // The gate refuses across the bridge with the reasons in its message, and opens only for the danger named.
  assert.equal((await b.send({call:'assertConfiguration',args:[store]})).error.message,'configuration refused: memory_store_in_production');
  const opened=await b.ok({call:'assertConfiguration',args:[store,{allow:['memory_store_in_production']}]});
  assert.deepEqual([opened.status,opened.points[0].allowed],['not_evaluated',true]);
  assert.match((await b.send({call:'assertConfiguration',args:[store,{allow:['pinned_root_expired']}]})).error.message,/allow must list/);
});

test('the watch of the journal is reachable from any language through the bridge',async t=>{
  const b=openBridge(t); const hello=await b.hello;
  assert.ok(hello.functions.includes('watchJournal'));
  const store=await b.ok({new:'IdentityStore',args:[]});
  const machine=await b.ok({call:'createIdentity',args:[{id:'machine-17',role:'service'}]});
  await b.ok({invoke:store,method:'enroll',args:[{id:machine.id,role:machine.role,publicKey:machine.publicKey}]});
  const context={subject:'machine-17',role:'service',purpose:'command',audience:'robot-arm-2'};
  const token=await b.ok({call:'signPacket',args:[machine,{purpose:'command',audience:'robot-arm-2',body:bytes('move:home')}]});
  assert.equal((await b.ok({call:'watchJournal',args:[store]})).status,'healthy');
  for(let i=0;i<4;i++) await b.ok({call:'verifyPacket',args:[store,token,context]});
  const report=await b.ok({call:'watchJournal',args:[store,{language:'fr'}]});
  assert.deepEqual(report.findings.map(f=>[f.kind,f.status,f.reason,f.subject,f.count]),[['replay','to_correct','proof_replayed','machine-17',3]]);
  assert.match(report.findings[0].meaning,/rejou/);
  assert.match((await b.send({call:'watchJournal',args:[store,{window:5}]})).error.message,/window must be/);
});

test('a realm switches to composite keys from any language through the bridge',async t=>{
  const b=openBridge(t);
  const T=1_800_000_000_000, cutover=T+10_000, realm='bridge-composite';
  const store=await b.ok({new:'IdentityStore',args:[]});
  const old=[];
  for(const id of ['left-ed','right-ed']) old.push(await b.ok({call:'createIdentity',args:[{id,role:'service'}]}));
  // A composite authority and an ML-DSA-65 authority: the pinned key decides each one's profile.
  const newer=[await b.ok({call:'createHybridIdentity',args:[{id:'left-composite',role:'service'}]}),
    await b.ok({call:'createMigrationIdentity',args:[{id:'right-pq',role:'service'}]})];
  assert.ok(newer[0].privateKey.mldsa65.$ref&&newer[0].privateKey.ed25519.$ref,'both private keys stay references');
  const one=await b.ok({call:'createIdentity',args:[{id:'atlas-fictional',role:'service'}]});
  const two=await b.ok({call:'createHybridIdentity',args:[{id:one.id,role:one.role}]});
  await b.ok({call:'configureTrustRealm',args:[store,{realm,authorities:old}]});
  await b.ok({call:'preprovisionMigrationAuthorities',args:[store,{realm,authorities:newer}]});
  const legacy=await b.ok({call:'makeTrustSnapshot',args:[old,{realm,sequence:1,entries:[one],now:T,ttlMs:10_000}]});
  assert.equal((await b.ok({call:'applyTrustSnapshot',args:[store,{realm,tokens:legacy,now:T}]})).status,'accepted');
  const {document}=await b.ok({call:'createProfileMigration',args:[store,{realm,replacements:[two],now:T,ttlMs:10_000}]});
  const legacyApprovals=[], newApprovals=[];
  for(const k of old) legacyApprovals.push(await b.ok({call:'approveLegacyProfileMigration',args:[k,document]}));
  for(const k of newer) newApprovals.push(await b.ok({call:'approveNewProfileMigration',args:[k,document]}));
  const possessions=[await b.ok({call:'proveProfileMigration',args:[two,document]})];
  const committed=await b.ok({call:'commitProfileMigration',args:[store,{document,legacyApprovals,newApprovals,possessions,now:T}]});
  assert.equal(committed.status,'accepted',committed.reason);
  const context={realm,subject:one.id,role:'service',purpose:'statement',audience:'client'};
  const token=await b.ok({call:'signMigratedPacket',args:[two,{...context,body:bytes('composite through the bridge'),now:cutover}]});
  const verdict=await b.ok({call:'verifyAgilePacket',args:[store,token,{...context,minimumProfile:3},{now:cutover}]});
  assert.deepEqual([verdict.status,verdict.reason],['accepted','verified_with_composite']);
  assert.equal(Buffer.from(verdict.body.$bytes,'base64url').toString(),'composite through the bridge');
  // One half alone is not the identity.
  const half={id:one.id,role:one.role,publicKey:two.publicKey.mldsa65,privateKey:two.privateKey.mldsa65};
  const alone=await b.ok({call:'signMigratedPacket',args:[half,{...context,body:bytes('x'),now:cutover}]});
  assert.notEqual((await b.ok({call:'verifyAgilePacket',args:[store,alone,context,{now:cutover}]})).status,'accepted');
});
