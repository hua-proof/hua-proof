import {test} from 'node:test';
import assert from 'node:assert/strict';
import {spawn} from 'node:child_process';
import {DatabaseSync} from 'node:sqlite';
import {join} from 'node:path';
import {fileURLToPath} from 'node:url';
import {privateTestDir} from './helpers.mjs';
import {
  IdentityStore, createIdentity, signPacket, verifyPacket, approveEnrollment, proveEnrollment, enrollFromProofs,
  configureTrustRealm, makeTrustSnapshot, applyTrustSnapshot, signManagedPacket, verifyManagedPacket,
  verifyJournalExport, readCheckpoint, keyFingerprint
} from '../src/index.mjs';
import {genesis,lineHash} from '../src/journal.mjs';

const T=1_800_000_000_000;
const bank=createIdentity({id:'atlas-bank',role:'service'});
const stranger=createIdentity({id:'atlas-bank',role:'service'});
const holder=createIdentity({id:'ledger-holder',role:'service'});
const ctx={subject:bank.id,role:'service',purpose:'bank-alert',audience:'phone-a'};
const secret='Fictional statement: balance 4812';
const signed=(patch={},actor=bank)=>signPacket(actor,{...ctx,now:T,body:Buffer.from(secret),...patch});
function fixture(t,options) {
  const s=new IdentityStore(':memory:',options);t.after(()=>s.close());s.enroll({...bank,allowEnrollment:true});return s;
}
/** A store with five lines: accepted, replay, wrong context, unknown signer, accepted. */
function busy(t) {
  const s=fixture(t), first=signed();
  verifyPacket(s,first,ctx,{now:T});
  verifyPacket(s,first,ctx,{now:T+1});
  verifyPacket(s,signed(),{...ctx,purpose:'other'},{now:T+2});
  verifyPacket(s,signed({},stranger),ctx,{now:T+3});
  verifyPacket(s,signed(),ctx,{now:T+4});
  return s;
}
const seal=(s,now=T+10)=>({checkpoint:s.journal.checkpoint(holder,{now}),publicKey:holder.publicKey});
/** Rewrites a line and everything after it so that the chain is consistent again, as a dishonest holder would. */
function rechain(x,from=0) {
  for(let i=from;i<x.entries.length;i++) {
    const e=x.entries[i];
    e.prev=i?x.entries[i-1].hash:x.base.hash;e.hash=lineHash(e);
  }
  if(x.entries.length) x.head={seq:x.entries.at(-1).seq,hash:x.entries.at(-1).hash};
  return x;
}

test('an accepted exchange leaves the same proof digest on both sides, and never its content',t=>{
  const receiver=fixture(t), sender=fixture(t), token=signed();
  const issued=sender.journal.recordIssued(token,{now:T});
  assert.equal(verifyPacket(receiver,token,ctx,{now:T}).status,'accepted');
  const [line]=receiver.journal.entries();
  assert.deepEqual({...line,hash:undefined,prev:undefined,proof:undefined,kid:undefined},{seq:1,at:T,direction:'received',kind:'packet',
    subject:bank.id,role:'service',purpose:'bank-alert',audience:'phone-a',profile:1,status:'accepted',reason:'verified',
    hash:undefined,prev:undefined,proof:undefined,kid:undefined});
  assert.equal(line.proof,issued.proof);
  assert.equal(issued.direction,'issued');assert.equal(issued.status,'issued');
  assert.deepEqual(sender.journal.entries({direction:'issued'}).map(e=>e.proof),[line.proof]);
  for(const s of [receiver,sender]) {
    const text=JSON.stringify(s.journal.export());
    assert.equal(text.includes(secret)||text.includes(Buffer.from(secret).toString('base64url'))||text.includes(token),false);
  }
});
test('refusals and unknown signers are journaled with their reason',t=>{
  const s=busy(t);
  assert.deepEqual(s.journal.entries().map(e=>[e.seq,e.status,e.reason]),[[1,'accepted','verified'],[2,'refused','already_received'],
    [3,'refused','wrong_context'],[4,'not_established','unknown_signer'],[5,'accepted','verified']]);
  assert.equal(s.journal.entries({status:'refused'}).length,2);
  assert.equal(s.journal.entries({from:T+3,to:T+4}).length,1);
  assert.equal(s.journal.entries({afterSeq:3,limit:1})[0].seq,4);
  assert.throws(()=>s.journal.entries({limit:0}),/invalid journal limit/);
  assert.throws(()=>s.journal.entries({subject:7}),/invalid journal filter/);
});
test('unreadable input is counted per hour and never becomes a line',t=>{
  const s=fixture(t);
  for(const junk of ['',null,'a.b','x'.repeat(200_000),'not.a.proof',signed().replace(/^[^.]+/,'e30')])
    assert.notEqual(verifyPacket(s,junk,ctx,{now:T}).status,'accepted');
  assert.equal(s.journal.entries().length,0);
  assert.deepEqual(s.journal.export().unreadable,[{period:Math.floor(T/3_600_000),count:6}]);
  assert.throws(()=>s.journal.recordIssued('not.a.proof',{now:T}),/not a proof of this library/);
});
test('enrollment journals the endorsement and the proof of possession',t=>{
  const s=fixture(t), phone=createIdentity({id:'phone-a',role:'installation'});
  const endorsement=approveEnrollment(bank,{...phone,audience:'onboarding',now:T});
  const input={endorsement,possession:proveEnrollment(phone,endorsement,{audience:'onboarding',now:T}),issuer:bank.id,audience:'onboarding',now:T};
  assert.equal(enrollFromProofs(s,input).status,'accepted');
  assert.equal(enrollFromProofs(s,input).reason,'identity_already_registered');
  assert.deepEqual(s.journal.entries().map(e=>[e.kind,e.subject,e.status,e.reason]),[
    ['enrollment-endorsement',bank.id,'accepted','enrolled'],['enrollment-possession','phone-a','accepted','enrolled'],
    ['enrollment-endorsement',bank.id,'refused','identity_already_registered'],['enrollment-possession','phone-a','refused','identity_already_registered']]);
});
test('a managed proof is journaled with the audience exactly as signed',t=>{
  const s=fixture(t), a=createIdentity({id:'authority-a',role:'service'}), b=createIdentity({id:'authority-b',role:'service'});
  configureTrustRealm(s,{realm:'atlas',authorities:[a,b].map(x=>({id:x.id,publicKey:x.publicKey})),threshold:2});
  const tokens=makeTrustSnapshot([a,b],{realm:'atlas',sequence:1,entries:[{id:bank.id,role:'service',publicKey:bank.publicKey}],now:T});
  assert.equal(applyTrustSnapshot(s,{realm:'atlas',tokens,now:T}).status,'accepted');
  const want={realm:'atlas',subject:bank.id,role:'service',purpose:'notice',audience:'client'};
  const token=signManagedPacket(bank,{...want,body:Buffer.from('hello'),now:T});
  const sender=fixture(t), issued=sender.journal.recordIssued(token,{now:T});
  assert.equal(verifyManagedPacket(s,token,want,{now:T}).status,'accepted');
  const [line]=s.journal.entries({kind:'managed'});
  assert.equal(line.proof,issued.proof);assert.equal(line.audience,issued.audience);assert.match(line.audience,/^managed-v1:/);
});
test('a document signed by a quorum leaves one line per signature, with the verdict of the whole document',t=>{
  const s=fixture(t), [a,b,c]=['a','b','c'].map(x=>createIdentity({id:'authority-'+x,role:'service'}));
  configureTrustRealm(s,{realm:'atlas',authorities:[a,b].map(x=>({id:x.id,publicKey:x.publicKey})),threshold:2});
  const state=(signers,sequence,now=T)=>makeTrustSnapshot(signers,{realm:'atlas',sequence,
    entries:[{id:bank.id,role:'service',publicKey:bank.publicKey}],now});
  const lines=()=>s.journal.entries({kind:'quorum-document'}).map(e=>[e.subject,e.audience,e.role,e.purpose,e.kid,e.status,e.reason]);
  const row=(k,status,reason)=>['atlas','atlas','service','distributed-trust-snapshot-v1',keyFingerprint(k.publicKey),status,reason];

  assert.equal(applyTrustSnapshot(s,{realm:'atlas',tokens:state([a,b],2),now:T}).reason,'trust_updated');
  assert.deepEqual(lines(),[row(a,'accepted','trust_updated'),row(b,'accepted','trust_updated')]);
  // A refusal is journaled too, and names every key that signed it, the unapproved one included.
  assert.equal(applyTrustSnapshot(s,{realm:'atlas',tokens:state([a,b],1,T+1),now:T+1}).reason,'trust_rollback');
  assert.equal(applyTrustSnapshot(s,{realm:'atlas',tokens:state([a,c],3,T+2),now:T+2}).reason,'unapproved_authority');
  assert.deepEqual(lines().slice(2),[row(a,'refused','trust_rollback'),row(b,'refused','trust_rollback'),
    row(a,'refused','unapproved_authority'),row(c,'refused','unapproved_authority')]);
  // Hostile input: no exception, unreadable signatures are counted, and a flood is cut at 16 lines.
  const before=s.journal.export().unreadable.reduce((n,u)=>n+u.count,0);
  for(const tokens of [undefined,'x',[null,{}, 7]]) assert.notEqual(applyTrustSnapshot(s,{realm:'atlas',tokens,now:T+3}).status,'accepted');
  assert.equal(s.journal.export().unreadable.reduce((n,u)=>n+u.count,0)-before,5);
  const flood=Array.from({length:40},()=>state([a],4,T+4)[0]);
  assert.equal(applyTrustSnapshot(s,{realm:'atlas',tokens:flood,now:T+4}).status,'not_established');
  assert.equal(lines().length,6+16);
  assert.equal(applyTrustSnapshot(s,{realm:'unknown-realm',tokens:state([a,b],5,T+5),now:T+5}).reason,'unknown_trust_realm');
  assert.equal(s.journal.entries({subject:'unknown-realm'}).length,2,'an unknown realm is journaled as not established');
  assert.equal(s.journal.verify(seal(s,T+10)).status,'intact');
  // A store whose journal is switched off writes nothing.
  const quiet=fixture(t,{journal:false});
  configureTrustRealm(quiet,{realm:'atlas',authorities:[a,b].map(x=>({id:x.id,publicKey:x.publicKey})),threshold:2});
  assert.equal(applyTrustSnapshot(quiet,{realm:'atlas',tokens:state([a,b],2),now:T}).status,'accepted');
});
test('no verdict without a line, no line without a verdict',t=>{
  const {dir,keep}=privateTestDir(t), file=join(dir,'store.db');
  const s=keep(new IdentityStore(file));s.enroll(bank);
  verifyPacket(s,signed(),ctx,{now:T+100_000});
  assert.throws(()=>verifyPacket(s,signed(),ctx,{now:T}),/clock moved backwards/);
  assert.equal(s.journal.entries().length,1,'a verification that fails to decide writes nothing');
  assert.equal(verifyPacket(s,signed({now:T+99_000}),ctx,{now:T+99_000}).status,'accepted');
  assert.equal(s.journal.entries()[1].at,T+100_000,'a small clock correction is journaled at the latest time seen');
  const raw=new DatabaseSync(file);
  raw.exec('ALTER TABLE journal RENAME TO journal_gone');
  const token=signed({now:T+100_000});
  assert.throws(()=>verifyPacket(s,token,ctx,{now:T+100_000}),/no such table/);
  raw.exec('ALTER TABLE journal_gone RENAME TO journal');
  assert.equal(raw.prepare('SELECT count(*) n FROM receipts').get().n,2,'a verdict that could not be journaled consumed nothing');
  raw.close();
  assert.equal(verifyPacket(s,token,ctx,{now:T+100_000}).status,'accepted');
});
test('the journal can be switched off without changing any verdict',t=>{
  const s=fixture(t,{journal:false}), token=signed();
  assert.equal(verifyPacket(s,token,ctx,{now:T}).status,'accepted');
  assert.equal(verifyPacket(s,token,ctx,{now:T}).reason,'already_received');
  assert.equal(s.journal.enabled,false);assert.equal(s.journal.entries().length,0);assert.equal(s.journal.recordIssued(token,{now:T}),null);
  assert.throws(()=>new IdentityStore(':memory:',{journal:'yes'}),/must be a boolean/);
});
test('three states: not evaluated without a checkpoint, intact with one, broken when altered',t=>{
  const s=busy(t);
  assert.deepEqual(s.journal.verify(),{status:'not_evaluated',reason:'no_checkpoint',entries:5,head:5});
  const anchor=seal(s);
  assert.deepEqual(s.journal.verify(anchor),{status:'intact',reason:'matches_checkpoint',entries:5,head:5,sealedThrough:5,signer:holder.id});
  verifyPacket(s,signed(),ctx,{now:T+20});
  assert.deepEqual(s.journal.verify(anchor),{status:'intact',reason:'matches_checkpoint',entries:6,head:6,sealedThrough:5,signer:holder.id});
  assert.deepEqual(verifyJournalExport(s.journal.export(),anchor),s.journal.verify(anchor));
  const seen=readCheckpoint(anchor.checkpoint);
  assert.equal(seen.seq,5);assert.equal(seen.at,T+10);assert.equal(seen.signer,holder.id);
});
test('every kind of alteration is named, with the line where it shows',t=>{
  const s=busy(t), anchor=seal(s), fresh=()=>s.journal.export();
  const broken=(x,with_=anchor)=>{const r=verifyJournalExport(x,with_);return r.status==='broken'?r.reason+'@'+r.seq:r.status+':'+r.reason;};
  let x=fresh();x.entries[2].status='accepted';x.entries[2].reason='verified';
  assert.equal(broken(x),'line_altered@3','a refusal turned into an acceptance');
  x=fresh();x.entries.splice(2,1);
  assert.equal(broken(x),'sequence_gap@3','a line removed');
  x=fresh();[x.entries[1],x.entries[2]]=[x.entries[2],x.entries[1]];
  assert.equal(broken(x),'sequence_gap@2','two lines swapped');
  x=fresh();x.entries[3].prev=x.entries[1].hash;x.entries[3].hash=lineHash(x.entries[3]);
  assert.equal(broken(x),'chain_link_mismatch@4','a line re-attached elsewhere');
  x=fresh();x.entries[3].at=T-1;rechain(x,3);
  assert.equal(broken(x),'time_reversed@4','time going backwards');
  x=fresh();x.entries[3].role='root';rechain(x,3);
  assert.equal(broken(x),'line_malformed@4','a value outside the format');
  x=fresh();x.entries[2].reason='verified';x.entries[2].status='accepted';rechain(x,2);
  assert.equal(broken(x),'checkpoint_mismatch@5','a full rewrite is caught by a checkpoint that left the holder');
  assert.equal(broken(x,null),'not_evaluated:no_checkpoint','and by nothing else: this limit is documented');
  x=fresh();x.entries.length=3;x.head={seq:3,hash:x.entries[2].hash};
  assert.equal(broken(x),'truncated_after_checkpoint@3','the last lines cut');
  assert.equal(broken(x,null),'not_evaluated:no_checkpoint');
  x=fresh();x.head={seq:4,hash:x.entries[3].hash};
  assert.equal(broken(x),'head_mismatch@5','the stored end does not match the lines');
  x=fresh();x.base.hash=x.entries[0].hash;x.entries[0].prev=x.base.hash;rechain(x,0);
  assert.equal(broken(x),'genesis_mismatch@0','a foreign start');
  x=fresh();x.id=Buffer.alloc(24,1).toString('base64url');x.base.hash=genesis(x.id);rechain(x,0);
  assert.equal(broken(x),'checkpoint_for_another_journal@5','a checkpoint taken from another journal');
  for(const bad of [null,{},{...fresh(),format:'other'},{...fresh(),entries:'x'},{...fresh(),head:{seq:-1,hash:'x'}}])
    assert.throws(()=>verifyJournalExport(bad),/invalid journal export/);
});
test('a checkpoint that cannot be trusted evaluates nothing',t=>{
  const s=busy(t), anchor=seal(s), other=createIdentity({id:holder.id,role:'service'});
  const none={status:'not_evaluated',reason:'checkpoint_signature_invalid',entries:5,head:5};
  assert.deepEqual(s.journal.verify({...anchor,publicKey:other.publicKey}),none,'signed by another key');
  const [h,p,sig]=anchor.checkpoint.split('.'), body=JSON.parse(Buffer.from(p,'base64url'));
  body[2]=4;body[3]=s.journal.entries()[3].hash;
  const forged=[h,Buffer.from(JSON.stringify(body)).toString('base64url'),sig].join('.');
  assert.deepEqual(s.journal.verify({checkpoint:forged,publicKey:holder.publicKey}),none,'moved to another line');
  assert.deepEqual(s.journal.verify({checkpoint:'x.y.z',publicKey:holder.publicKey}),none);
  assert.deepEqual(s.journal.verify({checkpoint:signed(),publicKey:bank.publicKey}),none,'a proof is not a checkpoint');
  assert.throws(()=>s.journal.checkpoint({...holder,privateKey:bank.privateKey},{now:T+10}),/mismatched key pair/);
  assert.throws(()=>s.journal.checkpoint({...holder,privateKey:holder.publicKey},{now:T+10}),/expected Ed25519 private KeyObject/);
  assert.throws(()=>readCheckpoint(signed()),TypeError);
});
test('lines are removed only up to a checkpoint, which becomes the new start',t=>{
  const s=busy(t), early=seal(s,T+5);
  verifyPacket(s,signed(),ctx,{now:T+20});verifyPacket(s,'not.a.proof',ctx,{now:T+20});
  const late=seal(s,T+30);
  assert.equal(s.journal.prune({...early,publicKey:bank.publicKey}).removed,0,'an untrusted checkpoint removes nothing');
  assert.equal(s.journal.entries().length,6);
  const done=s.journal.prune(early);
  assert.equal(done.status,'intact');assert.equal(done.removed,5);
  assert.deepEqual(s.journal.entries().map(e=>e.seq),[6]);
  assert.equal(s.journal.prune(early).removed,0);
  assert.deepEqual(s.journal.verify(late),{status:'intact',reason:'matches_checkpoint',entries:1,head:6,sealedThrough:6,signer:holder.id});
  verifyPacket(s,signed(),ctx,{now:T+40});
  assert.equal(s.journal.entries().at(-1).seq,7,'numbering continues after pruning');
  const x=s.journal.export();
  assert.deepEqual(x.base,{seq:5,hash:readCheckpoint(early.checkpoint).hash});
  assert.equal(verifyJournalExport(x,late).status,'intact');
  assert.equal(verifyJournalExport(x,early).status,'intact','the checkpoint that became the start still matches');
  x.base.hash=x.entries[0].hash;
  assert.equal(verifyJournalExport(x,early).reason,'chain_link_mismatch');
  rechain(x,0);
  assert.deepEqual(verifyJournalExport(x,early),{status:'broken',reason:'checkpoint_mismatch',seq:5},'a history rewritten from a false start is caught by the checkpoint of that start');
  s.journal.prune(seal(s,T+50));
  assert.deepEqual(s.journal.verify(early),{status:'not_evaluated',reason:'checkpoint_before_retained_history',entries:0,head:7});
  assert.equal(s.journal.export().unreadable.length,1,'counters of the current hour are kept');
});
test('a store created before the journal existed gains one when reopened',t=>{
  const {dir,keep}=privateTestDir(t), file=join(dir,'old.db');
  const first=new IdentityStore(file);first.enroll(bank);first.close();
  const raw=new DatabaseSync(file);
  raw.exec('DROP TABLE migration_components;DROP TABLE journal;DROP TABLE journal_head;DROP TABLE journal_unreadable;DROP TABLE migration_pending_stops;DROP TABLE clock_floor;DROP TABLE journal_budget;DROP INDEX challenge_owner;ALTER TABLE challenges DROP COLUMN owner;PRAGMA user_version=4;');raw.close();
  const s=keep(new IdentityStore(file));
  assert.equal(verifyPacket(s,signed(),ctx,{now:T}).status,'accepted');
  assert.equal(s.journal.entries().length,1);
  s.close();
  // A store of the previous schema (version 5) gains the table of pending emergency stops, and keeps its journal.
  const previous=new DatabaseSync(file);
  previous.exec('DROP TABLE migration_components;DROP TABLE migration_pending_stops;DROP TABLE clock_floor;DROP TABLE journal_budget;DROP INDEX challenge_owner;ALTER TABLE challenges DROP COLUMN owner;PRAGMA user_version=5;');previous.close();
  const upgraded=keep(new IdentityStore(file));
  assert.equal(upgraded.journal.entries().length,1);
  const check=new DatabaseSync(file);
  assert.equal(check.prepare('PRAGMA user_version').get().user_version,7);
  assert.equal(check.prepare("SELECT count(*) n FROM sqlite_schema WHERE name='migration_components'").get().n,1);
  assert.equal(check.prepare("SELECT count(*) n FROM sqlite_schema WHERE name='migration_pending_stops'").get().n,1);
  assert.ok(check.prepare('PRAGMA table_info(challenges)').all().some(column=>column.name==='owner'));
  check.close();
  // A store of version 6 gains the table that keeps each half of a key to one key (RFC 10073, section 9.3).
  const six=new DatabaseSync(file);six.exec('DROP TABLE migration_components;PRAGMA user_version=6;');six.close();
  const seventh=keep(new IdentityStore(file));
  assert.equal(seventh.journal.entries().length,1);
  const again=new DatabaseSync(file);
  assert.equal(again.prepare('PRAGMA user_version').get().user_version,7);
  assert.equal(again.prepare("SELECT count(*) n FROM sqlite_schema WHERE name='migration_components'").get().n,1);
  again.close();
});
test('alterations made directly in the database are seen by the store itself',t=>{
  const {dir,keep}=privateTestDir(t), file=join(dir,'store.db');
  const s=keep(new IdentityStore(file));s.enroll(bank);
  const token=signed();verifyPacket(s,token,ctx,{now:T});verifyPacket(s,token,ctx,{now:T+1});verifyPacket(s,signed(),ctx,{now:T+2});
  const anchor=seal(s), raw=new DatabaseSync(file);
  raw.exec("UPDATE journal SET status='accepted',reason='verified' WHERE seq=2");
  assert.deepEqual(s.journal.verify(anchor),{status:'broken',reason:'line_altered',seq:2});
  assert.deepEqual(s.journal.prune(anchor),{status:'broken',reason:'line_altered',seq:2,removed:0});
  raw.exec("UPDATE journal SET status='refused',reason='already_received' WHERE seq=2;DELETE FROM journal WHERE seq=3");
  assert.deepEqual(s.journal.verify(anchor),{status:'broken',reason:'head_mismatch',seq:2});
  raw.close();
});
const run=(file,name,count)=>new Promise((resolve,reject)=>{
  const child=spawn(process.execPath,['--no-warnings',fileURLToPath(new URL('./support/journal-writer.mjs',import.meta.url)),file,name,String(count)],
    {stdio:['ignore','pipe','pipe']});
  let out='',err='';
  child.stdout.on('data',d=>{out+=d;});child.stderr.on('data',d=>{err+=d;});
  child.on('error',reject);child.on('close',code=>resolve({code,out,err,child}));
  resolve.child=child;
});
test('two processes writing at the same time produce one single chain',async t=>{
  const {dir,keep}=privateTestDir(t), file=join(dir,'shared.db');
  new IdentityStore(file).close();
  const results=await Promise.all([run(file,'writer-one',150),run(file,'writer-two',150),run(file,'writer-three',150)]);
  for(const r of results) assert.equal(r.code,0,r.err);
  const s=keep(new IdentityStore(file)), lines=s.journal.entries();
  assert.equal(lines.length,450);
  assert.deepEqual(lines.map(e=>e.seq),Array.from({length:450},(_,i)=>i+1));
  assert.equal(new Set(lines.map(e=>e.prev)).size,450,'no two lines share a predecessor');
  assert.deepEqual(new Set(lines.map(e=>e.subject)),new Set(['writer-one','writer-two','writer-three']));
  assert.equal(s.journal.verify(seal(s,Date.now()+1000)).status,'intact');
});
test('a process killed while writing leaves a chain that still verifies',async t=>{
  const {dir,keep}=privateTestDir(t), file=join(dir,'killed.db');
  new IdentityStore(file).close();
  const child=spawn(process.execPath,['--no-warnings',fileURLToPath(new URL('./support/journal-writer.mjs',import.meta.url)),file,'writer',1_000_000],
    {stdio:['ignore','pipe','inherit']});
  await new Promise(resolve=>child.stdout.once('data',resolve));
  await new Promise(resolve=>setTimeout(resolve,400));
  child.kill('SIGKILL');
  await new Promise(resolve=>child.once('close',resolve));
  const s=keep(new IdentityStore(file)), state=s.journal.verify(seal(s,Date.now()+1000));
  assert.equal(state.status,'intact');
  assert.ok(state.entries>0);
  const raw=new DatabaseSync(file,{readOnly:true}), receipts=raw.prepare('SELECT count(*) n FROM receipts').get().n;
  raw.close();
  assert.equal(receipts,state.entries,'one receipt per line, never one without the other');
});
test('the published journal vectors still get the verdicts recorded for the native ports',async()=>{
  const {readFileSync}=await import('node:fs'), {toPublicKey}=await import('../src/index.mjs');
  const vectors=JSON.parse(readFileSync(new URL('../vectors/journal-v1.json',import.meta.url),'utf8'));
  assert.equal(vectors.cases.length,31);assert.equal(vectors.invalid.length,5);
  for(const c of vectors.cases) {
    const anchor=c.checkpoint?{checkpoint:c.checkpoint,publicKey:toPublicKey(Buffer.from(c.publicKey,'base64url'))}:null;
    assert.deepEqual(verifyJournalExport(c.export,anchor),c.expected,c.name);
  }
  for(const c of vectors.invalid) assert.throws(()=>verifyJournalExport(c.export),/invalid journal export/,c.name);
});

const lines=s=>s.journal.entries().length, uncounted=s=>s.journal.export().unreadable.reduce((n,u)=>n+u.count,0);
test('input that is not a complete, strictly formed proof never becomes a line',t=>{
  const s=fixture(t), kid=keyFingerprint(stranger.publicKey);
  const header=Buffer.from(JSON.stringify({alg:'EdDSA',typ:'hua-proof-v1',kid})).toString('base64url');
  const loose=Buffer.from(JSON.stringify({typ:'hua-proof-v1',kid})).toString('base64url');
  const [h,body]=signed().split('.');
  const junk=[loose+'.x.y',loose+'..',header+'.x.y',h+'.'+body+'.AAAA',h+'.e30.'+'A'.repeat(86),'pas.un.jeton',loose+'.'+'A'.repeat(124_000)+'.y'];
  for(const token of junk) assert.notEqual(verifyPacket(s,token,ctx,{now:T}).status,'accepted');
  assert.equal(lines(s),0);
  assert.equal(uncounted(s),junk.length);
});
test('refusals have an hourly budget: beyond it they are counted, and accepted proofs are always written',t=>{
  const s=fixture(t,{journalRefusalsPerHour:3});
  for(let i=0;i<5;i++) assert.equal(verifyPacket(s,signed({},stranger),ctx,{now:T+i}).reason,'unknown_signer');
  assert.equal(lines(s),3);
  assert.equal(uncounted(s),2);
  assert.equal(verifyPacket(s,signed(),ctx,{now:T+6}).status,'accepted');
  assert.equal(lines(s),4);
  const nextHour=T+3_600_000;
  assert.equal(verifyPacket(s,signed({now:nextHour},stranger),ctx,{now:nextHour}).reason,'unknown_signer');
  assert.equal(lines(s),5,'the budget starts again with each hour');
  assert.throws(()=>new IdentityStore(':memory:',{journalRefusalsPerHour:-1}),/journalRefusalsPerHour/);
});
test('a journal exported in slices is verified as one journal',t=>{
  const s=busy(t), anchor=seal(s), whole=s.journal.export();
  assert.equal(whole.complete,true);
  const slices=[];
  for(let after=whole.base.seq;;) {
    const slice=s.journal.export({afterSeq:after,limit:2});
    slices.push(slice);
    if(slice.complete) break;
    after=slice.head.seq;
  }
  assert.deepEqual(slices.map(x=>x.entries.length),[2,2,1]);
  assert.deepEqual(slices.flatMap(x=>x.entries),whole.entries);
  const state=verifyJournalExport(slices,anchor);
  assert.deepEqual([state.status,state.entries,state.sealedThrough],['intact',5,5]);
  assert.equal(verifyJournalExport((function*() {yield* slices;})(),anchor).status,'intact','slices may be read one at a time');
  assert.equal(verifyJournalExport(slices[1],null).reason,'no_checkpoint','a slice alone is a consistent export');
  assert.deepEqual(verifyJournalExport([slices[0],slices[2]],anchor),{status:'broken',reason:'slice_link_mismatch',seq:4});
  assert.equal(verifyJournalExport([slices[1],slices[0],slices[2]],anchor).status,'broken');
  assert.equal(verifyJournalExport(slices.slice(0,2),anchor).reason,'truncated_after_checkpoint');
  assert.throws(()=>verifyJournalExport([],anchor),/invalid journal export/);
  assert.throws(()=>s.journal.export({afterSeq:99}),/invalid journal slice/);
});
test('reading or verifying the journal does not wait for the write lock',t=>{
  const {dir,keep}=privateTestDir(t), file=join(dir,'busy.db');
  const s=keep(new IdentityStore(file));s.enroll(bank);
  verifyPacket(s,signed(),ctx,{now:T});
  const anchor=seal(s);
  const writer=new DatabaseSync(file,{timeout:0});
  writer.exec('BEGIN IMMEDIATE');
  try {
    const started=Date.now();
    assert.equal(s.journal.verify(anchor).status,'intact');
    assert.equal(s.journal.export().entries.length,1);
    assert.equal(s.journal.entries().length,1);
    assert.equal(s.journal.prune({checkpoint:'x',publicKey:holder.publicKey}).removed,0,'a refused pruning takes no write lock either');
    assert.ok(Date.now()-started<2000,'no call waited for the writer');
  } finally {writer.exec('ROLLBACK');writer.close();}
});
test('a store whose clock ran ahead can be repaired without reopening the door to replays',t=>{
  const s=fixture(t), ahead=T+86_400_000;
  const old=signed({ttlMs:300_000});
  assert.equal(verifyPacket(s,old,ctx,{now:T}).status,'accepted');
  verifyPacket(s,'x',ctx,{now:ahead});
  assert.throws(()=>verifyPacket(s,signed(),ctx,{now:T+1000}),/moved backwards/);
  assert.deepEqual(s.clockState(),{seen:ahead,proofsRefusedBefore:null});
  assert.throws(()=>s.repairClock({seen:ahead-1,now:T+1000}),/does not match/);
  assert.throws(()=>s.repairClock({seen:ahead,now:ahead}),/nothing to repair/);
  const before=s.journal.export();
  const repaired=s.repairClock({seen:ahead,now:T+1000});
  assert.deepEqual([repaired.previous,repaired.now,repaired.proofsRefusedBefore],[ahead,T+1000,T+31_000]);
  assert.deepEqual(repaired.journal.entries,before.entries,'the lines removed are handed back for archiving');
  // The receipt of the first proof was purged against the wrong time: without the floor it would be accepted a second time.
  assert.equal(verifyPacket(s,old,ctx,{now:T+2000}).reason,'already_received');
  assert.equal(verifyPacket(s,signed({now:T+2000}),ctx,{now:T+2000}).reason,'already_received');
  assert.equal(verifyPacket(s,signed({now:T+31_000}),ctx,{now:T+31_000}).status,'accepted');
  const state=s.journal.verify(seal(s,T+32_000));
  assert.deepEqual([state.status,state.entries],['intact',3],'the journal goes on from its head, with times that no longer go back');
  assert.equal(s.journal.export().base.seq,before.head.seq);
});
