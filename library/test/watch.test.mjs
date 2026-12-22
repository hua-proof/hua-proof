// Watch of the journal: each sign of an attack is seen on real verdicts, each threshold and each bound on both sides.
import {test} from 'node:test';
import assert from 'node:assert/strict';
import {IdentityStore,createIdentity,signPacket,verifyPacket,configureTrustRealm,makeTrustSnapshot,applyTrustSnapshot,
  watchJournal,WATCH_REASONS,REASONS,explainReason} from '../src/index.mjs';

const T=1_800_000_000_000, MINUTE=60_000;
const bank=createIdentity({id:'atlas-bank',role:'service'}), shop=createIdentity({id:'atlas-shop',role:'service'});
const context=who=>({subject:who.id,role:'service',purpose:'alert',audience:'phone-a'});
const proof=(who,now=T)=>signPacket(who,{purpose:'alert',audience:'phone-a',body:Buffer.from('x'),now});
// Someone who does not hold the key signs in the name of an enrolled identity.
const forged=(who,now=T)=>proof(createIdentity({id:who.id,role:'service'}),now);
function open(t,options) {
  const store=new IdentityStore(':memory:',options);t.after(()=>store.close());
  for(const who of [bank,shop]) store.enroll({id:who.id,role:who.role,publicKey:who.publicKey});
  return store;
}
const kinds=report=>report.findings.map(f=>[f.kind,f.status,f.reason]);

test('a quiet journal shows no sign; a journal switched off is not called quiet',t=>{
  const store=open(t);
  assert.equal(verifyPacket(store,proof(bank),context(bank),{now:T}).status,'accepted');
  const report=watchJournal(store,{now:T+1});
  assert.deepEqual(report,{status:'healthy',at:T+1,from:T+1-10*MINUTE,examined:{lines:1,notAccepted:0},findings:[],truncated:false});
  assert.ok(Object.isFrozen(report)&&Object.isFrozen(report.findings)&&Object.isFrozen(report.examined));
  const off=open(t,{journal:false});
  for(let i=0;i<30;i++) verifyPacket(off,forged(bank),context(bank),{now:T+i});
  const blind=watchJournal(off,{now:T+40});
  assert.deepEqual([blind.status,kinds(blind),blind.examined],['not_evaluated',[['journal','not_evaluated','journal_disabled']],{lines:0,notAccepted:0}]);
});

test('proofs not accepted in the name of one identity are told at the threshold, not below, and only for that identity',t=>{
  const store=open(t);
  for(let i=0;i<19;i++) assert.equal(verifyPacket(store,forged(bank),context(bank),{now:T+i}).reason,'unknown_signer');
  for(let i=0;i<5;i++) verifyPacket(store,forged(shop),context(shop),{now:T+i+20});
  assert.equal(verifyPacket(store,proof(bank,T+30),context(bank),{now:T+30}).status,'accepted');
  const below=watchJournal(store,{now:T+40});
  assert.deepEqual([below.status,below.findings,below.examined],['healthy',[],{lines:25,notAccepted:24}]);
  verifyPacket(store,forged(bank),context(bank),{now:T+41});
  const at=watchJournal(store,{now:T+42});
  assert.deepEqual(kinds(at),[['identity','to_correct','refusals_for_one_identity']]);
  assert.deepEqual([at.status,at.findings[0].subject,at.findings[0].count,at.findings[0].mainReason,at.findings[0].firstAt,at.findings[0].lastAt],
    ['to_correct','atlas-bank',20,'unknown_signer',T,T+41]);
  assert.ok(Object.isFrozen(at.findings[0]));
  // The threshold is the operator's: one more and this is quiet, a lower one and the second identity is told too, the busiest first.
  assert.equal(watchJournal(store,{now:T+42,refusalsPerIdentity:21}).status,'healthy');
  const both=watchJournal(store,{now:T+42,refusalsPerIdentity:5});
  assert.deepEqual(both.findings.map(f=>[f.subject,f.count]),[['atlas-bank',20],['atlas-shop',5]]);
  // A list that was cut says so.
  const cut=watchJournal(store,{now:T+42,refusalsPerIdentity:5,limit:1});
  assert.deepEqual([cut.findings.map(f=>f.subject),cut.truncated,both.truncated],[['atlas-bank'],true,false]);
  assert.equal(watchJournal(store,{now:T+42,refusalsPerIdentity:5,limit:2}).truncated,false);
});

test('the window is exact on both sides: its first instant is inside, one millisecond earlier is outside, the future is outside',t=>{
  const store=open(t);
  for(let i=0;i<3;i++) verifyPacket(store,forged(bank),context(bank),{now:T});
  const seen=(now,window)=>watchJournal(store,{now,window,refusalsPerIdentity:3}).findings.length;
  assert.equal(seen(T+5000,5000),1);
  assert.equal(seen(T+5001,5000),0);
  assert.equal(seen(T,1000),1);
  // Looking from before the lines were written: they are not in that window.
  assert.deepEqual(watchJournal(store,{now:T-1,refusalsPerIdentity:3}).examined,{lines:0,notAccepted:0});
});

test('a proof presented again and again is told as a replay; the first reception and other refusals are not counted as replays',t=>{
  const store=open(t), token=proof(bank);
  assert.equal(verifyPacket(store,token,context(bank),{now:T}).status,'accepted');
  for(let i=1;i<=2;i++) assert.equal(verifyPacket(store,token,context(bank),{now:T+i}).reason,'already_received');
  // Three refusals of another kind for one forged proof are not replays.
  const other=forged(shop);
  for(let i=0;i<3;i++) verifyPacket(store,other,context(shop),{now:T+10+i});
  assert.equal(watchJournal(store,{now:T+20}).status,'healthy');
  verifyPacket(store,token,context(bank),{now:T+21});
  const report=watchJournal(store,{now:T+22});
  assert.deepEqual(kinds(report),[['replay','to_correct','proof_replayed']]);
  const [replay]=report.findings, line=store.journal.entries({subject:bank.id})[0];
  assert.deepEqual([replay.proof,replay.subject,replay.count,replay.firstAt,replay.lastAt],[line.proof,'atlas-bank',3,T+1,T+21]);
  assert.equal(watchJournal(store,{now:T+22,replaysPerProof:4}).status,'healthy');
  // The proof itself is never in the report: only its digest, as in the journal.
  assert.equal(JSON.stringify(report).includes(token.split('.')[2]),false);
  const second=proof(shop);
  for(let i=0;i<3;i++) verifyPacket(store,second,context(shop),{now:T+30+i});
  const cut=watchJournal(store,{now:T+40,replaysPerProof:2,limit:1});
  assert.deepEqual([cut.findings.filter(f=>f.kind==='replay').map(f=>f.count),cut.truncated],[[3],true]);
});

test('a reason that means something was altered or contradicted is told at its first line',t=>{
  const store=open(t);
  const roots=['control-a','control-b','control-c'].map(id=>createIdentity({id,role:'service'}));
  configureTrustRealm(store,{realm:'atlas',authorities:roots});
  const state=sequence=>makeTrustSnapshot(roots.slice(0,2),{realm:'atlas',sequence,entries:[bank],now:T,ttlMs:60_000});
  assert.equal(applyTrustSnapshot(store,{realm:'atlas',tokens:state(2),now:T}).status,'accepted');
  assert.equal(watchJournal(store,{now:T+1}).status,'healthy');
  assert.equal(applyTrustSnapshot(store,{realm:'atlas',tokens:state(1),now:T+2}).reason,'trust_rollback');
  const report=watchJournal(store,{now:T+3,language:'fr'});
  assert.deepEqual(kinds(report),[['alarm','to_correct','trust_rollback']]);
  // One line per signature presented: two authorities signed the old state.
  assert.deepEqual([report.findings[0].count,report.findings[0].firstAt,report.findings[0].lastAt],[2,T+2,T+2]);
  assert.equal(report.findings[0].meaning,explainReason('trust_rollback',{language:'fr'}).meaning,'the same sentence as explainReason');
  // Every reason of alarm of the library is covered by the same rule, none is listed by hand.
  assert.ok(REASONS.filter(reason=>explainReason(reason).attention==='alarm').includes('trust_rollback'));
});

test('the budget of refusals is told when nearly used up, then used up; what was not written keeps the whole from being called healthy',t=>{
  const store=open(t,{journalRefusalsPerHour:10});
  const refuse=n=>{for(let i=0;i<n;i++) verifyPacket(store,forged(createIdentity({id:'visitor-'+Math.random().toString(36).slice(2,10),role:'service'})),context(bank),{now:T});};
  refuse(7);
  assert.equal(watchJournal(store,{now:T+1}).status,'healthy');
  refuse(1);
  const near=watchJournal(store,{now:T+1});
  assert.deepEqual(kinds(near),[['budget','to_correct','refusal_budget_nearly_exhausted']]);
  assert.deepEqual([near.findings[0].refusalsThisHour,near.findings[0].refusalsPerHour],[8,10]);
  assert.equal(watchJournal(store,{now:T+1,budgetShare:0.81}).status,'healthy');
  assert.equal(watchJournal(store,{now:T+1,budgetShare:1}).status,'healthy');
  refuse(2);
  assert.deepEqual(kinds(watchJournal(store,{now:T+1,budgetShare:1})),[['budget','to_correct','refusal_budget_exhausted']]);
  // Beyond the budget the attempts are counted, not written: the watch says how many it could not see.
  refuse(3);
  const full=watchJournal(store,{now:T+1});
  assert.deepEqual(kinds(full),[['budget','to_correct','refusal_budget_exhausted'],['not_written','not_evaluated','attempts_not_written']]);
  assert.deepEqual([full.findings[1].count,full.examined.notAccepted],[3,10]);
  // Unreadable input alone: nothing is to correct, but the whole is not called healthy.
  const other=open(t);
  assert.equal(verifyPacket(other,'not a proof',context(bank),{now:T}).status,'refused');
  const blind=watchJournal(other,{now:T+1});
  assert.deepEqual([blind.status,kinds(blind),blind.findings[0].count],['not_evaluated',[['not_written','not_evaluated','attempts_not_written']],1]);
  // The count is kept by the hour: two hours later, a ten-minute window no longer touches that hour.
  assert.equal(watchJournal(other,{now:T+2*60*MINUTE}).status,'healthy');
});

test('the watch speaks both languages, names no folder, refuses wrong options, and its reasons are its own',t=>{
  const store=open(t,{journalRefusalsPerHour:10});
  const token=proof(bank);
  for(let i=0;i<4;i++) verifyPacket(store,token,context(bank),{now:T+i});
  for(let i=0;i<9;i++) verifyPacket(store,forged(bank),context(bank),{now:T+10+i});
  verifyPacket(store,'not a proof',context(bank),{now:T+20});
  const off=open(t,{journal:false});
  const seen=new Set();
  for(const language of ['en','fr']) for(const report of [watchJournal(store,{now:T+30,refusalsPerIdentity:5,language}),watchJournal(off,{now:T,language}),
    watchJournal(store,{now:T+30,budgetShare:0.1,refusalsPerIdentity:1000,replaysPerProof:1000,language:language})])
    for(const f of report.findings) {
      seen.add(f.reason);
      for(const text of [f.meaning,f.action]) assert.ok(typeof text==='string'&&text.length>=10&&text.endsWith('.'),f.reason);
      assert.doesNotMatch(f.meaning+f.action,/[A-Za-z]:[\\/]|[\r\n]/);
    }
  assert.deepEqual([...seen].sort(),[...WATCH_REASONS].filter(reason=>reason!=='refusal_budget_nearly_exhausted'),'each reason seen here, the last one in the test of the budget');
  for(const reason of WATCH_REASONS) assert.equal(REASONS.includes(reason),false,reason);
  const en=watchJournal(store,{now:T+30,refusalsPerIdentity:5}).findings[0], fr=watchJournal(store,{now:T+30,refusalsPerIdentity:5,language:'fr'}).findings[0];
  assert.notEqual(en.meaning,fr.meaning);
  // The main reason is the most frequent one, not the first in the alphabet: seven forged proofs written (the budget is ten) against three replays.
  const who=watchJournal(store,{now:T+30,refusalsPerIdentity:5}).findings.find(f=>f.kind==='identity');
  assert.deepEqual([who.subject,who.count,who.mainReason],['atlas-bank',10,'unknown_signer']);
  for(const bad of [{language:'de'},{now:'today'},{window:999},{window:24*60*MINUTE+1},{window:1.5},{refusalsPerIdentity:0},{refusalsPerIdentity:1_000_001},
    {replaysPerProof:0},{replaysPerProof:1_000_001},{budgetShare:0},{budgetShare:1.01},{budgetShare:'half'},{budgetShare:'0.5'},{budgetShare:NaN},{limit:0},{limit:1001}])
    assert.throws(()=>watchJournal(store,bad),TypeError,JSON.stringify(bad));
  assert.throws(()=>watchJournal({}),/IdentityStore/);
  // The options are refused even when the journal is off and nothing would be read.
  for(const bad of [{language:'de'},{window:999},{limit:0}]) assert.throws(()=>watchJournal(off,bad),TypeError,JSON.stringify(bad));
});
