import {test} from 'node:test';
import assert from 'node:assert/strict';
import {execFileSync} from 'node:child_process';
import {chmodSync} from 'node:fs';
import {join} from 'node:path';
import {DatabaseSync} from 'node:sqlite';
import {privateTestDir} from './helpers.mjs';
import {IdentityStore,createIdentity,signPacket,verifyPacket,configureTrustRealm,makeTrustSnapshot,applyTrustSnapshot,
  checkHealth,HEALTH_REASONS,REASONS} from '../src/index.mjs';
import {opensslAnswer} from '../src/health.mjs';

const T=1_800_000_000_000;
const bank=createIdentity({id:'atlas-bank',role:'service'}), holder=createIdentity({id:'ledger-holder',role:'service'});
const context={subject:bank.id,role:'service',purpose:'alert',audience:'phone-a'};
const proof=(now=T)=>signPacket(bank,{purpose:'alert',audience:'phone-a',body:Buffer.from('x'),now});
const by=(health,name)=>health.points.filter(p=>p.name===name);
const one=(health,name)=>{const found=by(health,name);assert.equal(found.length,1,name);return found[0];};
const states=health=>Object.fromEntries(health.points.map(p=>[p.name,p.status+' '+p.reason]));

test('a new store in memory: nothing wrong, but nothing proven either',t=>{
  const store=new IdentityStore();t.after(()=>store.close());
  const health=checkHealth(store,{now:T});
  assert.deepEqual(states(health),{clock:'healthy clock_consistent',storage:'not_evaluated memory_store',
    journal:'not_evaluated no_checkpoint',journal_budget:'healthy refusals_within_budget'});
  assert.deepEqual([health.status,health.at],['not_evaluated',T]);
  assert.ok(Object.isFrozen(health)&&Object.isFrozen(health.points)&&health.points.every(Object.isFrozen));
});

test('a sound installation is said healthy only when every point is proven',t=>{
  const {dir,keep}=privateTestDir(t,'health-');
  const store=keep(new IdentityStore(join(dir,'state.sqlite')));
  store.enroll({id:bank.id,role:bank.role,publicKey:bank.publicKey});
  assert.equal(verifyPacket(store,proof(),context,{now:T}).status,'accepted');
  const anchor={checkpoint:store.journal.checkpoint(holder,{now:T+1}),publicKey:holder.publicKey};
  const health=checkHealth(store,{now:T+2,checkpoint:anchor,hardware:true});
  assert.deepEqual(states(health),{clock:'healthy clock_consistent',storage:'healthy private_storage',journal:'healthy matches_checkpoint',
    journal_budget:'healthy refusals_within_budget',openssl:'healthy openssl_ready'});
  assert.equal(health.status,'healthy');
  assert.deepEqual([one(health,'journal').lines,one(health,'journal').sealedThrough,one(health,'clock').lastRecordedTime],[1,1,T+1]);
  assert.equal(one(health,'journal').checkpointAt,T+1,'the date of the verified checkpoint');
  assert.match(one(health,'openssl').version,/^\d+\.\d+\.\d+$/);
  // Without the checkpoint the same journal is not proven, and the whole says so.
  assert.deepEqual([checkHealth(store,{now:T+2}).status,one(checkHealth(store,{now:T+2}),'journal').reason],['not_evaluated','no_checkpoint']);
  // The check reads only: it wrote no line, moved no clock, and the store verifies as before.
  assert.deepEqual([store.journal.entries().length,store.clockState().seen],[1,T+1]);
  assert.equal(verifyPacket(store,proof(T+3),context,{now:T+3}).status,'accepted');
  // The result names no folder of this machine.
  assert.equal(JSON.stringify(health).includes(dir)||JSON.stringify(health).includes(dir.replaceAll('\\','\\\\')),false);
});

test('each point is seen failing: clock, journal, budget, storage',t=>{
  const {dir,keep}=privateTestDir(t,'health-');
  const path=join(dir,'state.sqlite');
  const store=keep(new IdentityStore(path,{journalRefusalsPerHour:2}));
  store.enroll({id:bank.id,role:bank.role,publicKey:bank.publicKey});
  assert.equal(verifyPacket(store,proof(),context,{now:T}).status,'accepted');
  const token=proof(T+1);
  assert.equal(verifyPacket(store,token,context,{now:T+1}).status,'accepted');
  const anchor={checkpoint:store.journal.checkpoint(holder,{now:T+2}),publicKey:holder.publicKey};

  // Clock: the machine is now an hour behind what the store recorded. Inside the tolerance it is still sound.
  const late=one(checkHealth(store,{now:T-3_600_000}),'clock');
  assert.deepEqual([late.status,late.reason,late.lastRecordedTime],['to_correct','clock_behind_recorded_time',T+2]);
  assert.equal(checkHealth(store,{now:T-3_600_000}).status,'to_correct');
  assert.throws(()=>verifyPacket(store,proof(T-3_600_000),context,{now:T-3_600_000}),/clock moved backwards/,'what the point announces');
  assert.equal(one(checkHealth(store,{now:T+2-30_000}),'clock').status,'healthy');
  assert.equal(one(checkHealth(store,{now:T+2-30_001}),'clock').status,'to_correct');

  // Budget of refusals: two replays fill it, the third is counted but not written.
  for(let i=0;i<3;i++) assert.equal(verifyPacket(store,token,context,{now:T+3}).reason,'already_received');
  const budget=one(checkHealth(store,{now:T+4,checkpoint:anchor}),'journal_budget');
  assert.deepEqual([budget.status,budget.reason,budget.refusalsThisHour,budget.refusalsPerHour,budget.notWrittenThisHour],
    ['to_correct','refusal_budget_exhausted',2,2,1]);
  assert.equal(one(checkHealth(store,{now:T+3_600_000,checkpoint:anchor}),'journal_budget').status,'healthy','a new hour, a new budget');

  // Journal too long for this check, then altered behind the back of the library.
  const long=one(checkHealth(store,{now:T+4,checkpoint:anchor,maxJournalLines:3}),'journal');
  assert.deepEqual([long.status,long.reason,long.lines],['not_evaluated','journal_too_long_for_health_check',4]);
  assert.equal(one(checkHealth(store,{now:T+4,checkpoint:anchor,maxJournalLines:4}),'journal').status,'healthy');
  const wrong={checkpoint:anchor.checkpoint,publicKey:bank.publicKey};
  assert.deepEqual([one(checkHealth(store,{now:T+4,checkpoint:wrong}),'journal').status,one(checkHealth(store,{now:T+4,checkpoint:wrong}),'journal').reason],
    ['not_evaluated','checkpoint_signature_invalid']);
  const direct=new DatabaseSync(path);
  direct.prepare("UPDATE journal SET status='refused',reason='invalid_signature' WHERE seq=2").run();
  direct.close();
  const altered=checkHealth(store,{now:T+4,checkpoint:anchor,language:'fr'});
  assert.deepEqual([one(altered,'journal').status,one(altered,'journal').reason,one(altered,'journal').line,altered.status],
    ['to_correct','line_altered',2,'to_correct']);
  assert.match(one(altered,'journal').meaning,/modifiée/);
  assert.match(one(altered,'journal').action,/preuve/);

  // Storage: the folder becomes reachable by another account.
  if(process.platform==='win32') execFileSync('icacls',[dir,'/grant','*S-1-1-0:(R)'],{stdio:'ignore'}); else chmodSync(dir,0o750);
  try {
    const open=one(checkHealth(store,{now:T+4}),'storage');
    assert.deepEqual([open.status,open.reason],['to_correct','storage_not_private']);
  } finally {
    if(process.platform==='win32') execFileSync('icacls',[dir,'/remove:g','*S-1-1-0'],{stdio:'ignore'}); else chmodSync(dir,0o700);
  }
  assert.equal(one(checkHealth(store,{now:T+4}),'storage').status,'healthy');
});

test('a journal that is switched off is said so, and has no budget to report',t=>{
  const store=new IdentityStore(':memory:',{journal:false});t.after(()=>store.close());
  const health=checkHealth(store,{now:T});
  assert.deepEqual(states(health),{clock:'healthy clock_consistent',storage:'not_evaluated memory_store',journal:'not_evaluated journal_disabled'});
});

test('each trust domain has its own point: fresh, then expired',t=>{
  const store=new IdentityStore();t.after(()=>store.close());
  const roots=['control-a','control-b','control-c'].map(id=>createIdentity({id,role:'service'}));
  for(const realm of ['atlas-one','atlas-two']) configureTrustRealm(store,{realm,authorities:roots});
  const tokens=makeTrustSnapshot(roots.slice(0,2),{realm:'atlas-one',sequence:1,entries:[bank],now:T,ttlMs:60_000});
  assert.equal(applyTrustSnapshot(store,{realm:'atlas-one',tokens,now:T}).status,'accepted');
  const fresh=checkHealth(store,{now:T+1});
  assert.deepEqual(by(fresh,'trust').map(p=>[p.realm,p.status,p.reason,p.profile,p.sequence,p.expiresAt,p.switchOver]),
    [['atlas-one','healthy','trust_fresh',1,1,T+60_000,null],['atlas-two','to_correct','trust_state_missing_or_stale',1,null,null,null]]);
  assert.equal(fresh.status,'to_correct');
  assert.equal(by(checkHealth(store,{now:T+59_999}),'trust')[0].status,'healthy');
  assert.deepEqual([by(checkHealth(store,{now:T+60_000}),'trust')[0].status,by(checkHealth(store,{now:T+60_000}),'trust')[0].reason],
    ['to_correct','trust_state_missing_or_stale']);
  // A state dated after the decision time is not in force yet: the clock went back, or the state is from elsewhere.
  assert.deepEqual([by(checkHealth(store,{now:T-1}),'trust')[0].status,by(checkHealth(store,{now:T-1}),'trust')[0].reason],
    ['to_correct','trust_state_missing_or_stale']);
});

test('OpenSSL is checked only on request, and every wrong answer is told apart',t=>{
  const store=new IdentityStore();t.after(()=>store.close());
  assert.equal(by(checkHealth(store,{now:T}),'openssl').length,0);
  const missing=one(checkHealth(store,{now:T,opensslPath:join(process.cwd(),'no-such-openssl-here')}),'openssl');
  assert.deepEqual([missing.status,missing.reason],['to_correct','openssl_not_found']);
  // A real program that is not OpenSSL: Node itself, asked for "version", fails.
  const other=one(checkHealth(store,{now:T,opensslPath:process.execPath}),'openssl');
  assert.deepEqual([other.status,other.reason],['to_correct','openssl_not_working']);
  assert.deepEqual(opensslAnswer('OpenSSL 3.5.5 27 Jan 2026 (Library: OpenSSL 3.5.5 27 Jan 2026)\n'),['healthy','openssl_ready',{version:'3.5.5'}]);
  for(const answer of ['OpenSSL 1.1.1w  11 Sep 2023\n','LibreSSL 3.9.2\n','OpenSSL 2.9.9\n','','something else OpenSSL 3.0.0'])
    assert.deepEqual(opensslAnswer(answer),['to_correct','openssl_unsupported_version',{}],answer);
});

test('every reason of the health check has its two sentences in both languages; wrong options are refused',t=>{
  const store=new IdentityStore();t.after(()=>store.close());
  assert.deepEqual(HEALTH_REASONS.filter(reason=>REASONS.includes(reason)),[],'a health reason never reuses the name of a verdict reason');
  const source=new Set();
  for(const language of ['en','fr']) for(const options of [{},{hardware:true},{opensslPath:process.execPath},{now:T}])
    for(const p of checkHealth(store,{...options,language}).points) {
      source.add(p.reason);
      for(const text of [p.meaning,p.action]) assert.ok(typeof text==='string'&&text.length>=10&&text.endsWith('.'),p.reason);
      assert.doesNotMatch(p.meaning+p.action,/[A-Za-z]:[\\/]|[\r\n]/);
    }
  assert.ok(source.size>=5);
  assert.notEqual(checkHealth(store,{language:'fr'}).points[0].meaning,checkHealth(store).points[0].meaning);
  for(const bad of [{language:'de'},{hardware:'yes'},{maxJournalLines:0},{maxJournalLines:200_001},{now:'today'},{checkpoint:'x'},{checkpoint:null}])
    assert.throws(()=>checkHealth(store,bad),TypeError,JSON.stringify(bad));
  assert.throws(()=>checkHealth({}),/IdentityStore/);
  // The language is refused even when no point would need a sentence of the library (journal off, nothing else).
  const silent=new IdentityStore(':memory:',{journal:false});t.after(()=>silent.close());
  assert.throws(()=>checkHealth(silent,{language:'de'}),/language must be/);
});
