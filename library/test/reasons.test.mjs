import {test} from 'node:test';
import assert from 'node:assert/strict';
import {readdirSync,readFileSync} from 'node:fs';
import {IdentityStore,createIdentity,signPacket,verifyPacket,explainReason,REASONS} from '../src/index.mjs';

// Every reason written in the source, read from the three forms the library uses to give one.
function reasonsInSource() {
  const found=new Map();
  const dir=new URL('../src/',import.meta.url);
  for(const name of readdirSync(dir).filter(f=>f.endsWith('.mjs')&&f!=='reasons.mjs')) {
    const source=readFileSync(new URL(name,dir),'utf8');
    const add=reason=>{if(!found.has(reason)) found.set(reason,name);};
    // result('status', <one reason, or a choice between two>
    for(const m of source.matchAll(/\bresult\('[a-z_]+',([^{;]*?)(?:,\s*\{|\))/g)) {
      const reasons=[...m[1].matchAll(/'([a-z0-9_]+)'/g)].map(x=>x[1]);
      // A verdict may pass on the reason of another verdict (x.reason); anything else must be written in clear.
      assert.ok(reasons.length>=1||/^[\w.?]+\.reason$/.test(m[1].trim()),'a verdict whose reason is not written in clear in '+name+': '+m[0]);
      reasons.forEach(add);
    }
    for(const m of source.matchAll(/\breason:'([a-z0-9_]+)'/g)) add(m[1]);
    // the journal checks: check(condition,'reason',line)
    if(name==='journal.mjs') for(const m of source.matchAll(/\bcheck\(.*,'([a-z0-9_]+)',[^,()]+\);/g)) add(m[1]);
  }
  return found;
}

test('every reason the library can give is explained, and nothing else is',()=>{
  const source=reasonsInSource();
  assert.ok(source.size>=140,'reasons found in the source: '+source.size);
  const missing=[...source].filter(([reason])=>!REASONS.includes(reason)).map(([reason,file])=>reason+' ('+file+')');
  assert.deepEqual(missing,[],'reasons given by the library without an explanation');
  assert.deepEqual(REASONS.filter(reason=>!source.has(reason)),[],'explanations of reasons the library never gives');
  assert.deepEqual([...REASONS],[...REASONS].sort());
  assert.ok(Object.isFrozen(REASONS));
});

test('each explanation says what happened and what to do, in both languages, for the operator only',()=>{
  const attentions=new Set();
  for(const reason of REASONS) {
    const en=explainReason(reason), fr=explainReason(reason,{language:'fr'});
    assert.deepEqual([en.reason,en.known,fr.reason,fr.known,fr.attention],[reason,true,reason,true,en.attention],reason);
    assert.ok(['none','action','refusal','alarm'].includes(en.attention),reason);
    attentions.add(en.attention);
    for(const text of [en.meaning,en.action,fr.meaning,fr.action]) {
      assert.ok(typeof text==='string'&&text.length>=10&&text.length<=320&&text.endsWith('.'),reason+': '+text);
      assert.doesNotMatch(text,/[\r\n\t]|  |[A-Za-z]:[\\/]|https?:/,reason+': '+text);
    }
    assert.notEqual(en.meaning,fr.meaning,reason+' is translated');
    assert.notEqual(en.action,fr.action,reason+' is translated');
    assert.doesNotMatch(en.meaning+en.action,/[éèêàùçôî]/,reason+': French in the English text');
    assert.ok(Object.isFrozen(en));
  }
  assert.equal(attentions.size,4);
  // A success never asks for an investigation; an alteration is never presented as routine.
  for(const reason of ['verified','trust_updated','matches_checkpoint','recovery_committed']) assert.equal(explainReason(reason).attention,'none');
  for(const reason of ['line_altered','trust_rollback','conflicting_trust_sequence','artifact_identity_or_digest_mismatch','checkpoint_mismatch'])
    assert.equal(explainReason(reason).attention,'alarm');
});

test('a real verdict is explained as it comes; an unknown or hostile reason is answered, never echoed',()=>{
  const store=new IdentityStore();
  const bank=createIdentity({id:'atlas-bank',role:'service'});
  store.enroll({id:bank.id,role:bank.role,publicKey:bank.publicKey});
  const context={subject:bank.id,role:'service',purpose:'alert',audience:'phone-a'};
  const token=signPacket(bank,{purpose:'alert',audience:'phone-a',body:Buffer.from('x')});
  assert.equal(explainReason(verifyPacket(store,token,context)).attention,'none');
  const replay=verifyPacket(store,token,context);
  const told=explainReason(replay,{language:'fr'});
  assert.deepEqual([replay.reason,told.reason,told.known,told.attention],['already_received','already_received',true,'refusal']);
  assert.match(told.meaning,/rejeu/);
  store.close();
  for(const hostile of ['<script>alert(1)</script>','x'.repeat(200),'C:\\Users\\someone','Unknown_Reason',42,null,undefined,{},{reason:{}},['verified']]) {
    const answer=explainReason(hostile);
    assert.deepEqual([answer.known,answer.attention,answer.reason],[false,'unknown',null],String(hostile));
    assert.doesNotMatch(JSON.stringify(answer),/script|someone|xxxxx/);
  }
  assert.deepEqual([explainReason('some_future_reason').reason,explainReason('some_future_reason').known],['some_future_reason',false]);
  assert.throws(()=>explainReason('verified',{language:'de'}),/language must be/);
});
