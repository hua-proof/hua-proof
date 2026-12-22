// Deformed inputs. Every proof here is a genuine one that was then damaged at random: one bit flipped, one character
// changed, a piece cut, two proofs mixed, or pure noise. Whatever arrives, the verifier must answer with a verdict,
// never throw, and never accept. The generator is seeded: a failure names the seed and the case, and replays exactly.
import {test} from 'node:test';
import assert from 'node:assert/strict';
import {IdentityStore,createIdentity,signPacket,verifyPacket,approveEnrollment,proveEnrollment,enrollFromProofs,verifyJournalExport} from '../src/index.mjs';

const SEED=0x48554150, CASES=6000;
function generator(seed) {                                   // mulberry32: small, fast, reproducible
  let a=seed>>>0;
  return ()=>{a=(a+0x6D2B79F5)>>>0;let t=a;t=Math.imul(t^(t>>>15),t|1);t^=t+Math.imul(t^(t>>>7),t|61);return ((t^(t>>>14))>>>0)/4294967296;};
}
const ALPHABET='ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_.=+/ {}[]"\\\u0000é';
function damage(token,other,random) {
  const pick=n=>Math.floor(random()*n), at=pick(token.length), char=()=>ALPHABET[pick(ALPHABET.length)];
  switch(pick(9)) {
    case 0: {const b=Buffer.from(token,'latin1');b[at]^=1<<pick(7);return b.toString('latin1');}            // one bit
    case 1: return token.slice(0,at)+char()+token.slice(at+1);                                               // one character
    case 2: return token.slice(0,at);                                                                        // cut short
    case 3: return token.slice(0,at)+char()+token.slice(at);                                                 // one more character
    case 4: {const a=token.split('.'), b=other.split('.'), i=pick(3);a[i]=b[i];return a.join('.');}          // pieces of two proofs
    case 5: {const a=token.split('.');const i=pick(3), j=pick(3);[a[i],a[j]]=[a[j],a[i]];return a.join('.');} // pieces swapped
    case 6: {const a=token.split('.'), i=pick(3);                                                             // one piece re-encoded after a change inside
      const raw=Buffer.from(a[i],'base64url');if(raw.length) raw[pick(raw.length)]^=1<<pick(8);a[i]=raw.toString('base64url');return a.join('.');}
    case 7: return Array.from({length:pick(600)},char).join('');                                              // noise
    default: return [token,[],{},null,undefined,42,Buffer.from(token)][pick(7)===0?0:1+pick(6)];             // not even a string
  }
}

test('a damaged proof is never accepted and never makes the verifier throw',()=>{
  const random=generator(SEED), store=new IdentityStore();
  try {
    const sender=createIdentity({id:'control-centre',role:'service'}), stranger=createIdentity({id:'control-centre',role:'service'});
    store.enroll({id:sender.id,role:sender.role,publicKey:sender.publicKey});
    const context={subject:sender.id,role:'service',purpose:'command',audience:'machine-17'};
    const sign=(who,body)=>signPacket(who,{purpose:'command',audience:'machine-17',body:Buffer.from(body)});
    let damaged=0;
    for(let n=0;n<CASES;n++) {
      const genuine=sign(sender,'move:station-'+n), other=sign(n%2?stranger:sender,'open:valve-'+n);
      const input=damage(genuine,other,random);
      if(input===genuine||input===other) continue;                       // the damage happened to change nothing: not a case
      damaged++;
      let verdict;
      try {verdict=verifyPacket(store,input,context);}
      catch(error) {assert.fail('seed '+SEED+', case '+n+': the verifier threw '+error?.name+' on '+JSON.stringify(String(input)).slice(0,200));}
      assert.ok(verdict&&['refused','not_established'].includes(verdict.status),
        'seed '+SEED+', case '+n+': a damaged proof was answered "'+verdict?.status+'" ('+verdict?.reason+'): '+JSON.stringify(String(input)).slice(0,200));
      assert.equal(typeof verdict.reason,'string','seed '+SEED+', case '+n+': a verdict without a reason');
    }
    assert.ok(damaged>CASES*0.9,'damaged cases really tried: '+damaged);
    assert.equal(verifyPacket(store,sign(sender,'still-works'),context).status,'accepted','after all that, a genuine proof is still accepted');
  } finally {store.close();}
});

test('damaged enrollment proofs never enroll anyone and never make the store throw',()=>{
  const random=generator(SEED+1), store=new IdentityStore();
  try {
    const service=createIdentity({id:'registry',role:'service'}), audience='sign-up';
    store.enroll({...service,allowEnrollment:true});
    let tried=0;
    for(let n=0;n<600;n++) {
      const candidate=createIdentity({id:'device-'+n,role:'device'});
      const endorsement=approveEnrollment(service,{id:candidate.id,role:candidate.role,publicKey:candidate.publicKey,audience});
      const possession=proveEnrollment(candidate,endorsement,{audience});
      const which=n%2, bad=damage(which?endorsement:possession,which?possession:endorsement,random);
      if(bad===endorsement||bad===possession) continue;
      tried++;
      let verdict;
      try {verdict=enrollFromProofs(store,{issuer:service.id,audience,endorsement:which?bad:endorsement,possession:which?possession:bad});}
      catch(error) {
        assert.ok(error instanceof TypeError,'seed '+(SEED+1)+', case '+n+': the store threw '+error?.name+': '+error?.message);
        continue;                                                        // a TypeError is the documented answer to an argument that is not a proof at all
      }
      assert.notEqual(verdict.status,'accepted','seed '+(SEED+1)+', case '+n+': a damaged enrollment proof enrolled '+candidate.id);
    }
    assert.ok(tried>500,'damaged enrollments really tried: '+tried);
  } finally {store.close();}
});

test('a damaged journal export is never reported intact against its checkpoint',()=>{
  const random=generator(SEED+2), store=new IdentityStore();
  try {
    const sender=createIdentity({id:'control-centre',role:'service'}), holder=createIdentity({id:'journal-holder',role:'service'});
    store.enroll({id:sender.id,role:sender.role,publicKey:sender.publicKey});
    for(let n=0;n<12;n++) verifyPacket(store,signPacket(sender,{purpose:'command',audience:'machine-17',body:Buffer.from('n'+n)}),
      {subject:sender.id,role:'service',purpose:'command',audience:n%3?'machine-17':'machine-18'});
    const anchor={checkpoint:store.journal.checkpoint(holder),publicKey:holder.publicKey}, genuine=store.journal.export();
    assert.equal(verifyJournalExport(genuine,anchor).status,'intact');
    const text=JSON.stringify(genuine);
    // The chain covers the identity of the journal, its two ends and its lines. The `unreadable` counters and `complete`
    // are documented as outside the chain (JOURNAL.md, "What the journal does not prove").
    const chained=e=>e&&typeof e==='object'?{format:e.format,id:e.id,base:e.base,head:e.head,entries:e.entries}:e;
    let tried=0, envelope=0;
    for(let n=0;n<1500;n++) {
      const at=Math.floor(random()*text.length), flipped=text.slice(0,at)+String.fromCharCode(text.charCodeAt(at)^(1<<Math.floor(random()*5)))+text.slice(at+1);
      let changed;
      try {changed=JSON.parse(flipped);} catch {continue;}                // no longer JSON: nothing reaches the verifier
      if(JSON.stringify(chained(changed))===JSON.stringify(chained(genuine))) continue;   // only a part that JOURNAL.md says is not chained changed
      tried++;
      let verdict;
      try {verdict=verifyJournalExport(changed,anchor);}
      catch(error) {                                                    // not an export at all (its envelope is damaged): a TypeError, never a verdict
        assert.ok(error instanceof TypeError&&error.message==='invalid journal export','seed '+(SEED+2)+', case '+n+': the journal check threw '+error?.name+': '+error?.message);
        envelope++;continue;
      }
      assert.notEqual(verdict.status,'intact','seed '+(SEED+2)+', case '+n+': a changed journal was reported intact (character '+at+')');
    }
    assert.ok(tried>800,'damaged journals really tried: '+tried);
    assert.ok(tried-envelope>600,'damaged journals answered by a verdict: '+(tried-envelope));
  } finally {store.close();}
});
