import assert from 'node:assert/strict';
import {test} from 'node:test';
import {createHash} from 'node:crypto';
import {join} from 'node:path';
import {privateTestDir} from './helpers.mjs';
import {
  IdentityStore,createIdentity,configureTrustRealm,replaceTrustAuthorities,makeTrustSnapshot,
  applyTrustSnapshot,signManagedPacket,verifyManagedPacket,signTrustDocument,prepareManagedRecoveryTransition,
  createRecoveryProposal,approveManagedRecovery,proveManagedRecovery,completeManagedRecovery,
  signArtifactManifest,verifyArtifactManifest,createPresence
} from '../src/index.mjs';

const T=1_800_000_000_000, realm='fictitious-atlas', audience='phone-a';
const key=(id,role='service')=>createIdentity({id,role});
const roots=[key('control-a'),key('control-b'),key('control-c')];
const recovery=[key('recovery-a'),key('recovery-b'),key('recovery-c')];
const bank=key('atlas-bank'), phone=key('phone-a','installation'), agent=key('assistant','agent');
const entries=[bank,{...phone,issuer:bank.id},{...agent,issuer:bank.id}];
const expected={realm,audience,purpose:'notice',subject:bank.id,role:bank.role};
const message=Buffer.from('Fictional notice');
const policy={realm,authorities:roots,recoveryAuthorities:recovery};
const proof=(actor=bank,overrides={})=>signManagedPacket(actor,{...expected,body:message,now:T,...overrides});
const state=(sequence,list=entries,patch={})=>makeTrustSnapshot(roots.slice(0,2),{realm,sequence,entries:list,now:T,ttlMs:60_000,...patch});
const init=(store,config=policy)=>configureTrustRealm(store,config);
const apply=(s,tokens,now=T,zone=realm)=>applyTrustSnapshot(s,{realm:zone,tokens,now});
const accept=(s,token,now=T,ctx=expected)=>verifyManagedPacket(s,token,ctx,{now});
function fresh(t) {
  const s=new IdentityStore();t.after(()=>s.close());init(s);return s;
}
test('fresh quorum permits signed notification and independent receivers honor revocation',t=>{
  const a=fresh(t), b=fresh(t);
  const first=state(1);
  for(const s of [a,b]) {
    assert.equal(apply(s,first).reason,'trust_updated');
    assert.deepEqual(accept(s,proof()).body,message);
  }
  // A signed replacement snapshot is distributed; local registration intentionally remains intact.
  b.enroll(bank);
  const next=state(2,[],{now:T+1});
  for(const s of [a,b]) {
    assert.equal(apply(s,next,T+1).status,'accepted');
    assert.notEqual(accept(s,proof(),T+1).status,'accepted');
    assert.equal(apply(s,first,T+1).reason,'trust_rollback');
  }
});
test('missing or expired trust does not fall back to an approved local key',t=>{
  const s=fresh(t);s.enroll(bank);
  assert.equal(accept(s,proof()).reason,'trust_state_missing_or_stale');
  assert.equal(apply(s,state(1)).status,'accepted');
  assert.equal(accept(s,proof(),T+60_000).reason,'trust_state_missing_or_stale');
});
test('fewer signatures, duplicate signers and outsider signatures cannot advance trust',t=>{
  const s=fresh(t);const both=state(1);
  assert.equal(apply(s,both.slice(0,1)).reason,'insufficient_authority_signatures');
  assert.equal(apply(s,[both[0],both[0]]).reason,'duplicate_authority');
  const rogue=key('control-rogue');
  const bad=makeTrustSnapshot([roots[0],rogue],{realm,sequence:1,entries,now:T});
  assert.equal(apply(s,bad).reason,'unapproved_authority');
  assert.equal(accept(s,proof()).reason,'trust_state_missing_or_stale');
});
test('forks at an accepted sequence fail, identical snapshots are idempotent',t=>{
  const s=fresh(t);const original=state(1);
  assert.equal(apply(s,original).status,'accepted');
  assert.equal(apply(s,state(1)).reason,'trust_already_current');
  assert.equal(apply(s,state(1,[bank])).reason,'conflicting_trust_sequence');
  assert.equal(apply(s,[original[0],state(2,[bank])[1]]).reason,'authority_payloads_disagree');
  assert.equal(accept(s,proof()).status,'accepted');
});
test('snapshot freshness, floor, and realm binding are all enforced',t=>{
  const s=fresh(t);
  assert.equal(apply(s,state(1,entries,{now:T+1})).reason,'unacceptable_trust_validity');
  assert.equal(apply(s,state(1)).status,'accepted');
  assert.equal(accept(s,proof(),T,{...expected,minSequence:2}).reason,'trust_state_missing_or_stale');
  assert.equal(accept(s,proof(bank,{realm:'other-zone'})).reason,'wrong_context');
  const next=new IdentityStore();t.after(()=>next.close());init(next,{...policy,minSequence:5});
  assert.equal(apply(next,state(1)).reason,'trust_rollback');
  assert.equal(apply(next,state(5)).status,'accepted');
});
test('revoked or reassigned public keys cannot be silently restored',t=>{
  const s=fresh(t);
  assert.equal(apply(s,state(1)).status,'accepted');
  assert.equal(apply(s,state(2,[bank])).status,'accepted');
  assert.equal(apply(s,state(3,entries)).reason,'retired_or_reassigned_trust_key');
  const reused={...phone,id:'other-installation',issuer:bank.id};
  assert.equal(apply(s,state(3,[bank,reused])).reason,'retired_or_reassigned_trust_key');
  const replacement=key(phone.id,'installation');
  assert.equal(apply(s,state(3,[bank,{...replacement,issuer:bank.id}])).status,'accepted');
});
test('service removal requires issuer-dependent identities to be removed from snapshot',()=>{
  assert.throws(()=>state(2,[{...phone,issuer:bank.id}]),/issuer not active/);
});
test('persisted sequence floor and tombstones survive restart',t=>{
  const {dir,keep}=privateTestDir(t,'distributed-trust-');const file=join(dir,'trust.sqlite');
  const a=keep(new IdentityStore(file));init(a);apply(a,state(1));apply(a,state(2,[bank]));a.close();
  const b=keep(new IdentityStore(file));
  assert.equal(apply(b,state(1)).reason,'trust_rollback');
  assert.equal(apply(b,state(3,entries)).reason,'retired_or_reassigned_trust_key');
});
test('emergency authority replacement requires known local configuration and higher floor',t=>{
  const s=new IdentityStore();t.after(()=>s.close());const oldDigest=init(s);apply(s,state(1));
  const newRoots=[key('new-control-a'),key('new-control-b')];
  assert.throws(()=>replaceTrustAuthorities(s,{...policy,authorities:newRoots,minSequence:1,expectedConfigDigest:oldDigest}),/minimum/);
  replaceTrustAuthorities(s,{...policy,authorities:newRoots,minSequence:2,expectedConfigDigest:oldDigest});
  assert.equal(accept(s,proof()).reason,'trust_state_missing_or_stale');
  assert.equal(apply(s,state(2)).reason,'unapproved_authority');
  assert.equal(apply(s,makeTrustSnapshot(newRoots,{realm,sequence:2,entries,now:T})).status,'accepted');
});
test('recovery uses separate approvals and replacement-key possession; second receiver sees the rotation',t=>{
  const a=fresh(t), b=fresh(t), previous=state(1);
  apply(a,previous);apply(b,previous);
  const next=key(phone.id,phone.role), rival=key(phone.id,phone.role);
  const proposal=createRecoveryProposal(a,{realm,subject:phone.id,replacementPublicKey:next.publicKey,now:T}).proposal;
  const alternate=createRecoveryProposal(a,{realm,subject:phone.id,replacementPublicKey:rival.publicKey,now:T}).proposal;
  const approvals=recovery.slice(0,2).map(k=>approveManagedRecovery(k,proposal));
  const possession=proveManagedRecovery(next,proposal);
  const all={proposal,approvals,possession,now:T};
  assert.equal(completeManagedRecovery(a,{...all,approvals:approvals.slice(0,1)}).reason,'insufficient_authority_signatures');
  assert.equal(completeManagedRecovery(a,{...all,approvals:roots.slice(0,2).map(k=>approveManagedRecovery(k,proposal))}).reason,'unapproved_authority');
  assert.deepEqual(a.journal.entries({kind:'quorum-document',purpose:'managed-recovery-approval-v1'}).map(e=>e.status+' '+e.reason),
    ['not_established insufficient_authority_signatures','refused unapproved_authority','refused unapproved_authority']);
  assert.equal(completeManagedRecovery(a,{...all,possession:proveManagedRecovery(rival,alternate)}).status,'not_established');
  const plan=prepareManagedRecoveryTransition(a,all);
  assert.equal(plan.reason,'recovery_ready_for_offline_signatures');
  const signed=roots.slice(0,2).map(k=>signTrustDocument(k,plan.document));
  assert.equal(completeManagedRecovery(a,{...all,snapshotTokens:state(2,[bank])}).reason,'recovery_snapshot_wrong_document');
  const rotated=completeManagedRecovery(a,{...all,snapshotTokens:signed});
  assert.equal(rotated.reason,'recovery_committed');
  assert.equal(apply(b,rotated.tokens).status,'accepted');
  assert.equal(completeManagedRecovery(a,all).reason,'recovery_proposal_stale');
  const want={...expected,subject:phone.id,role:phone.role};
  assert.notEqual(accept(b,proof(phone),T,want).status,'accepted');
  assert.equal(accept(b,proof(next),T,want).status,'accepted');
});
test('confirmed artifact bytes and exact version must match an authorized publisher',t=>{
  const s=fresh(t);
  apply(s,state(1));
  const artifactBytes=Buffer.from('fictional package');
  const spec={realm,audience,artifactId:'atlas-client',version:'v1',now:T};
  const sha256=createHash('sha256').update(artifactBytes).digest('base64url');
  const token=signArtifactManifest(bank,{...spec,sha256});
  assert.equal(verifyArtifactManifest(s,token,{...spec,publisher:bank.id,artifactBytes:Buffer.from('changed')}).reason,
    'artifact_identity_or_digest_mismatch');
  assert.equal(verifyArtifactManifest(s,token,{...spec,publisher:bank.id,artifactBytes,version:'v2'}).status,'refused');
  assert.equal(verifyArtifactManifest(s,token,{...spec,publisher:bank.id,artifactBytes}).status,'accepted');
  // Documented exception to single use: a manifest is checked again each time the artifact is loaded, until it expires.
  assert.equal(verifyArtifactManifest(s,token,{...spec,publisher:bank.id,artifactBytes}).status,'accepted');
  const oversized=verifyArtifactManifest(s,token,{...spec,publisher:bank.id,artifactBytes:new Uint8Array(64*1024*1024+1)});
  assert.deepEqual(oversized,{status:'refused',reason:'artifact_too_large'});
  assert.equal(s.journal.entries({kind:'artifact'}).at(-1).reason,'artifact_too_large');
  assert.notEqual(verifyArtifactManifest(s,token,{...spec,publisher:bank.id,artifactBytes,now:T+300_000}).status,'accepted');
});
test('managed WebAuthn enrollment cannot use a stale local identity as a fallback',async t=>{
  const s=fresh(t);
  s.enroll(phone);
  let now=T;
  const p=createPresence(s,{rpID:'atlas.test',origin:'https://atlas.test',audience,managedRealm:realm,now:()=>now});
  await assert.rejects(p.beginRegistration({account:'account',device:phone.id}),/device is not enrolled/);
  apply(s,state(1));
  assert.ok((await p.beginRegistration({account:'account',device:phone.id})).ticket);
  now=T+60_000;
  await assert.rejects(p.beginRegistration({account:'account',device:phone.id}),/device is not enrolled/);
});
test('externally held authority keys sign separately and misconfigured providers are refused',async t=>{
  const {sign}=await import('node:crypto');
  const {createTrustDocument,signTrustDocumentWithProvider}=await import('../src/index.mjs');
  const s=fresh(t), doc=createTrustDocument({realm,entries,sequence:1,now:T});
  const provider=(id,key)=>({id:id.id,role:id.role,publicKey:id.publicKey,sign:payload=>sign(null,payload,key.privateKey)});
  await assert.rejects(signTrustDocumentWithProvider(provider(roots[0],roots[2]),doc),/configured public key/);
  const tokens=await Promise.all(roots.slice(0,2).map(a=>signTrustDocumentWithProvider(provider(a,a),doc)));
  assert.equal(apply(s,tokens).reason,'trust_updated');
});
test('configured HTTPS source transports a signed snapshot without deciding who is trusted',async t=>{
  const {refreshTrustFromSource}=await import('../src/index.mjs');
  const s=fresh(t), source='https://trust.example.test/config', json=JSON.stringify(state(1));
  const ok=await refreshTrustFromSource(s,{realm,source,now:()=>T,fetcher:async(url,options)=>{
    assert.equal(url.href,source);assert.equal(options.redirect,'error');assert.equal(options.credentials,'omit');
    return new Response(json,{headers:{'content-type':'application/json'}});
  }});
  assert.equal(ok.reason,'trust_updated');
  await assert.rejects(refreshTrustFromSource(s,{realm,source:'http://trust.example.test/config'}),/HTTPS/);
  const uncertain=await refreshTrustFromSource(s,{realm,source,now:()=>T,fetcher:async()=>new Response('{}',{status:404})});
  assert.equal(uncertain.status,'not_established');
});
test('media commitment checks exact bytes, ordering context and device, not human authenticity',async t=>{
  const {signMediaCommitment,verifyMediaCommitment}=await import('../src/index.mjs');
  const s=fresh(t);apply(s,state(1));
  const opts={realm,audience,session:'call-one',sequence:0,previous:null,media:Buffer.from('fixture audio only'),now:T};
  const token=signMediaCommitment(phone,opts), want={...opts,subject:phone.id,role:phone.role};
  assert.equal(verifyMediaCommitment(s,token,{...want,session:'call-two'}).reason,'media_session_or_digest_mismatch');
  assert.equal(verifyMediaCommitment(s,token,{...want,media:Buffer.from('different audio')}).reason,'media_session_or_digest_mismatch');
  const accepted=verifyMediaCommitment(s,token,want);
  assert.equal(accepted.reason,'device_signed_media_bytes');
  assert.equal(verifyMediaCommitment(s,token,want).reason,'already_received');
  // The journal line of the accepted commitment carries the reason the caller received (it said "verified" before,
  // a word the caller never saw).
  assert.deepEqual(s.journal.entries({kind:'media'}).map(e=>e.reason),
    ['media_session_or_digest_mismatch','media_session_or_digest_mismatch',accepted.reason,'already_received']);
  // What the other side sends out of bounds gets a journaled verdict, never an exception.
  const malformed={status:'refused',reason:'media_segment_malformed'};
  for(const patch of [{media:Buffer.alloc(0)},{media:new Uint8Array(8*1024*1024+1)},{sequence:1,previous:'not base64url!'},{sequence:-1},{previous:'x'}])
    assert.deepEqual(verifyMediaCommitment(s,token,{...want,...patch}),malformed);
  assert.equal(s.journal.entries({kind:'media'}).filter(e=>e.reason==='media_segment_malformed').length,5);
  const second={...opts,sequence:1,previous:accepted.digest};
  const next=signMediaCommitment(phone,second);
  assert.equal(verifyMediaCommitment(s,next,{...second,previous:Buffer.alloc(32).toString('base64url'),subject:phone.id,role:phone.role}).status,'refused');
  assert.equal(verifyMediaCommitment(s,next,{...second,subject:phone.id,role:phone.role}).status,'accepted');
});
test('lost key can first be suspended; a closed identity cannot be recovered',t=>{
  const s=fresh(t);
  apply(s,state(1));apply(s,state(2,[bank]));
  const next=key(phone.id,phone.role);
  const proposal=createRecoveryProposal(s,{realm,subject:phone.id,replacementPublicKey:next.publicKey,now:T}).proposal;
  const approvals=recovery.slice(0,2).map(k=>approveManagedRecovery(k,proposal));
  const args={proposal,approvals,possession:proveManagedRecovery(next,proposal),now:T};
  const stage=prepareManagedRecoveryTransition(s,args);
  const snapshotTokens=roots.slice(0,2).map(k=>signTrustDocument(k,stage.document));
  assert.equal(completeManagedRecovery(s,{...args,snapshotTokens}).status,'accepted');
  const want={...expected,subject:phone.id,role:phone.role};
  assert.equal(accept(s,proof(next),T,want).status,'accepted');
  assert.equal(apply(s,state(4,[bank],{closed:[phone.id]})).status,'accepted');
  const no=createRecoveryProposal(s,{realm,subject:phone.id,replacementPublicKey:key(phone.id,phone.role).publicKey,now:T});
  assert.equal(no.reason,'recoverable_subject_not_found');
  assert.equal(apply(s,state(5,[bank])).reason,'closed_history_rollback');
  assert.equal(apply(s,state(5,[bank,{...key(phone.id,phone.role),issuer:bank.id}],{closed:[phone.id]})).reason,
    'trust_subject_permanently_closed');
});
test('browser non-exportable installation key participates in managed packet and recovery',async t=>{
  const {createBrowserIdentity,browserPublicKey,signBrowserManagedPacket,proveBrowserManagedRecovery}=await import('../src/browser.mjs');
  const {toPublicKey,managedRecoveryChallenge}=await import('../src/index.mjs');
  const s=fresh(t);apply(s,state(1));
  const x=await createBrowserIdentity({id:phone.id,role:phone.role});
  const replacement=toPublicKey(Buffer.from(await browserPublicKey(x),'base64url'));
  const proposal=createRecoveryProposal(s,{realm,subject:x.id,replacementPublicKey:replacement,now:T}).proposal;
  const approvals=recovery.slice(0,2).map(k=>approveManagedRecovery(k,proposal));
  const possession=await proveBrowserManagedRecovery(x,managedRecoveryChallenge(proposal));
  const args={proposal,approvals,possession,now:T};
  const transition=prepareManagedRecoveryTransition(s,args);
  assert.equal(transition.status,'accepted');
  const snapshotTokens=roots.slice(0,2).map(k=>signTrustDocument(k,transition.document));
  assert.equal(completeManagedRecovery(s,{...args,snapshotTokens}).status,'accepted');
  const token=await signBrowserManagedPacket(x,{realm,audience,purpose:'notice',body:message,now:T});
  assert.equal(accept(s,token,T,{...expected,subject:phone.id,role:phone.role}).status,'accepted');
});
test('authority replacement does not promote workload keys or demote previous trust anchors',t=>{
  const s=new IdentityStore();t.after(()=>s.close());const hash=init(s);
  apply(s,state(1));
  const pair=[key('new-x'),key('new-y')];
  assert.throws(()=>replaceTrustAuthorities(s,{...policy,authorities:[bank,pair[0]],minSequence:2,expectedConfigDigest:hash}),/cannot be promoted/);
  replaceTrustAuthorities(s,{...policy,authorities:pair,minSequence:2,expectedConfigDigest:hash});
  const wrong=makeTrustSnapshot(pair,{realm,sequence:2,entries:[bank,{...roots[0],id:'fake-workload'}],now:T});
  assert.equal(apply(s,wrong).reason,'authority_key_used_as_workload');
});
