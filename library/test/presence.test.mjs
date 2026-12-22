import {test} from 'node:test';
import assert from 'node:assert/strict';
import {createHash,generateKeyPairSync,randomBytes,sign} from 'node:crypto';
import {IdentityStore,createIdentity,createPresence,signDeviceBinding,configureTrustRealm,makeTrustSnapshot,applyTrustSnapshot} from '../src/index.mjs';

import {virtualAuthenticator as makeAuthenticator} from './support/virtual-authenticator.mjs';

const T=1_800_000_000_000, rpID='example.test', origin='https://example.test';
const account='account-1', action=Buffer.from('call-38:confirm-answer');
const b64=b=>Buffer.from(b).toString('base64url');
const sha=x=>createHash('sha256').update(x).digest();

const virtualAuthenticator=()=>makeAuthenticator({origin,rpID});
async function fixture(t,register=true,managed=false) {
  const store=new IdentityStore();t.after(()=>store.close());
  const device=createIdentity({id:'phone-a',role:'installation'});
  const other=createIdentity({id:'phone-b',role:'installation'});
  store.enroll(device);store.enroll(other);
  let time=T;
  const managedRealm=managed?'managed-presence-test':undefined;
  const roots=managed?['key-a','key-b'].map(id=>createIdentity({id,role:'service'})):null;
  const update=(sequence,entries)=>applyTrustSnapshot(store,{realm:managedRealm,
    tokens:makeTrustSnapshot(roots,{realm:managedRealm,sequence,entries,now:time}),now:time});
  if(managed) {configureTrustRealm(store,{realm:managedRealm,authorities:roots});update(1,[device,other]);}
  const presence=createPresence(store,{rpID,origin,audience:'app',managedRealm,now:()=>time});
  const auth=virtualAuthenticator();
  const owner={account,device:device.id};
  const finish=(kind,req,opts={},state={})=>{
    const response=kind==='Registration'?auth.registration(req.options,opts):auth.assertion(req.options,opts);
    return presence['finish'+kind]({...owner,ticket:req.ticket,
      deviceProof:signDeviceBinding(device,req,{now:time}),response,...(kind==='Verification'?{action}:{}),...state});
  };
  let cred;
  if(register) {
    const req=await presence.beginRegistration(owner);
    const v=await finish('Registration',req);
    assert.equal(v.reason,'credential_enrolled',JSON.stringify(v));
    cred=v.credentialId;
  }
  return {presence,store,device,other,owner,auth,cred,finish,update,managedRealm,roots,setTime:t=>{time=t;},
    begin:()=>presence.beginVerification({...owner,action})};
}

test('full WebAuthn registration and session confirmation with independent device proof',async t=>{
  const f=await fixture(t);
  const req=await f.begin();
  const v=await f.finish('Verification',req);
  assert.equal(v.status,'accepted');assert.equal(v.verification,'webauthn-user-verification');
  assert.equal(v.actionDigest,sha(action).toString('base64url'));
  assert.equal((await f.finish('Verification',req)).status,'not_established');
});
test('face, voice or call material sent without a device proof is not verified',async t=>{
  const f=await fixture(t);const req=await f.begin();
  const v=await f.finish('Verification',req,{}, {deviceProof:undefined});
  assert.equal(v.reason,'device_proof_malformed');
  assert.equal((await f.finish('Verification',req)).status,'accepted');
});
test('real credential still needs a proof from the correct enrolled installation',async t=>{
  const f=await fixture(t), req=await f.begin();
  const wrong=signDeviceBinding(f.other,req,{now:T});
  const v=await f.finish('Verification',req,{}, {deviceProof:wrong});
  assert.equal(v.reason,'device_proof_unexpected_identity');
});
test('device proof from one session cannot be reused in a different session',async t=>{
  const f=await fixture(t);const a=await f.begin(), b=await f.begin();
  const wrong=signDeviceBinding(f.device,a,{now:T});
  const v=await f.finish('Verification',b,{}, {deviceProof:wrong});
  assert.equal(v.reason,'device_proof_wrong_session');
});
test('action and account are locked to the active ticket',async t=>{
  const f=await fixture(t);const req=await f.begin();
  assert.equal((await f.finish('Verification',req,{}, {action:Buffer.from('call-39')})).status,'not_established');
  assert.equal((await f.finish('Verification',req,{}, {account:'other-account'})).status,'not_established');
  assert.equal((await f.finish('Verification',req)).status,'accepted');
});
test('presence without user verification or with wrong origin/RP ID is refused',async t=>{
  const f=await fixture(t), req=await f.begin();
  for(const options of [{flags:1},{from:'https://elsewhere.test'},{site:'elsewhere.test'}])
    assert.equal((await f.finish('Verification',req,options)).reason,'local_verification_failed');
  assert.equal((await f.finish('Verification',req)).status,'accepted');
});
test('registration rejects sync-eligible credential flags by policy',async t=>{
  const f=await fixture(t,false);
  const req=await f.presence.beginRegistration(f.owner);
  assert.equal((await f.finish('Registration',req,{flags:0x4d})).reason,'local_non_synced_verification_required');
});
test('expired verification cannot be completed',async t=>{
  const f=await fixture(t);const req=await f.begin();f.setTime(T+120_001);
  assert.equal((await f.finish('Verification',req)).status,'not_established');
});
test('counter reuse rejected, distinct higher counter accepted',async t=>{
  const f=await fixture(t);const a=await f.begin();
  assert.equal((await f.finish('Verification',a)).status,'accepted');
  const b=await f.begin();
  assert.equal((await f.finish('Verification',b)).reason,'local_verification_failed');
  assert.equal((await f.finish('Verification',b,{counter:2})).status,'accepted');
});
test('parallel completion accepts a ticket only once',async t=>{
  const f=await fixture(t);const a=await f.begin();
  const results=await Promise.all([f.finish('Verification',a),f.finish('Verification',a)]);
  assert.equal(results.filter(v=>v.status==='accepted').length,1);
});
test('revoking the local credential invalidates an already-issued challenge',async t=>{
  const f=await fixture(t);const a=await f.begin();
  assert.equal(f.store.revokeCredential(f.cred),true);
  assert.equal((await f.finish('Verification',a)).reason,'credential_not_bound');
  await assert.rejects(f.begin(),/no active credential/);
});
test('rotating device key does not silently migrate local credential',async t=>{
  const f=await fixture(t);const a=await f.begin();
  const next=createIdentity({id:f.device.id,role:f.device.role});
  f.store.rotate(f.device.id,next.publicKey);
  assert.equal((await f.finish('Verification',a)).status,'not_established');
  await assert.rejects(f.begin(),/no active credential/);
});
test('cannot enroll an agent directly as a user-verifying authenticator',async t=>{
  const f=await fixture(t,false);
  const actor=createIdentity({id:'agent-a',role:'agent'});f.store.enroll(actor);
  await assert.rejects(f.presence.beginRegistration({account,device:actor.id}),/device is not enrolled/);
});
test('reusing a registered installation for a different account requires separate enrollment',async t=>{
  const f=await fixture(t);
  await assert.rejects(f.presence.beginRegistration({...f.owner,account:'second-account'}),/bound to another account/);
});
test('registration proof is bound to the enrolled device and does not silently transfer',async t=>{
  const f=await fixture(t,false);
  const req=await f.presence.beginRegistration(f.owner);
  const other=signDeviceBinding(f.other,req,{now:T});
  assert.equal((await f.finish('Registration',req,{}, {deviceProof:other})).reason,'device_proof_unexpected_identity');
  assert.equal((await f.finish('Registration',req)).status,'accepted');
});
test('registration snapshots the account and installation before awaiting WebAuthn options',async t=>{
  const f=await fixture(t,false);
  const input={...f.owner};
  const wait=f.presence.beginRegistration(input);
  input.account='changed-account'; input.device=f.other.id;
  const request=await wait;
  assert.equal((await f.finish('Registration',request)).status,'accepted');
});
test('verification snapshots the proof selected for one action before asynchronous checks',async t=>{
  const f=await fixture(t);
  const req=await f.begin();
  const input={...f.owner,ticket:req.ticket,action,
    response:f.auth.assertion(req.options),deviceProof:signDeviceBinding(f.device,req,{now:T})};
  const wait=f.presence.finishVerification(input);
  input.deviceProof=signDeviceBinding(f.other,req,{now:T}); input.action=Buffer.from('another action');
  assert.equal((await wait).status,'accepted');
});
test('a valid WebAuthn assertion cannot complete after signed revocation reaches the verifier',async t=>{
  const f=await fixture(t,true,true);
  const first=await f.begin();
  assert.equal((await f.finish('Verification',first)).status,'accepted');
  const next=await f.begin();
  assert.equal(f.update(2,[f.other]).status,'accepted');
  assert.equal((await f.finish('Verification',next,{counter:2})).status,'not_established');
  assert.equal(f.store.get(f.device.id).status,'active'); // local trust alone is not consulted
});
test('physical identity is not assumed: after profile migration the same account re-enrolls a fresh WebAuthn credential',async t=>{
  const x=await import('../src/index.mjs');
  const f=await fixture(t,true,true);
  const candidate=['mldsa-a','mldsa-b'].map(id=>x.createMigrationIdentity({id,role:'service'}));
  const device=x.createMigrationIdentity({id:f.device.id,role:f.device.role});
  const other=x.createMigrationIdentity({id:f.other.id,role:f.other.role});
  x.preprovisionMigrationAuthorities(f.store,{realm:f.managedRealm,authorities:candidate});
  const planned=x.createProfileMigration(f.store,{realm:f.managedRealm,replacements:[device,other],now:T});
  const d=planned.document;
  const migration=x.commitProfileMigration(f.store,{document:d,legacyApprovals:f.roots.map(k=>x.approveLegacyProfileMigration(k,d)),
    newApprovals:candidate.map(k=>x.approveNewProfileMigration(k,d)),
    possessions:[device,other].map(k=>x.proveProfileMigration(k,d)),now:T});
  assert.equal(migration.status,'accepted');
  const now=migration.cutover;f.setTime(now);
  await assert.rejects(f.begin(),/no active credential/);
  const auth=virtualAuthenticator();
  const reg=await f.presence.beginRegistration(f.owner);
  const response=auth.registration(reg.options);
  const signed=x.signMigratedDeviceBinding(device,reg,{now});
  assert.equal((await f.presence.finishRegistration({...f.owner,ticket:reg.ticket,response,deviceProof:signed})).status,'accepted');
  const req=await f.begin();
  const confirmed=await f.presence.finishVerification({...f.owner,action,ticket:req.ticket,
    response:auth.assertion(req.options),deviceProof:x.signMigratedDeviceBinding(device,req,{now})});
  assert.equal(confirmed.reason,'local_user_verified');
  assert.deepEqual(f.store.journal.entries({kind:'device-binding'}).map(e=>[e.subject,e.profile,e.status,e.reason]),
    [[device.id,1,'accepted','credential_enrolled'],[device.id,2,'accepted','credential_enrolled'],[device.id,2,'accepted','local_user_verified']]);
});
test('one account on one device cannot exhaust the pending challenges of everybody else',async t=>{
  const f=await fixture(t,false);
  const requests=[];
  for(let i=0;i<40;i++) requests.push(await f.presence.beginRegistration(f.owner));
  // Only the four most recent requests of this account on this device are still pending.
  assert.equal((await f.finish('Registration',requests[35])).reason,'challenge_unknown_expired_or_changed');
  const elsewhere=await f.presence.beginRegistration({account:'account-2',device:f.other.id});
  assert.ok(elsewhere.ticket,'another account on another device is still served');
  assert.equal((await f.finish('Registration',requests[36])).reason,'credential_enrolled');
});
test('the device proof is judged before the response is examined',async t=>{
  const f=await fixture(t,false);
  const req=await f.presence.beginRegistration(f.owner);
  const attempt=deviceProof=>f.presence.finishRegistration({...f.owner,ticket:req.ticket,deviceProof,response:{not:'a WebAuthn response'}});
  for(const proof of [signDeviceBinding(f.other,req,{now:T}),'x',undefined,42])
    assert.match((await attempt(proof)).reason,/^device_proof_/);
  assert.equal(f.store.journal.entries({kind:'device-binding'}).length,1,'the well-formed proof of another device is journaled');
  assert.equal((await attempt(signDeviceBinding(f.device,req,{now:T}))).reason,'local_verification_failed');
  assert.equal((await f.finish('Registration',req)).reason,'credential_enrolled','a refused attempt does not cost the ticket');
});
test('after a switch-over to composite keys a device proves its presence with two signatures, and a floor of 3 refuses the others',async t=>{
  const x=await import('../src/index.mjs');
  const f=await fixture(t,true,true);
  const candidate=[x.createHybridIdentity({id:'composite-a',role:'service'}),x.createMigrationIdentity({id:'mldsa-b',role:'service'})];
  const device=x.createHybridIdentity({id:f.device.id,role:f.device.role});
  const other=x.createMigrationIdentity({id:f.other.id,role:f.other.role});
  x.preprovisionMigrationAuthorities(f.store,{realm:f.managedRealm,authorities:candidate});
  const d=x.createProfileMigration(f.store,{realm:f.managedRealm,replacements:[device,other],now:T}).document;
  const migration=x.commitProfileMigration(f.store,{document:d,legacyApprovals:f.roots.map(k=>x.approveLegacyProfileMigration(k,d)),
    newApprovals:candidate.map(k=>x.approveNewProfileMigration(k,d)),possessions:[device,other].map(k=>x.proveProfileMigration(k,d)),now:T});
  assert.equal(migration.status,'accepted',migration.reason);
  const now=migration.cutover;
  const strict=x.createPresence(f.store,{rpID,origin,audience:'app',managedRealm:f.managedRealm,minimumProfile:3,now:()=>now});
  const auth=virtualAuthenticator();
  const reg=await strict.beginRegistration(f.owner);
  const signed=x.signMigratedDeviceBinding(device,reg,{now});
  assert.equal(JSON.parse(Buffer.from(signed.split('.')[0],'base64url')).typ,'hua-proof-v3');
  // The ML-DSA-65 half alone, signed as a profile-2 proof, is not the device.
  const half={id:device.id,role:device.role,publicKey:device.publicKey.mldsa65,privateKey:device.privateKey.mldsa65};
  const response=auth.registration(reg.options);
  assert.notEqual((await strict.finishRegistration({...f.owner,ticket:reg.ticket,response,deviceProof:x.signMigratedDeviceBinding(half,reg,{now})})).status,'accepted');
  const reg2=await strict.beginRegistration(f.owner);
  assert.equal((await strict.finishRegistration({...f.owner,ticket:reg2.ticket,response:auth.registration(reg2.options),
    deviceProof:x.signMigratedDeviceBinding(device,reg2,{now})})).status,'accepted');
  const req=await strict.beginVerification({...f.owner,action});
  const confirmed=await strict.finishVerification({...f.owner,action,ticket:req.ticket,
    response:auth.assertion(req.options),deviceProof:x.signMigratedDeviceBinding(device,req,{now})});
  assert.equal(confirmed.reason,'local_user_verified');
  assert.deepEqual(f.store.journal.entries({kind:'device-binding'}).filter(e=>e.status==='accepted').map(e=>e.profile),[1,3,3]);
  // A floor of 3 refuses the device whose new key is ML-DSA-65 alone; a floor of 2 accepts it.
  await assert.rejects(strict.beginRegistration({account:'account-2',device:other.id}),/not enrolled/);
  const floor2=x.createPresence(f.store,{rpID,origin,audience:'app',managedRealm:f.managedRealm,minimumProfile:2,now:()=>now});
  const r=await floor2.beginRegistration({account:'account-2',device:other.id});
  assert.equal((await floor2.finishRegistration({account:'account-2',device:other.id,ticket:r.ticket,response:virtualAuthenticator().registration(r.options),
    deviceProof:x.signMigratedDeviceBinding(other,r,{now})})).status,'accepted');
});
test('in a local store a composite device proves its presence, and a floor of 3 refuses an Ed25519 device',async t=>{
  const x=await import('../src/index.mjs');
  const store=new IdentityStore();t.after(()=>store.close());
  const device=x.createHybridIdentity({id:'tablet-c',role:'device'}), plain=createIdentity({id:'tablet-d',role:'device'});
  store.enroll(device);store.enroll(plain);
  const presence=createPresence(store,{rpID,origin,audience:'app',minimumProfile:3,now:()=>T});
  const auth=virtualAuthenticator(), owner={account,device:device.id};
  const reg=await presence.beginRegistration(owner);
  const proof=signDeviceBinding(device,reg,{now:T});
  assert.equal(JSON.parse(Buffer.from(proof.split('.')[0],'base64url')).typ,'hua-proof-v3');
  assert.equal((await presence.finishRegistration({...owner,ticket:reg.ticket,response:auth.registration(reg.options),deviceProof:proof})).status,'accepted');
  const req=await presence.beginVerification({...owner,action});
  assert.equal((await presence.finishVerification({...owner,action,ticket:req.ticket,response:auth.assertion(req.options),
    deviceProof:signDeviceBinding(device,req,{now:T})})).reason,'local_user_verified');
  await assert.rejects(presence.beginRegistration({account:'account-3',device:plain.id}),/not enrolled/);
  // Without a floor, the Ed25519 device keeps working, and the composite one too.
  const open=createPresence(store,{rpID,origin,audience:'app',now:()=>T});
  const r=await open.beginRegistration({account:'account-3',device:plain.id});
  assert.equal((await open.finishRegistration({account:'account-3',device:plain.id,ticket:r.ticket,
    response:virtualAuthenticator().registration(r.options),deviceProof:signDeviceBinding(plain,r,{now:T})})).status,'accepted');
  assert.throws(()=>createPresence(store,{rpID,origin,audience:'app',minimumProfile:2,now:()=>T}),/profile floor/);
});
