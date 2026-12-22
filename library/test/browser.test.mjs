import {test} from 'node:test';
import assert from 'node:assert/strict';
import {IDBFactory} from 'fake-indexeddb';
import {openBrowserIdentityVault,browserPublicKey,signBrowserPacket,
  proveBrowserEnrollment,startBrowserRegistration,startBrowserVerification} from 'hua-proof/browser';
import {IdentityStore,toPublicKey,verifyPacket,createIdentity,approveEnrollment,enrollFromProofs} from 'hua-proof';

test('non-extractable browser key survives reopening IndexedDB and independently verifies in Node',async t=>{
  const indexedDB=new IDBFactory();
  const first=await openBrowserIdentityVault({indexedDB});
  const a=await first.create({id:'install-a'}), b=await first.create({id:'install-b'});
  assert.notEqual(await browserPublicKey(a),await browserPublicKey(b));
  await assert.rejects(crypto.subtle.exportKey('pkcs8',a.privateKey));
  await assert.rejects(first.create({id:'install-a'}));
  first.close();
  const later=await openBrowserIdentityVault({indexedDB});t.after(()=>later.close());
  const loaded=await later.get('install-a');
  assert.equal(await browserPublicKey(loaded),await browserPublicKey(a));
  assert.equal(await later.get('absent'),null);
  const s=new IdentityStore();t.after(()=>s.close());
  const issuer=createIdentity({id:'service',role:'service'});
  s.enroll({...issuer,allowEnrollment:true});
  const audience='test-app';
  const endorsement=approveEnrollment(issuer,{id:a.id,role:a.role,
    publicKey:toPublicKey(Buffer.from(await browserPublicKey(a),'base64url')),audience,now:100});
  const possession=await proveBrowserEnrollment(loaded,endorsement,{audience,now:100});
  assert.equal(enrollFromProofs(s,{endorsement,possession,issuer:issuer.id,audience,now:100}).status,'accepted');
  const sign=await signBrowserPacket(loaded,{purpose:'hello',audience,body:new Uint8Array([5]),now:101});
  assert.equal(verifyPacket(s,sign,{subject:a.id,role:a.role,purpose:'hello',audience},{now:101}).body[0],5);
});
test('browser helpers convert descriptors and serialize registration and assertion responses',async()=>{
  let seen;
  const credential={toJSON:()=>({id:'returned'})};
  const credentials={create:async x=>{seen=x.publicKey;return credential;},get:async x=>{seen=x.publicKey;return credential;}};
  assert.equal((await startBrowserRegistration({challenge:'AQI',user:{id:'AwQ'},excludeCredentials:[{id:'BQ'}]},{credentials})).id,'returned');
  assert.deepEqual([...seen.challenge],[1,2]);
  assert.deepEqual([...seen.user.id],[3,4]);
  assert.deepEqual([...seen.excludeCredentials[0].id],[5]);
  await startBrowserVerification({challenge:'Aw',allowCredentials:[{id:'AQ'}]},{credentials});
  assert.deepEqual([...seen.allowCredentials[0].id],[1]);
});
test('a browser identity can hold a composite key: two non-extractable keys, two signatures, verified in Node',async t=>{
  const {importHybridPublicKey,hybridFingerprint}=await import('hua-proof');
  const {signBrowserManagedPacket}=await import('hua-proof/browser');
  const {verifyNewProfile}=await import('../src/new-profile.mjs');
  const {managedAudience}=await import('../src/trust.mjs');
  const indexedDB=new IDBFactory();
  const vault=await openBrowserIdentityVault({indexedDB});
  const a=await vault.create({id:'install-c',profile:3});
  await assert.rejects(vault.create({id:'install-d',profile:2}),/profile/);
  for(const k of [a.privateKey.mldsa65,a.privateKey.ed25519]) {
    assert.equal(k.extractable,false);
    await assert.rejects(crypto.subtle.exportKey('pkcs8',k));
  }
  vault.close();
  const later=await openBrowserIdentityVault({indexedDB});t.after(()=>later.close());
  const loaded=await later.get('install-c');
  const raw=await browserPublicKey(loaded);
  assert.equal(raw,await browserPublicKey(a));
  assert.equal(Buffer.from(raw,'base64url').length,1984);
  const publicKey=importHybridPublicKey(raw);
  // Enrolled in a local store by proofs, then a profile-3 proof from the browser is accepted.
  const s=new IdentityStore();t.after(()=>s.close());
  const issuer=createIdentity({id:'service',role:'service'});
  s.enroll({...issuer,allowEnrollment:true});
  const audience='test-app';
  const endorsement=approveEnrollment(issuer,{id:a.id,role:a.role,publicKey,audience,now:100});
  const possession=await proveBrowserEnrollment(loaded,endorsement,{audience,now:100});
  assert.equal(JSON.parse(Buffer.from(possession.split('.')[0],'base64url')).typ,'hua-proof-v3');
  assert.equal(enrollFromProofs(s,{endorsement,possession,issuer:issuer.id,audience,now:100}).status,'accepted');
  const proof=await signBrowserPacket(loaded,{purpose:'hello',audience,body:new Uint8Array([7]),now:101});
  assert.equal(verifyPacket(s,proof,{subject:a.id,role:a.role,purpose:'hello',audience},{now:101}).body[0],7);
  // Each signature is required: a proof whose Ed25519 half is changed is refused.
  const other=await signBrowserPacket(loaded,{purpose:'hello',audience,body:new Uint8Array([7]),now:102});
  const bytes=Buffer.from(other.split('.')[2],'base64url');bytes[bytes.length-1]^=1;
  assert.equal(verifyPacket(s,other.split('.').slice(0,2).join('.')+'.'+bytes.toString('base64url'),{subject:a.id,role:a.role,purpose:'hello',audience},{now:102}).reason,'invalid_signature');
  // In a managed realm after its switch-over, the browser's managed proof carries both signatures as well.
  const managed=await signBrowserManagedPacket(loaded,{realm:'atlas-private',audience:'destination',purpose:'notice',body:new Uint8Array([1]),now:103});
  const expected={subject:a.id,role:a.role,purpose:'notice',audience:managedAudience('atlas-private','destination')};
  assert.equal(verifyNewProfile(managed,k=>k===hybridFingerprint(publicKey)?{id:a.id,role:a.role,publicKey}:null,expected,103).status,'accepted');
});
