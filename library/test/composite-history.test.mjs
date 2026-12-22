// What the history of a store must keep refusing once composite keys (profile 3, RFC 10073) are in use:
// an identity that signed twice never comes back with one signature, a half of a key never serves a second key,
// even when the first key was retired before the store learnt to record halves, and a refused enrollment is a
// verdict written in the journal, never an exception.
import {test} from 'node:test';
import assert from 'node:assert/strict';
import {generateKeyPairSync} from 'node:crypto';
import {DatabaseSync} from 'node:sqlite';
import {join} from 'node:path';
import {privateTestDir} from './helpers.mjs';
import {
  IdentityStore,createIdentity,createHybridIdentity,createMigrationIdentity,configureTrustRealm,applyTrustSnapshot,makeTrustSnapshot,
  preprovisionMigrationAuthorities,createProfileMigration,approveLegacyProfileMigration,approveNewProfileMigration,
  proveProfileMigration,commitProfileMigration,signMigratedPacket,verifyAgilePacket,
  createNewProfileTrustDocument,signNewProfileTrustDocument,applyNewProfileTrustDocument,
  createMigratedRecoveryProposal,approveMigratedRecovery,proveMigratedRecovery,prepareMigratedRecoveryTransition,
  completeMigratedRecovery,approveEnrollment,proveEnrollment,enrollFromProofs,signPacket,signHybridPacket,verifyPacket
} from '../src/index.mjs';

const T=1_800_000_000_000, cutoff=T+10_000, realm='atlas-private';
const oldRoots=['old-root-a','old-root-b'].map(id=>createIdentity({id,role:'service'}));
const pubRoots=['pq-root-a','pq-root-b'].map(id=>createHybridIdentity({id,role:'service'}));
const recRoots=['pq-recovery-a','pq-recovery-b','pq-recovery-c'].map(id=>createHybridIdentity({id,role:'service'}));
const center=createIdentity({id:'control-center',role:'service'});
const machine=createIdentity({id:'machine-17',role:'installation'});
const newCenter=createHybridIdentity({id:center.id,role:center.role});
const command={realm,subject:machine.id,role:machine.role,audience:'control-center',purpose:'telemetry'};
const listed=m=>({...m,issuer:center.id});

function migrated(t,first,{path=':memory:',authorities=pubRoots,centerKey=newCenter}={}) {
  const s=new IdentityStore(path);t.after(()=>{try {s.close();} catch {/* closed by the test */}});
  configureTrustRealm(s,{realm,authorities:oldRoots});
  preprovisionMigrationAuthorities(s,{realm,authorities,recoveryAuthorities:recRoots,recoveryThreshold:2});
  const old=makeTrustSnapshot(oldRoots,{realm,sequence:1,entries:[center,listed(machine)],now:T,ttlMs:10_000});
  assert.equal(applyTrustSnapshot(s,{realm,tokens:old,now:T}).status,'accepted');
  const list=[centerKey,listed(first)], d=createProfileMigration(s,{realm,replacements:list,now:T,ttlMs:60_000}).document;
  assert.equal(commitProfileMigration(s,{document:d,legacyApprovals:oldRoots.map(k=>approveLegacyProfileMigration(k,d)),
    newApprovals:authorities.map(k=>approveNewProfileMigration(k,d)),possessions:list.map(k=>proveProfileMigration(k,d)),now:T}).status,'accepted');
  return s;
}
const publish=(s,sequence,list,now,authorities=pubRoots)=>{
  const document=createNewProfileTrustDocument({realm,sequence,entries:list,now,ttlMs:60_000});
  return applyNewProfileTrustDocument(s,{document,approvals:authorities.map(k=>signNewProfileTrustDocument(k,document)),now});
};

test('an identity removed from the directory does not come back with one signature after it held two',t=>{
  const composite=createHybridIdentity({id:machine.id,role:machine.role}), alone=createMigrationIdentity({id:machine.id,role:machine.role});
  const s=migrated(t,composite);
  assert.equal(publish(s,3,[newCenter],cutoff+1).status,'accepted','the machine leaves the directory');
  const back=publish(s,4,[newCenter,listed(alone)],cutoff+2);
  assert.equal(back.status,'refused');assert.equal(back.reason,'subject_profile_downgrade');
  const proof=signMigratedPacket(alone,{...command,body:Buffer.from('x'),now:cutoff+3});
  assert.notEqual(verifyAgilePacket(s,proof,command,{now:cutoff+3}).status,'accepted');
  const again=createHybridIdentity({id:machine.id,role:machine.role});
  assert.equal(publish(s,4,[newCenter,listed(again)],cutoff+2).status,'accepted','it comes back with a new composite key');
});

test('an identity removed from the directory is not recovered onto one signature after it held two',t=>{
  const composite=createHybridIdentity({id:machine.id,role:machine.role}), alone=createMigrationIdentity({id:machine.id,role:machine.role});
  const s=migrated(t,composite), now=cutoff+5;
  assert.equal(publish(s,3,[newCenter],cutoff+1).status,'accepted');
  const refused=createMigratedRecoveryProposal(s,{realm,subject:machine.id,replacementPublicKey:alone.publicKey,now});
  assert.equal(refused.status,'refused');assert.equal(refused.reason,'subject_profile_downgrade');
  // A proposal written by hand, without the library's own refusal, is refused again when it is applied.
  const fresh=createHybridIdentity({id:machine.id,role:machine.role});
  const good=createMigratedRecoveryProposal(s,{realm,subject:machine.id,replacementPublicKey:fresh.publicKey,now});
  assert.equal(good.status,'accepted');
  const forged={...good.proposal,replacementPublicKey:alone.publicKey.export({type:'spki',format:'der'}).toString('base64url')};
  const attempt={proposal:forged,approvals:recRoots.slice(0,2).map(k=>approveMigratedRecovery(k,forged)),
    possession:proveMigratedRecovery(alone,forged),now};
  const stage=prepareMigratedRecoveryTransition(s,attempt);
  assert.equal(stage.status,'refused');assert.equal(stage.reason,'subject_profile_downgrade');
  const c={proposal:good.proposal,approvals:recRoots.slice(0,2).map(k=>approveMigratedRecovery(k,good.proposal)),
    possession:proveMigratedRecovery(fresh,good.proposal),now};
  const ready=prepareMigratedRecoveryTransition(s,c);
  assert.equal(ready.status,'accepted');
  assert.equal(completeMigratedRecovery(s,{...c,document:ready.document,
    snapshotApprovals:pubRoots.map(k=>signNewProfileTrustDocument(k,ready.document))}).status,'accepted','a composite key recovers it');
});

test('a key retired before the store recorded halves is still refused as a half of a composite key',t=>{
  const {dir,keep}=privateTestDir(t), path=join(dir,'s.db');
  // A store written by the version before composite keys: ML-DSA-65 keys only, and no table of halves.
  const roots=['pq-root-a','pq-root-b'].map(id=>createMigrationIdentity({id,role:'service'}));
  const centerKey=createMigrationIdentity({id:center.id,role:center.role});
  const lost=createMigrationIdentity({id:machine.id,role:machine.role}), fresh=createMigrationIdentity({id:machine.id,role:machine.role});
  let s=migrated(t,lost,{path,authorities:roots,centerKey});
  assert.equal(publish(s,3,[centerKey,listed(fresh)],cutoff+1,roots).status,'accepted','the machine changes its key: the old one is retired');
  s.close();
  const raw=new DatabaseSync(path);raw.exec('DROP TABLE migration_components; PRAGMA user_version=6;');raw.close();
  s=keep(new IdentityStore(path));
  const check=new DatabaseSync(path,{readOnly:true});
  assert.equal(check.prepare('PRAGMA user_version').get().user_version,7);check.close();
  const ed=()=>generateKeyPairSync('ed25519').publicKey;
  const wrap=(id,mldsa65)=>({id,role:'installation',issuer:center.id,publicKey:Object.freeze({mldsa65,ed25519:ed()})});
  const retired=publish(s,4,[centerKey,listed(fresh),wrap('machine-18',lost.publicKey)],cutoff+2,roots);
  assert.equal(retired.status,'refused','a retired identity key');assert.equal(retired.reason,'component_key_reused');
  const authority=publish(s,4,[centerKey,listed(fresh),wrap('machine-18',roots[0].publicKey)],cutoff+2,roots);
  assert.equal(authority.status,'refused','an authority key');
  assert.ok(['component_key_reused','control_key_used_as_workload'].includes(authority.reason),authority.reason);
  // A key still listed in the same directory cannot even be written into the document.
  assert.throws(()=>publish(s,4,[centerKey,listed(fresh),wrap('machine-18',fresh.publicKey)],cutoff+2,roots),/duplicate public key/);
  // The machine leaves the directory: its key, no longer listed, is still refused as a half.
  assert.equal(publish(s,4,[centerKey],cutoff+2,roots).status,'accepted');
  const gone=publish(s,5,[centerKey,wrap('machine-18',fresh.publicKey)],cutoff+3,roots);
  assert.equal(gone.status,'refused','the key of an identity that left');assert.equal(gone.reason,'component_key_reused');
  assert.equal(publish(s,5,[centerKey,wrap('machine-18',createMigrationIdentity({id:'x',role:'agent'}).publicKey)],cutoff+3,roots).status,
    'accepted','a composite key whose halves are new is accepted');
});

test('enrollment by proofs: a key whose half is already known is refused with a verdict, and the refusal is in the journal',t=>{
  const aud='enrol-desk', service=createIdentity({id:'svc',role:'service'}), known=createIdentity({id:'dev-old',role:'device'});
  const knownComposite=createHybridIdentity({id:'dev-two',role:'device'});
  const s=new IdentityStore(':memory:');t.after(()=>s.close());
  s.enroll({id:service.id,role:'service',publicKey:service.publicKey,allowEnrollment:true});
  s.enroll({id:known.id,role:'device',publicKey:known.publicKey});
  s.enroll({id:knownComposite.id,role:'device',publicKey:knownComposite.publicKey});
  const post=createHybridIdentity({id:'n',role:'device'});
  const candidates=[
    {id:'dev-new-1',role:'device',publicKey:Object.freeze({mldsa65:post.publicKey.mldsa65,ed25519:known.publicKey}),
      privateKey:Object.freeze({mldsa65:post.privateKey.mldsa65,ed25519:known.privateKey})},
    {id:'dev-new-2',role:'device',publicKey:knownComposite.publicKey.ed25519,privateKey:knownComposite.privateKey.ed25519}
  ];
  for(const candidate of candidates) {
    const endorsement=approveEnrollment(service,{id:candidate.id,role:'device',publicKey:candidate.publicKey,audience:aud,now:T});
    const possession=proveEnrollment(candidate,endorsement,{audience:aud,now:T});
    const before=s.journal.entries().length;
    const r=enrollFromProofs(s,{endorsement,possession,issuer:service.id,audience:aud,now:T});
    assert.equal(r.status,'refused',candidate.id);assert.equal(r.reason,'identity_already_registered',candidate.id);
    assert.equal(s.get(candidate.id),null);
    assert.ok(s.journal.entries().length>before,'the refusal is written in the journal');
  }
});

test('local store: an identity that holds a composite key is not rotated back to one signature',t=>{
  const two=createHybridIdentity({id:'dev-1',role:'device'}), one=createIdentity({id:'dev-1',role:'device'});
  const s=new IdentityStore(':memory:');t.after(()=>s.close());
  s.enroll({id:two.id,role:two.role,publicKey:two.publicKey});
  assert.throws(()=>s.rotate(two.id,one.publicKey),/composite key/);
  const ctx={audience:'desk',purpose:'hello'}, expected={subject:two.id,role:two.role,...ctx};
  assert.notEqual(verifyPacket(s,signPacket(one,{...ctx,body:Buffer.from('x'),now:T}),expected,{now:T}).status,'accepted');
  assert.equal(verifyPacket(s,signHybridPacket(two,{...ctx,body:Buffer.from('x'),now:T}),expected,{now:T}).status,'accepted','the refused rotation changed nothing');
  const next=createHybridIdentity({id:two.id,role:two.role});
  s.rotate(two.id,next.publicKey);
  assert.equal(verifyPacket(s,signHybridPacket(next,{...ctx,body:Buffer.from('y'),now:T}),expected,{now:T}).status,'accepted');
  // The memory of the two signatures outlives the key: a second rotation still asks for a composite key.
  assert.throws(()=>s.rotate(two.id,createIdentity({id:two.id,role:two.role}).publicKey),/composite key/);
});
