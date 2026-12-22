import {test} from 'node:test';
import assert from 'node:assert/strict';
import {join} from 'node:path';
import {createHash} from 'node:crypto';
import {signPQ} from '../src/pq.mjs';
import {privateTestDir} from './helpers.mjs';
import {
  IdentityStore,createIdentity,createMigrationIdentity,configureTrustRealm,applyTrustSnapshot,makeTrustSnapshot,
  preprovisionMigrationAuthorities,createProfileMigration,approveLegacyProfileMigration,approveNewProfileMigration,
  proveProfileMigration,commitProfileMigration,signManagedPacket,signMigratedPacket,verifyManagedPacket,verifyAgilePacket,
  createNewProfileTrustDocument,signNewProfileTrustDocument,applyNewProfileTrustDocument,
  createMigrationSuspension,approveMigrationSuspension,applyMigrationSuspension,checkHealth,upcomingExpirations
} from '../src/index.mjs';

const T=1_800_000_000_000, cutoff=T+10_000, realm='atlas-private';
const oldRoots=['old-root-a','old-root-b'].map(id=>createIdentity({id,role:'service'}));
const newRoots=['pq-root-a','pq-root-b'].map(id=>createMigrationIdentity({id,role:'service'}));
const bank=createIdentity({id:'atlas-bank',role:'service'});
const phone=createIdentity({id:'atlas-phone',role:'installation'});
const newBank=createMigrationIdentity({id:bank.id,role:bank.role});
const newPhone=createMigrationIdentity({id:phone.id,role:phone.role});
const replacements=[newBank,{...newPhone,issuer:bank.id}];
const expected={realm,subject:bank.id,role:bank.role,audience:'destination',purpose:'notification'};
const bytes=Buffer.from('fictional notice');
function oldState(seq=1,ms=10_000,at=T) {
  return makeTrustSnapshot(oldRoots,{realm,sequence:seq,entries:[bank,{...phone,issuer:bank.id}],now:at,ttlMs:ms});
}
function configured(s=new IdentityStore()) {
  configureTrustRealm(s,{realm,authorities:oldRoots});
  preprovisionMigrationAuthorities(s,{realm,authorities:newRoots});
  assert.equal(applyTrustSnapshot(s,{realm,tokens:oldState(),now:T}).status,'accepted');
  return s;
}
function fixture(t) {const s=configured();t.after(()=>s.close());return s;}
function ceremony(s,replacement=replacements,now=T) {
  const p=createProfileMigration(s,{realm,replacements:replacement,now,ttlMs:10_000});
  assert.equal(p.status,'accepted',p.reason);
  const d=p.document;
  return {document:d,legacyApprovals:oldRoots.map(k=>approveLegacyProfileMigration(k,d)),
    newApprovals:newRoots.map(k=>approveNewProfileMigration(k,d)),
    possessions:replacement.map(k=>proveProfileMigration(k,d)),now};
}
const oldPacket=(now=T)=>signManagedPacket(bank,{...expected,body:bytes,now});
const newPacket=(now=cutoff,key=newBank)=>signMigratedPacket(key,{...expected,body:bytes,now});
function refreshed(sequence,entries=replacements,now=cutoff+1) {
  const document=createNewProfileTrustDocument({realm,sequence,entries,now,ttlMs:10_000});
  return {document,approvals:newRoots.map(k=>signNewProfileTrustDocument(k,document)),now};
}
test('planned migration preserves identity, imposes a hard cutoff and refuses downgrade',t=>{
  const s=fixture(t);
  const p=ceremony(s);
  assert.equal(commitProfileMigration(s,p).cutover,cutoff);
  assert.equal(verifyAgilePacket(s,oldPacket(),expected,{now:T+1}).reason,'verified_with_fresh_trust');
  assert.notEqual(verifyAgilePacket(s,newPacket(T+2),expected,{now:T+2}).status,'accepted');
  assert.equal(applyTrustSnapshot(s,{realm,tokens:oldState(2,20_000),now:T+3}).reason,'legacy_trust_frozen_for_migration');
  assert.equal(verifyManagedPacket(s,oldPacket(cutoff),expected,{now:cutoff}).reason,'legacy_profile_retired');
  const out=verifyAgilePacket(s,newPacket(),expected,{now:cutoff});
  assert.equal(out.reason,'verified_with_mldsa65');
  assert.equal(out.subject,bank.id);
  const journaled=s.journal.entries({kind:'agile'});
  assert.deepEqual([journaled.at(-1).profile,journaled.at(-1).status,journaled.at(-1).subject],[2,'accepted',bank.id]);
  assert.deepEqual([journaled[0].profile,journaled[0].status],[1,'accepted']);
  assert.ok(journaled.some(e=>e.status!=='accepted'));
  const documents=s.journal.entries({kind:'quorum-document'}).map(e=>[e.purpose,e.profile,e.status,e.reason].join(' '));
  for(const expectedLine of ['profile-transfer-v1 1 accepted migration_scheduled','profile-transfer-v1 2 accepted migration_scheduled',
    'distributed-trust-snapshot-v1 1 refused legacy_trust_frozen_for_migration'])
    assert.ok(documents.includes(expectedLine),expectedLine+' missing from '+JSON.stringify([...new Set(documents)]));
  assert.deepEqual(out.body,bytes);
  assert.equal(verifyAgilePacket(s,oldPacket(cutoff),expected,{now:cutoff}).reason,'unsupported_profile_or_malformed');
  const context={...expected,subject:phone.id,role:phone.role};
  assert.equal(verifyAgilePacket(s,newPacket(cutoff,newPhone),context,{now:cutoff}).subject,phone.id);
});
test('both quorums must be known and distinct, and every replacement proves possession',t=>{
  const s=fixture(t), c=ceremony(s);
  assert.equal(commitProfileMigration(s,{...c,legacyApprovals:c.legacyApprovals.slice(0,1)}).reason,'insufficient_authority_signatures');
  assert.equal(commitProfileMigration(s,{...c,newApprovals:[c.newApprovals[0],c.newApprovals[0]]}).reason,'duplicate_new_authority');
  const rogue=createMigrationIdentity({id:newRoots[0].id,role:'service'});
  assert.equal(commitProfileMigration(s,{...c,newApprovals:[approveNewProfileMigration(rogue,c.document),c.newApprovals[1]]}).reason,'unapproved_new_authority');
  assert.equal(commitProfileMigration(s,{...c,possessions:c.possessions.slice(0,1)}).reason,'replacement_possession_missing');
  assert.equal(commitProfileMigration(s,{...c,possessions:[c.possessions[0],c.possessions[0]]}).reason,'unexpected_replacement_key');
  assert.equal(commitProfileMigration(s,c).status,'accepted');
});
test('quorum cannot change subject roles, issuers or directory bytes during planned migration',t=>{
  const s=fixture(t);
  const impersonated=createMigrationIdentity({id:phone.id,role:'service'});
  const wrong=ceremony(s,[newBank,impersonated]);
  assert.equal(commitProfileMigration(s,wrong).reason,'migration_continuity_or_schedule_mismatch');
  const correct=ceremony(s);
  assert.deepEqual(commitProfileMigration(s,{...correct,document:{...correct.document,directory:wrong.document.directory}}),
    {status:'refused',reason:'malformed_document'});
  assert.equal(commitProfileMigration(s,correct).status,'accepted');
});
test('a plan tied to a past legacy trust state cannot silently overwrite a newer edition',t=>{
  const s=fixture(t), p=ceremony(s);
  assert.equal(applyTrustSnapshot(s,{realm,tokens:oldState(2,20_000,T+1),now:T+1}).status,'accepted');
  assert.equal(commitProfileMigration(s,{...p,now:T+1}).reason,'migration_continuity_or_schedule_mismatch');
});
test('new authorities alone renew and revoke after cutoff; expired trust fails closed',t=>{
  const s=fixture(t);
  commitProfileMigration(s,ceremony(s));
  const seq3=refreshed(3,[newBank]);
  assert.equal(applyNewProfileTrustDocument(s,seq3).status,'accepted');
  const late=cutoff+2;
  const context={...expected,subject:phone.id,role:phone.role};
  assert.equal(verifyAgilePacket(s,newPacket(late,newPhone),context,{now:late}).reason,'unknown_signer');
  assert.equal(applyNewProfileTrustDocument(s,{...seq3,now:late}).reason,'trust_already_current');
  assert.equal(applyNewProfileTrustDocument(s,refreshed(4,replacements,late)).reason,'retired_or_reassigned_key');
  assert.equal(applyNewProfileTrustDocument(s,refreshed(2,[newBank],late)).reason,'trust_rollback');
  assert.equal(verifyAgilePacket(s,newPacket(cutoff+10_001),expected,{now:cutoff+10_001}).reason,'trust_state_missing_or_stale');
  const fresh=refreshed(5,[newBank],cutoff+10_002);
  assert.equal(applyNewProfileTrustDocument(s,fresh).status,'accepted');
});
test('persisted migration survives reopen; an out-of-band floor rejects a restored older configuration',t=>{
  const {dir,keep}=privateTestDir(t,'agility-');
  const path=join(dir,'store.sqlite');
  const a=configured(keep(new IdentityStore(path)));commitProfileMigration(a,ceremony(a));a.close();
  const b=keep(new IdentityStore(path));
  assert.equal(verifyAgilePacket(b,newPacket(),expected,{now:cutoff}).status,'accepted');
  const restored=fixture(t);
  assert.equal(verifyAgilePacket(restored,oldPacket(),{...expected,minimumProfile:2},{now:T}).reason,'required_profile_unavailable');
});
test('signed emergency suspension closes both paths and cannot be lifted with a trust refresh',t=>{
  const s=fixture(t);
  commitProfileMigration(s,ceremony(s));
  const stop=createMigrationSuspension(s,{realm,reason:'operator-stop',now:T+1,ttlMs:20_000}).document;
  const old=oldRoots.map(k=>approveMigrationSuspension(k,stop,{profile:1}));
  assert.equal(applyMigrationSuspension(s,{document:stop,approvals:old,profile:1,now:cutoff}).reason,'legacy_authority_retired');
  const pq=newRoots.map(k=>approveMigrationSuspension(k,stop));
  assert.equal(applyMigrationSuspension(s,{document:stop,approvals:pq,now:cutoff}).reason,'migration_suspended');
  assert.deepEqual(s.journal.entries({kind:'quorum-document',purpose:'profile-emergency-suspension-v1'}).map(e=>[e.profile,e.status,e.reason].join(' ')),
    [...old.map(()=>'1 refused legacy_authority_retired'),...pq.map(()=>'2 accepted migration_suspended')]);
  assert.equal(verifyAgilePacket(s,newPacket(),expected,{now:cutoff}).reason,'migration_emergency_suspension');
  assert.equal(applyNewProfileTrustDocument(s,refreshed(3,[newBank])).reason,'new_profile_not_active');
});
test('post-cutoff administrative authority rotation raises the sequence floor without legacy fallback',async t=>{
  const {replaceMigratedAuthorities}=await import('../src/index.mjs');
  const s=fixture(t);
  const digest=preprovisionMigrationAuthorities(s,{realm,authorities:newRoots});
  commitProfileMigration(s,ceremony(s));
  assert.throws(()=>replaceMigratedAuthorities(s,{realm,expectedConfigDigest:digest,authorities:[newBank,newRoots[0]],
    minSequence:3,now:cutoff}),/workload identity/);
  const others=['replace-a','replace-b'].map(id=>createMigrationIdentity({id,role:'service'}));
  replaceMigratedAuthorities(s,{realm,expectedConfigDigest:digest,authorities:others,minSequence:3,now:cutoff});
  assert.equal(verifyAgilePacket(s,newPacket(),expected,{now:cutoff}).reason,'trust_state_missing_or_stale');
  const d=createNewProfileTrustDocument({realm,sequence:3,entries:replacements,now:cutoff});
  assert.equal(applyNewProfileTrustDocument(s,{document:d,approvals:newRoots.map(x=>signNewProfileTrustDocument(x,d)),now:cutoff}).reason,'unapproved_new_authority');
  assert.equal(applyNewProfileTrustDocument(s,{document:d,approvals:others.map(x=>signNewProfileTrustDocument(x,d)),now:cutoff}).status,'accepted');
  assert.equal(verifyAgilePacket(s,newPacket(),expected,{now:cutoff}).status,'accepted');
});
test('artifact and media commitments continue under the new profile without legacy fallback',async t=>{
  const {createHash}=await import('node:crypto');
  const {signArtifactManifest,verifyArtifactManifest,signMediaCommitment,verifyMediaCommitment}=await import('../src/index.mjs');
  const s=fixture(t);
  commitProfileMigration(s,ceremony(s));
  const artifactBytes=Buffer.from('fictional artifact');
  const a={realm,audience:'client',artifactId:'atlas-app',version:'1',now:cutoff};
  const sha256=createHash('sha256').update(artifactBytes).digest('base64url');
  const old=signArtifactManifest(bank,{...a,sha256});
  assert.notEqual(verifyArtifactManifest(s,old,{...a,artifactBytes,publisher:bank.id}).status,'accepted');
  const fresh=signArtifactManifest(newBank,{...a,sha256,profile:2});
  assert.equal(verifyArtifactManifest(s,fresh,{...a,artifactBytes,publisher:newBank.id}).status,'accepted');
  const m={realm,audience:'client',session:'fictional-call',sequence:0,previous:null,media:Buffer.from('fixture'),now:cutoff};
  const signed=signMediaCommitment(newPhone,{...m,profile:2});
  assert.equal(verifyMediaCommitment(s,signed,{...m,subject:newPhone.id,role:newPhone.role}).reason,'device_signed_media_bytes');
  assert.deepEqual(s.journal.entries({kind:'media'}).map(e=>[e.profile,e.status,e.subject]),[[2,'accepted',newPhone.id]]);
  const artifacts=s.journal.entries({kind:'artifact'});
  assert.ok(artifacts.some(e=>e.status==='accepted'&&e.profile===2&&e.subject===newBank.id));
  assert.ok(artifacts.some(e=>e.status!=='accepted'));
});
test('detached signed directory supports all 256 active identities within the pilot limit',t=>{
  const s=new IdentityStore();t.after(()=>s.close());configureTrustRealm(s,{realm,authorities:oldRoots});
  preprovisionMigrationAuthorities(s,{realm,authorities:newRoots});
  const older=Array.from({length:256},(_,index)=>createIdentity({id:'fixture-'+String(index).padStart(3,'0'),role:'device'}));
  const newer=older.map(x=>createMigrationIdentity({id:x.id,role:x.role}));
  assert.equal(applyTrustSnapshot(s,{realm,tokens:makeTrustSnapshot(oldRoots,{realm,sequence:1,entries:older,now:T,ttlMs:10_000}),now:T}).status,'accepted');
  const p=createProfileMigration(s,{realm,replacements:newer,now:T});
  assert.equal(p.status,'accepted');
  assert.ok(Buffer.from(p.document.directory,'base64url').length>65_536); // Not stuffed into a signed packet body.
  const applied=commitProfileMigration(s,{document:p.document,now:T,
    legacyApprovals:oldRoots.map(a=>approveLegacyProfileMigration(a,p.document)),
    newApprovals:newRoots.map(a=>approveNewProfileMigration(a,p.document)),
    possessions:newer.map(k=>proveProfileMigration(k,p.document))});
  assert.equal(applied.status,'accepted');
  const subject=newer.at(-1), expect={...expected,subject:subject.id,role:subject.role};
  assert.equal(verifyAgilePacket(s,newPacket(cutoff,subject),expect,{now:cutoff}).status,'accepted');
});

test('an emergency stop cannot be defeated by delivering it before its plan or after its expiry',t=>{
  const origin=fixture(t), early=fixture(t), unsigned=fixture(t), late=fixture(t), premature=fixture(t);
  const plan=ceremony(origin);
  assert.equal(commitProfileMigration(origin,plan).reason,'migration_scheduled');
  const stop=createMigrationSuspension(origin,{realm,reason:'key-compromise',now:T+1}).document;
  const pq=newRoots.map(k=>approveMigrationSuspension(k,stop));
  // The stop travels faster than the plan: it is kept, and the plan is born suspended.
  assert.equal(applyMigrationSuspension(early,{document:stop,approvals:pq,now:T+2}).reason,'migration_suspension_pending');
  const born=commitProfileMigration(early,{...plan,now:T+3});
  assert.deepEqual([born.status,born.reason,born.suspended],['accepted','migration_scheduled_suspended',true]);
  assert.equal(verifyAgilePacket(early,oldPacket(T+4),expected,{now:T+4}).reason,'migration_emergency_suspension');
  assert.equal(verifyAgilePacket(early,newPacket(),expected,{now:cutoff}).reason,'migration_emergency_suspension');
  // Without the quorum nothing is kept.
  assert.equal(applyMigrationSuspension(unsigned,{document:stop,approvals:pq.slice(0,1),now:T+2}).reason,'insufficient_new_profile_signatures');
  assert.equal(commitProfileMigration(unsigned,{...plan,now:T+3}).reason,'migration_scheduled');
  // Held back for longer than its validity (60 s by default), the stop still stops.
  assert.equal(commitProfileMigration(late,plan).reason,'migration_scheduled');
  assert.equal(applyMigrationSuspension(late,{document:stop,approvals:pq,now:T+1+61_000}).reason,'migration_suspended');
  assert.equal(verifyAgilePacket(late,newPacket(T+62_000),expected,{now:T+62_000}).reason,'migration_emergency_suspension');
  // A stop is never applied before its own date, nor to another plan.
  assert.equal(commitProfileMigration(premature,plan).reason,'migration_scheduled');
  assert.equal(applyMigrationSuspension(premature,{document:stop,approvals:pq,now:T}).reason,'emergency_plan_or_time_mismatch');
  const other=configured();t.after(()=>other.close());
  assert.equal(commitProfileMigration(other,ceremony(other,[newBank,{...createMigrationIdentity({id:phone.id,role:phone.role}),issuer:bank.id}])).reason,'migration_scheduled');
  assert.equal(applyMigrationSuspension(other,{document:stop,approvals:pq,now:T+2}).reason,'emergency_plan_or_time_mismatch');
});
test('the old authorities can stop a plan that has not arrived yet, and late, but never after the switch-over',t=>{
  const origin=fixture(t), early=fixture(t), late=fixture(t);
  const plan=ceremony(origin);
  commitProfileMigration(origin,plan);
  const stop=createMigrationSuspension(origin,{realm,reason:'operator-stop',now:T+1,ttlMs:1000}).document;
  const old=oldRoots.map(k=>approveMigrationSuspension(k,stop,{profile:1}));
  assert.equal(applyMigrationSuspension(early,{document:stop,approvals:old,profile:1,now:T+5000}).reason,'migration_suspension_pending');
  assert.equal(commitProfileMigration(early,{...plan,now:T+5001}).reason,'migration_scheduled_suspended');
  commitProfileMigration(late,plan);
  assert.equal(applyMigrationSuspension(late,{document:stop,approvals:old,profile:1,now:cutoff-1}).reason,'migration_suspended');
});
test('the history of the first profile still binds the second',t=>{
  const s=fixture(t);
  const without=makeTrustSnapshot(oldRoots,{realm,sequence:2,entries:[bank],now:T+1,ttlMs:10_000});
  assert.equal(applyTrustSnapshot(s,{realm,tokens:without,now:T+1}).status,'accepted');
  const plan=ceremony(s,[newBank],T+1), cut=commitProfileMigration(s,plan).cutover;
  assert.equal(cut,T+10_001);
  const impostor=createMigrationIdentity({id:phone.id,role:'service'});
  assert.equal(applyNewProfileTrustDocument(s,refreshed(4,[newBank,impostor],cut+1)).reason,'identity_binding_changed');
  const formerRoot=createMigrationIdentity({id:oldRoots[0].id,role:'agent'});
  assert.equal(applyNewProfileTrustDocument(s,refreshed(4,[newBank,formerRoot],cut+1)).reason,'control_key_used_as_workload');
  assert.equal(applyNewProfileTrustDocument(s,refreshed(4,replacements,cut+1)).status,'accepted','the same identity may come back as it was');
});
test('migration roots that could never work are refused, and wrong roots can be replaced before any plan',t=>{
  const s=new IdentityStore();t.after(()=>s.close());
  configureTrustRealm(s,{realm,authorities:oldRoots});
  assert.equal(applyTrustSnapshot(s,{realm,tokens:oldState(),now:T}).status,'accepted');
  const clash=[createMigrationIdentity({id:bank.id,role:'service'}),newRoots[1]];
  assert.throws(()=>preprovisionMigrationAuthorities(s,{realm,authorities:clash}),/identifier of a workload identity/);
  const mistaken=['typo-a','typo-b'].map(id=>createMigrationIdentity({id,role:'service'}));
  const pinned=preprovisionMigrationAuthorities(s,{realm,authorities:mistaken});
  assert.throws(()=>preprovisionMigrationAuthorities(s,{realm,authorities:newRoots}),/already pinned/);
  assert.throws(()=>preprovisionMigrationAuthorities(s,{realm,authorities:newRoots,replaceConfigDigest:Buffer.alloc(32).toString('base64url')}),/already pinned/);
  const current=preprovisionMigrationAuthorities(s,{realm,authorities:newRoots,replaceConfigDigest:pinned});
  assert.equal(commitProfileMigration(s,ceremony(s)).status,'accepted');
  assert.throws(()=>preprovisionMigrationAuthorities(s,{realm,authorities:mistaken,replaceConfigDigest:current}),/already pinned/);
});
test('a malformed document gets a verdict, never an exception',t=>{
  const s=fixture(t), malformed={status:'refused',reason:'malformed_document'};
  for(const document of [null,{},{body:'AAAA',directory:'AAAA'},{body:{},directory:[]},{body:'e30',directory:'e30'}]) {
    assert.deepEqual(commitProfileMigration(s,{document,legacyApprovals:[],newApprovals:[],possessions:[],now:T}),malformed);
    assert.deepEqual(applyNewProfileTrustDocument(s,{document,approvals:[],now:T}),malformed);
    assert.deepEqual(applyMigrationSuspension(s,{document,approvals:[],now:T}),malformed);
  }
});
test('a document is judged on its signatures before its directory is decoded',t=>{
  const s=fixture(t);
  commitProfileMigration(s,ceremony(s));
  const raw=Buffer.from('[["not a directory"]]'), directory=raw.toString('base64url');
  const bytes=Buffer.from(JSON.stringify([2,realm,3,cutoff,cutoff+10_000,createHash('sha256').update(raw).digest('base64url')]));
  const document={body:bytes.toString('base64url'),directory};
  assert.equal(applyNewProfileTrustDocument(s,{document,approvals:['x','y'],now:cutoff}).reason,'malformed_new_authority_packet');
  const signed=newRoots.map(k=>signPQ(k,{purpose:'mldsa-trust-snapshot-v1',audience:realm,body:bytes,now:cutoff,ttlMs:10_000}));
  assert.equal(applyNewProfileTrustDocument(s,{document,approvals:signed,now:cutoff}).reason,'malformed_document');
});

test('the health check follows a switch-over: planned, in force, stopped, and a stop that waits for its plan',t=>{
  const trust=(s,now)=>{
    const points=checkHealth(s,{now}).points.filter(p=>p.name==='trust');
    assert.equal(points.length,1);
    const {status,reason,profile,switchOver,stopsWaitingForAPlan}=points[0];
    return [status,reason,profile,switchOver,stopsWaitingForAPlan];
  };
  const s=fixture(t);
  assert.deepEqual(trust(s,T+1),['healthy','trust_fresh',1,null,0]);
  const c=ceremony(s);
  assert.equal(commitProfileMigration(s,c).reason,'migration_scheduled');
  assert.deepEqual(trust(s,T+1),['healthy','trust_fresh',1,{at:cutoff,stopped:false},0]);
  // The alerts before expiry announce the switch-over while it is ahead and inside the delay, and no longer once it is done.
  const ahead=(now,within)=>{const r=upcomingExpirations(s,{now,within});return [r.status,r.examined.scheduledSwitchOvers,r.items.map(i=>[i.kind,i.reason,i.realm,i.at,i.expired])];};
  assert.deepEqual(ahead(T+1,cutoff-T-1),['to_correct',1,[['switch_over','switch_over_scheduled',realm,cutoff,false]]]);
  assert.deepEqual(ahead(T+1,cutoff-T-2),['healthy',1,[]]);
  assert.deepEqual(ahead(cutoff-1,1),['to_correct',1,[['switch_over','switch_over_scheduled',realm,cutoff,false]]]);
  assert.deepEqual(ahead(cutoff,30*86_400_000),['not_evaluated',0,[]]);
  assert.match(upcomingExpirations(s,{now:T+1,within:cutoff-T,language:'fr'}).items[0].meaning,/bascule/);
  // At the switch-over date the state in force is the one of the new profile.
  assert.deepEqual(trust(s,cutoff),['healthy','trust_fresh',2,{at:cutoff,stopped:false},0]);
  const stop=createMigrationSuspension(s,{realm,reason:'operator-stop',now:T+1,ttlMs:20_000}).document;
  const pq=newRoots.map(k=>approveMigrationSuspension(k,stop));
  // On another verifier the stop arrives before the plan: it waits, and the health check counts it.
  const early=fixture(t);
  assert.equal(applyMigrationSuspension(early,{document:stop,approvals:pq,now:T+2}).reason,'migration_suspension_pending');
  assert.deepEqual(trust(early,T+3),['healthy','trust_fresh',1,null,1]);
  assert.equal(applyMigrationSuspension(s,{document:stop,approvals:pq,now:cutoff}).reason,'migration_suspended');
  assert.deepEqual(trust(s,cutoff),['to_correct','migration_emergency_suspension',2,{at:cutoff,stopped:true},0]);
  // A stopped switch-over is no longer announced as coming: the health check says it is stopped.
  assert.deepEqual(ahead(T+1,cutoff-T-1),['not_evaluated',0,[]]);
  assert.equal(checkHealth(s,{now:cutoff}).status,'to_correct');
  assert.equal(verifyAgilePacket(s,newPacket(),expected,{now:cutoff}).reason,'migration_emergency_suspension','what the point announces');
});
test('a realm can switch to composite keys: two signatures per proof, a floor of 3, artifacts and media included',async t=>{
  const {createHybridIdentity,signArtifactManifest,verifyArtifactManifest,signMediaCommitment,verifyMediaCommitment}=await import('../src/index.mjs');
  const roots=[createHybridIdentity({id:'composite-root-a',role:'service'}),createMigrationIdentity({id:'pq-root-c',role:'service'})];
  const s=new IdentityStore();t.after(()=>s.close());
  configureTrustRealm(s,{realm,authorities:oldRoots});
  preprovisionMigrationAuthorities(s,{realm,authorities:roots});
  assert.equal(applyTrustSnapshot(s,{realm,tokens:oldState(),now:T}).status,'accepted');
  const bank3=createHybridIdentity({id:bank.id,role:bank.role}), phone2=createMigrationIdentity({id:phone.id,role:phone.role});
  const replacement=[bank3,{...phone2,issuer:bank.id}];
  const p=createProfileMigration(s,{realm,replacements:replacement,now:T,ttlMs:10_000});
  assert.equal(p.status,'accepted',p.reason);
  const d=p.document;
  const committed=commitProfileMigration(s,{document:d,legacyApprovals:oldRoots.map(k=>approveLegacyProfileMigration(k,d)),
    newApprovals:roots.map(k=>approveNewProfileMigration(k,d)),possessions:replacement.map(k=>proveProfileMigration(k,d)),now:T});
  assert.equal(committed.status,'accepted',committed.reason);
  const composite=signMigratedPacket(bank3,{...expected,body:bytes,now:cutoff});
  assert.equal(JSON.parse(Buffer.from(composite.split('.')[0],'base64url')).typ,'hua-proof-v3');
  assert.equal(verifyAgilePacket(s,composite,{...expected,minimumProfile:3},{now:cutoff}).reason,'verified_with_composite');
  // The health check tells the realm's profile: 2 while one identity still signs once.
  assert.deepEqual(checkHealth(s,{now:cutoff}).points.filter(x=>x.name==='trust').map(x=>x.profile),[2]);
  assert.equal(s.journal.entries({kind:'agile'}).at(-1).profile,3);
  const context={...expected,subject:phone.id,role:phone.role};
  assert.equal(verifyAgilePacket(s,signMigratedPacket(phone2,{...context,body:bytes,now:cutoff}),context,{now:cutoff}).reason,'verified_with_mldsa65');
  assert.equal(verifyAgilePacket(s,signMigratedPacket(phone2,{...context,body:bytes,now:cutoff}),{...context,minimumProfile:3},{now:cutoff}).reason,'required_profile_unavailable');
  // One half of the composite key, signing alone, is not the identity.
  const half={id:bank.id,role:bank.role,publicKey:bank3.publicKey.mldsa65,privateKey:bank3.privateKey.mldsa65};
  assert.notEqual(verifyAgilePacket(s,signMigratedPacket(half,{...expected,body:bytes,now:cutoff}),expected,{now:cutoff}).status,'accepted');
  // Artifacts and media under profile 3; the profile asked for must be the key's own.
  const artifactBytes=Buffer.from('fictional artifact'), sha256=createHash('sha256').update(artifactBytes).digest('base64url');
  const a={realm,audience:'client',artifactId:'atlas-app',version:'3',now:cutoff};
  assert.throws(()=>signArtifactManifest(bank3,{...a,sha256,profile:2}),/profile/);
  const manifest=signArtifactManifest(bank3,{...a,sha256,profile:3});
  assert.equal(verifyArtifactManifest(s,manifest,{...a,artifactBytes,publisher:bank.id,minimumProfile:3}).status,'accepted');
  const m={realm,audience:'client',session:'fictional-call',sequence:0,previous:null,media:Buffer.from('fixture'),now:cutoff};
  assert.throws(()=>signMediaCommitment(phone2,{...m,profile:3}),/profile/);
  const media=signMediaCommitment(phone2,{...m,profile:2});
  assert.equal(verifyMediaCommitment(s,media,{...m,subject:phone.id,role:phone.role}).reason,'device_signed_media_bytes');
  // The composite authority signs the next trust state and an emergency stop with both its keys.
  const next=createNewProfileTrustDocument({realm,sequence:3,entries:replacement,now:cutoff+1,ttlMs:10_000});
  assert.equal(applyNewProfileTrustDocument(s,{document:next,approvals:roots.map(k=>signNewProfileTrustDocument(k,next)),now:cutoff+1}).status,'accepted');
  const phone3=createHybridIdentity({id:phone.id,role:phone.role});
  const all=createNewProfileTrustDocument({realm,sequence:4,entries:[bank3,{...phone3,issuer:bank.id}],now:cutoff+1,ttlMs:10_000});
  assert.equal(applyNewProfileTrustDocument(s,{document:all,approvals:roots.map(k=>signNewProfileTrustDocument(k,all)),now:cutoff+1}).status,'accepted');
  assert.deepEqual(checkHealth(s,{now:cutoff+1}).points.filter(x=>x.name==='trust').map(x=>x.profile),[3]);
  const stop=createMigrationSuspension(s,{realm,reason:'operator-stop',now:cutoff+2,ttlMs:20_000}).document;
  assert.throws(()=>approveMigrationSuspension(roots[0],stop,{profile:3}),/profile 2/);
  assert.equal(applyMigrationSuspension(s,{document:stop,approvals:roots.map(k=>approveMigrationSuspension(k,stop)),now:cutoff+2}).reason,'migration_suspended');
});
test('no half of a composite key may serve twice in a realm (RFC 10073, section 9.3)',async t=>{
  const {createHybridIdentity}=await import('../src/index.mjs');
  const pair=(id,role,post,classical)=>({id,role,publicKey:{mldsa65:post.publicKey,ed25519:classical.publicKey},
    privateKey:{mldsa65:post.privateKey,ed25519:classical.privateKey}});
  const asPQ=x=>({publicKey:x.publicKey.mldsa65,privateKey:x.privateKey.mldsa65});
  const asEd=x=>({publicKey:x.publicKey.ed25519,privateKey:x.privateKey.ed25519});
  // The Ed25519 key that the bank used under profile 1 cannot become the classical half of its composite key.
  const s=fixture(t);
  const commit=replacement=>commitProfileMigration(s,ceremony(s,replacement)).reason;
  const reused=pair(bank.id,bank.role,asPQ(createHybridIdentity({id:'x',role:'service'})),bank);
  assert.equal(commit([reused,{...newPhone,issuer:bank.id}]),'component_key_reused');
  // An old authority key cannot either.
  const authority=pair(bank.id,bank.role,asPQ(createHybridIdentity({id:'y',role:'service'})),oldRoots[0]);
  assert.equal(commit([authority,{...newPhone,issuer:bank.id}]),'component_key_reused');
  // Two identities of one directory cannot share a half.
  const a=createHybridIdentity({id:bank.id,role:bank.role});
  const b=pair(phone.id,phone.role,asPQ(createHybridIdentity({id:'z',role:'service'})),asEd(a));
  assert.throws(()=>createProfileMigration(s,{realm,replacements:[a,{...b,issuer:bank.id}],now:T}),/duplicate public key/);
  // An identity's half cannot be an authority's half.
  const c=pair(bank.id,bank.role,newRoots[0],asEd(createHybridIdentity({id:'w',role:'service'})));
  assert.equal(commit([c,{...newPhone,issuer:bank.id}]),'control_key_used_as_workload');
  // Nothing refused above was written: the realm still switches with fresh keys.
  assert.equal(commitProfileMigration(s,ceremony(s,[createHybridIdentity({id:bank.id,role:bank.role}),{...newPhone,issuer:bank.id}])).status,'accepted');
  // And the authorities of one configuration cannot share a half, nor take an old authority key as theirs.
  const s2=new IdentityStore();t.after(()=>s2.close());configureTrustRealm(s2,{realm,authorities:oldRoots});
  const shared=createHybridIdentity({id:'root-x',role:'service'});
  const other=id=>asPQ(createHybridIdentity({id,role:'service'}));
  assert.throws(()=>preprovisionMigrationAuthorities(s2,{realm,authorities:[shared,pair('root-y','service',other('v'),asEd(shared))]}),/duplicate migration authority/);
  assert.throws(()=>preprovisionMigrationAuthorities(s2,{realm,authorities:[shared,pair('root-y','service',other('u'),oldRoots[1])]}),/already used/);
});
