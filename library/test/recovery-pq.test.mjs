import {test} from 'node:test';
import assert from 'node:assert/strict';
import {execFile,execFileSync} from 'node:child_process';
import {join} from 'node:path';
import {promisify} from 'node:util';
import {privateTestDir} from './helpers.mjs';
import {signPQ} from '../src/pq.mjs';
import {
  IdentityStore,createIdentity,createMigrationIdentity,configureTrustRealm,applyTrustSnapshot,makeTrustSnapshot,
  preprovisionMigrationAuthorities,createProfileMigration,approveLegacyProfileMigration,approveNewProfileMigration,
  proveProfileMigration,commitProfileMigration,signMigratedPacket,verifyAgilePacket,
  createNewProfileTrustDocument,signNewProfileTrustDocument,applyNewProfileTrustDocument,
  createMigratedRecoveryProposal,approveMigratedRecovery,proveMigratedRecovery,prepareMigratedRecoveryTransition,
  completeMigratedRecovery,refreshNewProfileTrustFromSource
} from '../src/index.mjs';

const T=1_800_000_000_000, cutoff=T+10_000, realm='atlas-private';
const oldRoots=['old-root-a','old-root-b'].map(id=>createIdentity({id,role:'service'}));
const pubRoots=['pq-root-a','pq-root-b'].map(id=>createMigrationIdentity({id,role:'service'}));
const recRoots=['pq-recovery-a','pq-recovery-b','pq-recovery-c'].map(id=>createMigrationIdentity({id,role:'service'}));
const center=createIdentity({id:'control-center',role:'service'});
const machine=createIdentity({id:'machine-17',role:'installation'});
const newCenter=createMigrationIdentity({id:center.id,role:center.role});
const lostMachine=createMigrationIdentity({id:machine.id,role:machine.role});
const freshMachine=createMigrationIdentity({id:machine.id,role:machine.role});
const entries=(m=lostMachine)=>[newCenter,{...m,issuer:center.id}];
const command={realm,subject:machine.id,role:machine.role,audience:'control-center',purpose:'telemetry'};

function migrated(t,{recovery=true}={}) {
  const s=new IdentityStore();t.after(()=>s.close());
  configureTrustRealm(s,{realm,authorities:oldRoots});
  preprovisionMigrationAuthorities(s,{realm,authorities:pubRoots,...(recovery?{recoveryAuthorities:recRoots,recoveryThreshold:2}:{})});
  const old=makeTrustSnapshot(oldRoots,{realm,sequence:1,entries:[center,{...machine,issuer:center.id}],now:T,ttlMs:10_000});
  assert.equal(applyTrustSnapshot(s,{realm,tokens:old,now:T}).status,'accepted');
  const p=createProfileMigration(s,{realm,replacements:entries(),now:T,ttlMs:60_000});
  const d=p.document;
  assert.equal(commitProfileMigration(s,{document:d,legacyApprovals:oldRoots.map(k=>approveLegacyProfileMigration(k,d)),
    newApprovals:pubRoots.map(k=>approveNewProfileMigration(k,d)),possessions:entries().map(k=>proveProfileMigration(k,d)),now:T}).status,'accepted');
  return s;
}
const publish=(s,sequence,list,{closed=[],now=cutoff+1}={})=>{
  const document=createNewProfileTrustDocument({realm,sequence,entries:list,closed,now,ttlMs:60_000});
  return applyNewProfileTrustDocument(s,{document,approvals:pubRoots.map(k=>signNewProfileTrustDocument(k,document)),now});
};
function ceremony(s,{now=cutoff+5,approvers=recRoots.slice(0,2),replacement=freshMachine}={}) {
  const r=createMigratedRecoveryProposal(s,{realm,subject:machine.id,replacementPublicKey:replacement.publicKey,now});
  assert.equal(r.status,'accepted',r.reason);
  const {proposal}=r;
  return {proposal,approvals:approvers.map(k=>approveMigratedRecovery(k,proposal)),possession:proveMigratedRecovery(replacement,proposal),now};
}
const packet=(key,now)=>signMigratedPacket(key,{...command,body:Buffer.from('temperature:21'),now});

test('after the ML-DSA cutover a lost machine is recovered by a distinct quorum and the lost key stops working',t=>{
  const s=migrated(t);
  assert.equal(verifyAgilePacket(s,packet(lostMachine,cutoff+1),command,{now:cutoff+1}).status,'accepted');
  const c=ceremony(s);
  const stage=prepareMigratedRecoveryTransition(s,c);
  assert.equal(stage.status,'accepted',stage.reason);
  const snapshotApprovals=pubRoots.map(k=>signNewProfileTrustDocument(k,stage.document));
  const done=completeMigratedRecovery(s,{...c,document:stage.document,snapshotApprovals});
  assert.equal(done.reason,'recovery_committed');
  const traced=purpose=>s.journal.entries({kind:'quorum-document',purpose}).map(e=>[e.subject,e.profile,e.status,e.reason].join(' '));
  assert.deepEqual(traced('managed-recovery-approval-v2'),[
    ...c.approvals.map(()=>realm+' 2 accepted recovery_ready_for_offline_signatures'),...c.approvals.map(()=>realm+' 2 accepted recovery_committed')]);
  assert.deepEqual(traced('mldsa-trust-snapshot-v1').slice(-snapshotApprovals.length),snapshotApprovals.map(()=>realm+' 2 accepted recovery_committed'));
  assert.equal(done.sequence,3);
  assert.equal(done.recoveryEvidenceDigest,stage.recoveryEvidenceDigest);
  assert.notEqual(verifyAgilePacket(s,packet(lostMachine,cutoff+6),command,{now:cutoff+6}).status,'accepted','the lost key is retired');
  assert.equal(verifyAgilePacket(s,packet(freshMachine,cutoff+6),command,{now:cutoff+6}).reason,'verified_with_mldsa65');
  assert.equal(completeMigratedRecovery(s,{...c,document:stage.document,snapshotApprovals,now:cutoff+7}).reason,'recovery_proposal_stale',
    'a ceremony is never applied twice');
  assert.equal(createMigratedRecoveryProposal(s,{realm,subject:machine.id,replacementPublicKey:lostMachine.publicKey,now:cutoff+8}).reason,
    'replacement_key_already_known','a retired key never comes back');
});

test('one recovery approver, a publication authority or the recovery quorum alone never completes a recovery',t=>{
  const s=migrated(t);
  const one=ceremony(s,{approvers:[recRoots[0]]});
  assert.equal(prepareMigratedRecoveryTransition(s,one).reason,'insufficient_new_profile_signatures');
  const same=ceremony(s,{approvers:[recRoots[0],recRoots[0]]});
  assert.equal(prepareMigratedRecoveryTransition(s,same).reason,'duplicate_new_authority');
  const publishers=ceremony(s,{approvers:pubRoots});
  assert.equal(prepareMigratedRecoveryTransition(s,publishers).reason,'unapproved_recovery_authority');
  const c=ceremony(s);
  const stage=prepareMigratedRecoveryTransition(s,c);
  const byRecovery=recRoots.slice(0,2).map(k=>signNewProfileTrustDocument(k,stage.document));
  assert.equal(completeMigratedRecovery(s,{...c,document:stage.document,snapshotApprovals:byRecovery}).reason,'unapproved_new_authority',
    'the recovery quorum cannot publish the trust state itself');
  const other=createNewProfileTrustDocument({realm,sequence:3,entries:entries(freshMachine),now:cutoff+5,ttlMs:60_000});
  assert.equal(completeMigratedRecovery(s,{...c,document:other,snapshotApprovals:pubRoots.map(k=>signNewProfileTrustDocument(k,other))}).reason,
    'recovery_snapshot_wrong_document');
});

test('recovery authorities must be distinct from publication authorities, and are required',t=>{
  const s=new IdentityStore();t.after(()=>s.close());
  configureTrustRealm(s,{realm,authorities:oldRoots});
  assert.throws(()=>preprovisionMigrationAuthorities(s,{realm,authorities:pubRoots,recoveryAuthorities:[pubRoots[0],recRoots[0]]}),/distinct/);
  assert.throws(()=>preprovisionMigrationAuthorities(s,{realm,authorities:pubRoots,recoveryAuthorities:[recRoots[0]]}),/two or more/);
  const without=migrated(t,{recovery:false});
  assert.equal(createMigratedRecoveryProposal(without,{realm,subject:machine.id,replacementPublicKey:freshMachine.publicKey,now:cutoff+5}).reason,
    'recovery_authorities_not_configured');
  const recover=migrated(t);
  assert.equal(publish(recover,3,[newCenter,{...recRoots[0],id:'stolen-control'}]).reason,'control_key_used_as_workload',
    'a recovery key can never be published as a workload identity');
});

test('a closed subject is never recoverable; a removed but known one is, without its old key',t=>{
  const closed=migrated(t);
  assert.equal(publish(closed,3,[newCenter],{closed:[machine.id]}).status,'accepted');
  assert.equal(createMigratedRecoveryProposal(closed,{realm,subject:machine.id,replacementPublicKey:freshMachine.publicKey,now:cutoff+5}).reason,
    'recoverable_subject_not_found');
  const removed=migrated(t);
  assert.equal(publish(removed,3,[newCenter]).status,'accepted');
  const c=ceremony(removed);
  assert.equal(c.proposal.previousKid,null);
  const stage=prepareMigratedRecoveryTransition(removed,c);
  const done=completeMigratedRecovery(removed,{...c,document:stage.document,snapshotApprovals:pubRoots.map(k=>signNewProfileTrustDocument(k,stage.document))});
  assert.equal(done.reason,'recovery_committed');
  assert.equal(verifyAgilePacket(removed,packet(freshMachine,cutoff+6),command,{now:cutoff+6}).status,'accepted');
});

test('a proposal made stale by a concurrent trust state, or proven by the lost key, is refused',t=>{
  const s=migrated(t);
  const c=ceremony(s);
  assert.equal(publish(s,3,entries(),{now:cutoff+2}).status,'accepted');
  assert.equal(prepareMigratedRecoveryTransition(s,c).reason,'recovery_proposal_stale');
  const d=ceremony(s,{now:cutoff+10});
  const forged=signPQ(lostMachine,{audience:realm,purpose:'managed-recovery-possession-v2',body:Buffer.alloc(32),now:d.proposal.issuedAt,
    ttlMs:d.proposal.expiresAt-d.proposal.issuedAt});
  assert.equal(prepareMigratedRecoveryTransition(s,{...d,possession:forged}).reason,'recovery_possession_wrong_key');
  assert.throws(()=>proveMigratedRecovery(lostMachine,d.proposal),/does not match/);
  const tampered={...d.proposal,previousKid:null};
  assert.equal(prepareMigratedRecoveryTransition(s,{...d,proposal:tampered}).reason,'recovery_target_changed');
});

test('after the cutover a receiver refreshes the ML-DSA trust state over real loopback HTTPS',async t=>{
  const {dir}=privateTestDir(t,'pq-https-');
  const key=join(dir,'test.key'), cert=join(dir,'test.cert');
  try {
    execFileSync('openssl',['req','-x509','-newkey','rsa:2048','-nodes','-days','1','-subj','/CN=localhost',
      '-addext','subjectAltName=DNS:localhost,IP:127.0.0.1','-keyout',key,'-out',cert],{stdio:'ignore'});
  } catch(error) {
    if(error.code==='ENOENT') return t.skip('OpenSSL CLI unavailable for local TLS fixture');
    throw error;
  }
  const child=new URL('./support/pq-https-child.mjs',import.meta.url);
  const r=await promisify(execFile)(process.execPath,['--no-warnings',child.pathname.replace(/^\/([A-Za-z]:)/,'$1'),key,cert],
    {env:{...process.env,NODE_EXTRA_CA_CERTS:cert},timeout:60_000});
  assert.deepEqual(JSON.parse(r.stdout),{
    revoked:'new_profile_trust_updated',afterRevocation:'not_established',
    otherRealm:'trust_realm_mismatch',tooLarge:'trust_download_too_large',redirect:'trust_source_unavailable_or_invalid',
    malformed:'invalid_trust_bundle',wrongSigners:'unapproved_new_authority',rollback:'trust_rollback'
  });
  assert.equal(typeof refreshNewProfileTrustFromSource,'function');
});
test('a lost machine is recovered onto a composite key and keeps profile 3 from then on',async t=>{
  const {createHybridIdentity}=await import('../src/index.mjs');
  const s=migrated(t);
  const composite=createHybridIdentity({id:machine.id,role:machine.role});
  const c=ceremony(s,{replacement:composite});
  const stage=prepareMigratedRecoveryTransition(s,c);
  assert.equal(stage.status,'accepted',stage.reason);
  const done=completeMigratedRecovery(s,{...c,document:stage.document,snapshotApprovals:pubRoots.map(k=>signNewProfileTrustDocument(k,stage.document))});
  assert.equal(done.reason,'recovery_committed');
  assert.notEqual(verifyAgilePacket(s,packet(lostMachine,cutoff+6),command,{now:cutoff+6}).status,'accepted');
  const proof=packet(composite,cutoff+6);
  assert.equal(JSON.parse(Buffer.from(proof.split('.')[0],'base64url')).typ,'hua-proof-v3');
  assert.equal(verifyAgilePacket(s,proof,{...command,minimumProfile:3},{now:cutoff+6}).reason,'verified_with_composite');
  // From profile 3 a recovery never goes back to a key with a single signature.
  const back=createMigratedRecoveryProposal(s,{realm,subject:machine.id,replacementPublicKey:freshMachine.publicKey,now:cutoff+7});
  assert.equal(back.reason,'subject_profile_downgrade');
  // Nor may a trust state lower it.
  assert.equal(publish(s,done.sequence+1,entries(freshMachine),{now:cutoff+8}).reason,'subject_profile_downgrade');
});
test('a replacement key that reuses a half of a known key is refused (RFC 10073, section 9.3)',async t=>{
  const {createHybridIdentity}=await import('../src/index.mjs');
  const s=migrated(t);
  const pair=(post,classical)=>({id:machine.id,role:machine.role,publicKey:{mldsa65:post.publicKey,ed25519:classical.publicKey},
    privateKey:{mldsa65:post.privateKey,ed25519:classical.privateKey}});
  // The ML-DSA-65 key of the lost machine as the post-quantum half: refused, the lost key never comes back.
  const lostHalf=pair(lostMachine,{publicKey:createHybridIdentity({id:'x',role:'service'}).publicKey.ed25519,
    privateKey:createHybridIdentity({id:'x',role:'service'}).privateKey.ed25519});
  assert.equal(createMigratedRecoveryProposal(s,{realm,subject:machine.id,replacementPublicKey:lostHalf.publicKey,now:cutoff+5}).reason,'component_key_reused');
  // The machine's Ed25519 key of the first profile as the classical half: refused too.
  const fresh=createHybridIdentity({id:'y',role:'service'});
  const oldHalf=pair({publicKey:fresh.publicKey.mldsa65,privateKey:fresh.privateKey.mldsa65},machine);
  assert.equal(createMigratedRecoveryProposal(s,{realm,subject:machine.id,replacementPublicKey:oldHalf.publicKey,now:cutoff+5}).reason,'component_key_reused');
  // A recovery authority's key as a half: refused.
  const authorityHalf=pair(recRoots[0],{publicKey:fresh.publicKey.ed25519,privateKey:fresh.privateKey.ed25519});
  assert.equal(createMigratedRecoveryProposal(s,{realm,subject:machine.id,replacementPublicKey:authorityHalf.publicKey,now:cutoff+5}).reason,'component_key_reused');
});
