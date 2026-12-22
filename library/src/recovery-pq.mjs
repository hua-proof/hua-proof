// Lost-device recovery after the switch-over (profiles 2 and 3): the replacement key is an ML-DSA-65 key or a composite
// ML-DSA-65 + Ed25519 key (RFC 10073); a subject that held a composite key is recovered onto a composite key only.
// Same separation of duties as profile 1: a distinct recovery quorum approves the exact proposal, the
// replacement key proves possession of itself, and the publication quorum signs the resulting trust state.
// The lost key never takes part. Everything is re-verified and applied in one transaction.
import {traced,withStore} from './store-private.mjs';
import {canonicalB64,digest,identifier,millis,nonce,result,roleName} from './proof.mjs';
import {commitNewProfile,createNewProfileTrustDocument,halvesReused,lowersProfile,parseNewProfileDocument,pqQuorum,recoveryQuorumConfig} from './agility.mjs';
import {exportNewProfileKey,importNewProfileKey,newProfileKid,readNewProfile,signNewProfile,signNewProfileWithProvider,verifyNewProfile} from './new-profile.mjs';

const APPROVAL='managed-recovery-approval-v2', POSSESSION='managed-recovery-possession-v2';
const MAX_TTL=300_000, LIMIT=Number.MAX_SAFE_INTEGER;

function proposalBody(p) {
  if(!p||typeof p!=='object') throw new TypeError('missing recovery proposal');
  identifier(p.realm);identifier(p.subject);roleName(p.role);
  if(p.role==='service') throw new TypeError('service authority recovery belongs to separate administrative process');
  if(!Number.isSafeInteger(p.priorSequence)||p.priorSequence<1||p.priorSequence>=LIMIT-1) throw new TypeError('invalid prior sequence');
  canonicalB64(p.priorDigest,32,32);
  if(p.previousKid!==null) canonicalB64(p.previousKid,32,32);
  const replacement=importNewProfileKey(p.replacementPublicKey);
  if(p.previousKid===newProfileKid(replacement)) throw new TypeError('replacement key equals the lost key');
  canonicalB64(p.ticket,24,24);millis(p.issuedAt);millis(p.expiresAt);
  if(p.expiresAt-p.issuedAt<1000||p.expiresAt-p.issuedAt>MAX_TTL) throw new TypeError('invalid recovery challenge');
  return Buffer.from(JSON.stringify([2,p.realm,p.subject,p.role,p.priorSequence,p.priorDigest,
    p.previousKid,p.replacementPublicKey,p.ticket,p.issuedAt,p.expiresAt]));
}

function activeState(tx,realm,now) {
  const m=tx.migration(realm);
  if(!m?.plan||now<m.plan.cutover) return result('not_established','new_profile_not_active');
  if(m.plan.suspended) return result('not_established','migration_emergency_suspension');
  const s=m.snapshot;
  if(!s||s.issuedAt>now||s.expiresAt<=now||s.sequence<m.config.minSequence) return result('not_established','trust_state_missing_or_stale');
  const recovery=recoveryQuorumConfig(m.config);
  if(!recovery) return result('not_established','recovery_authorities_not_configured');
  return result('accepted','new_profile_active',{m,snapshot:s,recovery});
}
// A subject is recoverable while listed, or when removed but known and never closed (its issuer still active).
function recoveryTarget(tx,realm,snapshot,subject) {
  if(snapshot.closed.includes(subject)) return null;
  const row=snapshot.entries.find(r=>r[0]===subject);
  if(row) return {role:row[1],issuer:row[3],previousKid:newProfileKid(importNewProfileKey(row[2]))};
  const known=tx.migrationSubject(realm,subject);
  if(!known||(known.issuer!==null&&!snapshot.entries.some(r=>r[0]===known.issuer&&r[1]==='service'))) return null;
  return {role:known.role,issuer:known.issuer,previousKid:null};
}

export function createMigratedRecoveryProposal(store,{realm,subject,replacementPublicKey,now=Date.now(),ttlMs=120_000}) {
  identifier(realm);identifier(subject);millis(now);
  if(!Number.isSafeInteger(ttlMs)||ttlMs<1000||ttlMs>MAX_TTL) throw new TypeError('invalid recovery lifetime');
  const raw=exportNewProfileKey(replacementPublicKey);
  return withStore(store,tx=>{
    now=tx.clock(now);
    const state=activeState(tx,realm,now);
    if(state.status!=='accepted') return state;
    const {snapshot}=state, target=recoveryTarget(tx,realm,snapshot,subject);
    if(!target||target.role==='service') return result('not_established','recoverable_subject_not_found');
    const kid=newProfileKid(replacementPublicKey);
    if(tx.migrationKey(realm,kid)||tx.wasMigrationAuthority(realm,'',kid)) return result('refused','replacement_key_already_known');
    if(halvesReused(tx,realm,replacementPublicKey,kid)) return result('refused','component_key_reused');
    if(lowersProfile(tx,realm,subject,replacementPublicKey)) return result('refused','subject_profile_downgrade');
    if(snapshot.expiresAt-now<1000) return result('not_established','trust_state_too_close_to_expiry');
    const proposal={realm,subject,role:target.role,priorSequence:snapshot.sequence,priorDigest:snapshot.digest,
      previousKid:target.previousKid,replacementPublicKey:raw,ticket:nonce(),issuedAt:now,
      expiresAt:Math.min(now+ttlMs,snapshot.expiresAt)};
    proposalBody(proposal);
    return result('accepted','recovery_proposed',{proposal:Object.freeze(proposal)});
  });
}
const approvalInput=proposal=>({audience:proposal.realm,purpose:APPROVAL,body:proposalBody(proposal),
  now:proposal.issuedAt,ttlMs:proposal.expiresAt-proposal.issuedAt});
export function approveMigratedRecovery(authority,proposal) {
  if(authority.role!=='service') throw new TypeError('recovery authority required');
  return signNewProfile(authority,approvalInput(proposal));
}
export function approveMigratedRecoveryWithProvider(authority,proposal) {
  if(authority.role!=='service') throw new TypeError('recovery authority required');
  return signNewProfileWithProvider(authority,approvalInput(proposal));
}
function possessionInput(replacement,proposal) {
  const body=proposalBody(proposal);
  if(replacement.id!==proposal.subject||replacement.role!==proposal.role||
    exportNewProfileKey(replacement.publicKey)!==proposal.replacementPublicKey)
    throw new TypeError('replacement key does not match proposal');
  return {audience:proposal.realm,purpose:POSSESSION,body:Buffer.from(digest(body)),
    now:proposal.issuedAt,ttlMs:proposal.expiresAt-proposal.issuedAt};
}
export function proveMigratedRecovery(replacement,proposal) {return signNewProfile(replacement,possessionInput(replacement,proposal));}
export function proveMigratedRecoveryWithProvider(replacement,proposal) {
  return signNewProfileWithProvider(replacement,possessionInput(replacement,proposal));
}

function prepare(tx,{proposal,approvals,possession},now) {
  let body;
  try {body=proposalBody(proposal);} catch {return result('refused','malformed_document');}
  const {realm,subject,role,priorSequence,priorDigest,previousKid,replacementPublicKey,issuedAt,expiresAt}=proposal;
  const state=activeState(tx,realm,now);
  if(state.status!=='accepted') return state;
  const {m,snapshot,recovery}=state;
  if(snapshot.sequence!==priorSequence||snapshot.digest!==priorDigest||now<issuedAt||now>=expiresAt)
    return result('refused','recovery_proposal_stale');
  const target=recoveryTarget(tx,realm,snapshot,subject);
  if(!target||target.role!==role||target.previousKid!==previousKid) return result('refused','recovery_target_changed');
  const key=importNewProfileKey(replacementPublicKey), kid=newProfileKid(key);
  if(tx.migrationKey(realm,kid)||tx.wasMigrationAuthority(realm,'',kid)) return result('refused','replacement_key_already_known');
  if(halvesReused(tx,realm,key,kid)) return result('refused','component_key_reused');
  if(lowersProfile(tx,realm,subject,key)) return result('refused','subject_profile_downgrade');
  // Recovery quorum: distinct identities and keys from the publication quorum, enforced at configuration.
  const q=pqQuorum(recovery,approvals,APPROVAL,{realm,issuedAt},now,body,expiresAt);
  if(q.status!=='accepted') return q.reason==='unapproved_new_authority'?result('refused','unapproved_recovery_authority'):q;
  let held;
  try {held=readNewProfile(possession);} catch {return result('refused','invalid_recovery_possession');}
  if(held.kid!==kid) return result('refused','recovery_possession_wrong_key');
  const hold=verifyNewProfile(possession,k=>k===kid?{id:subject,role,publicKey:key}:null,{subject,role,purpose:POSSESSION,audience:realm},now);
  if(hold.status!=='accepted') return hold;
  if(!hold.proof.body.equals(Buffer.from(digest(body)))||hold.proof.issuedAt!==issuedAt||hold.proof.expiresAt!==expiresAt)
    return result('refused','recovery_possession_wrong_proposal');
  const entries=snapshot.entries.map(([id,r,raw,issuer])=>({id,role:r,issuer,publicKey:id===subject?key:importNewProfileKey(raw)}));
  if(!entries.some(e=>e.id===subject)) entries.push({id:subject,role,issuer:target.issuer,publicKey:key});
  // Deterministic: the document the publication quorum signs is recomputed and compared at completion.
  const document=createNewProfileTrustDocument({realm,sequence:priorSequence+1,entries,closed:snapshot.closed,
    now:Math.max(issuedAt,snapshot.issuedAt),ttlMs:Math.min(m.plan.maxAgeMs,MAX_TTL)});
  return result('accepted','recovery_ready_for_offline_signatures',{document,recoveryEvidenceDigest:digest(body)});
}
export function prepareMigratedRecoveryTransition(store,{proposal,approvals,possession,now=Date.now()}) {
  millis(now);
  return withStore(store,traced(()=>[{realm:proposal?.realm,purpose:APPROVAL,tokens:approvals,now}],tx=>{
    now=tx.clock(now);
    const stage=prepare(tx,{proposal,approvals,possession},now);
    if(stage.status!=='accepted') return stage;
    return result('accepted',stage.reason,{document:stage.document,recoveryEvidenceDigest:stage.recoveryEvidenceDigest});
  }));
}
export function completeMigratedRecovery(store,{proposal,approvals,possession,document,snapshotApprovals,now=Date.now()}) {
  millis(now);
  return withStore(store,traced(()=>[{realm:proposal?.realm,purpose:APPROVAL,tokens:approvals,now},{realm:proposal?.realm,purpose:'mldsa-trust-snapshot-v1',tokens:snapshotApprovals,now}],tx=>{
    now=tx.clock(now);
    const stage=prepare(tx,{proposal,approvals,possession},now);
    if(stage.status!=='accepted') return stage;
    if(!document||document.body!==stage.document.body||document.directory!==stage.document.directory)
      return result('refused','recovery_snapshot_wrong_document');
    const committed=commitNewProfile(tx,parseNewProfileDocument(document),snapshotApprovals,now);
    if(committed.status!=='accepted') return committed;
    if(committed.reason!=='new_profile_trust_updated') return result('refused','recovery_not_applied');
    return result('accepted','recovery_committed',{sequence:committed.sequence,recoveryEvidenceDigest:stage.recoveryEvidenceDigest});
  }));
}
