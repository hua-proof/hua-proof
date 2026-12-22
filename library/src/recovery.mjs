import {traced,withStore} from './store-private.mjs';
import {assertStrongEd25519} from './ed25519-key.mjs';
import {canonicalB64,digest,identifier,inspect,keyFingerprint,millis,nonce,
  rawPublicKey,result,roleName,signPacket,toPublicKey} from './proof.mjs';
import {commitSnapshot,createTrustDocument,signedByRoster,trustState} from './trust.mjs';

const APPROVAL='managed-recovery-approval-v1', POSSESSION='managed-recovery-possession-v1';
function proposalBody(p) {
  identifier(p.realm);identifier(p.subject);roleName(p.role);
  if(p.role==='service') throw new TypeError('service authority recovery belongs to separate administrative process');
  if(!Number.isSafeInteger(p.priorSequence)||p.priorSequence<1||p.priorSequence===Number.MAX_SAFE_INTEGER)
    throw new TypeError('invalid prior sequence');
  for(const v of [p.priorDigest,p.previousPublicKey,p.replacementPublicKey]) canonicalB64(v,32,32);
  assertStrongEd25519(canonicalB64(p.replacementPublicKey,32,32));
  canonicalB64(p.ticket,24,24);millis(p.issuedAt);millis(p.expiresAt);
  if(p.expiresAt-p.issuedAt<1000||p.expiresAt-p.issuedAt>300_000 ||
     p.previousPublicKey===p.replacementPublicKey) throw new TypeError('invalid recovery challenge');
  return Buffer.from(JSON.stringify([1,p.realm,p.subject,p.role,p.priorSequence,p.priorDigest,
    p.previousPublicKey,p.replacementPublicKey,p.ticket,p.issuedAt,p.expiresAt]));
}

function recoveryTarget(tx,realm,snapshot,subject) {
  if(tx.trustSubjectClosed(realm,subject)) return null;
  const active=snapshot.entries.find(x=>x[0]===subject);
  if(active) return active;
  const old=tx.trustSubject(realm,subject);
  if(!old || (old.issuer!==null&&!snapshot.entries.some(x=>x[0]===old.issuer&&x[1]==='service'))) return null;
  return [subject,old.role,old.lastKey,old.issuer];
}
export function createRecoveryProposal(store,{realm,subject,replacementPublicKey,now=Date.now(),ttlMs=120_000}) {
  identifier(realm);identifier(subject);millis(now);
  return withStore(store,tx=>{
    now=tx.clock(now);
    const v=trustState(tx,realm,now);
    if(v.status!=='accepted') return v;
    if(!v.policy.recoveryThreshold) return result('not_established','recovery_authorities_not_configured');
    const e=recoveryTarget(tx,realm,v.snapshot,subject);
    if(!e || e[1]==='service') return result('not_established','recoverable_subject_not_found');
    const proposal={realm,subject,role:e[1],priorSequence:v.snapshot.sequence,priorDigest:v.snapshot.digest,
      previousPublicKey:e[2],replacementPublicKey:rawPublicKey(replacementPublicKey).toString('base64url'),
      ticket:nonce(),issuedAt:now,expiresAt:Math.min(now+ttlMs,v.snapshot.expiresAt)};
    proposalBody(proposal);
    const old=tx.trustKeyOwner(realm,proposal.replacementPublicKey);
    if(old) return result('refused','replacement_key_already_known');
    return result('accepted','recovery_proposed',{proposal:Object.freeze(proposal)});
  });
}
export function approveManagedRecovery(authority,proposal) {
  if(authority.role!=='service') throw new TypeError('recovery authority required');
  return signPacket(authority,{audience:proposal.realm,purpose:APPROVAL,
    body:proposalBody(proposal),now:proposal.issuedAt,ttlMs:proposal.expiresAt-proposal.issuedAt});
}
export function managedRecoveryChallenge(proposal) {
  const body=proposalBody(proposal);
  return {realm:proposal.realm,subject:proposal.subject,role:proposal.role,digest:digest(body),
    issuedAt:proposal.issuedAt,expiresAt:proposal.expiresAt};
}
export function proveManagedRecovery(replacement,proposal) {
  const c=managedRecoveryChallenge(proposal);
  if(replacement.id!==c.subject||replacement.role!==c.role||
    rawPublicKey(replacement.publicKey).toString('base64url')!==proposal.replacementPublicKey)
    throw new TypeError('replacement key does not match proposal');
  return signPacket(replacement,{audience:c.realm,purpose:POSSESSION,body:Buffer.from(c.digest),
    now:c.issuedAt,ttlMs:c.expiresAt-c.issuedAt});
}

function prepareTransition(tx,{proposal,approvals,possession},now) {
  let body;
  try {body=proposalBody(proposal);} catch {return result('refused','malformed_document');}
  const {realm,subject,role,priorSequence,priorDigest,previousPublicKey,replacementPublicKey,issuedAt,expiresAt}=proposal;
  const current=trustState(tx,realm,now);
  if(current.status!=='accepted') return current;
  if(current.snapshot.sequence!==priorSequence||current.snapshot.digest!==priorDigest || now<issuedAt || now>=expiresAt)
    return result('refused','recovery_proposal_stale');
  const row=recoveryTarget(tx,realm,current.snapshot,subject);
  if(!row||row[1]!==role||row[2]!==previousPublicKey) return result('refused','recovery_target_changed');
  if(tx.trustKeyOwner(realm,replacementPublicKey)) return result('refused','replacement_key_already_known');
  const v=signedByRoster(approvals,current.policy.r,current.policy.recoveryThreshold,APPROVAL,realm,now);
  if(v.status!=='accepted') return v;
  if(!body.equals(v.body)||v.proof.issuedAt!==issuedAt||v.proof.expiresAt!==expiresAt)
    return result('refused','recovery_approval_wrong_proposal');
  const key=toPublicKey(canonicalB64(replacementPublicKey,32,32)), kid=keyFingerprint(key);
  const hold=inspect({pin:k=>k===kid?{id:subject,role,raw:rawPublicKey(key),keyStatus:'active',entityStatus:'active'}:null},
    possession,{subject,role,purpose:POSSESSION,audience:realm},now);
  if(hold.status!=='accepted') return hold;
  if(!hold.proof.body.equals(Buffer.from(digest(body)))||hold.proof.issuedAt!==issuedAt||hold.proof.expiresAt!==expiresAt)
    return result('refused','recovery_possession_wrong_proposal');
  const entries=current.snapshot.entries.map(([id,role,raw,issuer])=>({id,role,issuer,
    publicKey:id===subject?key:toPublicKey(canonicalB64(raw,32,32))}));
  if(!entries.some(x=>x.id===subject)) entries.push({id:subject,role,issuer:row[3],publicKey:key});
  const document=createTrustDocument({realm,sequence:priorSequence+1,entries,closed:current.snapshot.closed,
    now:Math.max(issuedAt,current.snapshot.issuedAt),ttlMs:Math.min(current.policy.maxAgeMs,300_000)});
  return result('accepted','recovery_ready_for_offline_signatures',{document,policy:current.policy,recoveryEvidenceDigest:digest(body)});
}
export function prepareManagedRecoveryTransition(store,{proposal,approvals,possession,now=Date.now()}) {
  millis(now);
  return withStore(store,traced(()=>[{realm:proposal?.realm,purpose:APPROVAL,tokens:approvals,now}],tx=>{
    now=tx.clock(now);const stage=prepareTransition(tx,{proposal,approvals,possession},now);
    if(stage.status!=='accepted') return stage;
    const {document,recoveryEvidenceDigest}=stage;
    return result('accepted',stage.reason,{document,recoveryEvidenceDigest});
  }));
}
export function completeManagedRecovery(store,{proposal,approvals,possession,snapshotTokens,now=Date.now()}) {
  millis(now);
  return withStore(store,traced(()=>[{realm:proposal?.realm,purpose:APPROVAL,tokens:approvals,now},{realm:proposal?.realm,purpose:'distributed-trust-snapshot-v1',tokens:snapshotTokens,now}],tx=>{
    now=tx.clock(now);
    const stage=prepareTransition(tx,{proposal,approvals,possession},now);
    if(stage.status!=='accepted') return stage;
    const {realm}=proposal;
    const actual=signedByRoster(snapshotTokens,stage.policy.a,stage.policy.threshold,'distributed-trust-snapshot-v1',realm,now);
    if(actual.status!=='accepted') return actual;
    if(actual.body.toString('base64url')!==stage.document.body) return result('refused','recovery_snapshot_wrong_document');
    const committed=commitSnapshot(tx,realm,snapshotTokens,now);
    if(committed.status!=='accepted') return committed;
    return result('accepted','recovery_committed',{sequence:committed.sequence,tokens:snapshotTokens.slice(),
      recoveryEvidenceDigest:stage.recoveryEvidenceDigest});
  }));
}
