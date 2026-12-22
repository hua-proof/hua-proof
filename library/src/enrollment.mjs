import {withStore} from './store-private.mjs';
import {canonicalB64,digest,identifier,inspect,millis,pinnedBytes,pinnedKey,pinnedKid,result,roleName,signLocalPacket} from './proof.mjs';
import {HYBRID_KEY_BYTES} from './hybrid.mjs';

const CLAIM='identity-enrollment-v1', ACCEPT='identity-possession-v1';
export function approveEnrollment(service,{id,role,publicKey,audience,now=Date.now(),ttlMs=300_000}) {
  if(service.role!=='service' || role==='service') throw new TypeError('a service may only endorse non-service identities');
  identifier(id); roleName(role);
  const body=Buffer.from(JSON.stringify([id,role,pinnedBytes(publicKey).toString('base64url')]));
  return signLocalPacket(service,{purpose:CLAIM,audience,body,now,ttlMs});
}
export function proveEnrollment(candidate,endorsement,{audience,now=Date.now(),ttlMs=300_000}) {
  if(typeof endorsement!=='string' || endorsement.length>120_000) throw new TypeError('invalid endorsement');
  return signLocalPacket(candidate,{purpose:ACCEPT,audience,body:Buffer.from(digest(Buffer.from(endorsement))),now,ttlMs});
}
export function enrollFromProofs(store,{endorsement,possession,issuer,audience,now=Date.now()}) {
  identifier(issuer,'issuer');identifier(audience,'audience');millis(now);
  return withStore(store,tx=>{
    now=tx.clock(now);
    let candidate=null;
    // One line for the issuer's endorsement and, once the candidate is known, one for its proof of possession.
    const note=verdict=>{
      tx.record({kind:'enrollment-endorsement',token:endorsement,subject:issuer,role:'service',purpose:CLAIM,audience},verdict,now);
      if(candidate) tx.record({kind:'enrollment-possession',token:possession,...candidate,purpose:ACCEPT,audience},verdict,now);
      return verdict;
    };
    const authority=inspect(tx,endorsement,{subject:issuer,role:'service',purpose:CLAIM,audience},now,true);
    if(authority.status!=='accepted') return note(authority);
    if(tx.pin(authority.proof.kid)?.canEnroll!==1) return note(result('refused','issuer_not_authorized_for_enrollment'));
    let id,role,publicKey;
    try {
      const raw=authority.proof.body.toString('utf8');
      const fields=JSON.parse(raw);
      if(!Array.isArray(fields)||fields.length!==3||JSON.stringify(fields)!==raw) throw new TypeError();
      [id,role]=fields;identifier(id);roleName(role);
      if(role==='service') throw new TypeError();
      // The endorsed key is either an Ed25519 key (profile 1) or a composite key (profile 3), and nothing else.
      const key=canonicalB64(fields[2],32,HYBRID_KEY_BYTES);
      if(key.length!==32&&key.length!==HYBRID_KEY_BYTES) throw new TypeError();
      publicKey=pinnedKey(key);
    } catch {return note(result('refused','invalid_endorsement'));}
    candidate={subject:id,role};
    const kid=pinnedKid(publicKey);
    // A key already in the store, or a key that shares a half with one (RFC 10073, section 9.3), is refused here,
    // with a verdict and a journal line, before any receipt is consumed.
    if(tx.entity(id)||tx.pin(kid)||tx.keyReused(publicKey)) return note(result('refused','identity_already_registered'));
    const approved={id,role,raw:pinnedBytes(publicKey),keyStatus:'active',entityStatus:'active'};
    const holder=inspect({pin:fp=>fp===kid?approved:null},possession,
      {subject:id,role,purpose:ACCEPT,audience},now,true);
    if(holder.status!=='accepted') return note(holder);
    if(holder.proof.body.toString('hex')!==Buffer.from(digest(Buffer.from(endorsement))).toString('hex'))
      return note(result('refused','wrong_endorsement'));
    // Both receipt inserts and the identity binding share one SQLite transaction.
    if(!tx.consume(authority.proof,now)) return note(result('refused','endorsement_already_used'));
    if(!tx.consume(holder.proof,now)) throw new Error('unexpected receipt collision; enrollment rolled back');
    return note(result('accepted','enrolled',{identity:tx.enroll({id,role,publicKey,issuer})}));
  });
}
