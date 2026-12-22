import {withStore} from './store-private.mjs';
import {managedAudience} from './trust.mjs';
import {assessAgilePacket,signForProfile} from './agility.mjs';
import {canonicalB64,digest,identifier,millis,result} from './proof.mjs';

const PURPOSE='session-media-commitment-v1';
function payload({session,sequence,previous,media}) {
  identifier(session,'session');
  if(!Number.isSafeInteger(sequence)||sequence<0) throw new TypeError('invalid segment sequence');
  if(sequence===0&&previous!==null) throw new TypeError('the first segment cannot have a previous digest');
  if(sequence>0) canonicalB64(previous,32,32);
  if(!(media instanceof Uint8Array)||media.length<1||media.length>8*1024*1024)
    throw new TypeError('media chunk must be 1–8388608 bytes');
  const hash=digest(media), body=Buffer.from(JSON.stringify([1,session,sequence,previous,hash]));
  return {body,hash};
}
export function signMediaCommitment(installation,{realm,audience,session,sequence,previous,media,now=Date.now(),profile=1}) {
  if(![1,2,3].includes(profile)) throw new TypeError('unsupported signing profile');
  if(!['installation','device'].includes(installation.role)) throw new TypeError('device or installation signer required');
  return signForProfile(installation,{realm,audience,purpose:PURPOSE,
    body:payload({session,sequence,previous,media}).body,now,ttlMs:60_000},profile);
}
export function verifyMediaCommitment(store,token,{realm,audience,subject,role,session,sequence,previous,media,minimumProfile=1,now=Date.now()}) {
  for(const field of [realm,audience,subject]) identifier(field);millis(now);
  if(!['installation','device'].includes(role)) throw new TypeError('expected installation or device');
  identifier(session,'session');
  // The segment itself (its bytes, its number, the digest of the previous one) comes from the other side: when it is
  // out of bounds the answer is a journaled verdict, never an exception.
  let p=null;
  try {p=payload({session,sequence,previous,media});} catch {/* judged below */}
  return withStore(store,tx=>{
    now=tx.clock(now);
    const note=verdict=>tx.record({kind:'media',token,subject,role,purpose:PURPOSE,audience:managedAudience(realm,audience)},verdict,now);
    if(!p) return note(result('refused','media_segment_malformed'));
    const v=assessAgilePacket(tx,token,{realm,audience,subject,role,minimumProfile,purpose:PURPOSE},now);
    if(v.status!=='accepted') return note(v);
    if(!p.body.equals(v.proof.body)) return note(result('refused','media_session_or_digest_mismatch'));
    if(!tx.consume(v.proof,now)) return note(result('refused','already_received'));
    note({...v,reason:'device_signed_media_bytes'});   // the journal line carries the reason the caller receives
    return result('accepted','device_signed_media_bytes',{session,sequence,digest:p.hash});
  });
}
