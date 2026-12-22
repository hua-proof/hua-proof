import {withStore} from './store-private.mjs';
import {canonicalB64,digest,identifier,millis,result} from './proof.mjs';
import {managedAudience} from './trust.mjs';
import {assessAgilePacket,signForProfile} from './agility.mjs';

const PURPOSE='release-artifact-v1';
export function signArtifactManifest(publisher,{realm,audience,artifactId,version,sha256,now=Date.now(),ttlMs=300_000,profile=1}) {
  if(publisher.role!=='service') throw new TypeError('approved publisher role required');
  identifier(artifactId);identifier(version);
  // Most tools print a SHA-256 in hexadecimal: the refusal names the field and the form expected.
  try { canonicalB64(sha256,32,32); }
  catch { throw new TypeError("invalid sha256: the SHA-256 of the bytes is expected in base64url without padding (43 characters), as createHash('sha256').update(bytes).digest('base64url') gives it"); }
  const body=Buffer.from(JSON.stringify([1,artifactId,version,sha256]));
  return signForProfile(publisher,{realm,audience,purpose:PURPOSE,body,now,ttlMs},profile);
}
export function verifyArtifactManifest(store,token,{realm,audience,publisher,artifactId,version,artifactBytes,minimumProfile=1,now=Date.now()}) {
  for(const x of [realm,audience,publisher,artifactId,version]) identifier(x);
  millis(now);
  if(!(artifactBytes instanceof Uint8Array)) throw new TypeError('expected loaded artifact bytes');
  // The bytes were downloaded: an artifact beyond the 64 MiB bound is a refusal to journal, not an exception.
  const hash=artifactBytes.byteLength<=64*1024*1024?digest(artifactBytes):null;
  return withStore(store,tx=>{
    now=tx.clock(now);
    const note=verdict=>tx.record({kind:'artifact',token,subject:publisher,role:'service',purpose:PURPOSE,audience:managedAudience(realm,audience)},verdict,now);
    if(hash===null) return note(result('refused','artifact_too_large'));
    const v=assessAgilePacket(tx,token,{realm,audience,minimumProfile,subject:publisher,role:'service',purpose:PURPOSE},now);
    if(v.status!=='accepted') return note(v);
    // A manifest states what the bytes of one version are: it is checked every time the artifact is loaded, so, unlike
    // every other proof, it is not consumed. It stays bound to these bytes, this version and its own validity.
    const expected=Buffer.from(JSON.stringify([1,artifactId,version,hash]));
    if(!v.proof.body.equals(expected)) return note(result('refused','artifact_identity_or_digest_mismatch'));
    note({...v,reason:'artifact_bytes_match_trusted_publisher'});   // the journal line carries the reason the caller receives
    return result('accepted','artifact_bytes_match_trusted_publisher',{artifactId,version,sha256:hash});
  });
}
