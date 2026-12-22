// Keys and proofs of a managed realm after its switch-over: each identity of the new trust directory holds either an
// ML-DSA-65 key (profile 2) or a composite ML-DSA-65 + Ed25519 key (profile 3, RFC 10073). The pinned key decides the
// profile, never the proof: a composite key verifies only profile-3 proofs, an ML-DSA-65 key only profile-2 proofs.
// Nothing cryptographic is written here: profile 2 is pq.mjs, profile 3 is proof.mjs and hybrid.mjs.
import {canonicalB64,digest,result,signHybridPacket,signHybridPacketWithProvider,readHybridPacket} from './proof.mjs';
import {HYBRID_KEY_BYTES,HYBRID_TYPE,hybridKeyBytes,hybridKeyFromBytes,hybridVerify,isHybridPublicKey} from './hybrid.mjs';
import {exportMigrationPublicKey,importMigrationPublicKey,readPQ,signPQ,signPQWithProvider,verifyPQ} from './pq.mjs';

// Every refusal of this module goes through the must function, so that tools/mutation-check.mjs can remove each in turn.
function must(ok,message) {if(!ok) throw new TypeError(message);}
const ML_SPKI=1974;
const ML_KEY=1952;

/** The directory form of a key: the SPKI of an ML-DSA-65 key (1,974 bytes), or the composite key of RFC 10073 (1,984). */
export function exportNewProfileKey(key) {
  return isHybridPublicKey(key) ? hybridKeyBytes(key).toString('base64url') : exportMigrationPublicKey(key);
}
/** Reads a directory key; its length alone tells the two forms apart, and each is read strictly. */
export function importNewProfileKey(encoded) {
  const bytes=canonicalB64(encoded,ML_SPKI,HYBRID_KEY_BYTES);
  must(bytes.length===ML_SPKI||bytes.length===HYBRID_KEY_BYTES,'invalid new-profile public key');
  return bytes.length===HYBRID_KEY_BYTES ? hybridKeyFromBytes(bytes) : importMigrationPublicKey(encoded);
}
/** SHA-256 of the directory form: for profile 2 the fingerprint of pq.mjs, for profile 3 the kid of a profile-3 proof. */
export const newProfileKid=key=>digest(Buffer.from(exportNewProfileKey(key),'base64url'));
export const newProfileOf=key=>isHybridPublicKey(key)?3:2;
/**
 * The ML-DSA-65 half and the Ed25519 half that a key brings into a directory (RFC 10073, section 9.3: a component of a
 * composite key must not be used anywhere else). An ML-DSA-65 key brings itself; a composite key brings both halves.
 */
export function newProfileComponents(key) {
  if(!isHybridPublicKey(key)) return {mldsa65:digest(Buffer.from(exportMigrationPublicKey(key),'base64url').subarray(ML_SPKI-ML_KEY)),ed25519:null};
  const bytes=hybridKeyBytes(key);
  return {mldsa65:digest(bytes.subarray(0,ML_KEY)),ed25519:bytes.subarray(ML_KEY).toString('base64url')};
}
/** Signs with the profile of the identity's own key. */
export function signNewProfile(identity,input) {
  return isHybridPublicKey(identity.publicKey) ? signHybridPacket(identity,input) : signPQ(identity,input);
}
/** Same, with keys kept outside the library: identity.sign is one function (profile 2) or {mldsa65, ed25519} (profile 3). */
export function signNewProfileWithProvider(identity,input) {
  return isHybridPublicKey(identity.publicKey) ? signHybridPacketWithProvider(identity,input) : signPQWithProvider(identity,input);
}
const typeOf=token=>{
  const dot=typeof token==='string'?token.indexOf('.'):-1;
  must(dot>0,'invalid compact signature');
  return JSON.parse(canonicalB64(token.slice(0,dot),1,256).toString('utf8'))?.typ;
};
/** Strict reading of a profile-2 or profile-3 proof; the signature is not checked here. */
export function readNewProfile(token) {
  if(typeOf(token)===HYBRID_TYPE) return readHybridPacket(token);
  return {...readPQ(token),profile:2};
}
/**
 * Verifies a profile-2 or profile-3 proof against the key that findPin(kid) returns ({id, role, publicKey}). The two
 * profiles give the same verdicts and the same fields; the proof's profile is returned with it.
 */
export function verifyNewProfile(token,findPin,expected,now) {
  let p;
  try {p=readNewProfile(token);} catch {return result('refused','unsupported_profile_or_malformed');}
  if(p.profile===2) {
    const pin=findPin(p.kid);
    // A composite key never verifies a profile-2 proof, even one whose ML-DSA signature would match its first half.
    if(pin&&isHybridPublicKey(pin.publicKey)) return result('refused','invalid_signature');
    const v=verifyPQ(token,()=>pin,expected,now);
    return v.status==='accepted'?{...v,proof:{...v.proof,profile:2}}:v;
  }
  const pin=findPin(p.kid);
  if(!pin) return result('not_established','unknown_signer');
  if(!isHybridPublicKey(pin.publicKey)||!hybridVerify(pin.publicKey,p.signed,p.signature)) return result('refused','invalid_signature');
  if(p.subject!==pin.id||p.subject!==expected.subject||p.role!==pin.role||p.role!==expected.role)
    return result('refused','unexpected_identity');
  if(p.audience!==expected.audience||p.purpose!==expected.purpose) return result('refused','wrong_context');
  if(p.issuedAt>now+30_000||p.expiresAt<=now) return result('refused','outside_validity_window');
  return result('accepted','verified',{proof:p});
}
