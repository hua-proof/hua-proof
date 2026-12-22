// Profile 3: every proof carries two signatures made over the same bytes, ML-DSA-65 (post-quantum) and Ed25519
// (classical), combined exactly as RFC 10073 defines id-MLDSA65-Ed25519-SHA512 ("Composite ML-DSA"). A proof is valid
// only if both signatures verify, so it stays unforgeable while either algorithm holds. Only node:crypto signs and
// verifies; nothing cryptographic is rewritten here, the module only assembles the bytes that RFC 10073 specifies.
import {KeyObject,createHash,createPublicKey,sign,verify} from 'node:crypto';
import {assertStrongEd25519} from './ed25519-key.mjs';

export const HYBRID_ALG='MLDSA65-Ed25519-SHA512', HYBRID_TYPE='hua-proof-v3';
// RFC 10073, section 2.2 and section 6 (id-MLDSA65-Ed25519-SHA512, OID 1.3.6.1.5.5.7.6.48).
const PREFIX=Buffer.from('CompositeAlgorithmSignatures2025','ascii');
const LABEL=Buffer.from('COMPSIG-MLDSA65-Ed25519-SHA512','ascii');
// The application context of RFC 10073 (its "ctx"): it binds every signature to this profile, so a signature made by
// the same composite key for another use (a certificate, another protocol) is never valid inside a proof.
export const HYBRID_CONTEXT=Buffer.from('hua-proof-v3','ascii');
const ML_KEY=1952, ED_KEY=32, ML_SIG=3309, ED_SIG=64;
export const HYBRID_KEY_BYTES=ML_KEY+ED_KEY, HYBRID_SIGNATURE_BYTES=ML_SIG+ED_SIG;
// DER prefix of the SubjectPublicKeyInfo of an ML-DSA-65 key (id-ml-dsa-65, 2.16.840.1.101.3.4.3.18).
const SPKI_ML=Buffer.from('308207b2300b0609608648016503040312038207a100','hex');

// Every refusal of this module goes through the must function, so that tools/mutation-check.mjs can remove each in turn.
function must(ok,message) {if(!ok) throw new TypeError(message);}
// Real node:crypto keys only: an object that merely carries the same fields is not a key.
const keyObject=(k,type,kind)=>k instanceof KeyObject&&k.type===type&&k.asymmetricKeyType===kind;
export const isHybridPublicKey=k=>!!k&&typeof k==='object'&&keyObject(k.mldsa65,'public','ml-dsa-65')&&keyObject(k.ed25519,'public','ed25519');
export const isHybridPrivateKey=k=>!!k&&typeof k==='object'&&keyObject(k.mldsa65,'private','ml-dsa-65')&&keyObject(k.ed25519,'private','ed25519');

/** The composite public key of RFC 10073 (section 4.1): the ML-DSA-65 public key followed by the Ed25519 public key. */
export function hybridKeyBytes(publicKey) {
  must(isHybridPublicKey(publicKey),'ML-DSA-65 and Ed25519 public keys required');
  // The SPKI of an ML-DSA-65 key is fixed (RFC 9881): this prefix, then the 1,952 key bytes. The RFC 10073 vector test
  // checks that the bytes kept here are exactly the composite public key of the standard.
  const spki=publicKey.mldsa65.export({type:'spki',format:'der'});
  const ed=Buffer.from(publicKey.ed25519.export({format:'jwk'}).x,'base64url');
  assertStrongEd25519(ed);
  return Buffer.concat([spki.subarray(SPKI_ML.length),ed]);
}
/** Reads a composite public key; the Ed25519 half must be a canonical point of prime order, as for profile 1. */
export function hybridKeyFromBytes(raw) {
  must(raw instanceof Uint8Array&&raw.length===HYBRID_KEY_BYTES,'invalid composite public key length');
  const bytes=Buffer.from(raw), ed=bytes.subarray(ML_KEY);
  assertStrongEd25519(ed);
  const key=Object.freeze({
    mldsa65:createPublicKey({key:Buffer.concat([SPKI_ML,bytes.subarray(0,ML_KEY)]),format:'der',type:'spki'}),
    ed25519:createPublicKey({key:{kty:'OKP',crv:'Ed25519',x:ed.toString('base64url')},format:'jwk'}),
  });
  // No other check is needed for canonical form: every 1,952-byte string is the unique encoding of one ML-DSA-65 key
  // (FIPS 204, pkEncode is a bijection), and assertStrongEd25519 has refused any non-canonical Ed25519 encoding.
  return key;
}
/** Key identifier of profile 3: SHA-256 of the composite public key, unpadded base64url. */
export const hybridKid=publicKey=>createHash('sha256').update(hybridKeyBytes(publicKey)).digest('base64url');
export function publicHalves(privateKey) {
  must(isHybridPrivateKey(privateKey),'ML-DSA-65 and Ed25519 private keys required');
  return {mldsa65:createPublicKey(privateKey.mldsa65),ed25519:createPublicKey(privateKey.ed25519)};
}

// RFC 10073, section 3.2: M' = Prefix || Label || len(ctx) || ctx || SHA-512(M).
export function representative(message,context=HYBRID_CONTEXT) {
  must(message instanceof Uint8Array&&context instanceof Uint8Array&&context.length<=255,'invalid message or context');
  return Buffer.concat([PREFIX,LABEL,Buffer.from([context.length]),context,createHash('sha512').update(message).digest()]);
}
/** Signs M' with both keys: ML-DSA-65 with the label as its own context, Ed25519 without context (RFC 10073, 3.2). */
export function hybridSign(privateKey,message,context=HYBRID_CONTEXT) {
  must(isHybridPrivateKey(privateKey),'ML-DSA-65 and Ed25519 private keys required');
  const m=representative(message,context);
  return Buffer.concat([sign(null,m,{key:privateKey.mldsa65,context:LABEL}),sign(null,m,privateKey.ed25519)]);
}
/**
 * Valid only if both component signatures verify (RFC 10073, 3.3). Both are always checked, and the caller learns
 * only true or false, never which half failed.
 */
export function hybridVerify(publicKey,message,signature,context=HYBRID_CONTEXT) {
  if(!isHybridPublicKey(publicKey)||!(signature instanceof Uint8Array)||signature.length!==HYBRID_SIGNATURE_BYTES) return false;
  const m=representative(message,context), s=Buffer.from(signature);
  const post=verify(null,m,{key:publicKey.mldsa65,context:LABEL},s.subarray(0,ML_SIG));
  const classical=verify(null,m,publicKey.ed25519,s.subarray(ML_SIG));
  return post&&classical;
}
/** The two inputs an external signer must sign, for the WithProvider variants (keys kept outside the library). */
export const providerInputs=(message,context=HYBRID_CONTEXT)=>({message:representative(message,context),mldsa65Context:Buffer.from(LABEL)});
export const splitSignature=s=>({mldsa65:s.subarray(0,ML_SIG),ed25519:s.subarray(ML_SIG)});
export const SIGNATURE_PARTS=Object.freeze({mldsa65:ML_SIG,ed25519:ED_SIG});
