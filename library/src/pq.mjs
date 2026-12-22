import {createPublicKey,generateKeyPairSync,sign,verify} from 'node:crypto';
import {canonicalB64,digest,identifier,millis,nonce,result,roleName} from './proof.mjs';

const TYPE='hua-proof-v2', ALG='ML-DSA-65';
const MAX_SIG=3309, KEY_DER=1974, MAX_PAYLOAD=65_536, MAX_WIRE=125_000;
const encode=value=>Buffer.from(JSON.stringify(value)).toString('base64url');

export function exportMigrationPublicKey(key) {
  if(key?.type!=='public'||key.asymmetricKeyType!=='ml-dsa-65') throw new TypeError('ML-DSA-65 public key required');
  const spki=key.export({type:'spki',format:'der'});
  if(spki.length!==KEY_DER) throw new TypeError('unexpected public key serialization');
  return spki.toString('base64url');
}
export function importMigrationPublicKey(encoded) {
  const bytes=canonicalB64(encoded,KEY_DER,KEY_DER);
  const key=createPublicKey({key:bytes,format:'der',type:'spki'});
  if(exportMigrationPublicKey(key)!==encoded) throw new TypeError('noncanonical public key');
  return key;
}
export const pqFingerprint=key=>digest(Buffer.from(exportMigrationPublicKey(key),'base64url'));
export function createMigrationIdentity({id,role}) {
  identifier(id);roleName(role);return {id,role,...generateKeyPairSync('ml-dsa-65')};
}
function fields(p) {
  if(!Array.isArray(p)||p.length!==9||p[0]!==2) throw new TypeError('invalid packet payload');
  const [,subject,role,purpose,audience,id,issuedAt,expiresAt,body]=p;
  identifier(subject);roleName(role);identifier(purpose);identifier(audience);
  canonicalB64(id,24,24);millis(issuedAt);millis(expiresAt);
  if(expiresAt<=issuedAt||expiresAt-issuedAt>86_400_000) throw new TypeError('invalid lifetime: ttlMs from 1 to 86400000 milliseconds (24 hours) is expected');
  return {subject,role,purpose,audience,id,issuedAt,expiresAt,body:canonicalB64(body,1,MAX_PAYLOAD)};
}
const header=kid=>({alg:ALG,typ:TYPE,kid});
function prepare(identity,{purpose,audience,body,now=Date.now(),ttlMs=300_000}) {
  if(!(body instanceof Uint8Array)||body.length<1||body.length>MAX_PAYLOAD) throw new TypeError('invalid body size: the body must be bytes (Uint8Array or Buffer), from 1 to '+MAX_PAYLOAD+' bytes');
  const p=[2,identity.id,identity.role,purpose,audience,nonce(),now,now+ttlMs,Buffer.from(body).toString('base64url')];
  fields(p);
  return encode(header(pqFingerprint(identity.publicKey)))+'.'+encode(p);
}
export function signPQ(identity,input) {
  if(identity.privateKey?.type!=='private'||identity.privateKey.asymmetricKeyType!=='ml-dsa-65'||
    pqFingerprint(createPublicKey(identity.privateKey))!==pqFingerprint(identity.publicKey)) throw new TypeError('mismatched ML-DSA keypair');
  const packet=prepare(identity,input);
  return packet+'.'+sign(null,Buffer.from(packet,'ascii'),identity.privateKey).toString('base64url');
}
export async function signPQWithProvider(identity,input) {
  const publicKey=identity.publicKey;
  if(typeof identity.sign!=='function') throw new TypeError('external signer required');
  const packet=prepare({id:identity.id,role:identity.role,publicKey},input);
  const bytes=Buffer.from(packet,'ascii'), signature=await identity.sign(Buffer.from(bytes));
  if(!(signature instanceof Uint8Array)||signature.length!==MAX_SIG||!verify(null,bytes,publicKey,signature))
    throw new Error('provider did not sign with the configured ML-DSA key');
  return packet+'.'+Buffer.from(signature).toString('base64url');
}
export function readPQ(token) {
  if(typeof token!=='string'||token.length>MAX_WIRE) throw new TypeError('invalid token size');
  const s=token.split('.');
  if(s.length!==3) throw new TypeError('invalid compact signature');
  const [h,p,sig]=s;
  const metadata=JSON.parse(canonicalB64(h,1,256).toString('utf8'));
  if(!metadata||typeof metadata!=='object'||Array.isArray(metadata)) throw new TypeError('invalid header');
  const {kid}=metadata;canonicalB64(kid,32,32);
  if(h!==encode(header(kid))) throw new TypeError('unsupported algorithm or profile');
  const payload=JSON.parse(canonicalB64(p,1,88_500).toString('utf8'));
  if(p!==encode(payload)) throw new TypeError('noncanonical payload');
  return {...fields(payload),kid,signed:Buffer.from(h+'.'+p,'ascii'),signature:canonicalB64(sig,MAX_SIG,MAX_SIG)};
}
export function verifyPQ(token,findPin,expected,now) {
  let p;
  try {p=readPQ(token);} catch {return result('refused','unsupported_profile_or_malformed');}
  const pin=findPin(p.kid);
  if(!pin) return result('not_established','unknown_signer');
  if(!verify(null,p.signed,pin.publicKey,p.signature)) return result('refused','invalid_signature');
  if(p.subject!==pin.id||p.subject!==expected.subject||p.role!==pin.role||p.role!==expected.role)
    return result('refused','unexpected_identity');
  if(p.audience!==expected.audience||p.purpose!==expected.purpose) return result('refused','wrong_context');
  if(p.issuedAt>now+30_000||p.expiresAt<=now) return result('refused','outside_validity_window');
  return result('accepted','verified',{proof:p});
}
