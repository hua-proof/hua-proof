import {withStore} from './store-private.mjs';
import {assertStrongEd25519} from './ed25519-key.mjs';
import {HYBRID_ALG,HYBRID_KEY_BYTES,HYBRID_SIGNATURE_BYTES,HYBRID_TYPE,hybridKeyBytes,hybridKeyFromBytes,hybridKid,hybridSign,hybridVerify,
  isHybridPrivateKey,isHybridPublicKey,providerInputs,publicHalves,splitSignature} from './hybrid.mjs';
import {createCipheriv, createDecipheriv, createHash, createPrivateKey, createPublicKey, generateKeyPairSync, randomBytes, scryptSync, sign, verify} from 'node:crypto';

export const roles = Object.freeze(['service','installation','device','agent']);
const profiles = Object.freeze({
  'hua-proof-v1': 'Ed25519',
});
const MAX_PAYLOAD = 65_536, MAX_PACKET = 120_000, MAX_TTL = 86_400_000;
const ROLE = new Set(roles);
const idRE = /^[A-Za-z0-9][A-Za-z0-9._:/@-]{0,127}$/;
const B64RE = /^[A-Za-z0-9_-]+$/;
const hash = x => createHash('sha256').update(x).digest('base64url');
export function identifier(x,label='identifier') {
  if (typeof x!=='string' || !idRE.test(x))
    throw new TypeError('invalid '+label+': 1 to 128 characters among letters, digits and . _ : / @ - are expected, the first one a letter or a digit');
  return x;
}
export function roleName(x) { if (!ROLE.has(x)) throw new TypeError('invalid role'); return x; }
export function millis(x,label='time') {
  if (!Number.isSafeInteger(x) || x < 0) throw new TypeError('invalid '+label);
  return x;
}
export function canonicalB64(x, min=1, max=MAX_PACKET) {
  if (typeof x!=='string' || x.length>Math.ceil(max*4/3) || !B64RE.test(x)) throw new TypeError('invalid base64url');
  const b=Buffer.from(x,'base64url');
  if (b.length<min || b.length>max || b.toString('base64url')!==x) throw new TypeError('noncanonical base64url');
  return b;
}
const buf = x => {
  if (!(x instanceof Uint8Array)) throw new TypeError('expected bytes');
  return Buffer.from(x);
};
export const encode = x => Buffer.from(JSON.stringify(x)).toString('base64url');
export const digest = x => hash(buf(x));
export const nonce = () => randomBytes(24).toString('base64url');

export function rawPublicKey(key) {
  if (key?.type!=='public' || key.asymmetricKeyType!=='ed25519') throw new TypeError('expected Ed25519 public KeyObject');
  const raw=canonicalB64(key.export({format:'jwk'}).x,32,32);
  assertStrongEd25519(raw);
  return raw;
}
export function toPublicKey(raw) {
  const b=buf(raw);
  assertStrongEd25519(b);
  return createPublicKey({key:{kty:'OKP',crv:'Ed25519',x:b.toString('base64url')},format:'jwk'});
}
export const keyFingerprint = key => hash(rawPublicKey(key));
export function createIdentity({id, role}) {
  identifier(id); roleName(role);
  return {id,role,...generateKeyPairSync('ed25519')};
}
// Profile 3 (two signatures). The public and private keys are each a pair {mldsa65, ed25519} of node:crypto KeyObjects.
export function createHybridIdentity({id, role}) {
  identifier(id); roleName(role);
  const post=generateKeyPairSync('ml-dsa-65'), classical=generateKeyPairSync('ed25519');
  return {id,role,publicKey:Object.freeze({mldsa65:post.publicKey,ed25519:classical.publicKey}),
    privateKey:Object.freeze({mldsa65:post.privateKey,ed25519:classical.privateKey})};
}
export const exportHybridPublicKey = key => hybridKeyBytes(key).toString('base64url');
export const importHybridPublicKey = encoded => hybridKeyFromBytes(canonicalB64(encoded,HYBRID_KEY_BYTES,HYBRID_KEY_BYTES));
export const hybridFingerprint = key => hybridKid(key);
// What the local store keeps for an identity: the 32-byte Ed25519 key (profile 1) or the composite key (profile 3).
// The profile of every later proof is decided by this pinned key, never by the header of the proof.
export const pinnedKid = key => isHybridPublicKey(key) ? hybridKid(key) : keyFingerprint(key);
export const pinnedBytes = key => isHybridPublicKey(key) ? hybridKeyBytes(key) : rawPublicKey(key);
export const pinnedKey = raw => raw?.length===HYBRID_KEY_BYTES ? hybridKeyFromBytes(raw) : toPublicKey(raw);
function passphrase(value) {if (typeof value!=='string'||Buffer.byteLength(value)<16) throw new TypeError('passphrase too short');return value;}
// Encrypted key file. The cost of trying one passphrase is fixed here and never read from the file: scrypt with 128 MiB
// of memory per attempt, then AES-256-GCM, which also detects any alteration of the file.
const KEY_FILE='hua-proof-key-v1', SCRYPT=Object.freeze({N:131_072,r:8,p:1,maxmem:192*1024*1024});
const keyFileKey=(password,salt)=>scryptSync(Buffer.from(passphrase(password),'utf8'),salt,32,SCRYPT);
// A profile-3 key file holds the composite private key of RFC 10073 (section 4.2): the 32-byte ML-DSA-65 seed, then the
// 32-byte Ed25519 private key. Same derivation and cipher; its own format name, also bound as associated data.
const HYBRID_KEY_FILE='hua-proof-hybrid-key-v1';
function hybridPrivateBytes(privateKey) {
  const seed=Buffer.from(privateKey.mldsa65.export({format:'jwk'}).priv??'','base64url');
  const ed=Buffer.from(privateKey.ed25519.export({format:'jwk'}).d,'base64url');
  try {
    if(seed.length!==32||ed.length!==32) throw new TypeError('ML-DSA-65 key without its seed cannot be exported');
    return Buffer.concat([seed,ed]);
  } finally {seed.fill(0);ed.fill(0);}
}
const der=(tag,body)=>Buffer.concat([Buffer.from([tag,body.length]),body]);
function hybridPrivateFromBytes(plain) {
  if(plain.length!==64) throw new TypeError('unsupported encrypted key file');
  const post=der(0x30,Buffer.concat([Buffer.from('020100300b0609608648016503040312','hex'),der(0x04,der(0x80,plain.subarray(0,32)))]));
  const classical=der(0x30,Buffer.concat([Buffer.from('020100300506032b6570','hex'),der(0x04,der(0x04,plain.subarray(32)))]));
  try {
    return Object.freeze({mldsa65:createPrivateKey({key:post,format:'der',type:'pkcs8'}),
      ed25519:createPrivateKey({key:classical,format:'der',type:'pkcs8'})});
  } finally {post.fill(0);classical.fill(0);}
}
export function exportEncryptedKey(privateKey,password) {
  const hybrid=isHybridPrivateKey(privateKey);
  if(!hybrid) requirePrivate(privateKey);
  const format=hybrid?HYBRID_KEY_FILE:KEY_FILE;
  const salt=randomBytes(16), iv=randomBytes(12), key=keyFileKey(password,salt);
  const plain=hybrid?hybridPrivateBytes(privateKey):privateKey.export({type:'pkcs8',format:'der'});
  try {
    const cipher=createCipheriv('aes-256-gcm',key,iv);
    cipher.setAAD(Buffer.from(format,'ascii'));
    const data=Buffer.concat([cipher.update(plain),cipher.final()]);
    const text=b=>b.toString('base64url');
    return JSON.stringify({format,kdf:'scrypt',n:SCRYPT.N,r:SCRYPT.r,p:SCRYPT.p,salt:text(salt),iv:text(iv),data:text(data),tag:text(cipher.getAuthTag())});
  } finally {key.fill(0);plain.fill(0);}
}
// The only older file accepted: the encrypted PKCS#8 PEM that earlier releases wrote (PBES2, PBKDF2-HMAC-SHA256 with 2048
// iterations, AES-256-CBC, one Ed25519 key). Everything but the salt, the vector and the ciphertext must match byte for
// byte, so a file can never choose the derivation cost, and no other algorithm reaches the decoder.
const LEGACY_PEM=/^-----BEGIN ENCRYPTED PRIVATE KEY-----\r?\n([A-Za-z0-9+/=\r\n]{1,400})-----END ENCRYPTED PRIVATE KEY-----\r?\n?$/;
const LEGACY_DER=Buffer.from('3081a3305f06092a864886f70d01050d3052303106092a864886f70d01050c30240410'+'00'.repeat(16)+
  '02020800300c06082a864886f70d02090500301d060960864801650304012a0410'+'00'.repeat(16)+'0440'+'00'.repeat(64),'hex');
const legacyFree=i=>(i>=35&&i<51)||(i>=84&&i<100)||i>=102;
function importLegacyKey(pem,password) {
  const match=LEGACY_PEM.exec(pem), der=match?Buffer.from(match[1].replace(/[\r\n]/g,''),'base64'):null;
  if(!der||der.length!==LEGACY_DER.length||der.some((byte,i)=>!legacyFree(i)&&byte!==LEGACY_DER[i]))
    throw new TypeError('unsupported encrypted key file');
  return createPrivateKey({key:pem,format:'pem',passphrase:passphrase(password)});
}
// Decrypts a key file of exactly the expected format; the format name is also the associated data of the cipher, so a
// file relabelled as the other format never decrypts.
function decryptKeyFile(file,password,format) {
  let f;
  try { f=JSON.parse(file); } catch { throw new TypeError('expected an encrypted key file'); }
  if (!f || typeof f!=='object' || Array.isArray(f) || Object.keys(f).join()!=='format,kdf,n,r,p,salt,iv,data,tag' ||
      f.format!==format || f.kdf!=='scrypt' || f.n!==SCRYPT.N || f.r!==SCRYPT.r || f.p!==SCRYPT.p)
    throw new TypeError('unsupported encrypted key file');
  const salt=canonicalB64(f.salt,16,16), iv=canonicalB64(f.iv,12,12), data=canonicalB64(f.data,16,256), tag=canonicalB64(f.tag,16,16);
  const secret=keyFileKey(password,salt);
  try {
    const decipher=createDecipheriv('aes-256-gcm',secret,iv);
    decipher.setAAD(Buffer.from(format,'ascii'));decipher.setAuthTag(tag);
    return Buffer.concat([decipher.update(data),decipher.final()]);
  } catch { throw new TypeError('wrong passphrase or altered key file'); }
  finally { secret.fill(0); }
}
/** Reads a key file written by exportEncryptedKey (or the encrypted PEM of an earlier release, to be exported again). */
export function importEncryptedKey(file,password) {
  if (typeof file!=='string' || file.length>2048) throw new TypeError('expected an encrypted key file');
  passphrase(password);
  if (file.startsWith('-----BEGIN ')) { const key=importLegacyKey(file,password); requirePrivate(key); return key; }
  const plain=decryptKeyFile(file,password,KEY_FILE);
  try { const key=createPrivateKey({key:plain,format:'der',type:'pkcs8'}); requirePrivate(key); return key; }
  finally { plain.fill(0); }
}
/** Reads a profile-3 key file written by exportEncryptedKey: the pair {mldsa65, ed25519} of private keys. */
export function importEncryptedHybridKey(file,password) {
  if (typeof file!=='string' || file.length>2048) throw new TypeError('expected an encrypted key file');
  passphrase(password);
  const plain=decryptKeyFile(file,password,HYBRID_KEY_FILE);
  try { return hybridPrivateFromBytes(plain); }
  finally { plain.fill(0); }
}
function requirePrivate(key) {
  if (key?.type!=='private' || key.asymmetricKeyType!=='ed25519') throw new TypeError('expected Ed25519 private KeyObject');
}
function fields(audit,marker=1) {
  if (!Array.isArray(audit) || audit.length!==9 || audit[0]!==marker) throw new TypeError('invalid proof fields');
  const [,subject,role,purpose,audience,id,issuedAt,expiresAt,encoded]=audit;
  identifier(subject); roleName(role); identifier(purpose,'purpose'); identifier(audience,'audience');
  canonicalB64(id,24,24); millis(issuedAt); millis(expiresAt);
  if (expiresAt<=issuedAt || expiresAt-issuedAt>MAX_TTL) throw new TypeError('invalid validity interval: ttlMs from 1 to '+MAX_TTL+' milliseconds (24 hours) is expected');
  const body=canonicalB64(encoded,1,MAX_PAYLOAD);
  return {subject,role,purpose,audience,id,issuedAt,expiresAt,body};
}
const header = key => ({alg:profiles['hua-proof-v1'],typ:'hua-proof-v1',kid:key});
const hybridHeader = key => ({alg:HYBRID_ALG,typ:HYBRID_TYPE,kid:key});
const input = (h,p) => Buffer.from(h+'.'+p,'ascii');
const MAX_HYBRID_PACKET = 125_000;

function signInputs(identity,{purpose,audience,body,now=Date.now(),ttlMs=300_000,id=nonce()},hybrid=false) {
  if (!(body instanceof Uint8Array) || body.length<1 || body.length>MAX_PAYLOAD) throw new TypeError('invalid body size: the body must be bytes (Uint8Array or Buffer), from 1 to '+MAX_PAYLOAD+' bytes');
  const kid=hybrid?hybridKid(identity.publicKey):keyFingerprint(identity.publicKey);
  const marker=hybrid?3:1;
  const payload=[marker,identity.id,identity.role,purpose,audience,id,now,now+ttlMs,buf(body).toString('base64url')];
  fields(payload,marker);
  const h=encode(hybrid?hybridHeader(kid):header(kid)), p=encode(payload);
  return {kid,h,p,signed:input(h,p)};
}
/** Profile 3: one proof, two signatures (ML-DSA-65 and Ed25519, RFC 10073) over the same bytes. */
export function signHybridPacket(identity,options) {
  const {kid,h,p,signed}=signInputs(identity,options,true);
  if (hybridKid(publicHalves(identity.privateKey))!==kid) throw new TypeError('mismatched key pair');
  return h+'.'+p+'.'+hybridSign(identity.privateKey,signed).toString('base64url');
}
/**
 * Profile 3 with keys kept outside the library (a hardware store, two separate stores). identity.sign.mldsa65(message,
 * context) must return a pure ML-DSA-65 signature of message under that context; identity.sign.ed25519(message) an
 * Ed25519 signature. Both receive the RFC 10073 message representative; both results are verified before use.
 */
export async function signHybridPacketWithProvider(identity,options) {
  const publicKey=identity.publicKey, signer=identity.sign;
  if(typeof signer?.mldsa65!=='function'||typeof signer?.ed25519!=='function') throw new TypeError('two signing providers are required');
  const {h,p,signed}=signInputs({id:identity.id,role:identity.role,publicKey},options,true);
  const {message,mldsa65Context}=providerInputs(signed);
  const signature=Buffer.concat([buf(await signer.mldsa65(Buffer.from(message),Buffer.from(mldsa65Context))),buf(await signer.ed25519(Buffer.from(message)))]);
  if(signature.length!==HYBRID_SIGNATURE_BYTES||!hybridVerify(publicKey,signed,signature))
    throw new Error('providers did not sign with the configured public keys');
  return h+'.'+p+'.'+signature.toString('base64url');
}
/** Signs with the profile of the identity's own key: profile 3 for a composite key, profile 1 otherwise. */
export const signLocalPacket = (identity,options) => isHybridPublicKey(identity.publicKey)?signHybridPacket(identity,options):signPacket(identity,options);
export function signPacket(identity,options) {
  requirePrivate(identity.privateKey);
  const {kid,h,p,signed}=signInputs(identity,options);
  if (keyFingerprint(createPublicKey(identity.privateKey))!==kid) throw new TypeError('mismatched key pair');
  return h+'.'+p+'.'+sign(null,signed,identity.privateKey).toString('base64url');
}
export async function signPacketWithProvider(identity,options) {
  const publicKey=identity.publicKey, signProvider=identity.sign;
  if(typeof signProvider!=='function') throw new TypeError('signing provider is missing');
  const {h,p,signed}=signInputs({id:identity.id,role:identity.role,publicKey},options);
  const signature=buf(await signProvider(Buffer.from(signed)));
  if(signature.length!==64||!verify(null,signed,publicKey,signature))
    throw new Error('provider did not sign with the configured public key');
  return h+'.'+p+'.'+signature.toString('base64url');
}
export function readPacket(token) {
  if (typeof token!=='string' || token.length>MAX_PACKET) throw new TypeError('invalid packet');
  const chunks=token.split('.');
  if (chunks.length!==3) throw new TypeError('not a compact packet');
  const [h,p,s]=chunks;
  const meta=JSON.parse(canonicalB64(h,1,256).toString('utf8'));
  if (!meta || typeof meta!=='object' || Array.isArray(meta)) throw new TypeError('invalid header');
  canonicalB64(meta.kid,32,32);
  if (h!==encode(header(meta.kid))) throw new TypeError('unsupported profile or noncanonical header');
  const payload=JSON.parse(canonicalB64(p,1,88_500).toString('utf8'));
  if (p!==encode(payload)) throw new TypeError('noncanonical payload');
  return {...fields(payload),kid:meta.kid, signature:canonicalB64(s,64,64), signed:input(h,p)};
}
/** Strict reading of a profile-3 proof; the signatures are not checked here. */
export function readHybridPacket(token) {
  if (typeof token!=='string' || token.length>MAX_HYBRID_PACKET) throw new TypeError('invalid packet');
  const chunks=token.split('.');
  if (chunks.length!==3) throw new TypeError('not a compact packet');
  const [h,p,s]=chunks;
  const meta=JSON.parse(canonicalB64(h,1,256).toString('utf8'));
  if (!meta || typeof meta!=='object' || Array.isArray(meta)) throw new TypeError('invalid header');
  canonicalB64(meta.kid,32,32);
  if (h!==encode(hybridHeader(meta.kid))) throw new TypeError('unsupported profile or noncanonical header');
  const payload=JSON.parse(canonicalB64(p,1,88_500).toString('utf8'));
  if (p!==encode(payload)) throw new TypeError('noncanonical payload');
  return {...fields(payload,3),kid:meta.kid,profile:3,
    signature:canonicalB64(s,HYBRID_SIGNATURE_BYTES,HYBRID_SIGNATURE_BYTES),signed:input(h,p)};
}
const typeOf = token => {
  if (typeof token!=='string') return null;
  const dot=token.indexOf('.');
  if (dot<1) return null;
  return JSON.parse(canonicalB64(token.slice(0,dot),1,256).toString('utf8'))?.typ;
};
// Reads profile 1, or profile 3 where the caller accepts it. The profile only selects the reader: the key that
// decides is the pinned one, and inspect refuses a proof whose profile differs from that key's.
function readLocal(token,allowHybrid) {
  return allowHybrid&&typeOf(token)===HYBRID_TYPE ? readHybridPacket(token) : readPacket(token);
}
export const result = (status,reason,fields={}) => ({status,reason,...fields});
/**
 * Profile 3 against pinned composite keys, without a store: the replay check stays with the caller. This is the
 * contract the native ports implement, built on the very checks of verifyPacket. findPin(kid) returns
 * {id, role, publicKey} or null. Any token that is not a profile-3 proof is malformed here.
 */
export function verifyHybridPinned(token,findPin,expected,now) {
  try { if (typeOf(token)!==HYBRID_TYPE) return result('refused','malformed'); } catch { return result('refused','malformed'); }
  const tx={pin:kid=>{const p=findPin(kid);return p?{id:p.id,role:p.role,raw:pinnedBytes(p.publicKey),keyStatus:'active',entityStatus:'active'}:null;}};
  return inspect(tx,token,expected,now,true);
}
// allowHybrid: on this path only the local stores (verifyPacket, enrollment by proofs, local presence) accept profile 3.
// The profile-1 path of managed realms, presence and recovery reads profile 1 alone; they accept profile 3 after their
// switch-over, through new-profile.mjs, when the pinned key is composite.
export function inspect(tx,token,expected,now,allowHybrid=false) {
  let p;
  try { p=readLocal(token,allowHybrid); } catch { return result('refused','malformed'); }
  const pin=tx.pin(p.kid);
  if (!pin) return result('not_established','unknown_signer');
  if (pin.keyStatus!=='active' || pin.entityStatus!=='active') return result('refused','inactive_signer');
  // The pinned key decides the profile: a composite key verifies only profile-3 proofs, an Ed25519 key only profile 1.
  // A weak key stored by an older release can never verify anything. This line refuses the mismatch before any
  // signature work; without it the mismatch is still refused below (a signature of the wrong length never verifies),
  // so removing it changes no verdict: it is kept so that the rule does not rest on a length detail.
  const hybridPin=pin.raw?.length===HYBRID_KEY_BYTES;
  if (hybridPin!==(p.profile===3)) return result('refused','invalid_signature');
  let key;
  try { key=pinnedKey(pin.raw); } catch { return result('refused','invalid_signature'); }
  const valid=hybridPin ? hybridVerify(key,p.signed,p.signature) : verify(null,p.signed,key,p.signature);
  if (!valid) return result('refused','invalid_signature');
  if (pin.id!==p.subject || pin.role!==p.role || p.subject!==expected.subject || p.role!==expected.role)
    return result('refused','unexpected_identity');
  if (p.purpose!==expected.purpose || p.audience!==expected.audience) return result('refused','wrong_context');
  if (now>=p.expiresAt || p.issuedAt>now+30_000) return result('refused','outside_validity_window');
  return result('accepted','verified',{proof:p});
}
export function validateExpected(expected) {
  identifier(expected.subject,'expected subject'); roleName(expected.role);
  identifier(expected.purpose,'expected purpose'); identifier(expected.audience,'expected audience');
}
export function verifyPacket(store,token,expected,{now=Date.now()}={}) {
  validateExpected(expected); millis(now);
  return withStore(store,tx=>{
    now=tx.clock(now);
    const note=verdict=>tx.record({kind:'packet',token,...expected},verdict,now);
    const v=inspect(tx,token,expected,now,true);
    if (v.status!=='accepted') return note(v);
    if (!tx.consume(v.proof,now)) return note(result('refused','already_received'));
    const {subject,role,purpose,audience,id,body}=v.proof;
    note(v);
    return result('accepted','verified',{subject,role,purpose,audience,id,body});
  });
}
