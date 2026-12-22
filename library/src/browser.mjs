// This entry point has no Node imports. Use only from a trusted secure origin.
const enc = new TextEncoder();
const roles = new Set(['installation','device','agent']);
function id(value) {
  if(typeof value!=='string'||!/^[A-Za-z0-9][A-Za-z0-9._:/@-]{0,127}$/.test(value))
    throw new TypeError('invalid identifier');
  return value;
}
function b64(bytes) {
  let text='';
  for(let start=0;start<bytes.length;start+=8192)
    text+=String.fromCharCode(...bytes.subarray(start,start+8192));
  return btoa(text).replaceAll('+','-').replaceAll('/','_').replace(/=+$/,'');
}
function decode(s) {
  if(typeof s!=='string'||!s.length||!/^[A-Za-z0-9_-]+$/.test(s)) throw new TypeError('invalid base64url');
  const b=Uint8Array.from(atob(s.replaceAll('-','+').replaceAll('_','/')),x=>x.charCodeAt(0));
  if(b64(b)!==s) throw new TypeError('noncanonical base64url');
  return b;
}
const encode=value=>b64(enc.encode(JSON.stringify(value)));
// Profile 3 (RFC 10073, id-MLDSA65-Ed25519-SHA512): the same bytes as src/hybrid.mjs, built with WebCrypto alone.
const PREFIX=enc.encode('CompositeAlgorithmSignatures2025'), LABEL=enc.encode('COMPSIG-MLDSA65-Ed25519-SHA512');
const CONTEXT=enc.encode('hua-proof-v3'), ML_KEY=1952, ML_SIG=3309;
const ML={name:'ML-DSA-65'};
const composite=identity=>identity?.profile===3;
const concat=(...parts)=>{
  const out=new Uint8Array(parts.reduce((n,p)=>n+p.length,0));let at=0;
  for(const p of parts) {out.set(p,at);at+=p.length;}
  return out;
};
/**
 * Creates a browser identity whose private keys can never leave WebCrypto. profile 1 (default): one Ed25519 key.
 * profile 3: an ML-DSA-65 key and an Ed25519 key, and every proof carries both signatures (RFC 10073); it needs a
 * WebCrypto that implements ML-DSA-65 with a signing context.
 */
export async function createBrowserIdentity({id:subject,role='installation',profile=1},webcrypto=globalThis.crypto) {
  id(subject);if(!roles.has(role)) throw new TypeError('invalid browser identity role');
  if(profile!==1&&profile!==3) throw new TypeError('a browser identity has profile 1 (Ed25519) or profile 3 (composite)');
  const classical=await webcrypto.subtle.generateKey('Ed25519',false,['sign','verify']);
  if(profile===1) return {id:subject,role,privateKey:classical.privateKey,publicKey:classical.publicKey};
  let post;
  try {post=await webcrypto.subtle.generateKey(ML,false,['sign','verify']);}
  catch {throw new Error('this WebCrypto does not implement ML-DSA-65: profile 3 is unavailable here');}
  return {id:subject,role,profile:3,privateKey:{mldsa65:post.privateKey,ed25519:classical.privateKey},
    publicKey:{mldsa65:post.publicKey,ed25519:classical.publicKey}};
}
async function publicBytes(identity,webcrypto) {
  if(!composite(identity)) return new Uint8Array(await webcrypto.subtle.exportKey('raw',identity.publicKey));
  const post=new Uint8Array(await webcrypto.subtle.exportKey('raw-public',identity.publicKey.mldsa65));
  if(post.length!==ML_KEY) throw new TypeError('unexpected ML-DSA-65 public key');
  return concat(post,new Uint8Array(await webcrypto.subtle.exportKey('raw',identity.publicKey.ed25519)));
}
/** The public key to enroll: 32 bytes (profile 1) or the 1,984-byte composite key of RFC 10073 (profile 3), base64url. */
export async function browserPublicKey(identity,webcrypto=globalThis.crypto) {
  return b64(await publicBytes(identity,webcrypto));
}
// RFC 10073, section 3.2: M' = Prefix || Label || len(ctx) || ctx || SHA-512(M), signed by both keys; both checked.
async function compositeSignature(identity,input,webcrypto) {
  const m=concat(PREFIX,LABEL,new Uint8Array([CONTEXT.length]),CONTEXT,new Uint8Array(await webcrypto.subtle.digest('SHA-512',input)));
  const post=new Uint8Array(await webcrypto.subtle.sign({...ML,context:LABEL},identity.privateKey.mldsa65,m));
  const classical=new Uint8Array(await webcrypto.subtle.sign('Ed25519',identity.privateKey.ed25519,m));
  const valid=post.length===ML_SIG&&await webcrypto.subtle.verify({...ML,context:LABEL},identity.publicKey.mldsa65,post,m)&&
    await webcrypto.subtle.verify('Ed25519',identity.publicKey.ed25519,classical,m);
  if(!valid) throw new TypeError('mismatched key pair');
  return concat(post,classical);
}
export async function signBrowserPacket(identity,{purpose,audience,body,now=Date.now(),ttlMs=300_000},webcrypto=globalThis.crypto) {
  id(identity.id);id(purpose);id(audience);
  const privateKeys=composite(identity)?[identity.privateKey?.mldsa65,identity.privateKey?.ed25519]:[identity.privateKey];
  if(!roles.has(identity.role)||privateKeys.some(k=>k?.extractable!==false))
    throw new TypeError('non-extractable installation, device or agent key required');
  if(!(body instanceof Uint8Array)||body.length<1||body.length>65_536 ||
    !Number.isSafeInteger(now)||now<0||!Number.isSafeInteger(ttlMs)||ttlMs<1||ttlMs>86_400_000||
    !Number.isSafeInteger(now+ttlMs)) throw new TypeError('invalid body or validity interval');
  const immutableBody=b64(new Uint8Array(body));
  const kid=b64(new Uint8Array(await webcrypto.subtle.digest('SHA-256',await publicBytes(identity,webcrypto))));
  const three=composite(identity);
  const h=encode(three?{alg:'MLDSA65-Ed25519-SHA512',typ:'hua-proof-v3',kid}:{alg:'Ed25519',typ:'hua-proof-v1',kid});
  const p=encode([three?3:1,identity.id,identity.role,purpose,audience,
    b64(webcrypto.getRandomValues(new Uint8Array(24))),now,now+ttlMs,immutableBody]);
  const input=enc.encode(h+'.'+p);
  if(three) return h+'.'+p+'.'+b64(await compositeSignature(identity,input,webcrypto));
  const signed=await webcrypto.subtle.sign('Ed25519',identity.privateKey,input);
  if(!await webcrypto.subtle.verify('Ed25519',identity.publicKey,signed,input)) throw new TypeError('mismatched key pair');
  return h+'.'+p+'.'+b64(new Uint8Array(signed));
}
export async function proveBrowserEnrollment(identity,endorsement,{audience,now=Date.now()}={},webcrypto=globalThis.crypto) {
  if(typeof endorsement!=='string'||endorsement.length>120_000) throw new TypeError('invalid endorsement');
  const hash=b64(new Uint8Array(await webcrypto.subtle.digest('SHA-256',enc.encode(endorsement))));
  return signBrowserPacket(identity,{purpose:'identity-possession-v1',audience,body:enc.encode(hash),now},webcrypto);
}
export async function signBrowserDeviceBinding(identity,request,{now=Date.now()}={},webcrypto=globalThis.crypto) {
  if(identity.role!=='installation' && identity.role!=='device') throw new TypeError('device role required');
  if(typeof request.devicePayload!=='string'||request.devicePayload.length>1368) throw new TypeError('invalid payload');
  return signBrowserPacket(identity,{purpose:'identity-local-verification-v1',audience:request.audience,
    body:decode(request.devicePayload),now,ttlMs:120_000},webcrypto);
}
export async function openBrowserIdentityVault({name='hua-proof',indexedDB=globalThis.indexedDB,webcrypto=globalThis.crypto}={}) {
  if(!indexedDB) throw new Error('IndexedDB unavailable');
  const db=await new Promise((resolve,reject)=>{
    const req=indexedDB.open(name,1);
    req.onupgradeneeded=()=>req.result.createObjectStore('identities',{keyPath:'id'});
    req.onerror=()=>reject(req.error);
    req.onblocked=()=>reject(new Error('identity vault unavailable'));
    req.onsuccess=()=>resolve(req.result);
  });
  db.onversionchange=()=>db.close();
  function run(mode,operation) {
    return new Promise((resolve,reject)=>{
      const tx=db.transaction('identities',mode);
      const req=operation(tx.objectStore('identities'));
      tx.oncomplete=()=>resolve(req.result);
      tx.onabort=()=>reject(tx.error??new Error('identity vault transaction aborted'));
      tx.onerror=()=>reject(tx.error??req.error);
    });
  }
  return Object.freeze({
    async create(opts) {
      const identity=await createBrowserIdentity(opts,webcrypto);
      await run('readwrite',store=>store.add(identity));return identity;
    },
    async get(subject) {id(subject);return (await run('readonly',store=>store.get(subject)))??null;},
    close(){db.close();}
  });
}
function serialized(credential,registration) {
  if(!credential) throw new Error('no browser credential returned');
  if(typeof credential.toJSON==='function') return credential.toJSON();
  const r=credential.response, bytes=x=>b64(new Uint8Array(x));
  return {id:credential.id,rawId:bytes(credential.rawId),type:credential.type,
    clientExtensionResults:credential.getClientExtensionResults(),
    response:registration ? {clientDataJSON:bytes(r.clientDataJSON),attestationObject:bytes(r.attestationObject),
      transports:r.getTransports?.()} : {clientDataJSON:bytes(r.clientDataJSON),authenticatorData:bytes(r.authenticatorData),
      signature:bytes(r.signature),userHandle:r.userHandle?bytes(r.userHandle):undefined}};
}
const descriptors = list=>list?.map(x=>({...x,id:decode(x.id)}));
export async function startBrowserRegistration(options,{credentials=globalThis.navigator?.credentials,signal}={}) {
  if(!credentials) throw new Error('WebAuthn unavailable');
  const publicKey={...options,challenge:decode(options.challenge),user:{...options.user,id:decode(options.user.id)},
    excludeCredentials:descriptors(options.excludeCredentials)};
  return serialized(await credentials.create({publicKey,signal}),true);
}
export async function startBrowserVerification(options,{credentials=globalThis.navigator?.credentials,signal}={}) {
  if(!credentials) throw new Error('WebAuthn unavailable');
  const publicKey={...options,challenge:decode(options.challenge),allowCredentials:descriptors(options.allowCredentials)};
  return serialized(await credentials.get({publicKey,signal}),false);
}

export async function proveBrowserManagedRecovery(identity,challenge,webcrypto=globalThis.crypto) {
  if(identity.id!==challenge.subject||identity.role!==challenge.role) throw new TypeError('identity does not match recovery challenge');
  if(typeof challenge.digest!=='string'||challenge.digest.length!==43) throw new TypeError('invalid challenge digest');
  return signBrowserPacket(identity,{audience:challenge.realm,purpose:'managed-recovery-possession-v1',
    body:enc.encode(challenge.digest),now:challenge.issuedAt,ttlMs:challenge.expiresAt-challenge.issuedAt},webcrypto);
}

export async function signBrowserManagedPacket(identity,{realm,audience,...input},webcrypto=globalThis.crypto) {
  id(realm);id(audience);
  const scope=b64(new Uint8Array(await webcrypto.subtle.digest('SHA-256',enc.encode(JSON.stringify([realm,audience])))));
  return signBrowserPacket(identity,{...input,audience:'managed-v1:'+scope},webcrypto);
}
