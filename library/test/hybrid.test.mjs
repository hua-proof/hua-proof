// Profile 3: one proof, two signatures (ML-DSA-65 and Ed25519) combined as RFC 10073 defines id-MLDSA65-Ed25519-SHA512.
// The official vector of RFC 10073 is replayed through the library's own code; then every refusal the profile promises.
import {test} from 'node:test';
import assert from 'node:assert/strict';
import {createHash,createPrivateKey,generateKeyPairSync,sign} from 'node:crypto';
import {readFileSync} from 'node:fs';
import {
  IdentityStore, createIdentity, createHybridIdentity, exportHybridPublicKey, importHybridPublicKey, hybridFingerprint,
  signPacket, signHybridPacket, signHybridPacketWithProvider, verifyPacket, exportEncryptedKey, importEncryptedKey, importEncryptedHybridKey,
  approveEnrollment, proveEnrollment, enrollFromProofs, keyFingerprint, verifyJournalExport
} from '../src/index.mjs';
import {HYBRID_CONTEXT,hybridKeyFromBytes,hybridKid,hybridSign,hybridVerify,publicHalves,representative} from '../src/hybrid.mjs';
import {inspect} from '../src/proof.mjs';

const RFC_SHA256='669c618d68958b62283116f413843f4552d9994397340101878bb51b16c7b438';
const rfcBytes=readFileSync(new URL('vectors-real/rfc10073/mldsa65-ed25519.json',import.meta.url));
const R=JSON.parse(rfcBytes.toString('utf8'));
const b64=s=>Buffer.from(s,'base64');
const der=(tag,body)=>Buffer.concat([Buffer.from([tag,body.length]),body]);
const rfcPrivate=()=>{const sk=b64(R.privateKey);return {
  mldsa65:createPrivateKey({key:der(0x30,Buffer.concat([Buffer.from('020100300b0609608648016503040312','hex'),der(0x04,der(0x80,sk.subarray(0,32)))])),format:'der',type:'pkcs8'}),
  ed25519:createPrivateKey({key:der(0x30,Buffer.concat([Buffer.from('020100300506032b6570','hex'),der(0x04,der(0x04,sk.subarray(32)))])),format:'der',type:'pkcs8'})};};

test('RFC 10073: the extract is the one written by the extraction tool',()=>{
  assert.equal(createHash('sha256').update(rfcBytes).digest('hex'),RFC_SHA256,'test/vectors-real/rfc10073/mldsa65-ed25519.json changed');
  assert.equal(R.algorithm,'id-MLDSA65-Ed25519-SHA512');
});
test('RFC 10073: both official signatures verify through the library, each only under its own context',()=>{
  const key=hybridKeyFromBytes(b64(R.publicKey)), m=b64(R.message), ctx=b64(R.context), empty=Buffer.alloc(0);
  assert.ok(hybridVerify(key,m,b64(R.signature),empty),'signature over the empty context');
  assert.ok(hybridVerify(key,m,b64(R.signatureWithContext),ctx),'signature over the given context');
  assert.equal(hybridVerify(key,m,b64(R.signature),ctx),false);
  assert.equal(hybridVerify(key,m,b64(R.signatureWithContext),empty),false);
  assert.equal(hybridVerify(key,Buffer.concat([m,Buffer.from([0])]),b64(R.signature),empty),false,'another message');
  assert.equal(hybridVerify(key,m,b64(R.signature)),false,'the profile context of the library is never the empty one');
});
test('RFC 10073: the composite private key gives the composite public key, and signs what the public key verifies',()=>{
  const priv=rfcPrivate(), pub=hybridKeyFromBytes(b64(R.publicKey)), m=b64(R.message);
  const s=hybridSign(priv,m,Buffer.alloc(0));
  assert.equal(s.length,3373);
  assert.ok(hybridVerify(pub,m,s,Buffer.alloc(0)));
  const exported=exportHybridPublicKey(pub);
  assert.equal(exported,b64(R.publicKey).toString('base64url'),'the serialization is the one of RFC 10073, section 4.1');
  assert.equal(hybridKid(pub),createHash('sha256').update(b64(R.publicKey)).digest('base64url'));
});

const T=1_800_000_000_000;
const ctx={role:'agent',purpose:'order',audience:'shop'};
const body=Buffer.from('fictional order 17');
const expect=who=>({subject:who.id,...ctx});
const signed=(who,patch={})=>signHybridPacket(who,{purpose:ctx.purpose,audience:ctx.audience,body,now:T,...patch});
function store(t,...ids) {const s=new IdentityStore(':memory:');t.after(()=>s.close());for(const x of ids) s.enroll({id:x.id,role:x.role,publicKey:x.publicKey});return s;}
const parts=token=>token.split('.');
const withSignature=(token,sig)=>parts(token).slice(0,2).join('.')+'.'+Buffer.from(sig).toString('base64url');
const signatureOf=token=>Buffer.from(parts(token)[2],'base64url');

test('a profile-3 proof is accepted once, with its body, and refused when replayed',t=>{
  const a=createHybridIdentity({id:'agent-a',role:'agent'}), s=store(t,a), token=signed(a);
  assert.equal(JSON.parse(Buffer.from(parts(token)[0],'base64url')).typ,'hua-proof-v3');
  const ok=verifyPacket(s,token,expect(a),{now:T});
  assert.equal(ok.status,'accepted');assert.equal(ok.body.toString(),body.toString());
  assert.equal(verifyPacket(s,token,expect(a),{now:T+1}).reason,'already_received');
});
test('either signature altered, removed, swapped or taken from profile 1: the proof is refused',t=>{
  const a=createHybridIdentity({id:'agent-a',role:'agent'}), s=store(t,a);
  const flip=(token,at)=>{const sig=signatureOf(token);sig[at]^=1;return withSignature(token,sig);};
  assert.equal(verifyPacket(s,flip(signed(a),10),expect(a),{now:T}).reason,'invalid_signature','post-quantum half altered');
  assert.equal(verifyPacket(s,flip(signed(a),3309+10),expect(a),{now:T}).reason,'invalid_signature','classical half altered');
  const sig=signatureOf(signed(a));
  assert.equal(verifyPacket(s,withSignature(signed(a),sig.subarray(0,3309)),expect(a),{now:T}).reason,'malformed','classical half removed');
  assert.equal(verifyPacket(s,withSignature(signed(a),sig.subarray(3309)),expect(a),{now:T}).reason,'malformed','post-quantum half removed');
  const swapped=Buffer.concat([sig.subarray(3309),sig.subarray(0,3309)]);
  assert.equal(verifyPacket(s,withSignature(signed(a),swapped),expect(a),{now:T}).reason,'invalid_signature','halves swapped');
  const token=signed(a), one=sign(null,Buffer.from(parts(token).slice(0,2).join('.')),a.privateKey.ed25519);
  assert.equal(verifyPacket(s,withSignature(token,Buffer.concat([signatureOf(token).subarray(0,3309),one])),expect(a),{now:T}).reason,
    'invalid_signature','an Ed25519 signature of the bytes themselves, without the RFC 10073 representative');
});
test('the pinned key decides the profile: no downgrade to one signature, no profile-3 proof for an Ed25519 key',t=>{
  const a=createHybridIdentity({id:'agent-a',role:'agent'}), c=createIdentity({id:'agent-c',role:'agent'}), s=store(t,a,c);
  // A profile-1 proof signed by the classical half alone, naming the composite key.
  const v1=signPacket({id:a.id,role:a.role,publicKey:a.publicKey.ed25519,privateKey:a.privateKey.ed25519},{...ctx,body,now:T});
  const [h1,p1,s1]=parts(v1), naming=JSON.parse(Buffer.from(h1,'base64url'));naming.kid=hybridFingerprint(a.publicKey);
  assert.equal(verifyPacket(s,[Buffer.from(JSON.stringify(naming)).toString('base64url'),p1,s1].join('.'),expect(a),{now:T}).reason,'invalid_signature');
  assert.equal(verifyPacket(s,v1,expect(a),{now:T}).reason,'unknown_signer','the classical half alone is not an identity');
  // A profile-3 proof that names an Ed25519 key.
  const v3=signed(a), [h3,p3,s3]=parts(v3), other=JSON.parse(Buffer.from(h3,'base64url'));other.kid=keyFingerprint(c.publicKey);
  assert.equal(verifyPacket(s,[Buffer.from(JSON.stringify(other)).toString('base64url'),p3,s3].join('.'),expect(c),{now:T}).reason,'invalid_signature');
  // Profile 1 is untouched for an Ed25519 identity.
  assert.equal(verifyPacket(s,signPacket(c,{...ctx,body,now:T}),expect(c),{now:T}).status,'accepted');
});
test('the signatures are bound to this profile by the RFC 10073 context: a composite signature for another use is refused',t=>{
  const a=createHybridIdentity({id:'agent-a',role:'agent'}), s=store(t,a), token=signed(a);
  const bytes=Buffer.from(parts(token).slice(0,2).join('.'),'ascii');
  assert.ok(hybridVerify(a.publicKey,bytes,signatureOf(token),HYBRID_CONTEXT));
  const elsewhere=hybridSign(a.privateKey,bytes,Buffer.alloc(0));
  assert.equal(verifyPacket(s,withSignature(token,elsewhere),expect(a),{now:T}).reason,'invalid_signature');
  assert.equal(HYBRID_CONTEXT.toString(),'hua-proof-v3');
  assert.equal(representative(bytes).subarray(0,32).toString(),'CompositeAlgorithmSignatures2025');
});
test('identity, context and time are checked as for profile 1',t=>{
  const a=createHybridIdentity({id:'agent-a',role:'agent'}), s=store(t,a);
  assert.equal(verifyPacket(s,signed(a),{...expect(a),purpose:'other'},{now:T}).reason,'wrong_context');
  assert.equal(verifyPacket(s,signed(a),{...expect(a),subject:'agent-b'},{now:T}).reason,'unexpected_identity');
  assert.equal(verifyPacket(s,signed(a,{ttlMs:1000}),expect(a),{now:T+1000}).reason,'outside_validity_window');
  const stranger=createHybridIdentity({id:'agent-a',role:'agent'});
  assert.equal(verifyPacket(s,signed(stranger),expect(a),{now:T}).reason,'unknown_signer');
  s.revoke(a.id);
  assert.equal(verifyPacket(s,signed(a),expect(a),{now:T}).reason,'inactive_signer');
});
// Profile 3 reaches managed realms, presence and recovery only through the switch-over (agility.test.mjs): their
// profile-1 path, used before it, reads profile 1 alone.
test('before a switch-over, managed realms, presence and recovery read profile 1 alone',t=>{
  const a=createHybridIdentity({id:'agent-a',role:'agent'});
  assert.equal(inspect({pin:()=>({id:a.id,role:a.role,raw:Buffer.from(exportHybridPublicKey(a.publicKey),'base64url'),keyStatus:'active',entityStatus:'active'})},
    signed(a),expect(a),T).reason,'malformed');
  assert.equal(inspect({pin:()=>({id:a.id,role:a.role,raw:Buffer.from(exportHybridPublicKey(a.publicKey),'base64url'),keyStatus:'active',entityStatus:'active'})},
    signed(a),expect(a),T,true).status,'accepted');
});
test('a composite key is read strictly: wrong length, non-canonical text, weak Ed25519 half',()=>{
  const a=createHybridIdentity({id:'agent-a',role:'agent'}), text=exportHybridPublicKey(a.publicKey);
  assert.deepEqual(hybridKid(importHybridPublicKey(text)),hybridFingerprint(a.publicKey));
  assert.throws(()=>importHybridPublicKey(text.slice(0,-4)));
  assert.throws(()=>importHybridPublicKey(text+'A'));
  const raw=Buffer.from(text,'base64url');raw.fill(0,1952);raw[1952]=1;   // the identity point: small order
  assert.throws(()=>importHybridPublicKey(raw.toString('base64url')),/weak Ed25519/);
  assert.throws(()=>exportHybridPublicKey({mldsa65:a.publicKey.mldsa65,ed25519:generateKeyPairSync('ed448').publicKey}));
});
test('every refusal of the composite module names its own cause',()=>{
  const a=createHybridIdentity({id:'agent-a',role:'agent'}), c=createIdentity({id:'c',role:'agent'});
  const fake={type:'public',asymmetricKeyType:'ml-dsa-65',export:()=>Buffer.alloc(1974)};
  assert.throws(()=>exportHybridPublicKey({mldsa65:fake,ed25519:a.publicKey.ed25519}),/ML-DSA-65 and Ed25519 public keys required/,'an object that only looks like a key');
  assert.throws(()=>exportHybridPublicKey({mldsa65:a.publicKey.mldsa65,ed25519:generateKeyPairSync('ed448').publicKey}),/ML-DSA-65 and Ed25519 public keys required/);
  assert.throws(()=>hybridKeyFromBytes(Buffer.alloc(100)),/invalid composite public key length/);
  assert.throws(()=>signHybridPacket({...a,privateKey:c.privateKey},{...ctx,body,now:T}),/private keys required/);
  assert.throws(()=>hybridSign({mldsa65:a.privateKey.mldsa65,ed25519:c.publicKey},Buffer.from('x')),/private keys required/);
  assert.throws(()=>hybridSign(a.privateKey,Buffer.from('x'),Buffer.alloc(256)),/invalid message or context/,'RFC 10073: a context is at most 255 bytes');
  assert.throws(()=>hybridSign(a.privateKey,'x'),/invalid message or context/);
});
test('external signers: both results are verified before a proof leaves the library',async t=>{
  const a=createHybridIdentity({id:'agent-a',role:'agent'}), s=store(t,a), other=createHybridIdentity({id:'x',role:'agent'});
  const good={mldsa65:(m,c)=>sign(null,m,{key:a.privateKey.mldsa65,context:c}),ed25519:m=>sign(null,m,a.privateKey.ed25519)};
  const token=await signHybridPacketWithProvider({id:a.id,role:a.role,publicKey:a.publicKey,sign:good},{...ctx,body,now:T});
  assert.equal(verifyPacket(s,token,expect(a),{now:T}).status,'accepted');
  const bad=[
    {...good,ed25519:m=>sign(null,m,other.privateKey.ed25519)},
    {...good,mldsa65:m=>sign(null,m,a.privateKey.mldsa65)},          // ignores the context it is given
    {...good,mldsa65:(m,c)=>sign(null,m,{key:other.privateKey.mldsa65,context:c})},
  ];
  for(const signer of bad)
    await assert.rejects(signHybridPacketWithProvider({id:a.id,role:a.role,publicKey:a.publicKey,sign:signer},{...ctx,body,now:T}),/did not sign/);
  await assert.rejects(signHybridPacketWithProvider({id:a.id,role:a.role,publicKey:a.publicKey,sign:good.ed25519},{...ctx,body,now:T}),/two signing providers/);
  assert.throws(()=>signHybridPacket({...a,privateKey:other.privateKey},{...ctx,body,now:T}),/mismatched key pair/);
});
test('a composite private key is saved encrypted (RFC 10073 form: seed then Ed25519 key) and read back',()=>{
  const a=createHybridIdentity({id:'agent-a',role:'agent'}), pass='correct horse battery staple';
  const file=exportEncryptedKey(a.privateKey,pass), f=JSON.parse(file);
  assert.equal(f.format,'hua-proof-hybrid-key-v1');
  assert.equal(Buffer.from(f.data,'base64url').length,64);
  const back=importEncryptedHybridKey(file,pass);
  assert.ok(hybridVerify(a.publicKey,Buffer.from('x'),hybridSign(back,Buffer.from('x'))));
  assert.equal(exportHybridPublicKey(publicHalves(back)),exportHybridPublicKey(a.publicKey));
  assert.throws(()=>importEncryptedHybridKey(file,'another long passphrase'),/wrong passphrase/);
  assert.throws(()=>importEncryptedKey(file,pass),/unsupported encrypted key file/,'each reader takes its own format only');
  assert.throws(()=>importEncryptedKey(JSON.stringify({...f,format:'hua-proof-key-v1'}),pass),/wrong passphrase or altered/,'the format is bound to the cipher');
  const one=createIdentity({id:'b',role:'agent'}), g=JSON.parse(exportEncryptedKey(one.privateKey,pass));
  assert.throws(()=>importEncryptedHybridKey(JSON.stringify(g),pass),/unsupported encrypted key file/);
  assert.throws(()=>importEncryptedHybridKey(JSON.stringify({...g,format:'hua-proof-hybrid-key-v1'}),pass),/wrong passphrase or altered/);
});
test('no key reuse (RFC 10073, 9.3): a key or a half already known to the store is refused, in every direction',t=>{
  const a=createHybridIdentity({id:'agent-a',role:'agent'}), c=createIdentity({id:'agent-c',role:'agent'}), s=store(t,a,c);
  const fresh=createHybridIdentity({id:'n',role:'agent'}).publicKey, freshEd=createIdentity({id:'n',role:'agent'}).publicKey;
  assert.throws(()=>s.enroll({id:'n1',role:'agent',publicKey:a.publicKey.ed25519}),/already used/,'the classical half alone');
  assert.throws(()=>s.enroll({id:'n2',role:'agent',publicKey:{mldsa65:fresh.mldsa65,ed25519:c.publicKey}}),/already used/,'an Ed25519 key inside a composite');
  assert.throws(()=>s.enroll({id:'n3',role:'agent',publicKey:{mldsa65:a.publicKey.mldsa65,ed25519:freshEd}}),/already used/,'the post-quantum half again');
  assert.throws(()=>s.rotate(c.id,{mldsa65:fresh.mldsa65,ed25519:c.publicKey}),/already used/,'rotation that keeps the classical key');
  assert.equal(s.get('n1'),null,'nothing written by a refused enrollment');
  assert.equal(verifyPacket(s,signPacket(c,{...ctx,body,now:T}),expect(c),{now:T}).status,'accepted','the refused rotation changed nothing');
});
test('an Ed25519 identity moves to profile 3 by rotation: its old key stops, its new proofs carry two signatures',t=>{
  const c=createIdentity({id:'agent-c',role:'agent'}), s=store(t,c), old=signPacket(c,{...ctx,body,now:T});
  const next=createHybridIdentity({id:c.id,role:c.role});
  s.rotate(c.id,next.publicKey);
  assert.equal(verifyPacket(s,old,expect(c),{now:T}).reason,'inactive_signer');
  assert.equal(verifyPacket(s,signed(next),expect(c),{now:T}).status,'accepted');
  assert.equal(s.get(c.id).status,'active');
});
test('enrollment by proofs works with composite keys on either side',t=>{
  const T0=T, aud='enrol-desk';
  const pairs=[[createHybridIdentity,createHybridIdentity],[createIdentity,createHybridIdentity],[createHybridIdentity,createIdentity]];
  for(const [i,[makeService,makeCandidate]] of pairs.entries()) {
    const service=makeService({id:'svc-'+i,role:'service'}), s=new IdentityStore(':memory:');t.after(()=>s.close());
    s.enroll({id:service.id,role:'service',publicKey:service.publicKey,allowEnrollment:true});
    const candidate=makeCandidate({id:'dev-'+i,role:'device'});
    const endorsement=approveEnrollment(service,{id:candidate.id,role:'device',publicKey:candidate.publicKey,audience:aud,now:T0});
    const possession=proveEnrollment(candidate,endorsement,{audience:aud,now:T0});
    const r=enrollFromProofs(s,{endorsement,possession,issuer:service.id,audience:aud,now:T0});
    assert.equal(r.reason,'enrolled','case '+i);
    const proof=(candidate.publicKey.mldsa65?signHybridPacket:signPacket)(candidate,{...ctx,body,now:T0});
    assert.equal(verifyPacket(s,proof,{subject:candidate.id,role:'device',purpose:ctx.purpose,audience:ctx.audience},{now:T0}).status,'accepted','case '+i);
  }
});
test('the journal records profile 3 and its export still verifies',t=>{
  const a=createHybridIdentity({id:'agent-a',role:'agent'}), s=store(t,a), holder=createIdentity({id:'holder',role:'service'});
  verifyPacket(s,signed(a),expect(a),{now:T});
  const [line]=s.journal.entries();
  assert.equal(line.profile,3);assert.equal(line.kid,hybridFingerprint(a.publicKey));assert.equal(line.reason,'verified');
  const anchor={checkpoint:s.journal.checkpoint(holder,{now:T+5}),publicKey:holder.publicKey};
  assert.equal(verifyJournalExport(s.journal.export(),anchor).status,'intact');
  assert.equal(s.journal.recordIssued(signed(a),{now:T}).profile,3);
});
