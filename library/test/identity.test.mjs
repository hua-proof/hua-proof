import {test} from 'node:test';
import assert from 'node:assert/strict';
import {createPublicKey} from 'node:crypto';
import {join} from 'node:path';
import {privateTestDir} from './helpers.mjs';
import {
  IdentityStore, createIdentity, signPacket, verifyPacket, approveEnrollment,
  proveEnrollment, enrollFromProofs, keyFingerprint, importEncryptedKey, exportEncryptedKey
} from '../src/index.mjs';

const T=1_800_000_000_000;
const bank=createIdentity({id:'atlas-bank',role:'service'});
const clone=createIdentity({id:bank.id,role:'service'});
const d1=createIdentity({id:'phone-a',role:'installation'});
const d2=createIdentity({id:'phone-b',role:'installation'});
const agent=createIdentity({id:'assistant-a',role:'agent'});
const ctx={subject:bank.id,role:'service',purpose:'bank-alert',audience:'phone-a'};
const alert=Buffer.from('Fictional bank statement available');
const signed=(actor=bank, patch={})=>signPacket(actor,{...ctx,now:T,body:alert,...patch});
function fixture(t) {
  const s=new IdentityStore();t.after(()=>s.close());s.enroll({...bank,allowEnrollment:true});return s;
}
const check=(s,token,expected=ctx,now=T)=>verifyPacket(s,token,expected,{now});
function edit(token,f) {
  const [h,p,s]=token.split('.');
  const array=JSON.parse(Buffer.from(p,'base64url'));
  f(array);
  return [h,Buffer.from(JSON.stringify(array)).toString('base64url'),s].join('.');
}
function enroll(s,x,issuer=bank,audience='onboarding') {
  const endorsement=approveEnrollment(issuer,{...x,audience,now:T});
  return enrollFromProofs(s,{endorsement,possession:proveEnrollment(x,endorsement,{audience,now:T}),issuer:issuer.id,audience,now:T});
}
test('unsolicited alert verifies with a pre-approved company key', t=>{
  const s=fixture(t);
  assert.deepEqual(check(s,signed()).body,alert);
});
test('imitated issuer using a new key stays unestablished',t=>{
  const s=fixture(t);const r=check(s,signed(clone));
  assert.deepEqual(r,{status:'not_established',reason:'unknown_signer'});
});
test('a changed message is refused and does not consume the original',t=>{
  const s=fixture(t);const token=signed();
  assert.equal(check(s,edit(token,p=>p[8]=Buffer.from('changed').toString('base64url'))).reason,'invalid_signature');
  assert.equal(check(s,token).status,'accepted');
});
test('the right signer cannot replay across audiences or purposes', t=>{
  const s=fixture(t);const token=signed();
  assert.equal(check(s,token,{...ctx,audience:'phone-b'}).reason,'wrong_context');
  assert.equal(check(s,token,{...ctx,purpose:'payment'}).reason,'wrong_context');
  assert.equal(check(s,token).status,'accepted');
  assert.equal(check(s,token).reason,'already_received');
});
test('expired, future, malformed and oversized proofs fail closed',t=>{
  const s=fixture(t);
  assert.equal(check(s,signed(bank,{ttlMs:1}),ctx,T+1).reason,'outside_validity_window');
  assert.equal(check(s,signed(bank,{now:T+60_001}),ctx,T+1).reason,'outside_validity_window');
  assert.equal(check(s,'a'.repeat(120_001),ctx,T+1).reason,'malformed');
  assert.throws(()=>signed(bank,{ttlMs:86_400_001}),/validity interval/);
});
test('forged algorithm label and noncanonical headers are refused',t=>{
  const s=fixture(t);const [,p,sig]=signed().split('.');
  const kid=keyFingerprint(bank.publicKey);
  const forged=Buffer.from(JSON.stringify({alg:'none',typ:'hua-proof-v1',kid})).toString('base64url');
  const duplicate=Buffer.from('{"alg":"Ed25519","alg":"Ed25519","typ":"hua-proof-v1","kid":"'+kid+'"}').toString('base64url');
  assert.equal(check(s,forged+'.'+p+'.'+sig).reason,'malformed');
  assert.equal(check(s,duplicate+'.'+p+'.'+sig).reason,'malformed');
});
test('accept maximum payload exactly and refuse one byte more',t=>{
  const s=fixture(t);const b=Buffer.alloc(65_536,77);
  assert.deepEqual(check(s,signed(bank,{body:b})).body,b);
  assert.throws(()=>signed(bank,{body:Buffer.alloc(65_537)}));
});
test('two installations and an agent enroll as distinct identities',t=>{
  const s=fixture(t);
  for(const p of [d1,d2,agent]) assert.equal(enroll(s,p).status,'accepted');
  assert.notEqual(keyFingerprint(d1.publicKey),keyFingerprint(d2.publicKey));
  assert.equal(s.get(agent.id).role,'agent');
  assert.equal(s.get(d2.id).issuer,bank.id);
});
test('a service endorsement alone cannot enroll; proof is bound to the exact endorsement',t=>{
  const s=fixture(t);const audience='onboarding';
  const first=approveEnrollment(bank,{...d1,audience,now:T});
  const second=approveEnrollment(bank,{...d1,audience,now:T});
  const proof=proveEnrollment(d1,first,{audience,now:T});
  assert.equal(enrollFromProofs(s,{endorsement:second,possession:proof,issuer:bank.id,audience,now:T}).reason,'wrong_endorsement');
  assert.equal(s.get(d1.id),null);
  const wrong=proveEnrollment(d2,first,{audience,now:T});
  assert.equal(enrollFromProofs(s,{endorsement:first,possession:wrong,issuer:bank.id,audience,now:T}).status,'not_established');
  assert.equal(enrollFromProofs(s,{endorsement:first,possession:proof,issuer:bank.id,audience,now:T}).status,'accepted');
  assert.equal(enrollFromProofs(s,{endorsement:first,possession:proof,issuer:bank.id,audience,now:T}).reason,'identity_already_registered');
});
test('a device cannot approve enrollment as a service or sign a bank notice',t=>{
  const s=fixture(t);assert.equal(enroll(s,d1).status,'accepted');
  assert.throws(()=>approveEnrollment(d1,{...d2,audience:'onboarding',now:T}),/service/);
  assert.equal(check(s,signed(d1)).reason,'unexpected_identity');
  const falseClaim={...d1,id:bank.id,role:'service'};
  assert.equal(check(s,signed(falseClaim)).reason,'unexpected_identity');
});
test('administrative rotation preserves role and ID, retires old key, and revocation blocks signing',t=>{
  const s=fixture(t);
  const next=createIdentity({id:bank.id,role:'service'});
  assert.throws(()=>s.rotate(bank.id,bank.publicKey),/different/);
  assert.equal(s.rotate(bank.id,next.publicKey).id,bank.id);
  assert.equal(check(s,signed()).reason,'inactive_signer');
  assert.equal(check(s,signed(next)).status,'accepted');
  assert.equal(s.revoke(bank.id),true);
  assert.equal(check(s,signed(next)).reason,'inactive_signer');
  assert.throws(()=>s.rotate(bank.id,bank.publicKey),/not active/);
});
test('rotation failure preserves the key; database rejects cross-identity key reuse',t=>{
  const s=fixture(t);s.enroll(d1);
  assert.throws(()=>s.rotate(bank.id,d1.publicKey));
  assert.equal(check(s,signed()).status,'accepted');
  assert.throws(()=>s.enroll({id:d2.id,role:'device',publicKey:d1.publicKey}));
  assert.equal(s.get(d2.id),null);
});
test('receipt survives restart and is shared between independent database connections',t=>{
  const {dir,keep}=privateTestDir(t,'identity-test-');const file=join(dir,'state.sqlite');
  const s=keep(new IdentityStore(file));s.enroll({...bank,allowEnrollment:true});const token=signed();
  const second=keep(new IdentityStore(file));
  try {
    assert.equal(check(s,token).status,'accepted');
    assert.equal(check(second,token).reason,'already_received');
  } finally {s.close();second.close();}
  const restarted=keep(new IdentityStore(file));
  try {
    assert.equal(check(restarted,token).reason,'already_received');
    // A small correction is judged at the latest observed time; a real rewind is refused.
    assert.equal(check(restarted,token,ctx,T-1).reason,'already_received');
    assert.throws(()=>check(restarted,token,ctx,T-30_001),/backwards/);
  } finally {restarted.close();}
});
test('a small backward clock step never makes an expired proof valid again',t=>{
  const s=fixture(t);
  const short=signed(bank,{ttlMs:1000});
  assert.equal(check(s,signed(bank,{audience:'other'}),{...ctx,audience:'other'},T+1000).status,'accepted');
  for(const at of [T+999,T+500,T])
    assert.equal(check(s,short,ctx,at).reason,'outside_validity_window',String(at));
  assert.throws(()=>check(s,short,ctx,T+1000-30_001),/backwards/);
});
test('encrypted private-key round trip with wrong passphrase refused',()=>{
  const p='long synthetic phrase for a test only';
  const file=exportEncryptedKey(bank.privateKey,p), fields=JSON.parse(file);
  assert.deepEqual([fields.format,fields.kdf,fields.n,fields.r,fields.p],['hua-proof-key-v1','scrypt',131072,8,1]);
  assert.equal(keyFingerprint(createPublicKey(importEncryptedKey(file,p))),keyFingerprint(bank.publicKey));
  assert.throws(()=>importEncryptedKey(file,'different incorrect passphrase'),/wrong passphrase or altered key file/);
  assert.throws(()=>exportEncryptedKey(bank.privateKey,'too short'),/passphrase too short/);
  // The file never chooses the cost of the derivation, upwards or downwards, and any alteration is detected.
  for(const patch of [{n:1024},{n:1_048_576},{r:1},{p:64},{kdf:'pbkdf2'},{format:'hua-proof-key-v2'}])
    assert.throws(()=>importEncryptedKey(JSON.stringify({...fields,...patch}),p),/unsupported encrypted key file/);
  assert.throws(()=>importEncryptedKey(JSON.stringify({...fields,extra:1}),p),/unsupported encrypted key file/);
  const flipped=Buffer.from(fields.data,'base64url');flipped[0]^=1;
  assert.throws(()=>importEncryptedKey(JSON.stringify({...fields,data:flipped.toString('base64url')}),p),/wrong passphrase or altered key file/);
  assert.notEqual(exportEncryptedKey(bank.privateKey,p),file,'salt and vector are fresh for each export');
});
test('the encrypted PEM of earlier releases is still read, and no other PEM reaches the decoder',()=>{
  const p='a long synthetic test passphrase';
  const pem=bank.privateKey.export({type:'pkcs8',format:'pem',cipher:'aes-256-cbc',passphrase:p});
  assert.equal(keyFingerprint(createPublicKey(importEncryptedKey(pem,p))),keyFingerprint(bank.publicKey));
  assert.throws(()=>importEncryptedKey(pem,'different incorrect passphrase'));
  // A file that asks for five million iterations is refused at once, without spending them.
  const der=Buffer.from(pem.replace(/-----[^-]+-----|\s/g,''),'base64');
  const costly=Buffer.concat([der.subarray(0,51),Buffer.from('02034c4b40','hex'),der.subarray(55)]);
  costly[2]+=1;costly[4]+=1;costly[17]+=1;costly[19]+=1;costly[32]+=1;
  const armour=b=>'-----BEGIN ENCRYPTED PRIVATE KEY-----\n'+b.toString('base64').replace(/(.{64})/g,'$1\n')+'\n-----END ENCRYPTED PRIVATE KEY-----\n';
  const started=Date.now();
  assert.throws(()=>importEncryptedKey(armour(costly),p),/unsupported encrypted key file/);
  assert.ok(Date.now()-started<200);
  const other=bank.privateKey.export({type:'pkcs8',format:'pem',cipher:'aes-128-cbc',passphrase:p});
  assert.throws(()=>importEncryptedKey(other,p),/unsupported encrypted key file/);
  assert.throws(()=>importEncryptedKey(bank.privateKey.export({type:'pkcs8',format:'pem'}),p),/unsupported encrypted key file/);
});
test('revoking the service cascades to identities enrolled by that service only',t=>{
  const s=fixture(t);assert.equal(enroll(s,d1).status,'accepted');s.enroll(d2);
  const own={subject:d1.id,role:d1.role,audience:'app',purpose:'device-status'};
  const proof=signPacket(d1,{...own,body:alert,now:T});
  s.revoke(bank.id);
  assert.equal(verifyPacket(s,proof,own,{now:T}).reason,'inactive_signer');
  assert.equal(s.get(d2.id).status,'active');
});
test('two simultaneous Node processes cannot accept the same notification',async t=>{
  const {execFile}=await import('node:child_process');
  const {promisify}=await import('node:util');
  const run=promisify(execFile);
  const {dir}=privateTestDir(t,'identity-parallel-');const file=join(dir,'state.sqlite');
  const a=new IdentityStore(file);a.enroll({...bank,allowEnrollment:true});a.close();
  const token=signed();
  const entry=new URL('../src/index.mjs',import.meta.url).href;
  const code='import {IdentityStore,verifyPacket} from '+JSON.stringify(entry)+'; const [path,token,context,at]=process.argv.slice(1);const s=new IdentityStore(path);console.log(verifyPacket(s,token,JSON.parse(context),{now:Number(at)}).reason);s.close();';
  const results=await Promise.all([0,1].map(()=>run(process.execPath,['--input-type=module','-e',code,file,token,JSON.stringify(ctx),String(T)])));
  assert.deepEqual(results.map(x=>x.stdout.trim()).sort(),['already_received','verified']);
});
test('a trusted notice-only service is not an enrollment authority by default',t=>{
  const s=new IdentityStore();t.after(()=>s.close());s.enroll(bank);
  assert.equal(check(s,signed()).status,'accepted');
  const audience='onboarding';
  const endorsement=approveEnrollment(bank,{...d1,audience,now:T});
  const possession=proveEnrollment(d1,endorsement,{audience,now:T});
  assert.equal(enrollFromProofs(s,{endorsement,possession,issuer:bank.id,audience,now:T}).reason,
    'issuer_not_authorized_for_enrollment');
  assert.equal(s.get(d1.id),null);
  assert.equal(typeof s.transaction,'undefined');
});
test('file-backed store requires private regular state and does not mutate unrelated SQLite databases',async t=>{
  const {lstatSync,chmodSync,symlinkSync,writeFileSync,readFileSync}=await import('node:fs');
  const {DatabaseSync}=await import('node:sqlite');
  const {dir}=privateTestDir(t,'identity-guard-');
  const regular=join(dir,'protected.sqlite');
  const s=new IdentityStore(regular);s.close();
  if(process.getuid) {
    assert.equal(lstatSync(regular).mode&0o777,0o600);
    chmodSync(regular,0o644);
    assert.throws(()=>new IdentityStore(regular),/private regular file/);
    chmodSync(regular,0o600);
  }
  const alias=join(dir,'alias.sqlite');symlinkSync(regular,alias);
  assert.throws(()=>new IdentityStore(alias),/private regular file/);
  const unrelated=join(dir,'unrelated.sqlite');writeFileSync(unrelated,'',{mode:0o600});
  const other=new DatabaseSync(unrelated);
  other.exec('CREATE TABLE unrelated(value TEXT); INSERT INTO unrelated VALUES (\'preserve\')');
  other.close();
  const original=readFileSync(unrelated);
  assert.throws(()=>new IdentityStore(unrelated),/unknown SQLite store/);
  assert.deepEqual(readFileSync(unrelated),original);
});
test('a directory another account can reach is refused on every platform, and so is an unverifiable platform',async t=>{
  const {execFileSync}=await import('node:child_process');
  const {chmodSync}=await import('node:fs');
  const {dir}=privateTestDir(t,'identity-open-');
  const path=join(dir,'state.sqlite');
  new IdentityStore(path).close();
  if(process.platform==='win32') {
    // Grant read access to "Everyone" (well-known SID, independent of the system language).
    execFileSync('icacls',[dir,'/grant','*S-1-1-0:(R)'],{stdio:'ignore'});
    assert.throws(()=>new IdentityStore(path),/private directory/);
    execFileSync('icacls',[dir,'/remove:g','*S-1-1-0'],{stdio:'ignore'});
  } else {
    chmodSync(dir,0o750);
    assert.throws(()=>new IdentityStore(path),/private directory/);
    chmodSync(dir,0o700);
  }
  new IdentityStore(path).close();
  const platform=Object.getOwnPropertyDescriptor(process,'platform');
  const getuid=process.getuid;
  Object.defineProperty(process,'platform',{...platform,value:'unverifiable-os'});
  process.getuid=undefined;
  try {
    assert.throws(()=>new IdentityStore(path),/cannot be verified/);
  } finally {Object.defineProperty(process,'platform',platform);process.getuid=getuid;}
});

test('weak, noncanonical or mixed-order Ed25519 public keys are refused before they can be pinned',async ()=>{
  const {toPublicKey:importKey,createIdentity:make,rawPublicKey:raw}=await import('../src/index.mjs');
  const P=(1n<<255n)-19n;
  const le=n=>{const b=Buffer.alloc(32);for(let i=0;i<32;i++){b[i]=Number(n&255n);n>>=8n;}return b;};
  const signed=n=>{const b=le(n);b[31]|=0x80;return b;};
  const weak={'identity point':le(1n),'order 2 point':le(P-1n),'order 4 point':Buffer.alloc(32),
    'noncanonical y = p':le(P),'noncanonical y = p + 1':le(P+1n),'x = 0 with sign bit':signed(1n),'not on the curve':le(2n)};
  for(const [label,bytes] of Object.entries(weak)) assert.throws(()=>importKey(bytes),/Ed25519 public key/,label);
  // Mixed order: a genuine key plus the order-2 point (x,y) -> (-x,-y).
  const good=raw(make({id:'x',role:'service'}).publicKey);
  let y=0n;for(let i=31;i>=0;i--) y=(y<<8n)|BigInt(good[i]);
  const sign=y>>255n; y&=(1n<<255n)-1n;
  const mixed=le((P-y)%P); if(sign===0n) mixed[31]|=0x80;
  assert.throws(()=>importKey(mixed),/not of prime order/,'genuine key plus a torsion point');
  assert.doesNotThrow(()=>importKey(good));
  // The forgery this closes: with the identity point as public key, R = B and s = 1 verify for any message.
  const {verify}=await import('node:crypto');
  const B=Buffer.from('5866666666666666666666666666666666666666666666666666666666666666','hex');
  const {createPublicKey}=await import('node:crypto');
  const raw1=createPublicKey({key:{kty:'OKP',crv:'Ed25519',x:le(1n).toString('base64url')},format:'jwk'});
  // OpenSSL 3.5.5 (Node.js 24.14) accepted this forgery; OpenSSL 3.5.10 (Node.js 24.24, the minimum since December 2026)
  // refuses it too (seen on 21 Dec 2026). The library refuses the key before any engine sees it, so its guarantee does
  // not rest on the version of the engine, nor on the engines of the ports.
  assert.equal(verify(null,Buffer.from('any message'),raw1,Buffer.concat([B,le(1n)])),false,'OpenSSL '+process.versions.openssl+' accepts the forgery');
  const store=new IdentityStore();
  try {assert.throws(()=>store.enroll({id:'gate-4',role:'service',publicKey:raw1}),/prime order/,'the library refuses to pin it');}
  finally {store.close();}
});
