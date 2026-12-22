// Generates vectors/conformance-v1.json: the cross-language contract every port must satisfy.
// Every expected verdict is produced by running the reference implementation, never written by hand.
// All keys below are deliberately public synthetic test material.
import {createPrivateKey,createPublicKey} from 'node:crypto';
import {writeFileSync} from 'node:fs';
import {
  IdentityStore,keyFingerprint,rawPublicKey,signPacket,verifyPacket,configureTrustRealm,createTrustDocument,
  signTrustDocument,applyTrustSnapshot,signManagedPacket,verifyManagedPacket,createMigrationIdentity,
  exportMigrationPublicKey,toPublicKey,createHybridIdentity,exportHybridPublicKey,hybridFingerprint,signHybridPacket
} from '../src/index.mjs';
import {sign as edSign} from 'node:crypto';
import {verifyHybridPinned} from '../src/proof.mjs';
import {hybridSign} from '../src/hybrid.mjs';
import {managedAudience} from '../src/trust.mjs';
import {signPQ,verifyPQ,pqFingerprint} from '../src/pq.mjs';

const T=1_800_000_000_000;
const b64=x=>Buffer.from(x).toString('base64url');
function seeded(id,role,n) {
  const privateKey=createPrivateKey({type:'pkcs8',format:'der',key:Buffer.concat([
    Buffer.from('302e020100300506032b657004220420','hex'),Buffer.alloc(32,n)])});
  return {id,role,privateKey,publicKey:createPublicKey(privateKey),seed:Buffer.alloc(32,n)};
}
const describe=k=>({id:k.id,role:k.role,seed:b64(k.seed),publicKey:b64(rawPublicKey(k.publicKey)),kid:keyFingerprint(k.publicKey)});
const nonceOf=n=>b64(Buffer.alloc(24,n));
function editPayload(token,f) {
  const [h,p,s]=token.split('.'); const a=JSON.parse(Buffer.from(p,'base64url')); f(a);
  return [h,b64(JSON.stringify(a)),s].join('.');
}

// ---- 1. Ed25519 identities and deterministic signing (Ed25519 signatures are deterministic)
const issuer=seeded('atlas-synthetic','service',7), stranger=seeded('atlas-synthetic','service',8);
const device=seeded('device-a','installation',9), retired=seeded('old-device','device',10);
const signing=[
  {signer:'atlas-synthetic',input:{purpose:'door-command',audience:'lock-17',body:b64('open:gate-2'),now:T,ttlMs:60_000,id:nonceOf(1)}},
  {signer:'device-a',input:{purpose:'telemetry',audience:'control-room',body:b64(Buffer.from([0,1,2,250,255])),now:T+5,ttlMs:1000,id:nonceOf(2)}},
  {signer:'atlas-synthetic',input:{purpose:'firmware/release',audience:'fleet:eu@west',body:b64(Buffer.alloc(65_536,0x5a)),now:T,ttlMs:86_400_000,id:nonceOf(3)}},
].map(c=>{
  const k=[issuer,device].find(x=>x.id===c.signer);
  return {...c,token:signPacket(k,{...c.input,body:Buffer.from(c.input.body,'base64url')})};
});

// ---- 2. Verification against pinned keys, with one shared replay store and a monotonic clock
const ctx={subject:issuer.id,role:'service',purpose:'door-command',audience:'lock-17'};
const sign=(k,patch={})=>signPacket(k,{...ctx,body:Buffer.from('open:gate-2'),now:T,ttlMs:60_000,...patch});
const good=sign(issuer,{id:nonceOf(4)});
const [gh,gp,gs]=good.split('.');
const noncanonicalHeader=b64('{"alg": "Ed25519","typ":"hua-proof-v1","kid":"'+issuer.kid+'"}')+'.'+gp+'.'+gs;
const noneHeader=b64(JSON.stringify({alg:'none',typ:'hua-proof-v1',kid:keyFingerprint(issuer.publicKey)}))+'.'+gp+'.'+gs;
const cases=[
  ['unknown key reusing a trusted name',sign(stranger),ctx,T],
  ['modified body',editPayload(good,a=>{a[8]=b64('open:gate-9');}),ctx,T],
  ['wrong audience',sign(issuer,{audience:'lock-18'}),ctx,T],
  ['wrong purpose',sign(issuer,{purpose:'door-status'}),ctx,T],
  ['expected subject differs',good,{...ctx,subject:'someone-else'},T],
  ['role claimed by the token differs from the pinned role',signPacket({...issuer,role:'installation'},{...ctx,body:Buffer.from('x'),now:T}),{...ctx,role:'installation'},T],
  ['revoked signer',signPacket(retired,{...ctx,body:Buffer.from('x'),now:T}),{...ctx,subject:retired.id,role:retired.role},T],
  ['not yet valid beyond 30 s skew',sign(issuer,{now:T+30_001}),ctx,T],
  ['issued 30 s ahead is still accepted',sign(issuer,{now:T+30_000,id:nonceOf(5)}),ctx,T],
  ['two segments only',gh+'.'+gp,ctx,T],
  ['padded base64',gh+'.'+gp+'.'+gs+'==',ctx,T],
  ['noncanonical header with whitespace',noncanonicalHeader,ctx,T],
  ['algorithm label none',noneHeader,ctx,T],
  ['payload with ten fields',editPayload(good,a=>{a.push(1);}),ctx,T],
  ['fractional time',gh+'.'+b64(Buffer.from(gp,'base64url').toString().replace(','+T+',',','+T+'.0,'))+'.'+gs,ctx,T],
  ['short signature',gh+'.'+gp+'.'+gs.slice(0,40),ctx,T],
  ['first accepted delivery',good,ctx,T+1],
  ['replay of the same proof',good,ctx,T+2],
  ['maximum body accepted',sign(issuer,{body:Buffer.alloc(65_536,1),id:nonceOf(6)}),ctx,T+3],
  ['expired exactly at expiry',sign(issuer,{now:T,ttlMs:1000,id:nonceOf(7)}),ctx,T+1000],
];
const pinStore=new IdentityStore();
for(const k of [issuer,device,retired]) pinStore.enroll(k);
pinStore.revoke(retired.id);
const verification=cases.map(([label,token,expected,now])=>{
  const r=verifyPacket(pinStore,token,expected,{now});
  return {label,token,expected,now,status:r.status,reason:r.reason};
});
pinStore.close();

// ---- 3. Managed audience
const audiences=[['realm-a','door-17'],['fleet:eu','fleet:eu'],['x','y/z@w']].map(([realm,audience])=>({realm,audience,value:managedAudience(realm,audience)}));

// ---- 4. Distributed trust: quorum-signed snapshots, history rules and managed packets
const realm='conformance-realm';
const authA=seeded('authority-a','service',0x11), authB=seeded('authority-b','service',0x12), outsider=seeded('authority-x','service',0x13);
const bank=seeded('control-service','service',0x21), phone=seeded('machine-17','installation',0x22);
const phone2=seeded('machine-17','installation',0x23);
const policy={realm,authorities:[authA,authB].map(k=>({id:k.id,publicKey:k.publicKey})),threshold:2,maxAgeMs:900_000,minSequence:1};
const doc=(sequence,entries,{closed=[],now=T,ttlMs=300_000}={})=>createTrustDocument({realm,sequence,entries,closed,now,ttlMs});
const sig=(d,...ks)=>ks.map(k=>signTrustDocument(k,d));
const E=(k,issuer=null)=>({id:k.id,role:k.role,publicKey:k.publicKey,issuer});
const d1=doc(1,[E(bank),E(phone,bank.id)]);
const d1b=doc(1,[E(bank)]);
const d2=doc(2,[E(bank)],{now:T+10});
const d2alt=doc(2,[E(bank),E(phone,bank.id)],{now:T+10});
const steps=[
  ['apply',  'first snapshot',sig(d1,authA,authB),T+100],
  ['packet', 'service signs a managed command',signManagedPacket(bank,{realm,audience:'machine-17',purpose:'command',body:Buffer.from('start'),now:T+100}),T+100,{subject:bank.id,role:'service',purpose:'command',audience:'machine-17'}],
  ['packet', 'machine signs a managed acknowledgement',signManagedPacket(phone,{realm,audience:'control-service',purpose:'ack',body:Buffer.from('started'),now:T+100}),T+100,{subject:phone.id,role:'installation',purpose:'ack',audience:'control-service'}],
  ['apply',  'same snapshot again is idempotent',sig(d1,authB,authA),T+101],
  ['apply',  'fork at an accepted sequence',sig(d1b,authA,authB),T+102],
  ['apply',  'one signature below threshold',sig(d2,authA),T+103],
  ['apply',  'outsider instead of an authority',sig(d2,authA,outsider),T+104],
  ['apply',  'same authority twice',[signTrustDocument(authA,d2),signTrustDocument(authA,d2)],T+105],
  ['apply',  'authorities sign different documents',[signTrustDocument(authA,d2),signTrustDocument(authB,d2alt)],T+106],
  ['apply',  'machine removed (revocation)',sig(d2,authA,authB),T+107],
  ['packet', 'removed machine is no longer trusted',signManagedPacket(phone,{realm,audience:'control-service',purpose:'ack',body:Buffer.from('late'),now:T+107}),T+107,{subject:phone.id,role:'installation',purpose:'ack',audience:'control-service'}],
  ['apply',  'retired key cannot come back',sig(doc(3,[E(bank),E(phone,bank.id)],{now:T+20}),authA,authB),T+108],
  ['apply',  'authority key used as a workload',sig(doc(3,[E(bank),{id:'rogue',role:'device',publicKey:authA.publicKey,issuer:null}],{now:T+20}),authA,authB),T+109],
  ['apply',  'subject role changed',sig(doc(3,[{...E(bank),role:'device'}],{now:T+20}),authA,authB),T+110],
  ['apply',  'expired document',sig(doc(3,[E(bank)],{now:T-1000,ttlMs:1000}),authA,authB),T+111],
  ['apply',  'lifetime above policy maximum',sig(doc(3,[E(bank)],{now:T+20,ttlMs:900_001}),authA,authB),T+112],
  ['apply',  'machine identity closed permanently',sig(doc(3,[E(bank)],{closed:[phone.id],now:T+30}),authA,authB),T+113],
  ['apply',  'closure cannot be undone',sig(doc(4,[E(bank)],{now:T+40}),authA,authB),T+114],
  ['apply',  'closed identity cannot return with a new key',sig(doc(4,[E(bank),E(phone2,bank.id)],{closed:[phone.id],now:T+40}),authA,authB),T+115],
  ['apply',  'older sequence is a rollback',sig(doc(2,[E(bank)],{now:T+50}),authA,authB),T+116],
  ['packet', 'stale trust never falls back',signManagedPacket(bank,{realm,audience:'machine-17',purpose:'command',body:Buffer.from('start'),now:T+400_000}),T+400_000,{subject:bank.id,role:'service',purpose:'command',audience:'machine-17'}],
];
const trustStore=new IdentityStore();
configureTrustRealm(trustStore,policy);
const trust=steps.map(([kind,label,payload,now,expected])=>{
  if(kind==='apply') {
    const r=applyTrustSnapshot(trustStore,{realm,tokens:payload,now});
    return {kind,label,tokens:payload,now,status:r.status,reason:r.reason};
  }
  const r=verifyManagedPacket(trustStore,payload,{...expected,realm},{now});
  return {kind,label,token:payload,expected,now,status:r.status,reason:r.reason};
});
trustStore.close();

// ---- 5. ML-DSA-65 proofs (profile 2). ML-DSA signatures are randomized: ports verify these
// tokens and produce their own, which the reference then verifies (tools/verify-port-output.mjs).
const pq=createMigrationIdentity({id:'pq-service',role:'service'}), pqOther=createMigrationIdentity({id:'pq-service',role:'service'});
const pqCtx={subject:pq.id,role:'service',purpose:'door-command',audience:'lock-17'};
const pqSign=(k,patch={})=>signPQ(k,{purpose:pqCtx.purpose,audience:pqCtx.audience,body:Buffer.from('open'),now:T,ttlMs:60_000,...patch});
const pqGood=pqSign(pq);
const [ph,pp,ps]=pqGood.split('.');
const pqCases=[
  ['accepted',pqGood,pqCtx,T],
  ['unknown key',pqSign(pqOther),pqCtx,T],
  ['modified payload',ph+'.'+b64(JSON.stringify(Object.assign(JSON.parse(Buffer.from(pp,'base64url')),{8:b64('close')})))+'.'+ps,pqCtx,T],
  ['wrong audience',pqGood,{...pqCtx,audience:'lock-18'},T],
  ['profile 1 token is not a profile 2 proof',sign(issuer),pqCtx,T],
  ['expired',pqGood,pqCtx,T+60_000],
];
const pin=pqFingerprint(pq.publicKey);
const pqVerification=pqCases.map(([label,token,expected,now])=>{
  const r=verifyPQ(token,k=>k===pin?{id:pq.id,role:pq.role,publicKey:pq.publicKey}:null,expected,now);
  return {label,token,expected,now,status:r.status,reason:r.reason};
});

// ---- 6. Weak Ed25519 public keys. OpenSSL verifies against any 32 bytes, and with a small-order key
// anyone forges a signature without a private key. Every port must refuse them: pinning raises an error,
// and a quorum-signed trust state that lists one is refused with the verdict below.
const P=(1n<<255n)-19n;
const le=n=>{const b=Buffer.alloc(32);for(let i=0;i<32;i++){b[i]=Number(n&255n);n>>=8n;}return b;};
const withSign=b=>{const c=Buffer.from(b);c[31]|=0x80;return c;};
const mixedOrder=(()=>{     // a genuine key plus the order-2 point: (x,y) -> (-x,-y)
  const raw=rawPublicKey(bank.publicKey);let y=0n;for(let i=31;i>=0;i--) y=(y<<8n)|BigInt(raw[i]);
  const sign=y>>255n;y&=(1n<<255n)-1n;const m=le((P-y)%P);if(sign===0n) m[31]|=0x80;return m;
})();
const weak=[['identity point',le(1n)],['order 2 point',le(P-1n)],['order 4 point',Buffer.alloc(32)],
  ['noncanonical y = p',le(P)],['x = 0 with sign bit',withSign(le(1n))],['not on the curve',le(2n)],
  ['genuine key plus a torsion point',mixedOrder]];
const weakKeys=weak.map(([label,bytes])=>{
  let refused=false;
  try {toPublicKey(bytes);} catch {refused=true;}
  if(!refused) throw new Error('reference accepted a weak key: '+label);
  // The trust document is written by hand: the library itself refuses to build one with a weak key.
  const rowsWire=[[bank.id,'service',b64(rawPublicKey(bank.publicKey)),null],['weak-machine','installation',b64(bytes),bank.id]];
  const body=Buffer.from(JSON.stringify([1,realm,1,T,T+300_000,rowsWire,[]]));
  const tokens=[authA,authB].map(k=>signPacket(k,{purpose:'distributed-trust-snapshot-v1',audience:realm,body,now:T,ttlMs:300_000}));
  const s=new IdentityStore();configureTrustRealm(s,policy);
  const r=applyTrustSnapshot(s,{realm,tokens,now:T+100});s.close();
  return {label,publicKey:b64(bytes),pinning:'error',trust:{tokens,now:T+100,status:r.status,reason:r.reason}};
});

// ---- 7. Profile 3: one proof, two signatures (RFC 10073, id-MLDSA65-Ed25519-SHA512, application context
// "hua-proof-v3"). The ML-DSA half is randomized: ports verify these tokens and produce their own.
const hy=createHybridIdentity({id:'hybrid-service',role:'service'}), hyOther=createHybridIdentity({id:'hybrid-service',role:'service'});
const hyCtx={subject:hy.id,role:'service',purpose:'door-command',audience:'lock-17'};
const hySign=(k,patch={})=>signHybridPacket(k,{purpose:hyCtx.purpose,audience:hyCtx.audience,body:Buffer.from('open'),now:T,ttlMs:60_000,...patch});
const hyGood=hySign(hy), [yh,yp,ys]=hyGood.split('.'), ySig=Buffer.from(ys,'base64url'), ySigned=Buffer.from(yh+'.'+yp,'ascii');
const withSig=s=>yh+'.'+yp+'.'+b64(s);
const flip=at=>{const s=Buffer.from(ySig);s[at]^=1;return withSig(s);};
const hyKidOf=k=>hybridFingerprint(k.publicKey);
const asV1=(()=>{const v1=signPacket({id:hy.id,role:hy.role,publicKey:hy.publicKey.ed25519,privateKey:hy.privateKey.ed25519},{...hyCtx,body:Buffer.from('open'),now:T,ttlMs:60_000});
  const [h,p,s]=v1.split('.'), head=JSON.parse(Buffer.from(h,'base64url'));head.kid=hyKidOf(hy);return b64(JSON.stringify(head))+'.'+p+'.'+s;})();
const hyCases=[
  ['accepted',hyGood,hyCtx,T],
  ['unknown key',hySign(hyOther),hyCtx,T],
  ['modified payload',yh+'.'+b64(JSON.stringify(Object.assign(JSON.parse(Buffer.from(yp,'base64url')),{8:b64('close')})))+'.'+ys,hyCtx,T],
  ['wrong audience',hyGood,{...hyCtx,audience:'lock-18'},T],
  ['expected subject differs',hyGood,{...hyCtx,subject:'someone-else'},T],
  ['post-quantum half altered',flip(10),hyCtx,T],
  ['classical half altered',flip(3309+10),hyCtx,T],
  ['halves swapped',withSig(Buffer.concat([ySig.subarray(3309),ySig.subarray(0,3309)])),hyCtx,T],
  ['composite signature without the profile context',withSig(hybridSign(hy.privateKey,ySigned,Buffer.alloc(0))),hyCtx,T],
  ['classical signature of the bytes, not of the RFC 10073 representative',withSig(Buffer.concat([ySig.subarray(0,3309),edSign(null,ySigned,hy.privateKey.ed25519)])),hyCtx,T],
  ['classical half removed',withSig(ySig.subarray(0,3309)),hyCtx,T],
  ['post-quantum half removed',withSig(ySig.subarray(3309)),hyCtx,T],
  ['profile 1 token naming the composite key',asV1,hyCtx,T],
  ['profile 2 token is not a profile 3 proof',pqGood,hyCtx,T],
  ['issued 30 s ahead is still accepted',hySign(hy,{now:T+30_000}),hyCtx,T],
  ['not yet valid beyond 30 s skew',hySign(hy,{now:T+30_001}),hyCtx,T],
  ['expired',hyGood,hyCtx,T+60_000],
];
const hyPin=hyKidOf(hy);
const hyVerification=hyCases.map(([label,token,expected,now])=>{
  const r=verifyHybridPinned(token,k=>k===hyPin?{id:hy.id,role:hy.role,publicKey:hy.publicKey}:null,expected,now);
  return {label,token,expected,now,status:r.status,reason:r.reason};
});
// A composite key whose Ed25519 half is weak can never be pinned: a genuine ML-DSA-65 key followed by each weak point.
const hyMl=Buffer.from(exportHybridPublicKey(hy.publicKey),'base64url').subarray(0,1952);
const hyWeak=weak.map(([label,bytes])=>({label,publicKey:b64(Buffer.concat([hyMl,bytes])),pinning:'error'}));

const out={
  version:1,
  description:'Cross-language conformance contract. Statuses and reasons must match exactly.',
  ed25519:{identities:[issuer,device,retired,stranger].map(describe),revoked:[retired.id],signing,verification},
  managedAudience:audiences,
  trust:{realm,policy:{authorities:[authA,authB].map(k=>({id:k.id,publicKey:b64(rawPublicKey(k.publicKey))})),threshold:2,maxAgeMs:900_000,minSequence:1},
    identities:[authA,authB,outsider,bank,phone,phone2].map(describe),steps:trust},
  mldsa65:{pins:[{id:pq.id,role:pq.role,publicKey:exportMigrationPublicKey(pq.publicKey),kid:pin}],verification:pqVerification},
  weakKeys,
  composite:{pins:[{id:hy.id,role:hy.role,publicKey:exportHybridPublicKey(hy.publicKey),kid:hyPin}],verification:hyVerification,weakKeys:hyWeak},
};
writeFileSync(new URL('../vectors/conformance-v1.json',import.meta.url),JSON.stringify(out,null,1)+'\n');
const n=out.ed25519.signing.length+out.ed25519.verification.length+out.managedAudience.length+out.trust.steps.length+out.mldsa65.verification.length+2*out.weakKeys.length+out.composite.verification.length+out.composite.weakKeys.length;
console.log(n+' conformance cases written; statuses:',
  [...verification,...trust,...pqVerification,...weakKeys.map(w=>w.trust),...hyVerification].reduce((m,c)=>(m[c.status+':'+c.reason]=(m[c.status+':'+c.reason]??0)+1,m),{}));
