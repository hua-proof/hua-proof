// Generates tests/data/differential-v1.json: hostile and edge-case tokens judged by the JavaScript
// reference itself, so that the Rust port can be checked verdict by verdict beyond the 91 shared cases.
// Usage (from ports/rust): node --no-warnings tools/make-differential-vectors.mjs
// All keys are public synthetic test material (same seeds as library/tools/make-conformance-vectors.mjs).
import {createPrivateKey,createPublicKey,sign} from 'node:crypto';
import {writeFileSync,mkdirSync} from 'node:fs';
import {IdentityStore,signPacket,verifyPacket,configureTrustRealm,createTrustDocument,signTrustDocument,
  applyTrustSnapshot,signManagedPacket,verifyManagedPacket,keyFingerprint} from '../../../library/src/index.mjs';

const T=1_800_000_000_000;
const b64=x=>Buffer.from(x).toString('base64url');
function seeded(id,role,n) {
  const privateKey=createPrivateKey({type:'pkcs8',format:'der',key:Buffer.concat([
    Buffer.from('302e020100300506032b657004220420','hex'),Buffer.alloc(32,n)])});
  return {id,role,privateKey,publicKey:createPublicKey(privateKey)};
}
// Deterministic pseudo-random generator, so the file is reproducible.
let state=0x12345678;
const rnd=n=>{state=(Math.imul(state,1103515245)+12345)>>>0;return (state>>>8)%n;};

const issuer=seeded('atlas-synthetic','service',7), retired=seeded('old-device','device',10);
const kid=keyFingerprint(issuer.publicKey);
const ctx={subject:issuer.id,role:'service',purpose:'door-command',audience:'lock-17'};
const good=signPacket(issuer,{...ctx,body:Buffer.from('open:gate-2'),now:T,ttlMs:60_000,id:b64(Buffer.alloc(24,4))});
const [gh,gp,gs]=good.split('.');
const signRaw=(k,h,p)=>h+'.'+p+'.'+b64(sign(null,Buffer.from(h+'.'+p,'ascii'),k.privateKey));
const H=text=>b64(text);
const P=text=>b64(text);

const tokens=[good];
// 1. Random single-character mutations, truncations and insertions.
const alphabet='ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_.=+/ é';
for(let i=0;i<400;i++) {
  const t=good, pos=rnd(t.length), kind=rnd(4);
  if(kind===0) tokens.push(t.slice(0,pos)+alphabet[rnd(alphabet.length)]+t.slice(pos+1));
  else if(kind===1) tokens.push(t.slice(0,pos));
  else if(kind===2) tokens.push(t.slice(0,pos)+alphabet[rnd(alphabet.length)]+t.slice(pos));
  else tokens.push(t.slice(0,pos)+t.slice(pos+1));
}
// 2. Crafted headers (signature recomputed so that only the header differs).
const headers=[
  `{"alg":"Ed25519","typ":"hua-proof-v1","kid":"${kid}"}`,
  `{"alg":"Ed25519","typ":"hua-proof-v1","kid":"\\u00${kid.charCodeAt(0).toString(16)}${kid.slice(1)}"}`,
  `{"alg":"Ed25519","typ":"hua-proof-v1","kid":"x","kid":"${kid}"}`,
  `{"kid":"${kid}","alg":"Ed25519","typ":"hua-proof-v1"}`,
  `{"alg":"Ed25519","typ":"hua-proof-v1","kid":"${kid}","x":1}`,
  `{"alg":"Ed25519","typ":"hua-proof-v1","kid":"${kid}" }`,
  `{"alg":"Ed25519","typ":"hua-proof-v2","kid":"${kid}"}`,
  `{"alg":"ML-DSA-65","typ":"hua-proof-v1","kid":"${kid}"}`,
  `{"alg":"Ed25519","typ":"hua-proof-v1","kid":"${kid}A"}`,
  `{"alg":"Ed25519","typ":"hua-proof-v1","kid":${JSON.stringify(kid.slice(0,42)+'B')}}`,
  'null','[]','1','"x"','{}','{"kid":5}',
];
for(const h of headers) tokens.push(signRaw(issuer,H(h),gp), H(h)+'.'+gp+'.'+gs);
// 3. Crafted payloads, validly signed by the pinned issuer.
const id=b64(Buffer.alloc(24,9)), body=b64('open');
const payloads=[
  `[1,"atlas-synthetic","service","door-command","lock-17","${id}",${T},${T+60000},"${body}"]`,
  `[1, "atlas-synthetic","service","door-command","lock-17","${id}",${T},${T+60000},"${body}"]`,
  `[1.0,"atlas-synthetic","service","door-command","lock-17","${id}",${T},${T+60000},"${body}"]`,
  `[1e0,"atlas-synthetic","service","door-command","lock-17","${id}",${T},${T+60000},"${body}"]`,
  `[1,"atlas-synthetic","service","door-command","lock-17","${id}",-0,${T+60000},"${body}"]`,
  `[1,"atlas-synthetic","service","door-command","lock-17","${id}",0,60000,"${body}"]`,
  `[1,"atlas-synthetic","service","door-command","lock-17","${id}",-1,${T+60000},"${body}"]`,
  `[1,"atlas-synthetic","service","door-command","lock-17","${id}","${T}",${T+60000},"${body}"]`,
  `[1,"\\u0061tlas-synthetic","service","door-command","lock-17","${id}",${T},${T+60000},"${body}"]`,
  `[1,"atlas-synthétic","service","door-command","lock-17","${id}",${T},${T+60000},"${body}"]`,
  `[1,"atlas-synthetic","service","door-command","lock-17","${id}",${T},${T},"${body}"]`,
  `[1,"atlas-synthetic","service","door-command","lock-17","${id}",${T},${T+86400000},"${body}"]`,
  `[1,"atlas-synthetic","service","door-command","lock-17","${id}",${T},${T+86400001},"${body}"]`,
  `[1,"atlas-synthetic","service","door-command","lock-17","${id}",9007199254740990,9007199254740991,"${body}"]`,
  `[1,"atlas-synthetic","service","door-command","lock-17","${id}",9007199254740991,9007199254740992,"${body}"]`,
  `[1,"atlas-synthetic","service","door-command","lock-17","${id.slice(0,31)}",${T},${T+60000},"${body}"]`,
  `[1,"atlas-synthetic","service","door-command","lock-17","${id}",${T},${T+60000},"${body}="]`,
  `[1,"atlas-synthetic","service","door-command","lock-17","${id}",${T},${T+60000},""]`,
  `[1,"atlas-synthetic","service","door-command","lock-17","${id}",${T},${T+60000},"${body}",null]`,
  `[1,"atlas-synthetic","service","door-command","lock-17","${id}",${T},${T+60000}]`,
  `[1,"atlas-synthetic","admin","door-command","lock-17","${id}",${T},${T+60000},"${body}"]`,
  `[1,"atlas-synthetic","service","-door","lock-17","${id}",${T},${T+60000},"${body}"]`,
  `[1,"atlas-synthetic","service","door-command","${'a'.repeat(129)}","${id}",${T},${T+60000},"${body}"]`,
  `[1,"atlas-synthetic","service","door-command","${'a'.repeat(128)}","${id}",${T},${T+60000},"${body}"]`,
  `[1,"atlas-synthetic","service","door-command","lock-17","${id}",${T+30000},${T+60000},"${body}"]`,
  `[1,"atlas-synthetic","service","door-command","lock-17","${id}",${T+30001},${T+60000},"${body}"]`,
  `[1,"atlas-synthetic","service","door-command","lock-17","${id}",${T-60000},${T},"${body}"]`,
  `[1,"atlas-synthetic","service","door-command","lock-17","${id}",${T-60000},${T+1},"${body}"]`,
  `[2,"atlas-synthetic","service","door-command","lock-17","${id}",${T},${T+60000},"${body}"]`,
  `{"0":1}`,`null`,`[]`,`[[[[[[[[[[]]]]]]]]]]`,`"\\ud800"`,
];
for(const p of payloads) tokens.push(signRaw(issuer,gh,P(p)), signRaw(retired,b64(JSON.stringify({alg:'Ed25519',typ:'hua-proof-v1',kid:keyFingerprint(retired.publicKey)})),P(p)));
// Invalid UTF-8 inside the payload bytes.
tokens.push(signRaw(issuer,gh,b64(Buffer.concat([Buffer.from(`[1,"atlas-synthetic","service","door-command","lock-17","${id}",${T},${T+60000},"`),Buffer.from([0xff]),Buffer.from('"]')]))));

const verification=tokens.map(token=>{
  const s=new IdentityStore();
  s.enroll(issuer);s.enroll(retired);s.revoke(retired.id);
  const r=verifyPacket(s,token,ctx,{now:T});s.close();
  return {token,status:r.status,reason:r.reason};
});

// 4. Trust: hostile authority tokens and invalid bodies signed by the full quorum.
const realm='conformance-realm';
const authA=seeded('authority-a','service',0x11), authB=seeded('authority-b','service',0x12);
const bank=seeded('control-service','service',0x21), phone=seeded('machine-17','installation',0x22);
const policy={realm,authorities:[authA,authB].map(k=>({id:k.id,publicKey:k.publicKey})),threshold:2,maxAgeMs:900_000,minSequence:1};
const raw=k=>b64(k.publicKey.export({format:'jwk'}).x?Buffer.from(k.publicKey.export({format:'jwk'}).x,'base64url'):'');
const bodySigned=(text,{now=T,ttlMs=300_000}={})=>[authA,authB].map(k=>signPacket(k,{purpose:'distributed-trust-snapshot-v1',audience:realm,body:Buffer.from(text),now,ttlMs}));
const B=raw(bank), Ph=raw(phone), A=raw(authA);
const rows=`[["control-service","service","${B}",null],["machine-17","installation","${Ph}","control-service"]]`;
const bodies=[
  [`[1,"${realm}",1,${T},${T+300000},${rows},[]]`],
  [`[1,"${realm}",1,${T},${T+300000},${rows},[]] `],
  [`[1, "${realm}",1,${T},${T+300000},${rows},[]]`],
  [`[1,"${realm}",1.5,${T},${T+300000},${rows},[]]`],
  [`[1,"${realm}",0,${T},${T+300000},${rows},[]]`],
  [`[1,"other-realm",1,${T},${T+300000},${rows},[]]`],
  [`[1,"${realm}",1,${T},${T+999},${rows},[]]`,{ttlMs:999}],
  [`[1,"${realm}",1,${T},${T+1000},${rows},[]]`,{ttlMs:1000}],
  [`[1,"${realm}",1,${T},${T+900001},${rows},[]]`,{ttlMs:900001}],
  [`[1,"${realm}",1,${T},${T+300000},${rows},[]]`,{now:T+1}],
  [`[1,"${realm}",1,${T+101},${T+300000},${rows},[]]`,{now:T+101,ttlMs:299899}],
  [`[1,"${realm}",1,${T},${T+300000},[["machine-17","installation","${Ph}","control-service"],["control-service","service","${B}",null]],[]]`],
  [`[1,"${realm}",1,${T},${T+300000},[["control-service","service","${B}",null],["machine-17","installation","${B}","control-service"]],[]]`],
  [`[1,"${realm}",1,${T},${T+300000},[["control-service","service","${B}","control-service"]],[]]`],
  [`[1,"${realm}",1,${T},${T+300000},[["control-service","service","${B}","x"]],[]]`],
  [`[1,"${realm}",1,${T},${T+300000},[["machine-17","installation","${Ph}","nobody"]],[]]`],
  [`[1,"${realm}",1,${T},${T+300000},[["a-device","device","${B}",null],["machine-17","installation","${Ph}","a-device"]],[]]`],
  [`[1,"${realm}",1,${T},${T+300000},[["control-service","service","${B}"]],[]]`],
  [`[1,"${realm}",1,${T},${T+300000},[["control-service","service","${B}",null]],["z","a"]]`],
  [`[1,"${realm}",1,${T},${T+300000},[["control-service","service","${B}",null]],["a","a"]]`],
  [`[1,"${realm}",1,${T},${T+300000},[["control-service","service","${B}",null]],["control-service"]]`],
  [`[1,"${realm}",1,${T},${T+300000},[["rogue","device","${A}",null]],[]]`],
  [`[1,"${realm}",1,${T},${T+300000},[["authority-a","device","${B}",null]],[]]`],
  [`[1,"${realm}",1,${T},${T+300000},[],[]]`],
  [`[1,"${realm}",1,${T},${T+300000},[["control-service","service","${B}",null]],[]],1`],
  [`[1,"${realm}",1,${T},${T+300000},[["control-service","service","${B}",null]]]`],
  [`[1,"${realm}",9007199254740991,${T},${T+300000},[],[]]`],
  [`[1,"${realm}",9007199254740992,${T},${T+300000},[],[]]`],
];
// Weak Ed25519 keys (small order, mixed order, noncanonical, off curve) in signed bodies.
const WEAK=['AQAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA','7P_______________________________________38','AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA',
  '7f_______________________________________38','AQAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAIA','AgAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA',
  'ZbR3qAsVXp7Dnq-yTLK0FQy5roXxziHDIismS9_iYvQ','JqKTdTKMt0Ghn8SH6wCJ6Ifp9SAfaedIdkGxJuqe8tw'];
for(const w of WEAK) {
  bodies.push([`[1,"${realm}",1,${T},${T+300000},[["a-weak","service","${w}",null]],[]]`]);
  bodies.push([`[1,"${realm}",1,${T},${T+300000},[["control-service","service","${B}",null],["machine-17","installation","${w}","control-service"]],[]]`]);
}
const trustCases=[];
for(const [text,opts] of bodies) trustCases.push(bodySigned(text,opts));
const d1=createTrustDocument({realm,sequence:1,entries:[{id:bank.id,role:'service',publicKey:bank.publicKey,issuer:null}],now:T});
const [ta,tb]=[signTrustDocument(authA,d1),signTrustDocument(authB,d1)];
const hdr=t=>t.split('.')[0], rest=t=>t.slice(t.indexOf('.'));
const kidA=keyFingerprint(authA.publicKey);
trustCases.push(
  [ta,tb],[ta],[],[ta,tb,ta],[ta,tb,tb,ta,tb,ta,tb,ta],[ta,tb,'x'],['',tb],['.',tb],
  [b64('null')+rest(ta),tb],[b64('false')+rest(ta),tb],[b64('"s"')+rest(ta),tb],[b64('[]')+rest(ta),tb],[b64('{"kid":5}')+rest(ta),tb],
  [b64(`{"kid":"\\u00${kidA.charCodeAt(0).toString(16)}${kidA.slice(1)}"}`)+rest(ta),tb],
  [b64(`{"kid":"${kidA}"}`)+rest(ta),tb],
  [b64(`{"kid":"${kidA}"`)+rest(ta),tb],
  [hdr(ta)+'.'+'é'.repeat(70_000),tb],
  ['é'.repeat(120_001),tb],
  [ta+'.x',tb],
  [signManagedPacket(bank,{realm,audience:'machine-17',purpose:'command',body:Buffer.from('x'),now:T}),tb],
);
const trust=trustCases.map(tokens=>{
  const s=new IdentityStore();configureTrustRealm(s,policy);
  const r=applyTrustSnapshot(s,{realm,tokens,now:T+100});s.close();
  return {tokens,status:r.status,reason:r.reason};
});

// 5. Managed packets against a fresh snapshot.
const mstore=()=>{const s=new IdentityStore();configureTrustRealm(s,policy);
  const r=applyTrustSnapshot(s,{realm,now:T+100,tokens:sig2(createTrustDocument({realm,sequence:1,entries:[{id:bank.id,role:'service',publicKey:bank.publicKey,issuer:null},{id:phone.id,role:'installation',publicKey:phone.publicKey,issuer:bank.id}],now:T}))});
  if(r.reason!=='trust_updated') throw new Error('base snapshot not applied: '+r.reason);return s;};
function sig2(d){return [signTrustDocument(authA,d),signTrustDocument(authB,d)];}
const mexp={subject:bank.id,role:'service',purpose:'command',audience:'machine-17'};
const mgood=signManagedPacket(bank,{realm,audience:'machine-17',purpose:'command',body:Buffer.from('start'),now:T+100});
const managedTokens=[mgood,signPacket(bank,{purpose:'command',audience:'machine-17',body:Buffer.from('x'),now:T+100}),
  signManagedPacket(bank,{realm:'other',audience:'machine-17',purpose:'command',body:Buffer.from('x'),now:T+100}),
  signManagedPacket(phone,{realm,audience:'machine-17',purpose:'command',body:Buffer.from('x'),now:T+100}),
  signManagedPacket(authA,{realm,audience:'machine-17',purpose:'command',body:Buffer.from('x'),now:T+100})];
for(let i=0;i<60;i++){const pos=rnd(mgood.length);managedTokens.push(mgood.slice(0,pos)+alphabet[rnd(64)]+mgood.slice(pos+1));}
const managed=[];
for(const token of managedTokens) for(const [now,minSequence] of [[T+100,undefined],[T+100,2],[T+300_000,undefined]]) {
  const s=mstore();const input={...mexp,realm};if(minSequence!==undefined) input.minSequence=minSequence;
  const r=verifyManagedPacket(s,token,input,{now});s.close();
  managed.push({token,now,minSequence:minSequence??null,status:r.status,reason:r.reason});
}

mkdirSync(new URL('../tests/data/',import.meta.url),{recursive:true});
const out={version:1,description:'Hostile and edge cases judged by the JavaScript reference. Generated by tools/make-differential-vectors.mjs.',
  now:T,expected:ctx,managedExpected:mexp,verification,trust,managed};
writeFileSync(new URL('../tests/data/differential-v1.json',import.meta.url),JSON.stringify(out)+'\n');
const tally=a=>a.reduce((m,c)=>(m[c.status+'/'+c.reason]=(m[c.status+'/'+c.reason]??0)+1,m),{});
console.log(verification.length+' v1 cases',tally(verification));
console.log(trust.length+' trust cases',tally(trust));
console.log(managed.length+' managed cases',tally(managed));
// Guard: every section must contain accepted cases, otherwise the setup itself is wrong.
for(const [name,list] of [['v1',verification],['trust',trust],['managed',managed]])
  if(!list.some(c=>c.status==='accepted')) throw new Error(name+' section has no accepted case: generator setup is wrong');
