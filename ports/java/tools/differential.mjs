// Differential cases for the Java port: hostile and edge-case inputs whose expected verdicts are computed by
// the reference implementation itself (library/src), never written by hand. Reads nothing private: the keys
// are the public synthetic seeds of library/vectors/conformance-v1.json.
// Usage (from ports/java): node --no-warnings tools/differential.mjs <out.json>
import {createPrivateKey,sign as edSign} from 'node:crypto';
import {readFileSync,writeFileSync} from 'node:fs';
import {IdentityStore,signPacket,verifyPacket,configureTrustRealm,applyTrustSnapshot,verifyManagedPacket,toPublicKey} from '../../../library/src/index.mjs';
import {verifyPQ,importMigrationPublicKey,pqFingerprint} from '../../../library/src/pq.mjs';
import {managedAudience} from '../../../library/src/trust.mjs';

const V=JSON.parse(readFileSync(new URL('../../../library/vectors/conformance-v1.json',import.meta.url),'utf8'));
const T=1_800_000_000_000;
const b64=x=>Buffer.from(x).toString('base64url');
const key=d=>{
  const privateKey=createPrivateKey({type:'pkcs8',format:'der',key:Buffer.concat([Buffer.from('302e020100300506032b657004220420','hex'),Buffer.from(d.seed,'base64url')])});
  return {id:d.id,role:d.role,privateKey,publicKey:toPublicKey(Buffer.from(d.publicKey,'base64url')),kid:d.kid};
};
let seed=12345;
const rnd=n=>{seed=(seed*1103515245+12345)%2147483648;return seed%n;};
const rawSign=(k,h,p)=>h+'.'+p+'.'+b64(edSign(null,Buffer.from(h+'.'+p,'ascii'),k.privateKey));

// ---------------------------------------------------------------- profile 1, one shared store
const [issuer,device,retired]=V.ed25519.identities.slice(0,3).map(key);
const ctx={subject:issuer.id,role:'service',purpose:'door-command',audience:'lock-17'};
const hdr=kid=>'{"alg":"Ed25519","typ":"hua-proof-v1","kid":"'+kid+'"}';
const nonceN=n=>b64(Buffer.alloc(24,n));
const pay=(n,extra='')=>'[1,"atlas-synthetic","service","door-command","lock-17","'+nonceN(n)+'",'+T+','+(T+60000)+',"'+b64('x')+'"'+extra+']';
const v1Raw=[ // [header JSON text, payload JSON text] signed with the real issuer key
  [hdr(issuer.kid),pay(100)],
  [hdr(issuer.kid).replace('{','{ '),pay(101)],
  ['{"typ":"hua-proof-v1","alg":"Ed25519","kid":"'+issuer.kid+'"}',pay(102)],
  ['{"alg":"Ed25519","typ":"hua-proof-v1","kid":"'+issuer.kid+'","x":1}',pay(103)],
  ['{"alg":"Ed25519","typ":"hua-proof-v1","kid":"'+issuer.kid+'","kid":"'+issuer.kid+'"}',pay(104)],
  ['{"alg":"Ed2551\\u0039","typ":"hua-proof-v1","kid":"'+issuer.kid+'"}',pay(105)],
  [hdr(issuer.kid),pay(106).replace('[1,','[1.0,')],
  [hdr(issuer.kid),pay(107).replace('[1,','[ 1,')],
  [hdr(issuer.kid),pay(108).replace(String(T),'1.8e12')],
  [hdr(issuer.kid),pay(109).replace('"door-command"','"door\\u002dcommand"')],
  [hdr(issuer.kid),pay(110).replace('"service"','"servic\\u0065"')],
  [hdr(issuer.kid),pay(111).replace(String(T+60000),'9007199254740993')],
  [hdr(issuer.kid),pay(112).replace(String(T),'-0')],
  [hdr(issuer.kid),pay(113,',null')],
  [hdr(issuer.kid),pay(114).replace(']','] ')],
  [hdr(issuer.kid),'{"0":1}'],
  [hdr(issuer.kid),pay(115).replace('"'+b64('x')+'"','"'+b64('x')+'=="')],
  [hdr(issuer.kid),pay(116).replace('"'+nonceN(116)+'"','"'+b64(Buffer.alloc(23,1))+'"')],
  [hdr(issuer.kid),pay(117).replace('"lock-17"','"lock 17"')],
  [hdr(issuer.kid),pay(118).replace('"lock-17"','"lock-17\\n"')],
  [hdr(issuer.kid),pay(119).replace(String(T+60000),String(T))],
  [hdr(issuer.kid),pay(120).replace(String(T+60000),String(T+86_400_001))],
  [hdr(issuer.kid),pay(121).replace(String(T+60000),String(T+86_400_000))],
  [hdr(issuer.kid),pay(122).replace('"atlas-synthetic"','"atlas-synthétic"')],
  [hdr(issuer.kid),pay(123).replace('"door-command"','"\\ud800"')],
  [hdr(issuer.kid),pay(124)+'\u0000'],
  ['﻿'+hdr(issuer.kid),pay(125)],
  [hdr(issuer.kid),pay(126).replace('"service"','"admin"')],
  [hdr(device.kid),pay(127)],
  [hdr(retired.kid),pay(128)],
];
const v1Cases=[];
for(const [h,p] of v1Raw) v1Cases.push({token:rawSign(issuer,b64(h),b64(p)),expected:ctx,now:T+10});
const good=signPacket(issuer,{...ctx,body:Buffer.from('open'),now:T,ttlMs:60_000,id:nonceN(200)});
const alphabet='AZaz09-_.=+/é"{}~ ';
for(let i=0;i<300;i++) {
  const c=[...good];
  for(let m=0,k=1+rnd(3);m<k;m++) c[rnd(c.length)]=alphabet[rnd(alphabet.length)];
  v1Cases.push({token:c.join(''),expected:ctx,now:T+20});
}
// a valid proof again at the end (first accepted), then its replay, then time edge cases
v1Cases.push({token:good,expected:ctx,now:T+20},{token:good,expected:ctx,now:T+21});
for(const [now,ttl,at,n] of [[T+30_000,1000,T+30,201],[T+30_001,1000,T+31,202],[T,1000,T+999,203],[T,1000,T+1000,204]])
  v1Cases.push({token:signPacket(issuer,{...ctx,body:Buffer.from('t'),now,ttlMs:ttl,id:nonceN(n)}),expected:ctx,now:Math.max(at,T+21)});
const store=new IdentityStore();
for(const k of [issuer,device,retired]) store.enroll(k);
store.revoke(retired.id);
for(const c of v1Cases) {const r=verifyPacket(store,c.token,c.expected,{now:c.now});c.status=r.status;c.reason=r.reason;}
store.close();

// ---------------------------------------------------------------- trust: each case on a fresh realm
const realm=V.trust.realm, P=V.trust.policy;
const ids=Object.fromEntries(V.trust.identities.map(d=>[d.id+':'+d.seed,key(d)]));
const byId=id=>Object.values(ids).find(k=>k.id===id);
const authA=byId('authority-a'), authB=byId('authority-b'), bank=byId('control-service'), phone=byId('machine-17');
const PURPOSE='distributed-trust-snapshot-v1';
const policy=()=>({realm,threshold:P.threshold,maxAgeMs:P.maxAgeMs,minSequence:P.minSequence,
  authorities:P.authorities.map(a=>({id:a.id,publicKey:toPublicKey(Buffer.from(a.publicKey,'base64url'))}))});
const signBody=(k,body,now=T,ttlMs=300_000)=>signPacket(k,{purpose:PURPOSE,audience:realm,body:Buffer.from(body),now,ttlMs});
const E=(k,issuer=null)=>[k.id,k.role,V.trust.identities.find(d=>d.id===k.id).publicKey,issuer];
const doc=(o={})=>JSON.stringify([1,o.realm??realm,o.seq??1,o.at??T,o.exp??T+300_000,o.entries??[E(bank),E(phone,bank.id)],o.closed??[]]);
const bodies=[
  doc(), doc().replace('[1,','[1.0,'), doc().replace('[1,','[ 1,'), doc().replace('"control-service"','"control\\u002dservice"'),
  doc({seq:0}), doc({seq:-1}), doc({realm:'other-realm'}), doc({entries:[E(phone,bank.id),E(bank)]}),
  doc({entries:[E(bank),E(phone,'nobody')]}), doc({entries:[E(bank,phone.id)]}), doc({entries:[E(bank),E(bank)]}),
  doc({entries:[E(bank),[phone.id,phone.role,E(bank)[2],bank.id]]}), doc({closed:['z','a']}), doc({closed:['a','a']}),
  doc({closed:['a','z']}), doc({entries:[]}), doc({exp:T+999}), doc({exp:T+1_800_001}), doc({exp:T+900_001}),
  doc({at:T+1}), doc().slice(0,-1)+',null]', '{"0":1}', '[]', 'null', '"x"', doc()+' ', doc().replace('null','nul\\u006c'),
  doc({entries:[[bank.id,'admin',E(bank)[2],null]]}), doc({entries:[[bank.id,'service',E(bank)[2]+'A',null]]}),
  doc({entries:[[authA.id,'device',E(bank)[2],null]]}), doc({entries:[['rogue','device',P.authorities[0].publicKey,null]]}),
];
// weak Ed25519 keys (vectors section weakKeys) as a workload row and as the issuing service row
for(const w of V.weakKeys??[]) {
  bodies.push(doc({entries:[E(bank),[phone.id,phone.role,w.publicKey,bank.id]]}));
  bodies.push(doc({entries:[[bank.id,'service',w.publicKey,null]]}));
  bodies.push(doc({entries:[['aaa-weak','device',w.publicKey,null],E(bank)]}));
}
const trustCases=[];
for(const body of bodies) {
  const ttl=(()=>{try{const a=JSON.parse(body);return Array.isArray(a)&&Number.isSafeInteger(a[4]-a[3])&&a[4]-a[3]>0&&a[4]-a[3]<=86_400_000?a[4]-a[3]:300_000;}catch{return 300_000;}})();
  const at=(()=>{try{const a=JSON.parse(body);return Number.isSafeInteger(a[3])&&a[3]>=0?a[3]:T;}catch{return T;}})();
  trustCases.push({tokens:[signBody(authA,body,at,ttl),signBody(authB,body,at,ttl)],now:T+100});
}
trustCases.push({tokens:[signBody(authA,doc(),T,300_000),signBody(authB,doc(),T,299_999)],now:T+100});
const goodA=signBody(authA,doc()), goodB=signBody(authB,doc());
const [gh,gp,gs]=goodA.split('.');
const headerVariants=[
  '{"kid":"'+authA.kid+'","kid":"'+authA.kid+'"}', '{"kid":"zzz","kid":"'+authA.kid+'"}', '{"kid":"'+authA.kid+'","kid":"zzz"}',
  'null', '[]', '1.5e3', '"\\ud800"', 'true', '{"kid":null}', '{"kid":1}', '{"kid":"'+authA.kid+'" }', '﻿{"kid":"'+authA.kid+'"}',
  '{"kid":"\\u005f'+authA.kid.slice(1)+'"}', '{"kid":"'+authA.kid+'",}', '{kid:1}', '[[[[[[[[[[[[[[[[[[[[1]]]]]]]]]]]]]]]]]]]]',
  '{"kid":"'+authA.kid+'","x":"\\q"}', '{"a":-0.0e-0,"kid":"'+authA.kid+'"}', '{"kid":"'+authB.kid+'"}', '{"kid":"'+bank.kid+'"}',
  '{"kid":"'+authA.kid+'"}\n', ' {"kid":"'+authA.kid+'"}', '{"kid":"'+authA.kid+'","x":01}',
];
for(const h of headerVariants) trustCases.push({tokens:[b64(h)+'.'+gp+'.'+gs,goodB],now:T+100});
for(const bytes of [[0x7b,0x22,0x6b,0x69,0x64,0x22,0x3a,0x22,...Buffer.from(authA.kid),0x22,0x2c,0x22,0x78,0x22,0x3a,0x22,0xff,0x22,0x7d],
  [0x7b,0x22,0x6b,0x69,0x64,0x22,0x3a,0x22,...Buffer.from(authA.kid),0x22,0x2c,0x22,0x78,0x22,0x3a,0x22,0xe2,0x22,0x7d],
  [0x7b,0x22,0x6b,0x69,0x64,0x22,0x3a,0x22,...Buffer.from(authA.kid),0x22,0xe2,0x7d]])
  trustCases.push({tokens:[b64(Buffer.from(bytes))+'.'+gp+'.'+gs,goodB],now:T+100});
for(const tokens of [[], [goodA], [goodA,goodB,goodA], [goodA,'x'], [goodA+'.',goodB], ['.'+gp+'.'+gs,goodB], [gh,goodB],
  [goodA,goodB,goodA,goodB,goodA,goodB,goodA,goodB], ['a'.repeat(120_001),goodB], [goodB,goodA]])
  trustCases.push({tokens,now:T+100});
for(let i=0;i<120;i++) {
  const c=[...goodA];
  for(let m=0,k=1+rnd(3);m<k;m++) c[rnd(c.length)]=alphabet[rnd(alphabet.length)];
  trustCases.push({tokens:[c.join(''),goodB],now:T+100});
}
for(const c of trustCases) {
  const s=new IdentityStore();configureTrustRealm(s,policy());
  const r=applyTrustSnapshot(s,{realm,tokens:c.tokens,now:c.now});c.status=r.status;c.reason=r.reason;s.close();
}

// managed packets against the first snapshot of the vectors, one shared realm
const managed=[];
const mctx={subject:bank.id,role:'service',purpose:'command',audience:'machine-17'};
const mgood=signPacket(bank,{purpose:'command',audience:managedAudience(realm,'machine-17'),body:Buffer.from('go'),now:T+100,id:nonceN(50)});
for(let i=0;i<150;i++) {
  const c=[...mgood];
  for(let m=0,k=1+rnd(3);m<k;m++) c[rnd(c.length)]=alphabet[rnd(alphabet.length)];
  managed.push({token:c.join(''),expected:mctx,now:T+100});
}
managed.push({token:mgood,expected:{...mctx,audience:'machine-18'},now:T+100},{token:mgood,expected:mctx,now:T+100},{token:mgood,expected:mctx,now:T+101});
{
  const s=new IdentityStore();configureTrustRealm(s,policy());
  applyTrustSnapshot(s,{realm,tokens:V.trust.steps[0].tokens,now:T+100});
  for(const c of managed) {const r=verifyManagedPacket(s,c.token,{...c.expected,realm},{now:c.now});c.status=r.status;c.reason=r.reason;}
  s.close();
}

// ---------------------------------------------------------------- profile 2 mutations (stateless)
const pin=V.mldsa65.pins[0], pqKey=importMigrationPublicKey(pin.publicKey), pqKid=pqFingerprint(pqKey);
const pqGood=V.mldsa65.verification[0].token, pqCtx=V.mldsa65.verification[0].expected;
const pq=[];
for(let i=0;i<150;i++) {
  const c=[...pqGood];
  for(let m=0,k=1+rnd(3);m<k;m++) c[rnd(c.length)]=alphabet[rnd(alphabet.length)];
  pq.push({token:c.join(''),expected:pqCtx,now:T});
}
const [qh,qp,qs]=pqGood.split('.');
for(const t of [qh+'.'+qp, qh+'.'+qp+'.'+qs+'A', qh+'.'+qp+'.'+qs.slice(0,-4), good, qh.replace('ML','ml')+'.'+qp+'.'+qs])
  pq.push({token:t,expected:pqCtx,now:T});
for(const now of [T-30_001,T-30_000,T+59_999,T+60_000]) pq.push({token:pqGood,expected:pqCtx,now});
for(const c of pq) {const r=verifyPQ(c.token,k=>k===pqKid?{id:pin.id,role:pin.role,publicKey:pqKey}:null,c.expected,c.now);c.status=r.status;c.reason=r.reason;}

const out={v1:v1Cases,trust:trustCases,managed,pq};
writeFileSync(process.argv[2],JSON.stringify(out));
const tally=a=>a.reduce((m,c)=>(m[c.status+'/'+c.reason]=(m[c.status+'/'+c.reason]??0)+1,m),{});
console.log('differential cases written:',{v1:v1Cases.length,trust:trustCases.length,managed:managed.length,pq:pq.length});
console.log('v1',tally(v1Cases));console.log('trust',tally(trustCases));console.log('managed',tally(managed));console.log('pq',tally(pq));
