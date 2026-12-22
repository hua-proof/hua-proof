// Generates ports/csharp/tests/differential-vectors.json: extra hostile and edge cases whose expected
// verdicts are produced by RUNNING the reference implementation (never written by hand). They exercise
// strict reading (JSON.parse / JSON.stringify / base64url canonical rules), the authority-header
// extraction of signedByRoster, the snapshot body rules and the history rules beyond the 91 shared cases.
// All keys are public synthetic test material. Usage, from ports/csharp:
//   node --no-warnings tools/make-differential-vectors.mjs
import {createPrivateKey,createPublicKey} from 'node:crypto';
import {writeFileSync} from 'node:fs';
import {IdentityStore,signPacket,verifyPacket,configureTrustRealm,createTrustDocument,signTrustDocument,
  applyTrustSnapshot,signManagedPacket,verifyManagedPacket,createMigrationIdentity,exportMigrationPublicKey,keyFingerprint}
  from '../../../library/src/index.mjs';
import {signPQ,verifyPQ,pqFingerprint} from '../../../library/src/pq.mjs';
import {assertStrongEd25519} from '../../../library/src/ed25519-key.mjs';

const T=1_800_000_000_000;
const b64=x=>Buffer.from(x).toString('base64url');
const unb=x=>Buffer.from(x,'base64url');
function seeded(id,role,n) {
  const privateKey=createPrivateKey({type:'pkcs8',format:'der',key:Buffer.concat([
    Buffer.from('302e020100300506032b657004220420','hex'),Buffer.alloc(32,n)])});
  return {id,role,privateKey,publicKey:createPublicKey(privateKey),seed:Buffer.alloc(32,n)};
}
const nonceOf=n=>b64(Buffer.alloc(24,n));

// ---- v1 strict reading and check order (fresh store per case: issuer and device pinned)
const issuer=seeded('atlas-synthetic','service',7), device=seeded('device-a','installation',9), retired=seeded('old-device','device',10);
const ctx={subject:issuer.id,role:'service',purpose:'door-command',audience:'lock-17'};
const good=signPacket(issuer,{...ctx,body:Buffer.from('open:gate-2'),now:T,ttlMs:60_000,id:nonceOf(4)});
const [gh,gp,gs]=good.split('.');
const kid=keyFingerprint(issuer.publicKey);
const ptext=unb(gp).toString();
const withPayloadText=t=>gh+'.'+b64(t)+'.'+gs;
const withHeaderText=t=>b64(t)+'.'+gp+'.'+gs;
const signRaw=(k,payloadText,headerText)=>{
  const h=b64(headerText??JSON.stringify({alg:'Ed25519',typ:'hua-proof-v1',kid:keyFingerprint(k.publicKey)}));
  const p=b64(payloadText);
  return h+'.'+p+'.'+b64(signText(k,h+'.'+p));
};
import {sign as nodeSign} from 'node:crypto';
function signText(k,text) {return nodeSign(null,Buffer.from(text,'ascii'),k.privateKey);}
// Makes a base64url text noncanonical by setting unused trailing bits (needs a length of 4k+2 or 4k+3).
const noncanon=s=>{if(s.length%4<2) throw new Error('no unused bits'); return s.slice(0,-1)+'B';};
const v1=[
  ['valid control',good,ctx,T],
  ['header JSON null',withHeaderText('null'),ctx,T],
  ['header keys reordered',withHeaderText(JSON.stringify({kid,alg:'Ed25519',typ:'hua-proof-v1'})),ctx,T],
  ['header duplicate kid',withHeaderText('{"alg":"Ed25519","typ":"hua-proof-v1","kid":"x","kid":"'+kid+'"}'),ctx,T],
  ['header unicode escape',withHeaderText('{"alg":"Ed\\u00325519","typ":"hua-proof-v1","kid":"'+kid+'"}'),ctx,T],
  ['header with BOM',b64(Buffer.concat([Buffer.from([0xef,0xbb,0xbf]),unb(gh)]))+'.'+gp+'.'+gs,ctx,T],
  ['payload unicode escape in subject',withPayloadText(ptext.replace('atlas-synthetic','atlas\\u002dsynthetic')),ctx,T],
  ['payload exponent time',withPayloadText(ptext.replace(','+T+',',',1.8e12,')),ctx,T],
  ['payload leading whitespace',withPayloadText(' '+ptext),ctx,T],
  ['payload invalid UTF-8',gh+'.'+b64(Buffer.concat([unb(gp).subarray(0,5),Buffer.from([0xff]),unb(gp).subarray(6)]))+'.'+gs,ctx,T],
  ['payload as object',withPayloadText('{"0":1}'),ctx,T],
  ['four segments',good+'.x',ctx,T],
  ['empty token','',ctx,T],
  ['only dots','..',ctx,T],
  ['noncanonical signature trailing bits',gh+'.'+gp+'.'+noncanon(gs),ctx,T],
  ['different canonical signature',gh+'.'+gp+'.'+gs.slice(0,-1)+(gs.endsWith('A')?'Q':'A'),ctx,T],
  ...(gp.length%4>=2?[['noncanonical payload trailing bits',gh+'.'+noncanon(gp)+'.'+gs,ctx,T]]:[]),
  // A segment whose length is a multiple of 4 has no unused bits: that noncanonical form cannot exist for it.
  ...(gh.length%4>=2?[['noncanonical header trailing bits',noncanon(gh)+'.'+gp+'.'+gs,ctx,T]]:[]),
  ['oversized token',gh+'.'+gp+'.'+gs+'A'.repeat(120_001-good.length),ctx,T],
  ['standard base64 alphabet',good.replace(/-/g,'+').replace(/_/g,'/'),ctx,T],
  ['signed: subject with trailing newline',signRaw(issuer,JSON.stringify([1,'atlas-synthetic\n','service','door-command','lock-17',nonceOf(9),T,T+1000,b64('x')])),ctx,T],
  ['signed: negative time',signRaw(issuer,JSON.stringify([1,'atlas-synthetic','service','door-command','lock-17',nonceOf(9),-1,T,b64('x')])),ctx,T],
  ['signed: lifetime above one day',signRaw(issuer,JSON.stringify([1,'atlas-synthetic','service','door-command','lock-17',nonceOf(9),T,T+86_400_001,b64('x')])),ctx,T],
  ['signed: nonce of 23 bytes',signRaw(issuer,JSON.stringify([1,'atlas-synthetic','service','door-command','lock-17',b64(Buffer.alloc(23,1)),T,T+1000,b64('x')])),ctx,T],
  ['signed: unknown role',signRaw(issuer,JSON.stringify([1,'atlas-synthetic','admin','door-command','lock-17',nonceOf(9),T,T+1000,b64('x')])),ctx,T],
  ['signed: version 2 payload under profile 1',signRaw(issuer,JSON.stringify([2,'atlas-synthetic','service','door-command','lock-17',nonceOf(9),T,T+1000,b64('x')])),ctx,T],
  ['signed: unsafe integer time',signRaw(issuer,'[1,"atlas-synthetic","service","door-command","lock-17","'+nonceOf(9)+'",9007199254740993,9007199254740994,"eA"]'),ctx,T],
  ['signed: valid but subject is another pinned identity',signPacket(device,{...ctx,body:Buffer.from('x'),now:T}),ctx,T],
  ['signed: empty body',signRaw(issuer,JSON.stringify([1,'atlas-synthetic','service','door-command','lock-17',nonceOf(9),T,T+1000,''])),ctx,T],
  ['revoked signer with a wrong signature (inactive is checked first)',(t=>{const [a,b,c]=t.split('.');return a+'.'+b+'.'+(c.startsWith('A')?'B':'A')+c.slice(1);})(signPacket(retired,{...ctx,body:Buffer.from('x'),now:T})),{...ctx,subject:retired.id,role:retired.role},T],
  ['unknown key with a wrong signature (unknown is checked first)',(t=>{const [a,b,c]=t.split('.');return a+'.'+b+'.'+(c.startsWith('A')?'B':'A')+c.slice(1);})(signPacket(seeded('atlas-synthetic','service',8),{...ctx,body:Buffer.from('x'),now:T})),ctx,T],
  ['wrong signature and wrong subject (signature is checked first)',(t=>{const [a,b,c]=t.split('.');return a+'.'+b+'.'+(c.startsWith('A')?'B':'A')+c.slice(1);})(good),{...ctx,subject:'someone-else'},T],
  ['wrong identity and wrong context (identity is checked first)',good,{...ctx,subject:'someone-else',purpose:'other'},T],
  ['wrong context and expired (context is checked first)',good,{...ctx,purpose:'other'},T+60_000],
  ['issued exactly at now+30000',signPacket(issuer,{...ctx,body:Buffer.from('x'),now:T+30_000,id:nonceOf(11)}),ctx,T],
  ['one millisecond before expiry',signPacket(issuer,{...ctx,body:Buffer.from('x'),now:T-999,ttlMs:1000,id:nonceOf(12)}),ctx,T],
].map(([label,token,expected,now])=>{
  const s=new IdentityStore(); s.enroll(issuer); s.enroll(device); s.enroll(retired); s.revoke(retired.id);
  const r=verifyPacket(s,token,expected,{now}); s.close();
  return {label,token,expected,now,status:r.status,reason:r.reason};
});

// ---- Ed25519 public key admission (canonical point of prime order, not the identity)
const P25519=(1n<<255n)-19n;
const le=n=>{const b=Buffer.alloc(32);for(let i=0;i<32;i++){b[i]=Number(n&255n);n>>=8n;}return b;};
const unle=b=>{let n=0n;for(let i=31;i>=0;i--)n=(n<<8n)|BigInt(b[i]);return n;};
const goodRaw=Buffer.from(issuer.publicKey.export({format:'jwk'}).x,'base64url');
const gRaw=unle(goodRaw), gSign=gRaw>>255n, gY=gRaw&((1n<<255n)-1n);
const keyAdmission=Object.entries({
  'valid key':goodRaw, 'identity point':le(1n), 'y = 0 (order 4)':Buffer.alloc(32), 'identity with sign bit':le(1n|(1n<<255n)),
  'y = -1 (order 2)':le(P25519-1n), 'noncanonical y (p + 1)':le(P25519+1n), 'mixed order (valid key + order-2 point)':le((P25519-gY)|((gSign^1n)<<255n)),
  'not on the curve (y = 2)':le(2n), 'x = 0 with sign bit, y = 0':Buffer.from('00'.repeat(31)+'80','hex'),
  'order 8 point a':Buffer.from('26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc05','hex'),
  'order 8 point b':Buffer.from('c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac037a','hex'),
  'all bytes 0xff':Buffer.alloc(32,255),
}).map(([label,raw])=>{let admitted=true;try{assertStrongEd25519(raw);}catch{admitted=false;}return {label,publicKey:b64(raw),admitted};});
const weakRaw=le((P25519-gY)|((gSign^1n)<<255n));

// ---- distributed trust sequences (fresh realm per sequence)
const realm='diff-realm';
const authA=seeded('authority-a','service',0x31), authB=seeded('authority-b','service',0x32), authC=seeded('authority-c','service',0x33);
const svc=seeded('svc','service',0x41), svc2=seeded('svc-two','service',0x44), m1=seeded('m-1','installation',0x42), m2=seeded('m-2','device',0x43);
const policy={realm,authorities:[authA,authB,authC].map(k=>({id:k.id,publicKey:k.publicKey})),threshold:2,maxAgeMs:900_000,minSequence:1};
const E=(k,iss=null,role=k.role)=>({id:k.id,role,publicKey:k.publicKey,issuer:iss});
const doc=(sequence,entries,{closed=[],now=T,ttlMs=300_000,r=realm}={})=>createTrustDocument({realm:r,sequence,entries,closed,now,ttlMs});
const sig=(d,...ks)=>ks.map(k=>signTrustDocument(k,d));
// Sign an arbitrary body text as a snapshot document (bypasses createTrustDocument validation).
const rawDoc=(bodyText,{now=T,ttlMs=300_000,audience=realm}={},...ks)=>ks.map(k=>signPacket(k,{purpose:'distributed-trust-snapshot-v1',audience,body:Buffer.from(bodyText),now,ttlMs}));
const key=k=>b64(Buffer.from(k.publicKey.export({format:'jwk'}).x,'base64url'));
const hdr=t=>t.split('.')[0], rest=t=>t.slice(t.indexOf('.'));
const authAKid=keyFingerprint(authA.publicKey);
const firstDoc=doc(1,[E(svc),E(m1,'svc')]);
const firstTokens=sig(firstDoc,authA,authB);
const apply=(tokens,now=T+100)=>({kind:'apply',tokens,now});
const packet=(token,expected,now=T+100)=>({kind:'packet',token,expected,now});
const sequences=[
  ['header JSON null in an authority token',[apply([b64('null')+rest(firstTokens[0]),firstTokens[1]])]],
  ['header JSON number',[apply([b64('5')+rest(firstTokens[0]),firstTokens[1]])]],
  ['header JSON array',[apply([b64('["'+authAKid+'"]')+rest(firstTokens[0]),firstTokens[1]])]],
  ['header JSON string',[apply([b64('"'+authAKid+'"')+rest(firstTokens[0]),firstTokens[1]])]],
  ['duplicate kid, authority last (JSON.parse keeps the last)',[apply([b64('{"kid":"x","kid":"'+authAKid+'"}')+rest(firstTokens[0]),firstTokens[1]])]],
  ['duplicate kid, authority first',[apply([b64('{"kid":"'+authAKid+'","kid":"x"}')+rest(firstTokens[0]),firstTokens[1]])]],
  ['header kid as number',[apply([b64('{"kid":7}')+rest(firstTokens[0]),firstTokens[1]])]],
  ['authority kid in a noncanonical header',[apply([b64('{ "kid":"'+authAKid+'"}')+rest(firstTokens[0]),firstTokens[1]])]],
  ['authority kid via unicode escape',[apply([b64('{"\\u006bid":"'+authAKid+'"}')+rest(firstTokens[0]),firstTokens[1]])]],
  ['deeply nested header with authority kid',[apply([b64('{"kid":"'+authAKid+'","x":'+'['.repeat(80)+']'.repeat(80)+'}')+rest(firstTokens[0]),firstTokens[1]])]],
  ['header with lone surrogate kid',[apply([b64('{"kid":"\\ud800"}')+rest(firstTokens[0]),firstTokens[1]])]],
  ['header with invalid UTF-8 in kid',[apply([b64(Buffer.concat([Buffer.from('{"kid":"'),Buffer.from([0xc3,0x28]),Buffer.from('"}')]))+rest(firstTokens[0]),firstTokens[1]])]],
  ['header trailing garbage',[apply([b64('{"kid":"'+authAKid+'"}x')+rest(firstTokens[0]),firstTokens[1]])]],
  ['empty token',[apply(['',firstTokens[1]])]],
  ['token without dot',[apply([hdr(firstTokens[0]),firstTokens[1]])]],
  ['non-string token',[apply([42,firstTokens[1]])]],
  ['eight tokens',[apply([...firstTokens,...firstTokens,...firstTokens,...firstTokens])]],
  ['three valid authorities',[apply(sig(firstDoc,authA,authB,authC))]],
  ['third authority disagrees',[apply([...firstTokens,signTrustDocument(authC,doc(1,[E(svc)]))])]],
  ['noncanonical body (whitespace)',[apply(rawDoc('[1, "diff-realm",1,'+T+','+(T+300_000)+',[],[]]',{},authA,authB))]],
  ['float sequence in body',[apply(rawDoc('[1,"diff-realm",1.5,'+T+','+(T+300_000)+',[],[]]',{},authA,authB))]],
  ['body version 2',[apply(rawDoc('[2,"diff-realm",1,'+T+','+(T+300_000)+',[],[]]',{},authA,authB))]],
  ['unsorted entries',[apply(rawDoc(JSON.stringify([1,realm,1,T,T+300_000,[['svc','service',key(svc),null],['m-1','installation',key(m1),'svc']],[]]),{},authA,authB))]],
  ['issuer is not a service',[apply(rawDoc(JSON.stringify([1,realm,1,T,T+300_000,[['m-1','installation',key(m1),null],['m-2','device',key(m2),'m-1']],[]]),{},authA,authB))]],
  ['issuer missing from snapshot',[apply(rawDoc(JSON.stringify([1,realm,1,T,T+300_000,[['m-1','installation',key(m1),'svc']],[]]),{},authA,authB))]],
  ['service with an issuer',[apply(rawDoc(JSON.stringify([1,realm,1,T,T+300_000,[['svc','service',key(svc),'svc-two'],['svc-two','service',key(svc2),null]],[]]),{},authA,authB))]],
  ['duplicate key in entries',[apply(rawDoc(JSON.stringify([1,realm,1,T,T+300_000,[['a-1','device',key(m1),null],['b-1','device',key(m1),null]],[]]),{},authA,authB))]],
  ['unsorted closed subjects',[apply(rawDoc(JSON.stringify([1,realm,1,T,T+300_000,[],['z','a']]),{},authA,authB))]],
  ['lifetime below one second in body',[apply(rawDoc(JSON.stringify([1,realm,1,T,T+999,[],[]]),{ttlMs:999},authA,authB))]],
  ['body times differ from packet times',[apply(rawDoc(JSON.stringify([1,realm,1,T,T+300_000,[],[]]),{now:T+1},authA,authB))]],
  ['body realm differs',[apply(rawDoc(JSON.stringify([1,'other-realm',1,T,T+300_000,[],[]]),{},authA,authB))]],
  ['packet audience is another realm',[apply(rawDoc(JSON.stringify([1,realm,1,T,T+300_000,[],[]]),{audience:'other-realm'},authA,authB))]],
  ['issued in the future',[apply(sig(doc(1,[E(svc)],{now:T+200}),authA,authB),T+100)]],
  ['empty snapshot then managed packet',[apply(sig(doc(1,[]),authA,authB)),
    packet(signManagedPacket(svc,{realm,audience:'m-1',purpose:'command',body:Buffer.from('x'),now:T+100}),{subject:'svc',role:'service',purpose:'command',audience:'m-1'})]],
  ['managed packet before any snapshot',[packet(signManagedPacket(svc,{realm,audience:'m-1',purpose:'command',body:Buffer.from('x'),now:T+100}),{subject:'svc',role:'service',purpose:'command',audience:'m-1'})]],
  ['managed packet replay',[apply(firstTokens),
    packet(signManagedPacket(svc,{realm,audience:'m-1',purpose:'command',body:Buffer.from('x'),now:T+100,id:nonceOf(21)}),{subject:'svc',role:'service',purpose:'command',audience:'m-1'}),
    packet(signManagedPacket(svc,{realm,audience:'m-1',purpose:'command',body:Buffer.from('x'),now:T+100,id:nonceOf(21)}),{subject:'svc',role:'service',purpose:'command',audience:'m-1'},T+101)]],
  ['managed packet with plain audience',[apply(firstTokens),
    packet(signPacket(svc,{purpose:'command',audience:'m-1',body:Buffer.from('x'),now:T+100}),{subject:'svc',role:'service',purpose:'command',audience:'m-1'})]],
  ['managed packet for another realm',[apply(firstTokens),
    packet(signManagedPacket(svc,{realm:'other-realm',audience:'m-1',purpose:'command',body:Buffer.from('x'),now:T+100}),{subject:'svc',role:'service',purpose:'command',audience:'m-1'})]],
  ['authority signs a managed packet',[apply(firstTokens),
    packet(signManagedPacket(authA,{realm,audience:'m-1',purpose:'command',body:Buffer.from('x'),now:T+100}),{subject:'authority-a',role:'service',purpose:'command',audience:'m-1'})]],
  ['issued before previous snapshot',[apply(sig(doc(1,[E(svc)],{now:T+50}),authA,authB)),apply(sig(doc(2,[E(svc)],{now:T+10}),authA,authB),T+101)]],
  ['key reassigned to another subject',[apply(firstTokens),apply(sig(doc(2,[E(svc),{id:'m-9',role:'installation',publicKey:m1.publicKey,issuer:'svc'}],{now:T+10}),authA,authB),T+101)]],
  ['issuer changed',[apply(sig(doc(1,[E(svc),E(svc2),E(m1,'svc')]),authA,authB)),apply(sig(doc(2,[E(svc),E(svc2),E(m1,'svc-two')],{now:T+10}),authA,authB),T+101)]],
  ['subject key rotation is allowed',[apply(firstTokens),apply(sig(doc(2,[E(svc),{id:'m-1',role:'installation',publicKey:m2.publicKey,issuer:'svc'}],{now:T+10}),authA,authB),T+101),
    packet(signManagedPacket({...m2,id:'m-1',role:'installation'},{realm,audience:'svc',purpose:'ack',body:Buffer.from('x'),now:T+102}),{subject:'m-1',role:'installation',purpose:'ack',audience:'svc'},T+102)]],
  ['authority identifier used as workload',[apply(sig(doc(1,[{id:'authority-c',role:'device',publicKey:m1.publicKey,issuer:null}]),authA,authB))]],
  ['sequence floor raised per call',[apply(firstTokens),
    {...packet(signManagedPacket(svc,{realm,audience:'m-1',purpose:'command',body:Buffer.from('x'),now:T+100}),{subject:'svc',role:'service',purpose:'command',audience:'m-1'}),minSequence:2}]],
  ['weak key inside a quorum-signed snapshot',[apply(rawDoc(JSON.stringify([1,realm,1,T,T+300_000,[['svc','service',key(svc),null],['weak-1','device',b64(weakRaw),null]],[]]),{},authA,authB)),
    packet(signManagedPacket(svc,{realm,audience:'m-1',purpose:'command',body:Buffer.from('x'),now:T+100}),{subject:'svc',role:'service',purpose:'command',audience:'m-1'})]],
  ['clock slack evaluates at the latest time',[apply(firstTokens),
    packet(signManagedPacket(svc,{realm,audience:'m-1',purpose:'command',body:Buffer.from('x'),now:T+100,ttlMs:60_000,id:nonceOf(31)}),{subject:'svc',role:'service',purpose:'command',audience:'m-1'},T+60_090),
    packet(signManagedPacket(svc,{realm,audience:'m-1',purpose:'command',body:Buffer.from('x'),now:T+100,ttlMs:59_900,id:nonceOf(32)}),{subject:'svc',role:'service',purpose:'command',audience:'m-1'},T+59_000)]],
  ['clock rewind of exactly 30 s is tolerated, 30.001 s throws',[apply(firstTokens,T+40_000),apply(firstTokens,T+10_000),apply(firstTokens,T+9_999)]],
].map(([label,steps])=>{
  const s=new IdentityStore(); configureTrustRealm(s,policy);
  const results=steps.map(st=>{
    try {
    const r=st.kind==='apply' ? applyTrustSnapshot(s,{realm,tokens:st.tokens,now:st.now})
      : verifyManagedPacket(s,st.token,{...st.expected,realm,...(st.minSequence?{minSequence:st.minSequence}:{})},{now:st.now});
    return {status:r.status,reason:r.reason};
    } catch(error) {return {status:'error',reason:error.message};}
  });
  s.close();
  return {label,steps,results};
});

// ---- ML-DSA-65 strict reading
const pq=createMigrationIdentity({id:'pq-diff',role:'agent'});
const pqCtx={subject:pq.id,role:'agent',purpose:'p',audience:'a'};
const pqGood=signPQ(pq,{purpose:'p',audience:'a',body:Buffer.from('x'),now:T,ttlMs:1000});
const [qh,qp,qs]=pqGood.split('.');
const pqKid=pqFingerprint(pq.publicKey);
const pqCases=[
  ['valid control',pqGood,pqCtx,T],
  ['issued 30 s ahead',signPQ(pq,{purpose:'p',audience:'a',body:Buffer.from('x'),now:T+30_000,ttlMs:1000}),pqCtx,T],
  ['issued 30.001 s ahead',signPQ(pq,{purpose:'p',audience:'a',body:Buffer.from('x'),now:T+30_001,ttlMs:1000}),pqCtx,T],
  ['exactly at expiry',pqGood,pqCtx,T+1000],
  ['wrong role expected',pqGood,{...pqCtx,role:'device'},T],
  ['profile 1 header with profile 2 body',b64(JSON.stringify({alg:'Ed25519',typ:'hua-proof-v1',kid:pqKid}))+'.'+qp+'.'+qs,pqCtx,T],
  ['truncated signature',qh+'.'+qp+'.'+qs.slice(0,-4),pqCtx,T],
  ['padded signature',qh+'.'+qp+'.'+qs+'=',pqCtx,T],
  ['different canonical signature',qh+'.'+qp+'.'+qs.slice(0,-1)+(qs.endsWith('A')?'B':'A'),pqCtx,T],
  ['header whitespace',b64('{"alg":"ML-DSA-65", "typ":"hua-proof-v2","kid":"'+pqKid+'"}')+'.'+qp+'.'+qs,pqCtx,T],
].map(([label,token,expected,now])=>{
  const r=verifyPQ(token,k=>k===pqKid?{id:pq.id,role:pq.role,publicKey:pq.publicKey}:null,expected,now);
  return {label,token,expected,now,status:r.status,reason:r.reason};
});

const out={
  version:1,
  description:'Differential cases for the C# port, produced by running the reference implementation.',
  v1:{pins:[issuer,device,retired].map(k=>({id:k.id,role:k.role,publicKey:key(k)})),revoked:[retired.id],cases:v1},
  trust:{realm,policy:{authorities:[authA,authB,authC].map(k=>({id:k.id,publicKey:key(k)})),threshold:2,maxAgeMs:900_000,minSequence:1},sequences},
  keyAdmission,
  mldsa65:{pin:{id:pq.id,role:pq.role,publicKey:exportMigrationPublicKey(pq.publicKey)},cases:pqCases},
};
writeFileSync(new URL('../tests/differential-vectors.json',import.meta.url),JSON.stringify(out,null,1)+'\n');
const all=[...v1,...sequences.flatMap(s=>s.results),...pqCases];
console.log(v1.length+' v1 cases, '+sequences.length+' trust sequences ('+sequences.reduce((n,s)=>n+s.results.length,0)+' steps), '+pqCases.length+' ML-DSA-65 cases written');
console.log(all.reduce((m,c)=>(m[c.status+':'+c.reason]=(m[c.status+':'+c.reason]??0)+1,m),{}));
