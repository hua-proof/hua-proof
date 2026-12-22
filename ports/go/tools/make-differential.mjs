// Generates testdata/differential.json: edge cases of the strict readers, whose expected verdicts
// are computed by running the JavaScript reference (never written by hand).
// Usage, from ports/go: node --no-warnings tools/make-differential.mjs
// All keys are the public synthetic test material of library/tools/make-conformance-vectors.mjs.
import {createPrivateKey,createPublicKey,sign} from 'node:crypto';
import {writeFileSync} from 'node:fs';
import {IdentityStore,verifyPacket,configureTrustRealm,applyTrustSnapshot,keyFingerprint,
  createTrustDocument,signPacket} from '../../../library/src/index.mjs';

const T=1_800_000_000_000;
const b64=x=>Buffer.from(x).toString('base64url');
function seeded(id,role,n) {
  const privateKey=createPrivateKey({type:'pkcs8',format:'der',key:Buffer.concat([
    Buffer.from('302e020100300506032b657004220420','hex'),Buffer.alloc(32,n)])});
  return {id,role,privateKey,publicKey:createPublicKey(privateKey)};
}
const issuer=seeded('atlas-synthetic','service',7);
const authA=seeded('authority-a','service',0x11), authB=seeded('authority-b','service',0x12), outsider=seeded('authority-x','service',0x13);
const bank=seeded('control-service','service',0x21), phone=seeded('machine-17','installation',0x22);
const realm='conformance-realm';
const nonce=b64(Buffer.alloc(24,9));
const raw=(text,key)=>sign(null,Buffer.from(text,'ascii'),key.privateKey).toString('base64url');
const signRaw=(headerBytes,payloadBytes,key)=>{const h=b64(headerBytes),p=b64(payloadBytes);return h+'.'+p+'.'+raw(h+'.'+p,key);};
const ctx={subject:issuer.id,role:'service',purpose:'door-command',audience:'lock-17'};
const kidI=keyFingerprint(issuer.publicKey), kidA=keyFingerprint(authA.publicKey), kidB=keyFingerprint(authB.publicKey);
const H=kid=>'{"alg":"Ed25519","typ":"hua-proof-v1","kid":"'+kid+'"}';
const P=(f=x=>x)=>f('[1,"atlas-synthetic","service","door-command","lock-17","'+nonce+'",'+T+','+(T+60000)+',"b3Blbg"]');

// ---- 1. Packet readers: each variant is correctly signed, so only strict reading decides.
const payloads=[
  ['canonical payload',P()],
  ['space after a comma',P(s=>s.replace(',"service"',', "service"'))],
  ['trailing newline',P(s=>s+'\n')],
  ['leading space',P(s=>' '+s)],
  ['time with .0',P(s=>s.replace(','+T+',',','+T+'.0,'))],
  ['time with exponent',P(s=>s.replace(','+T+',',',1.8e12,'))],
  ['time with E0',P(s=>s.replace(','+T+',',','+T+'E0,'))],
  ['version 1.0',P(s=>s.replace('[1,','[1.0,'))],
  ['version 01',P(s=>s.replace('[1,','[01,'))],
  ['version -0',P(s=>s.replace('[1,','[-0,'))],
  ['version 1e0',P(s=>s.replace('[1,','[1e0,'))],
  ['version as string',P(s=>s.replace('[1,','["1",'))],
  ['version 2 in profile 1',P(s=>s.replace('[1,','[2,'))],
  ['escaped hyphen in subject',P(s=>s.replace('atlas-synthetic','atlas\\u002dsynthetic'))],
  ['escaped slash in body',P(s=>s.replace('"b3Blbg"','"b3Bl\\/bg"'))],
  ['raw non-ASCII in subject',P(s=>s.replace('atlas-synthetic','atlas-synthétic'))],
  ['null instead of purpose',P(s=>s.replace('"door-command"','null'))],
  ['true instead of purpose',P(s=>s.replace('"door-command"','true'))],
  ['nested array as purpose',P(s=>s.replace('"door-command"','["door-command"]'))],
  ['object instead of array','{"0":1}'],
  ['ten fields',P(s=>s.replace(/]$/,',1]'))],
  ['unsafe expiry',P(s=>s.replace(','+(T+60000)+',',',9007199254740993,'))],
  ['huge integer expiry',P(s=>s.replace(','+(T+60000)+',',',12345678901234567890,'))],
  ['negative issuedAt',P(s=>s.replace(','+T+',',',-1,'))],
  ['far-future but valid times',P(s=>s.replace(','+T+','+(T+60000)+',',',9007199254730991,9007199254740991,'))],
  ['lifetime above a day',P(s=>s.replace(','+(T+60000)+',',','+(T+86_400_001)+','))],
  ['nonce of 23 bytes',P(s=>s.replace(nonce,b64(Buffer.alloc(23,9))))],
  ['padded body',P(s=>s.replace('"b3Blbg"','"b3Blbg=="'))],
  ['unknown role',P(s=>s.replace('"service"','"admin"'))],
];
const headers=[
  ['canonical header',H(kidI)],
  ['header with spaces','{"alg": "Ed25519","typ":"hua-proof-v1","kid":"'+kidI+'"}'],
  ['header keys reordered','{"typ":"hua-proof-v1","alg":"Ed25519","kid":"'+kidI+'"}'],
  ['header extra key',H(kidI).replace(/}$/,',"x":1}')],
  ['header kid escaped',H('\\u00'+kidI.charCodeAt(0).toString(16)+kidI.slice(1))],
  ['header alg none',H(kidI).replace('Ed25519','none')],
  ['header profile 2 label',H(kidI).replace('-v1','-v2')],
  ['header kid padded',H(kidI+'=')],
  ['header is an array','["Ed25519","hua-proof-v1","'+kidI+'"]'],
];
const packets=[];
const pinned=()=>{const s=new IdentityStore();s.enroll(issuer);return s;};
const runPacket=(label,token)=>{
  const s=pinned();
  try {const r=verifyPacket(s,token,ctx,{now:T});packets.push({label,token,expected:ctx,now:T,status:r.status,reason:r.reason});}
  finally {s.close();}
};
for(const [label,text] of payloads) runPacket(label,signRaw(Buffer.from(H(kidI)),Buffer.from(text,'utf8'),issuer));
runPacket('invalid UTF-8 in subject',signRaw(Buffer.from(H(kidI)),Buffer.concat([Buffer.from(P().slice(0,10)),Buffer.from([0xff]),Buffer.from(P().slice(10))]),issuer));
for(const [label,text] of headers) runPacket(label,signRaw(Buffer.from(text,'utf8'),Buffer.from(P()),issuer));

// ---- 2. Quorum: the authority header is read with JSON.parse before the packet is verified.
const policy={realm,authorities:[authA,authB].map(k=>({id:k.id,publicKey:k.publicKey})),threshold:2,maxAgeMs:900_000,minSequence:1};
const E=(k,iss=null)=>({id:k.id,role:k.role,publicKey:k.publicKey,issuer:iss});
const doc=createTrustDocument({realm,sequence:1,entries:[E(bank),E(phone,bank.id)],now:T,ttlMs:300_000});
const tokA=signPacket(authA,{purpose:'distributed-trust-snapshot-v1',audience:realm,body:Buffer.from(doc.body,'base64url'),now:T,ttlMs:300_000});
const tokB=signPacket(authB,{purpose:'distributed-trust-snapshot-v1',audience:realm,body:Buffer.from(doc.body,'base64url'),now:T,ttlMs:300_000});
const restA=tokA.slice(tokA.indexOf('.'));
const kidO=keyFingerprint(outsider.publicKey);
const rosterHeaders=[
  ['null','null'],['number','5'],['string','"x"'],['empty array','[]'],['true','true'],['empty object','{}'],
  ['kid is a number','{"kid":5}'],
  ['kid only',`{"kid":"${kidA}"}`],
  ['kid with spaces',`{ "kid" : "${kidA}" }`],
  ['escaped key name',`{"k\\u0069d":"${kidA}"}`],
  ['kid then null',`{"kid":"${kidA}","kid":null}`],
  ['null then kid',`{"kid":null,"kid":"${kidA}"}`],
  ['kid with escaped first character',`{"kid":"\\u00${kidA.charCodeAt(0).toString(16)}${kidA.slice(1)}"}`],
  ['kid with uppercase escape',`{"kid":"\\u00${kidA.charCodeAt(0).toString(16).toUpperCase()}${kidA.slice(1)}"}`],
  ['truncated object',`{"kid":"${kidA}"`],
  ['trailing garbage',`{"kid":"${kidA}"}x`],
  ['fraction exponent elsewhere',`{"kid":"${kidA}","x":1.5e3}`],
  ['leading zero elsewhere',`{"kid":"${kidA}","x":01}`],
  ['escaped e-acute elsewhere',`{"kid":"${kidA}","x":"\\u00e9"}`],
  ['raw e-acute elsewhere',`{"kid":"${kidA}","x":"é"}`],
  ['lone surrogate elsewhere',`{"kid":"${kidA}","x":"\\uD800"}`],
  ['nested values elsewhere',`{"kid":"${kidA}","x":[1,{"a":[true,false,null,-0.5E-2]}]}`],
  ['bad escape elsewhere',`{"kid":"${kidA}","x":"\\x"}`],
  ['outsider kid',`{"kid":"${kidO}"}`],
  ['kid of the other authority',H(kidB)],
  ['proto object',`{"__proto__":{"kid":"${kidA}"}}`],
  ['kid with non-ASCII escape',`{"kid":"${kidA.slice(0,-1)}\\u00e9"}`],
  ['minus without digits',`{"kid":"${kidA}","x":-}`],
  ['tab and newline whitespace',`\t{\n"kid"\r:"${kidA}"}\n`],
];
const roster=[];
const runApply=(label,tokens,now=T+100)=>{
  const s=new IdentityStore();
  try {configureTrustRealm(s,policy);const r=applyTrustSnapshot(s,{realm,tokens,now});roster.push({label,tokens,now,status:r.status,reason:r.reason});}
  finally {s.close();}
};
for(const [label,text] of rosterHeaders) runApply('header '+label,[b64(Buffer.from(text,'utf8'))+restA,tokB]);
runApply('header with control character',[b64(Buffer.from(`{"kid":"${kidA}","x":"\u0001"}`))+restA,tokB]);
runApply('header with invalid UTF-8 inside a string',[b64(Buffer.concat([Buffer.from(`{"kid":"${kidA}","x":"`),Buffer.from([0xff]),Buffer.from('"}')]))+restA,tokB]);
runApply('header with invalid UTF-8 outside strings',[b64(Buffer.concat([Buffer.from(`{"kid":"${kidA}"}`),Buffer.from([0xff])]))+restA,tokB]);
runApply('header with byte order mark',[b64(Buffer.concat([Buffer.from([0xef,0xbb,0xbf]),Buffer.from(H(kidA))]))+restA,tokB]);
runApply('token without any dot',[b64(Buffer.from(H(kidA))),tokB]);
runApply('no tokens',[]);
runApply('eight tokens',[tokA,tokB,tokA,tokB,tokA,tokB,tokA,tokB]);
runApply('valid quorum',[tokA,tokB]);
runApply('valid quorum, reversed',[tokB,tokA]);
runApply('three tokens, duplicate last',[tokA,tokB,tokA]);

// ---- 3. Trust bodies: every variant is signed by both authorities, so only the body decides.
const base=Buffer.from(doc.body,'base64url').toString();
const kb=b64(Buffer.from(base.match(/"control-service","service","([^"]+)"/)[1],'base64url'));
const bodies=[
  ['canonical body',base],
  ['space in body',base.replace(',[[',', [[')],
  ['sequence 1.0',base.replace('"conformance-realm",1,','"conformance-realm",1.0,')],
  ['sequence 0',base.replace('"conformance-realm",1,','"conformance-realm",0,')],
  ['escaped realm',base.replace('"conformance-realm"','"conformance\\u002drealm"')],
  ['other realm',base.replace('"conformance-realm"','"other-realm"')],
  ['trailing newline',base+'\n'],
  ['closed subjects unordered',base.replace(/,\[\]]$/,',["b","a"]]')],
  ['closed subjects ordered',base.replace(/,\[\]]$/,',["a","b"]]')],
  ['closed subject nested',base.replace(/,\[\]]$/,',[["a"]]]')],
  ['issuer that is not a service',base.replace('"control-service"]]','"machine-17"]]')],
  ['service with an issuer',base.replace(`"${kb}",null]`,`"${kb}","machine-17"]`)],
  ['lifetime 999 ms',base.replace(','+T+','+(T+300000)+',',','+T+','+(T+999)+',')],
  ['times differ from the packet',base.replace(','+T+','+(T+300000)+',',','+(T+1)+','+(T+300001)+',')],
  ['version 2',base.replace(/^\[1,/,'[2,')],
  ['six fields',base.replace(/,\[\]]$/,']')],
  ['entry of three fields',base.replace(`"${kb}",null]`,`"${kb}"]`)],
  ['object body','{"a":1}'],
];
const trustBodies=[];
for(const [label,text] of bodies) {
  const body=Buffer.from(text,'utf8');
  const t=[authA,authB].map(k=>signPacket(k,{purpose:'distributed-trust-snapshot-v1',audience:realm,body,now:T,ttlMs:300_000}));
  const s=new IdentityStore();
  try {configureTrustRealm(s,policy);const r=applyTrustSnapshot(s,{realm,tokens:t,now:T+100});trustBodies.push({label,tokens:t,now:T+100,status:r.status,reason:r.reason});}
  finally {s.close();}
}
writeFileSync(new URL('../testdata/differential.json',import.meta.url),JSON.stringify({packets,roster,bodies:trustBodies},null,1)+'\n');
console.log(packets.length+roster.length+trustBodies.length+' differential cases written');
