import {test} from 'node:test';
import assert from 'node:assert/strict';
import {randomBytes,X509Certificate,generateKeyPairSync} from 'node:crypto';
import {IdentityStore,createIdentity,createTpmPresence,createPresence,signDeviceBinding} from '../src/index.mjs';
import {TPMA,reader,tpmSignature,verifyTpmSignature,parsePubArea,aikRules} from '../src/tpm-attestation.mjs';
import {makeCA,issue,makeCert,ec,rsa} from './support/certs.mjs';
import {u16,b2,policy,GOOD,MANUFACTURER,pubArea,certifyInfo,tpmSign,san,TCG} from './support/tpm.mjs';

const actor={account:'tpm-test',device:'pc-a'};
const action=Buffer.from('sign|document=42');
function fixture(t,{allow=()=>true,manufacturers}={}) {
  const root=makeCA('tpm-root',rsa()), alien=makeCA('alien');
  const ik=ec(), inter={cert:issue(root,[['2.5.4.3','tpm-ca']],ik,{ca:true}),key:ik.privateKey,publicKey:ik.publicKey};
  const store=new IdentityStore();t.after(()=>store.close());
  const enrolled=createIdentity({id:actor.device,role:'device'}), other=createIdentity({id:'pc-b',role:'device'});
  store.enroll(enrolled);store.enroll(other);
  const now=Date.now()+120_000;
  let status={fetchedAt:now-10,expiresAt:now+30_000,entries:{}},time=now;
  const base={rpID:'example.test',origin:'https://example.test',audience:'app',now:()=>time};
  const presence=createTpmPresence(store,{...base,tpm:{roots:[root.pem],authPolicy:policy.toString('hex'),manufacturers,
    getRevocationStatus:async()=>status,authorizeRegistration:allow}});
  // A simulated TPM: one AIK certified by the manufacturer CA, one credential key per registration.
  function device(o={}) {
    const aik=o.aikKeys??rsa(), cred=ec();
    const ca=o.ca==='alien'?alien:inter;
    const aikCert=issue(ca,o.subject??[],aik,{eku:o.eku??['2.23.133.8.3'],extensions:[san(o.tcg??TCG,o.sanCritical??true)]});
    const chain=o.ca==='alien'?[aikCert]:[aikCert,inter.cert];
    return {serial:new X509Certificate(aikCert).serialNumber.toLowerCase().replace(/^0+/,''),
      register(req) {
        const payload=Buffer.from(req.hardwarePayload,'base64url');
        const area=pubArea(o.certifiedKey??cred,o.area);
        const info=certifyInfo(o.extraData??Buffer.from(req.attestationChallenge,'base64url'),o.nameOf??area,o.info);
        return {certificates:chain.map(c=>c.toString('base64url')),pubArea:area.toString('base64url'),
          certInfo:info.toString('base64url'),certSignature:tpmSign(o.aikSigner??aik.privateKey,info,o.aikLabel).toString('base64url'),
          signature:tpmSign(cred.privateKey,o.signPayload??payload,o.useLabel).toString('base64url')};
      },
      use:(req,credentialId,p=req)=>({credentialId,signature:tpmSign(cred.privateKey,Buffer.from(p.hardwarePayload,'base64url')).toString('base64url')})};
  }
  const context=(req,key=enrolled)=>({...actor,ticket:req.ticket,deviceProof:signDeviceBinding(key,req,{now:time})});
  return {presence,device,now,legacy:createPresence(store,base),setStatus:x=>{status=x;},
    start:()=>presence.beginRegistration(actor),begin:()=>presence.beginVerification({...actor,action}),
    reg:(req,response,key)=>presence.finishRegistration({...context(req,key),response}),
    verify:(req,response,key)=>presence.finishVerification({...context(req,key),action,response}),other};
}

test('TPM path: certified non-exportable key, one action per signature, no replay, both AIK algorithms',async t=>{
  for(const aikKeys of [rsa(),ec()]) {
    const f=fixture(t), d=f.device({aikKeys});
    const req=await f.start();
    const c=await f.reg(req,d.register(req));
    assert.equal(c.reason,'hardware_credential_enrolled',JSON.stringify(c));
    assert.equal(c.securityLevel,'tpm');
    const v=await f.begin();
    const done=await f.verify(v,d.use(v,c.credentialId));
    assert.equal(done.status,'accepted');assert.equal(done.verification,'tpm-policy-per-use');
    assert.equal((await f.verify(v,d.use(v,c.credentialId))).status,'not_established');
    const w=await f.begin(), x=await f.begin();
    assert.equal((await f.verify(w,d.use(w,c.credentialId,x))).reason,'hardware_evidence_failed');
  }
});
test('TPM policy rejects every weakened key, foreign chain, wrong challenge and malformed AIK certificate',async t=>{
  const f=fixture(t,{manufacturers:[MANUFACTURER]}), req=await f.start();
  const cases={
    'unknown root':{ca:'alien'},
    'other challenge':{extraData:randomBytes(32)},
    'exportable (no fixedTPM)':{area:{attributes:GOOD&~TPMA.fixedTPM}},
    'duplicable (no fixedParent)':{area:{attributes:GOOD&~TPMA.fixedParent}},
    'imported (no sensitiveDataOrigin)':{area:{attributes:GOOD&~TPMA.sensitiveDataOrigin}},
    'usable without policy (userWithAuth)':{area:{attributes:GOOD|TPMA.userWithAuth}},
    'no lockout (noDA)':{area:{attributes:GOOD|TPMA.noDA}},
    'restricted key':{area:{attributes:GOOD|TPMA.restricted}},
    'decryption key':{area:{attributes:GOOD|TPMA.decrypt}},
    'not a signing key':{area:{attributes:GOOD&~TPMA.sign}},
    'other policy':{area:{authPolicy:randomBytes(32)}},
    'other curve':{area:{curve:0x0004}},
    'certified a different key':{nameOf:pubArea(ec())},
    'not a certify structure':{info:{type:0x8018}},
    'not TPM generated':{info:{magic:0xff544348}},
    'AIK signature by another key':{aikSigner:rsa().privateKey},
    'AIK with a subject':{subject:[['2.5.4.3','aik']]},
    'AIK alternative name not critical':{sanCritical:false},
    'AIK without TCG EKU':{eku:['1.3.6.1.5.5.7.3.2']},
    'AIK without model':{tcg:TCG.filter(([o])=>o!=='2.23.133.2.2')},
    'manufacturer not allowed':{tcg:[['2.23.133.2.1','id:00000000'],...TCG.slice(1)]},
    'possession signature on another payload':{signPayload:Buffer.from('other')},
    'trailing byte after the key structure':{area:{suffix:Buffer.from([0])}},
    'trailing byte after the certify structure':{info:{suffix:Buffer.from([0])}},
    'key scheme ECDSA with SHA-384':{area:{scheme:[0x0018,0x000c]}},
    'key scheme ECDAA':{area:{scheme:[0x001a,0x000b]}},
    'key scheme ECDAA without hash field':{area:{scheme:[0x001a]}},
    'key with a symmetric part':{area:{symmetric:0x0006}},
    'key named with SHA-1':{area:{nameAlg:0x0004}},
    'AIK RSA signature relabelled RSAPSS':{aikLabel:{alg:0x0016}},
    'AIK signature claiming SHA-384':{aikLabel:{hash:0x000c}},
    'ECDSA AIK signature relabelled SM2':{aikKeys:ec(),aikLabel:{alg:0x001b}},
    'possession signature relabelled ECSCHNORR':{useLabel:{alg:0x001c}},
    'AIK on a 1024-bit RSA key':{aikKeys:generateKeyPairSync('rsa',{modulusLength:1024})},
  };
  for(const [label,o] of Object.entries(cases))
    assert.equal((await f.reg(req,f.device(o).register(req))).reason,'hardware_evidence_failed',label);
  const d=f.device();
  assert.equal((await f.reg(req,d.register(req),f.other)).reason,'device_proof_unexpected_identity');
  assert.equal((await f.reg(req,d.register(req))).status,'accepted');
});
test('TPM: revoked AIK or stale status stops further actions; registration needs independent approval; no WebAuthn downgrade',async t=>{
  const f=fixture(t), d=f.device(), req=await f.start();
  const c=await f.reg(req,d.register(req));assert.equal(c.status,'accepted');
  await assert.rejects(f.legacy.beginVerification({...actor,action}),/no active credential/);
  const v=await f.begin();
  f.setStatus({fetchedAt:f.now-10,expiresAt:f.now+10,entries:{[d.serial]:{status:'REVOKED'}}});
  assert.equal((await f.verify(v,d.use(v,c.credentialId))).reason,'hardware_evidence_failed');
  f.setStatus({fetchedAt:f.now-10,expiresAt:f.now,entries:{}});
  assert.equal((await f.verify(v,d.use(v,c.credentialId))).reason,'hardware_evidence_failed');
  const g=fixture(t,{allow:()=>false}), r=await g.start();
  assert.equal((await g.reg(r,g.device().register(r))).reason,'hardware_registration_not_authorized');
});
test('TPM policy configuration refuses an empty or missing authorization policy',()=>{
  const root=makeCA('r').pem, base={rpID:'example.test',origin:'https://example.test',audience:'app'};
  const store=new IdentityStore();
  try {
    for(const authPolicy of [undefined,'0'.repeat(64),'zz'.repeat(32)])
      assert.throws(()=>createTpmPresence(store,{...base,tpm:{roots:[root],authPolicy,getRevocationStatus:async()=>null,authorizeRegistration:()=>true}}),/TPM/);
  } finally {store.close();}
});

// Each structural rule is also exercised alone, so that a rule backed up by another layer is still seen failing by itself.
const REJECT=/TPM hardware evidence rejected/;
test('TPM structure readers refuse truncation, trailing bytes and oversized values on their own',()=>{
  assert.throws(()=>reader(Buffer.alloc(3)).bytes(4),REJECT);
  assert.throws(()=>reader(Buffer.alloc(1)).u16(),REJECT);
  assert.throws(()=>{const r=reader(Buffer.alloc(3));r.u16();r.end();},REJECT);
  const key=ec(), data=Buffer.from('payload');
  const good=tpmSign(key.privateKey,data);
  assert.equal(verifyTpmSignature(key.publicKey,data,good),true);
  const long=Buffer.concat([u16(0x0018),u16(0x000b),b2(Buffer.alloc(33,1)),b2(Buffer.alloc(32,1))]);
  assert.throws(()=>tpmSignature(long),REJECT);
  const shortRsa=Buffer.concat([u16(0x0014),u16(0x000b),b2(Buffer.alloc(128,1))]);
  assert.throws(()=>tpmSignature(shortRsa),REJECT);
  // An RSA-labelled signature cannot be checked with an elliptic-curve key, nor the reverse, nor on another curve.
  const rsaSig=Buffer.concat([u16(0x0014),u16(0x000b),b2(Buffer.alloc(256,1))]);
  assert.throws(()=>verifyTpmSignature(key.publicKey,data,rsaSig),REJECT);
  assert.throws(()=>verifyTpmSignature(generateKeyPairSync('rsa',{modulusLength:1024}).publicKey,data,rsaSig),REJECT);
  assert.throws(()=>verifyTpmSignature(rsa().publicKey,data,good),REJECT);
  assert.throws(()=>verifyTpmSignature(generateKeyPairSync('ec',{namedCurve:'P-384'}).publicKey,data,good),REJECT);
  // Coordinates must be exactly 32 bytes.
  const area=pubArea(key);
  const shortX=Buffer.concat([area.subarray(0,area.length-68),b2(Buffer.alloc(31,1)),area.subarray(area.length-34)]);
  assert.throws(()=>parsePubArea(shortX,policy),REJECT);
  assert.ok(parsePubArea(area,policy));
});
test('AIK certificate rules hold on their own: one critical TCG name, single attributes, never a CA',()=>{
  const root=makeCA('root'), k=ec();
  const aik=extra=>new X509Certificate(makeCert({subject:[],publicKey:k.publicKey,issuer:root,eku:['2.23.133.8.3'],
    extensions:[san(TCG)],...extra}));
  assert.equal(aikRules(aik()),MANUFACTURER);
  assert.throws(()=>aikRules(aik({extensions:[san(TCG,false)]})),REJECT);
  assert.throws(()=>aikRules(aik({extensions:[san(TCG),san(TCG)]})),REJECT);
  assert.throws(()=>aikRules(aik({extensions:[san([...TCG,['2.23.133.2.1','id:00000000']])]})),REJECT);
  assert.throws(()=>aikRules(aik({ca:true})),REJECT);
  assert.throws(()=>aikRules(aik({omit:['2.5.29.19']})),REJECT);
});
test('TPM configuration refuses a missing approval step or a malformed manufacturer list',()=>{
  const root=makeCA('r').pem, base={rpID:'example.test',origin:'https://example.test',audience:'app'};
  const store=new IdentityStore();
  const tpm={roots:[root],authPolicy:policy.toString('hex'),getRevocationStatus:async()=>null,authorizeRegistration:()=>true};
  try {
    assert.ok(createTpmPresence(store,{...base,tpm}));
    assert.throws(()=>createTpmPresence(store,{...base,tpm:{...tpm,authorizeRegistration:undefined}}),REJECT);
    for(const manufacturers of [[],['AMD'],['id:414d4400'],'id:414D4400'])
      assert.throws(()=>createTpmPresence(store,{...base,tpm:{...tpm,manufacturers}}),REJECT);
  } finally {store.close();}
});
