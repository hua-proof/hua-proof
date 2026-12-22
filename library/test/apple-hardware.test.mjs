import {test} from 'node:test';
import assert from 'node:assert/strict';
import {createHash,generateKeyPairSync,randomBytes,sign,X509Certificate} from 'node:crypto';
import {isoCBOR} from '@simplewebauthn/server/helpers';
import {IdentityStore,createIdentity,createAppleAttestPresence,createPresence,signDeviceBinding} from '../src/index.mjs';
import {strictCBOR,nonceExtension,field,bytesOf,appleAttestPolicy} from '../src/apple-attestation.mjs';
import {makeCA,issue,ec} from './support/certs.mjs';

const actor={account:'apple-test',device:'iphone-a'};
const action=Buffer.from('pay|amount=10|to=shop');
const TEAM='ABCDE12345', BUNDLE='com.example.identity';
const sha256=(...b)=>createHash('sha256').update(Buffer.concat(b)).digest();
const u16=v=>{const b=Buffer.alloc(2);b.writeUInt16BE(v);return b;};
const u32=v=>{const b=Buffer.alloc(4);b.writeUInt32BE(v);return b;};
const PROD=Buffer.concat([Buffer.from('appattest'),Buffer.alloc(7)]), DEV=Buffer.from('appattestdevelop');
const cbor=v=>Buffer.from(isoCBOR.encode(v));
const nonceExt=(nonce,critical=false)=>({oid:'1.2.840.113635.100.8.2',critical,der:Buffer.concat([Buffer.from('3024a1220420','hex'),nonce])});
const point=k=>{const {x,y}=k.export({format:'jwk'});return {x:Buffer.from(x,'base64url'),y:Buffer.from(y,'base64url')};};

function fixture(t,{allow=()=>true,environment}={}) {
  const root=makeCA('Apple App Attestation Root CA',generateKeyPairSync('ec',{namedCurve:'P-384'})), alien=makeCA('alien');
  const ik=ec(), inter={cert:issue(root,[['2.5.4.3','Apple App Attestation CA 1']],ik,{ca:true}),key:ik.privateKey,publicKey:ik.publicKey};
  const store=new IdentityStore();t.after(()=>store.close());
  const enrolled=createIdentity({id:actor.device,role:'device'}), other=createIdentity({id:'iphone-b',role:'device'});
  store.enroll(enrolled);store.enroll(other);
  const now=Date.now()+120_000;
  let status={fetchedAt:now-10,expiresAt:now+30_000,entries:{}},time=now;
  const base={rpID:'example.test',origin:'https://example.test',audience:'app',now:()=>time};
  const apple={roots:[root.pem],teamId:TEAM,bundleId:BUNDLE,environment,getRevocationStatus:async()=>status,authorizeRegistration:allow};
  const presence=createAppleAttestPresence(store,{...base,apple});
  const policy=appleAttestPolicy(apple);
  // A simulated Secure Enclave key plus Apple's attestation service.
  function device(o={}) {
    const key=o.keys??ec(), {x,y}=point(key.publicKey);
    const keyId=o.keyId??sha256(Buffer.concat([Buffer.from([4]),x,y]));
    let counter=0;
    const assertion=(payload,{count=++counter,flags=0x00,app=TEAM+'.'+BUNDLE,suffix=Buffer.alloc(0),extra=false}={})=>{
      const ad=Buffer.concat([sha256(Buffer.from(app)),Buffer.from([flags]),u32(count),suffix]);
      return cbor(new Map([['signature',sign('sha256',sha256(ad,sha256(payload)),key.privateKey)],['authenticatorData',ad],
        ...(extra?[['extra',1]]:[])])).toString('base64url');
    };
    return {keyId:keyId.toString('base64url'),
      register(req) {
        const payload=Buffer.from(req.hardwarePayload,'base64url');
        const cose=o.cose??cbor(new Map([[1,2],[3,-7],[-1,1],[-2,x],[-3,y]]));
        const authData=Buffer.concat([sha256(Buffer.from(o.app??TEAM+'.'+BUNDLE)),Buffer.from([o.flags??0x40]),u32(o.counter??0),
          o.aaguid??PROD,u16(32),o.credentialId??keyId,cose,o.authSuffix??Buffer.alloc(0)]);
        const clientDataHash=sha256(o.clientData??payload);
        const ca=o.issuerCA??(o.ca==='alien'?alien:inter);
        const leaf=issue(ca,[['2.5.4.3',keyId.toString('hex')]],key,
          {extensions:o.noNonce?[]:[nonceExt(o.nonce??sha256(authData,clientDataHash),o.criticalNonce)]});
        const chain=o.ca==='alien'?[leaf]:o.upper?[leaf,...o.upper]:[leaf,inter.cert];
        const statement=new Map([['x5c',o.x5c??chain],...(o.noReceipt?[]:[['receipt',o.receipt??randomBytes(64)]])]);
        let object=cbor(new Map([['fmt',o.fmt??'apple-appattest'],['attStmt',statement],['authData',authData],...(o.extraField?[['extra',1]]:[])]));
        if(o.trailing) object=Buffer.concat([object,Buffer.from([0])]);
        return {keyId:keyId.toString('base64url'),attestationObject:object.toString('base64url'),
          assertion:assertion(o.assertOn??payload,o.assertOpts)};
      },
      use:(req,opts={},p=req)=>({keyId:keyId.toString('base64url'),assertion:assertion(Buffer.from(p.hardwarePayload,'base64url'),opts)}),
      serial:()=>null};
  }
  const context=(req,key=enrolled)=>({...actor,ticket:req.ticket,deviceProof:signDeviceBinding(key,req,{now:time})});
  return {device,now,inter,policy,legacy:createPresence(store,base),setStatus:x=>{status=x;},
    start:()=>presence.beginRegistration(actor),begin:()=>presence.beginVerification({...actor,action}),
    reg:(req,response,key)=>presence.finishRegistration({...context(req,key),response}),
    verify:(req,response,key)=>presence.finishVerification({...context(req,key),action,response}),other};
}

test('App Attest path: attested Secure Enclave key, possession at enrollment, counter strictly increasing',async t=>{
  const f=fixture(t), d=f.device(), req=await f.start();
  const c=await f.reg(req,d.register(req));
  assert.equal(c.reason,'hardware_credential_enrolled',JSON.stringify(c));
  assert.equal(c.securityLevel,'secure-enclave');assert.equal(c.credentialId,d.keyId);
  const v=await f.begin();
  const done=await f.verify(v,d.use(v));
  assert.equal(done.status,'accepted');assert.equal(done.verification,'apple-app-attest-per-use');
  assert.equal((await f.verify(v,d.use(v))).status,'not_established');
  const w=await f.begin();
  assert.equal((await f.verify(w,d.use(w,{count:2}))).reason,'hardware_evidence_failed','same counter again');
  assert.equal((await f.verify(w,d.use(w,{count:1}))).reason,'hardware_evidence_failed','lower counter');
  const x=await f.begin(), y=await f.begin();
  assert.equal((await f.verify(x,d.use(x,{},y))).reason,'hardware_evidence_failed','assertion for another session');
  assert.equal((await f.verify(x,d.use(x,{count:10,flags:0x40}))).reason,'hardware_evidence_failed','attested-data flag in an assertion');
  assert.equal((await f.verify(x,d.use(x,{count:11,app:TEAM+'.other.app'}))).reason,'hardware_evidence_failed','assertion for another app');
  assert.equal((await f.verify(x,d.use(x,{count:50}))).status,'accepted');
});
test('App Attest policy rejects every altered attestation',async t=>{
  const f=fixture(t), req=await f.start();
  const cases={
    'unknown root':{ca:'alien'},
    'other format':{fmt:'apple'},
    'nonce for another payload':{clientData:Buffer.from('other')},
    'nonce of other bytes':{nonce:randomBytes(32)},
    'nonce extension missing':{noNonce:true},
    'nonce extension critical':{criticalNonce:true},
    'keyId not the key':{keyId:randomBytes(32)},
    'other app':{app:TEAM+'.com.example.other'},
    'counter not zero':{counter:1},
    'development environment in production':{aaguid:DEV},
    'credential id not the keyId':{credentialId:randomBytes(32)},
    'attested key differs from certificate':{cose:cbor(new Map([[1,2],[3,-7],[-1,1],[-2,randomBytes(32)],[-3,randomBytes(32)]]))},
    'trailing byte after the attestation':{trailing:true},
    'extension data in authenticator data':{flags:0xc0,authSuffix:cbor(new Map([['x',1]]))},
    'no receipt':{noReceipt:true},
    'key on another curve':{keys:generateKeyPairSync('ec',{namedCurve:'secp256k1'})},
    'possession signature on another payload':{assertOn:Buffer.from('other')},
    'possession assertion with zero counter':{assertOpts:{count:0}},
    'extra field in the attestation':{extraField:true},
    'receipt sent as text':{receipt:'receipt'},
    'extra field in the possession assertion':{assertOpts:{extra:true}},
  };
  for(const [label,o] of Object.entries(cases))
    assert.equal((await f.reg(req,f.device(o).register(req))).reason,'hardware_evidence_failed',label);
  const d=f.device();
  assert.equal((await f.reg(req,d.register(req),f.other)).reason,'device_proof_unexpected_identity');
  assert.equal((await f.reg(req,d.register(req))).status,'accepted');
});
test('App Attest: development keys only under a development policy; revocation, staleness, approval, no downgrade',async t=>{
  const g=fixture(t,{environment:'development'}), r=await g.start();
  assert.equal((await g.reg(r,g.device().register(r))).reason,'hardware_evidence_failed');
  assert.equal((await g.reg(r,g.device({aaguid:DEV}).register(r))).status,'accepted');
  const f=fixture(t), d=f.device(), req=await f.start();
  const c=await f.reg(req,d.register(req));assert.equal(c.status,'accepted');
  await assert.rejects(f.legacy.beginVerification({...actor,action}),/no active credential/);
  const v=await f.begin();
  const serial=new X509Certificate(f.inter.cert).serialNumber.toLowerCase().replace(/^0+/,'');
  f.setStatus({fetchedAt:f.now-10,expiresAt:f.now+10,entries:{[serial]:{status:'REVOKED'}}});
  assert.equal((await f.verify(v,d.use(v))).reason,'hardware_evidence_failed');
  f.setStatus({fetchedAt:f.now-10,expiresAt:f.now,entries:{}});
  assert.equal((await f.verify(v,d.use(v))).reason,'hardware_evidence_failed');
  const h=fixture(t,{allow:()=>false}), q=await h.start();
  assert.equal((await h.reg(q,h.device().register(q))).reason,'hardware_registration_not_authorized');
});
test('App Attest readers and configuration hold on their own',()=>{
  const REJECT=/Apple App Attest evidence rejected/;
  assert.deepEqual(strictCBOR(cbor(new Map([['a',1]]))),new Map([['a',1]]));
  assert.throws(()=>strictCBOR(Buffer.concat([cbor(1),Buffer.from([0])])),REJECT);
  assert.throws(()=>strictCBOR(Buffer.from('1a00000001','hex')),REJECT); // non-minimal integer encoding
  const root=makeCA('root'), k=ec();
  const leaf=extensions=>new X509Certificate(issue(root,[['2.5.4.3','leaf']],k,{extensions}));
  const n=randomBytes(32);
  assert.deepEqual(nonceExtension(leaf([nonceExt(n)])),n);
  assert.throws(()=>nonceExtension(leaf([nonceExt(n),nonceExt(n)])),REJECT);
  assert.throws(()=>nonceExtension(leaf([{...nonceExt(n),der:Buffer.concat([Buffer.from('3025a1230421','hex'),n,Buffer.from([0])])}])),REJECT);
  const store=new IdentityStore(), base={rpID:'example.test',origin:'https://example.test',audience:'app'};
  const apple={roots:[root.pem],teamId:TEAM,bundleId:BUNDLE,getRevocationStatus:async()=>null,authorizeRegistration:()=>true};
  try {
    assert.ok(createAppleAttestPresence(store,{...base,apple}));
    for(const change of [{teamId:'abcde12345'},{teamId:'ABC'},{bundleId:'nodots'},{bundleId:'a.'+'b'.repeat(160)},{bundleId:'a..b'},
      {environment:'sandbox'},{environment:'constructor'},{authorizeRegistration:undefined}])
      assert.throws(()=>createAppleAttestPresence(store,{...base,apple:{...apple,...change}}),REJECT,JSON.stringify(change));
  } finally {store.close();}
});

test('App Attest rules refuse with their own label before any library error',async t=>{
  const exact=e=>e instanceof Error&&e.message==='Apple App Attest evidence rejected';
  assert.throws(()=>field(new Map(),'a'),exact);
  assert.throws(()=>field({a:1},'a'),exact);
  assert.equal(field(new Map([['a',1]]),'a'),1);
  assert.throws(()=>bytesOf('text'),exact);
  assert.ok(bytesOf(new Uint8Array(1)).equals(Buffer.alloc(1)));
  const f=fixture(t), req=await f.start(), d=f.device();
  // Direct profile calls: the profile's own rule must be the one that refuses.
  const policy=f.policy;
  const payload=Buffer.from(req.hardwarePayload,'base64url');
  await assert.rejects(policy.profile.register(f.device({x5c:new Uint8Array(4)}).register(req),payload,f.now),exact);
  await assert.rejects(policy.profile.register(f.device({x5c:[]}).register(req),payload,f.now),exact);
  await assert.rejects(policy.profile.register(f.device({x5c:'certificate'}).register(req),payload,f.now),exact);
  // A valid five-certificate chain under the pinned root: longer than Apple's, so refused.
  let up=f.inter;const upper=[f.inter.cert];
  for(const n of [2,3,4]){const k=ec();const c={cert:issue(up,[['2.5.4.3','inter'+n]],k,{ca:true}),key:k.privateKey,publicKey:k.publicKey};upper.unshift(c.cert);up=c;}
  await assert.rejects(policy.profile.register(f.device({issuerCA:up,upper}).register(req),payload,f.now),exact);
  await assert.rejects(policy.profile.register(f.device({issuerCA:up,upper:upper.slice(0,3)}).register(req),payload,f.now),exact); // a missing link
  const ok=await policy.profile.register(d.register(req),payload,f.now);
  const v=await f.start(), vp=Buffer.from(v.hardwarePayload,'base64url');
  assert.throws(()=>policy.profile.assert(ok.evidence,d.use(v,{count:5,suffix:Buffer.from([0])}),vp,1),exact);
  assert.equal(policy.profile.assert(ok.evidence,d.use(v,{count:6}),vp,1),6);
});
