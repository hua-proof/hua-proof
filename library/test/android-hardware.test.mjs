import {test} from 'node:test';
import assert from 'node:assert/strict';
import {execFileSync} from 'node:child_process';
import {mkdtempSync,rmSync,readFileSync,writeFileSync} from 'node:fs';
import {join} from 'node:path';
import {tmpdir} from 'node:os';
import {sign,X509Certificate,createPrivateKey,generateKeyPairSync} from 'node:crypto';
import {makeCert,ec} from './support/certs.mjs';
import {AsnSerializer,OctetString} from '@peculiar/asn1-schema';
import {IntegerSet,KeyDescription,RootOfTrust,AuthorizationList} from '@peculiar/asn1-android';
import {IdentityStore,createIdentity,createAndroidPresence,createPresence,signDeviceBinding,
  configureTrustRealm,makeTrustSnapshot,applyTrustSnapshot,upcomingExpirations} from '../src/index.mjs';

const packageName='example.device.identity', appDigest=Buffer.alloc(32,0x42), rootOID='1.3.6.1.4.1.11129.2.1.17';
const actor={account:'kab-test',device:'phone-a'};
const action=Buffer.from('call|recipient=phone-b|session=123');
const der=(tag,...items)=>{
  const v=Buffer.concat(items);
  assert(v.length<128);
  return Buffer.concat([Buffer.from([tag,v.length]),v]);
};
const applicationId=(name,certificateDigest)=>der(0x30,
  der(0x31,der(0x30,der(4,Buffer.from(name)),der(2,Buffer.from([1])))),der(0x31,der(4,certificateDigest)));
function ext(challenge,{hardware=2,timeout,notLocked=false,boot=0,patch=202612,
  authType=2,origin=0,name=packageName,certificateDigest=appDigest,swNoAuth=false}={}){
  return Buffer.from(AsnSerializer.serialize(new KeyDescription({
    attestationVersion:400,attestationSecurityLevel:hardware,keymasterVersion:400,keymasterSecurityLevel:hardware,
    attestationChallenge:new OctetString(challenge),
    uniqueId:new OctetString(),
    softwareEnforced:new AuthorizationList({attestationApplicationId:new OctetString(applicationId(name,certificateDigest)),
      ...(swNoAuth?{noAuthRequired:null}:{})}),
    teeEnforced:new AuthorizationList({purpose:new IntegerSet([2]),algorithm:3,keySize:256,digest:new IntegerSet([4]),
      ecCurve:1,origin,userAuthType:authType,authTimeout:timeout,osPatchLevel:patch,
      rootOfTrust:new RootOfTrust({verifiedBootKey:new OctetString(Buffer.alloc(32,7)),
        verifiedBootHash:new OctetString(Buffer.alloc(32,8)),deviceLocked:!notLocked,verifiedBootState:boot})})
  })));
}
function fixture(t,{managed=false,allow=()=>true,strongbox=false}={}){
  const dir=mkdtempSync(join(tmpdir(),'android-test-'));
  const ossl=(...args)=>execFileSync('openssl',args,{cwd:dir,stdio:'pipe'});
  t.after(()=>rmSync(dir,{recursive:true,force:true}));
  for(const subject of ['root','alien']){
    ossl('req','-new','-x509','-newkey','ec','-pkeyopt','ec_paramgen_curve:P-256','-nodes','-keyout',subject+'.key','-out',subject+'.pem',
      '-subj','/CN='+subject,'-days','3','-addext','keyUsage=critical,keyCertSign,cRLSign','-addext','basicConstraints=critical,CA:TRUE');
  }
  let serial=100;
  function signCertificate(req,opts={},ca='root'){
    const id=++serial, stem='dev'+id;
    ossl('req','-new','-newkey','ec','-pkeyopt','ec_paramgen_curve:P-256','-nodes','-keyout',stem+'.key','-out',stem+'.csr','-subj','/CN='+stem);
    const d=ext(Buffer.from(opts.differentChallenge?'bad':req.attestationChallenge,opts.differentChallenge?'utf8':'base64url'),opts);
    writeFileSync(join(dir,'ext'),'basicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature\nauthorityKeyIdentifier=keyid\n'+rootOID+'=DER:'+d.toString('hex')+'\n');
    ossl('x509','-req','-in',stem+'.csr','-CA',ca+'.pem','-CAkey',ca+'.key','-set_serial',String(id),
      '-out',stem+'.pem','-days','2','-sha256','-extfile','ext');
    const c=new X509Certificate(readFileSync(join(dir,stem+'.pem')));
    const key=readFileSync(join(dir,stem+'.key'));
    return {certificates:[c.raw.toString('base64url')],serial:c.serialNumber.toLowerCase(),
      signature:payload=>sign('sha256',Buffer.from(payload.hardwarePayload,'base64url'),key).toString('base64url')};
  }
  // Field-by-field certificates under the same root, for structures OpenSSL's command line cannot express.
  const rootCA={cert:new X509Certificate(readFileSync(join(dir,'root.pem'))).raw,key:createPrivateKey(readFileSync(join(dir,'root.key')))};
  rootCA.publicKey=new X509Certificate(rootCA.cert).publicKey;
  function craft(req,{leafKeys=ec(),intermediateExtension=false,doubleExtension=false,leafWithoutKeyId=false,interNotAfter}={}){
    const d={oid:rootOID,critical:false,der:ext(Buffer.from(req.attestationChallenge,'base64url'))};
    const ik=ec();
    const inter={cert:makeCert({subject:[['2.5.4.3','inter']],publicKey:ik.publicKey,issuer:rootCA,ca:true,notAfter:interNotAfter,
      extensions:intermediateExtension?[d]:[]}),key:ik.privateKey,publicKey:ik.publicKey};
    const leaf=makeCert({subject:[['2.5.4.3','leaf']],publicKey:leafKeys.publicKey,issuer:inter,extensions:doubleExtension?[d,d]:[d],
      omit:leafWithoutKeyId?['2.5.29.35']:[]});
    return {certificates:[leaf,inter.cert].map(c=>c.toString('base64url')),
      signature:payload=>sign('sha256',Buffer.from(payload.hardwarePayload,'base64url'),leafKeys.privateKey).toString('base64url')};
  }
  const store=new IdentityStore();t.after(()=>store.close());
  const enrolled=createIdentity({id:actor.device,role:'installation'});
  const other=createIdentity({id:'phone-b',role:'installation'});
  store.enroll(enrolled);store.enroll(other);
  const realm=managed?'hardware-test':undefined;
  const issuers=managed?['trust-a','trust-b'].map(id=>createIdentity({id,role:'service'})):null;
  // Test certificates start at their real issuance time: the fixed test clock sits two minutes later so that
  // every certificate issued during the test is already valid, however slow the machine (they last two days).
  const now=Date.now()+120_000;
  const sync=(sequence,entries)=>applyTrustSnapshot(store,{realm,now,
    tokens:makeTrustSnapshot(issuers,{realm,sequence,entries,now})});
  if(managed){configureTrustRealm(store,{realm,authorities:issuers});sync(1,[enrolled,other]);}
  let status={fetchedAt:now-10,expiresAt:now+30_000,entries:{}},time=now;
  const base={rpID:'example.test',origin:'https://example.test',audience:'app',managedRealm:realm,now:()=>time};
  const presence=createAndroidPresence(store,{...base,android:{
    roots:[readFileSync(join(dir,'root.pem'),'utf8')],packageName,signingCertSha256:appDigest.toString('hex'),minOsPatchLevel:202610,
    getRevocationStatus:async()=>status,authorizeRegistration:allow,requireStrongBox:strongbox
  }});
  const context=(req,key=enrolled)=>({...actor,ticket:req.ticket,deviceProof:signDeviceBinding(key,req,{now:time})});
  const reg=(req,auth,response={},key=enrolled)=>presence.finishRegistration({...context(req,key),
    response:{certificates:auth.certificates,signature:auth.signature(req),...response}});
  const verify=(req,auth,credentialId,{key=enrolled,payload=req,body=action}={})=>presence.finishVerification({...context(req,key),
    action:body,response:{credentialId,signature:auth.signature(payload)}});
  return {store,signCertificate,craft,presence,reg,verify,sync,other,legacy:createPresence(store,base),
    start:()=>presence.beginRegistration(actor),begin:()=>presence.beginVerification({...actor,action}),
    setStatus:x=>{status=x;},setTime:x=>{time=x;},now};
}

test('Android path: attestation plus possession, issue one action, reject replay',async t=>{
  const f=fixture(t);
  const req=await f.start(), a=f.signCertificate(req);
  const enrolled=await f.reg(req,a);
  assert.equal(enrolled.reason,'hardware_credential_enrolled',JSON.stringify(enrolled));
  assert.equal(enrolled.securityLevel,'strongbox');
  const v=await f.begin();
  const done=await f.verify(v,a,enrolled.credentialId);
  assert.equal(done.verification,'android-hardware-auth-per-use');
  assert.equal((await f.verify(v,a,enrolled.credentialId)).status,'not_established');
  // The alerts before expiry read the key that was really enrolled: its certificate lasts two days.
  const DAY=86_400_000;
  assert.deepEqual([upcomingExpirations(f.store,{now:f.now,within:DAY}).status,upcomingExpirations(f.store,{now:f.now,within:DAY}).examined.attestedKeys],['healthy',1]);
  const alert=upcomingExpirations(f.store,{now:f.now,within:3*DAY});
  assert.deepEqual(alert.items.map(i=>[i.kind,i.reason,i.account,i.device,i.level]),[['attested_key','attested_key_expires_soon','kab-test','phone-a','strongbox']]);
  assert.ok(alert.items[0].at>f.now+DAY&&alert.items[0].at<=f.now+2*DAY,'the end of the two-day certificate');
  // What the alert announces is what happens: one millisecond before the date the device is served, at the date it is refused.
  // (The refusal comes from the revocation control, which no longer answers for evidence that has ended.)
  const at=alert.items[0].at;
  for(const [time,reason] of [[at-1,'hardware_user_verified'],[at,'hardware_evidence_failed']]) {
    f.setTime(time);f.setStatus({fetchedAt:time-10,expiresAt:time+30_000,entries:{}});
    const again=await f.begin();
    assert.equal((await f.verify(again,a,enrolled.credentialId)).reason,reason);
  }
  assert.deepEqual(upcomingExpirations(f.store,{now:at}).items.map(i=>[i.reason,i.expired]),[['attested_key_expired',true]]);
});
test('Android policy rejects unknown CA, wrong challenge, no local auth and weak or modified devices',async t=>{
  const f=fixture(t,{strongbox:true});
  const req=await f.start();
  for(const [opts,ca] of [[{},'alien'],[{differentChallenge:true}],[{hardware:0}],[{hardware:1}],
    [{notLocked:true}],[{boot:1}],[{timeout:30}],[{swNoAuth:true}],[{authType:1}],[{origin:2}],
    [{patch:202509}],[{name:'different.app'}],[{certificateDigest:Buffer.alloc(32)}]]){
    const a=f.signCertificate(req,opts,ca);
    assert.equal((await f.reg(req,a)).reason,'hardware_evidence_failed',JSON.stringify(opts));
  }
  const a=f.signCertificate(req);
  assert.equal((await f.reg(req,a,{signature:'invalid'})).reason,'hardware_evidence_failed');
  assert.equal((await f.reg(req,a,{},f.other)).reason,'device_proof_unexpected_identity');
  assert.equal((await f.reg(req,a)).status,'accepted');
});
test('revoked cert or stale revocation status prevents a new action',async t=>{
  const f=fixture(t), req=await f.start(), a=f.signCertificate(req);
  const c=await f.reg(req,a);
  assert.equal(c.status,'accepted');
  const v=await f.begin();
  f.setStatus({fetchedAt:f.now-10,expiresAt:f.now+10,entries:{[a.serial]:{status:'REVOKED'}}});
  assert.equal((await f.verify(v,a,c.credentialId)).reason,'hardware_evidence_failed');
  f.setStatus({fetchedAt:f.now-10,expiresAt:f.now,entries:{}});
  assert.equal((await f.verify(v,a,c.credentialId)).reason,'hardware_evidence_failed');
});
test('registered hardware rejects wrong action, signed request from another session, and wrong device key',async t=>{
  const f=fixture(t), req=await f.start(), a=f.signCertificate(req);
  const c=await f.reg(req,a);const p=await f.begin(), q=await f.begin();
  assert.equal((await f.verify(p,a,c.credentialId,{body:Buffer.from('different')})).status,'not_established');
  assert.equal((await f.verify(p,a,c.credentialId,{payload:q})).reason,'hardware_evidence_failed');
  assert.equal((await f.verify(p,a,c.credentialId,{key:f.other})).reason,'device_proof_unexpected_identity');
  const results=await Promise.all([f.verify(p,a,c.credentialId),f.verify(p,a,c.credentialId)]);
  assert.equal(results.filter(r=>r.status==='accepted').length,1);
});
test('no downgrade to WebAuthn, and signed fleet revocation invalidates an outstanding hardware proof',async t=>{
  const f=fixture(t,{managed:true}), req=await f.start(), a=f.signCertificate(req);
  const c=await f.reg(req,a);assert.equal(c.status,'accepted');
  await assert.rejects(f.legacy.beginVerification({...actor,action}),/no active credential/);
  const v=await f.begin();
  assert.equal(f.sync(2,[f.other]).status,'accepted');
  assert.equal((await f.verify(v,a,c.credentialId)).status,'not_established');
});
test('hardware alone cannot enroll a new device without independent integration approval',async t=>{
  const f=fixture(t,{allow:()=>false}), req=await f.start(), a=f.signCertificate(req);
  assert.equal((await f.reg(req,a)).reason,'hardware_registration_not_authorized');
});

test('revocation source uses bounded freshness, normalizes serials and never falls back to stale data',async ()=>{
  const {createGoogleAndroidRevocationSource}=await import('../src/index.mjs');
  let now=1_800_000_000_000, calls=0;
  const get=createGoogleAndroidRevocationSource({now:()=>now,fetcher:async(url,{redirect})=>{
    assert.equal(url,'https://android.googleapis.com/attestation/status'); assert.equal(redirect,'error');
    if(++calls>1) return new Response('',{status:503});
    return new Response(JSON.stringify({entries:{'000A':{status:'SUSPENDED'}}}),
      {headers:{date:new Date(now).toUTCString(),'cache-control':'public,max-age=30',age:'15'}});
  }});
  assert.equal((await get()).entries.a,'SUSPENDED');
  now+=14_999;assert.equal((await get()).expiresAt,now+1);assert.equal(calls,1);
  now++; await assert.rejects(get(),/unavailable/);
});

test('Android: the key description belongs to the device key alone, on P-256, once',async t=>{
  const f=fixture(t), req=await f.start();
  assert.equal((await f.reg(req,f.craft(req,{intermediateExtension:true}))).reason,'hardware_evidence_failed');
  assert.equal((await f.reg(req,f.craft(req,{doubleExtension:true}))).reason,'hardware_evidence_failed');
  assert.equal((await f.reg(req,f.craft(req,{leafKeys:generateKeyPairSync('ec',{namedCurve:'P-384'})}))).reason,'hardware_evidence_failed');
  assert.equal((await f.reg(req,f.craft(req,{leafKeys:generateKeyPairSync('ec',{namedCurve:'secp256k1'})}))).reason,'hardware_evidence_failed');
  assert.equal((await f.reg(req,f.craft(req))).status,'accepted');
});
test('Android policy configuration refuses every malformed setting',()=>{
  const store=new IdentityStore();
  const dir=mkdtempSync(join(tmpdir(),'android-config-'));
  try {
    execFileSync('openssl',['req','-new','-x509','-newkey','ec','-pkeyopt','ec_paramgen_curve:P-256','-nodes','-keyout','r.key','-out','r.pem',
      '-subj','/CN=r','-days','1','-addext','keyUsage=critical,keyCertSign','-addext','basicConstraints=critical,CA:TRUE'],{cwd:dir,stdio:'pipe'});
    const android={roots:[readFileSync(join(dir,'r.pem'),'utf8')],packageName,signingCertSha256:appDigest.toString('hex'),minOsPatchLevel:202610,
      getRevocationStatus:async()=>null,authorizeRegistration:()=>true,requireStrongBox:false};
    const base={rpID:'example.test',origin:'https://example.test',audience:'app'};
    assert.ok(createAndroidPresence(store,{...base,android}));
    for(const change of [{packageName:'bad name'},{packageName:'x'.repeat(201)},{signingCertSha256:'AB'.repeat(32)},
      {signingCertSha256:'ab'},{authorizeRegistration:undefined},{requireStrongBox:'yes'},{minOsPatchLevel:202613},
      {minOsPatchLevel:201912},{minOsPatchLevel:202600},{minOsPatchLevel:'202610'}])
      assert.throws(()=>createAndroidPresence(store,{...base,android:{...android,...change}}),/Android hardware evidence rejected/,JSON.stringify(change));
  } finally {store.close();rmSync(dir,{recursive:true,force:true});}
});

test('Android: a real-world leaf without key identifier enrolls; the key outlives a short intermediate, not its own certificate',async t=>{
  const f=fixture(t), req=await f.start();
  // Intermediate valid ten minutes after the test clock; leaf and root valid about two and three days.
  const a=f.craft(req,{leafWithoutKeyId:true,interNotAfter:f.now+600_000});
  const c=await f.reg(req,a);
  assert.equal(c.status,'accepted',JSON.stringify(c));
  const later=f.now+3_600_000;f.setTime(later);f.setStatus({fetchedAt:later-10,expiresAt:later+30_000,entries:{}});
  const v=await f.begin();
  assert.equal((await f.verify(v,a,c.credentialId)).status,'accepted','an expired provisioning intermediate does not end the key');
  const dead=Date.now()+2*86_400_000+60_000;f.setTime(dead);f.setStatus({fetchedAt:dead-10,expiresAt:dead+30_000,entries:{}});
  const w=await f.begin();
  assert.equal((await f.verify(w,a,c.credentialId)).reason,'hardware_evidence_failed','the key certificate itself has expired');
});
