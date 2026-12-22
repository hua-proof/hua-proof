import {test} from 'node:test';
import assert from 'node:assert/strict';
import {createHash,randomBytes,sign,X509Certificate} from 'node:crypto';
import {isoCBOR} from '@simplewebauthn/server/helpers';
import {IdentityStore,createIdentity,createPresence,createHardwarePresence,tpmPolicy,signDeviceBinding} from '../src/index.mjs';
import {makeCA,issue,ec,rsa} from './support/certs.mjs';
import {pubArea,certifyInfo,san,TCG} from './support/tpm.mjs';
import {webauthnAttestationPolicy} from '../src/webauthn-attestation.mjs';

const rpID='example.test', origin='https://example.test', account='account-1', action=Buffer.from('open|door=3');
const sha=x=>createHash('sha256').update(x).digest();
const b64=b=>Buffer.from(b).toString('base64url');
const cbor=v=>Buffer.from(isoCBOR.encode(v));
const AAGUID='2fc0579f-8113-47ea-b116-bb5a8db9202a';
const aaguidBytes=s=>Buffer.from(s.replace(/-/g,''),'hex');
const SUBJECT=[['2.5.4.6','FR'],['2.5.4.10','Example Keys'],['2.5.4.11','Authenticator Attestation'],['2.5.4.3','Example Key Batch 1']];

// A security key with a batch attestation certificate under a manufacturer CA.
function securityKey(pki,o={}) {
  const cred=randomBytes(32), key=ec(), attKeys=ec();
  const aaguid=o.aaguid??AAGUID;
  const ca=o.ca??pki.inter;
  const attCert=issue(ca,SUBJECT,attKeys,{extensions:[{oid:'1.3.6.1.4.1.45724.1.1.4',critical:false,
    der:Buffer.concat([Buffer.from([0x04,0x10]),aaguidBytes(aaguid)])}]});
  const chain=o.leafOnly||o.ca?[attCert]:[attCert,pki.inter.cert];
  const {x,y}=key.publicKey.export({format:'jwk'});
  const cose=cbor(new Map([[1,2],[3,-7],[-1,1],[-2,Buffer.from(x,'base64url')],[-3,Buffer.from(y,'base64url')]]));
  const auth=(flags,counter)=>{const c=Buffer.alloc(4);c.writeUInt32BE(counter);return Buffer.concat([sha(rpID),Buffer.from([flags]),c]);};
  const client=(type,challenge)=>Buffer.from(JSON.stringify({type,challenge,origin,crossOrigin:false}));
  const common={id:b64(cred),rawId:b64(cred),type:'public-key',clientExtensionResults:{}};
  return {serial:new X509Certificate(attCert).serialNumber.toLowerCase().replace(/^0+/,''),
    registration(options) {
      const fmt=o.fmt??'packed', u2f=fmt==='fido-u2f';
      const authData=Buffer.concat([auth(0x45,0),u2f?Buffer.alloc(16):aaguidBytes(aaguid),Buffer.from([0,32]),cred,cose]);
      const clientData=client('webauthn.create',options.challenge);
      // fido-u2f signs 0x00 || rpIdHash || clientDataHash || credentialId || uncompressed public key.
      const signed=u2f?Buffer.concat([Buffer.from([0]),sha(rpID),sha(clientData),cred,Buffer.from([4]),Buffer.from(x,'base64url'),Buffer.from(y,'base64url')])
        :Buffer.concat([authData,sha(clientData)]);
      const statement=fmt==='none'?new Map():o.self
        ?new Map([['alg',-7],['sig',sign('sha256',signed,key.privateKey)]])
        :fmt==='tpm'?windowsHello(pki,key,signed,o)
        :new Map([...(u2f?[]:[['alg',-7]]),['sig',sign('sha256',signed,(o.signer??attKeys).privateKey)],['x5c',chain]]);
      return {...common,authenticatorAttachment:'cross-platform',response:{clientDataJSON:b64(clientData),
        attestationObject:b64(cbor(new Map([['fmt',fmt],['attStmt',statement],['authData',authData]]))),transports:['usb']}};
    },
    assertion(options,counter) {
      const data=auth(0x05,counter), clientData=client('webauthn.get',options.challenge);
      return {...common,response:{clientDataJSON:b64(clientData),authenticatorData:b64(data),
        signature:b64(sign('sha256',Buffer.concat([data,sha(clientData)]),key.privateKey))}};
    }};
}
// Windows Hello style 'tpm' attestation: an RSA AIK with the TCG certificate profile certifies the credential key;
// extraData = SHA-256(authData || clientDataHash), signature RS256 over the TPMS_ATTEST structure.
// As in Microsoft's chain, the AIK is issued by an RSA authority (the WebAuthn library infers the AIK algorithm from it).
function windowsHello(pki,key,signed,o) {
  const aik=rsa(), rk=rsa();
  const rsaCA=o.tpmIssuer??{cert:issue(pki.root,[['2.5.4.3','Example TPM RSA CA']],rk,{ca:true}),key:rk.privateKey,publicKey:rk.publicKey};
  const aikCert=issue(rsaCA,[],aik,{eku:['2.23.133.8.3'],extensions:[san(TCG)]});
  const area=pubArea(key,{scheme:[0x0010],attributes:o.tpmAttributes});
  const info=certifyInfo(createHash('sha256').update(signed).digest(),area);
  return new Map([['ver','2.0'],['alg',-257],['x5c',[aikCert,rsaCA.cert]],['sig',sign('sha256',info,aik.privateKey)],
    ['certInfo',info],['pubArea',area]]);
}
function fixture(t,attestationOverrides={}) {
  const root=makeCA('Example Keys Root'), ik=ec();
  const inter={cert:issue(root,[['2.5.4.3','Example Keys CA']],ik,{ca:true}),key:ik.privateKey,publicKey:ik.publicKey};
  const store=new IdentityStore();t.after(()=>store.close());
  const device=createIdentity({id:'desk-a',role:'device'}), other=createIdentity({id:'desk-b',role:'device'});
  store.enroll(device);store.enroll(other);
  const now=Date.now()+120_000;
  let time=now, status={fetchedAt:now-10,expiresAt:now+30_000,entries:{}};
  const base={rpID,origin,audience:'app',now:()=>time};
  const attestation={roots:[root.pem],aaguids:[AAGUID],authenticatorAttachment:'cross-platform',
    getRevocationStatus:async()=>status,...attestationOverrides};
  const presence=createPresence(store,{...base,attestation});
  const owner={account,device:device.id};
  const ctx=(req,id=device)=>({...owner,ticket:req.ticket,deviceProof:signDeviceBinding(id,req,{now:time})});
  return {presence,base,store,attestation,pki:{root,inter},now,setStatus:x=>{status=x;},setTime:x=>{time=x;},other,
    plain:createPresence(store,base),
    start:()=>presence.beginRegistration(owner),begin:()=>presence.beginVerification({...owner,action}),
    reg:async(k,req,id)=>presence.finishRegistration({...ctx(req,id),response:k.registration(req.options)}),
    verify:async(k,req,counter)=>presence.finishVerification({...ctx(req),action,response:k.assertion(req.options,counter)})};
}

test('FIDO2 attestation: security key chained to the pinned root enrolls and confirms one action',async t=>{
  const f=fixture(t), k=securityKey(f.pki), req=await f.start();
  assert.equal(req.options.attestation,'direct');
  assert.equal(req.options.authenticatorSelection.authenticatorAttachment,'cross-platform');
  const c=await f.reg(k,req);
  assert.equal(c.reason,'credential_enrolled',JSON.stringify(c));
  assert.equal(c.attestationFormat,'packed');assert.equal(c.aaguid,AAGUID);
  const v=await f.begin();
  const done=await f.verify(k,v,1);
  assert.equal(done.status,'accepted');assert.equal(done.verification,'webauthn-attested-user-verification');
  assert.equal((await f.verify(k,v,2)).status,'not_established');
});
test('FIDO2 attestation refuses none, self attestation, foreign roots, unlisted models and forged signatures',async t=>{
  const f=fixture(t), req=await f.start();
  const alien=makeCA('alien'), ak=ec();
  const alienCA={cert:issue(alien,[['2.5.4.3','alien CA']],ak,{ca:true}),key:ak.privateKey,publicKey:ak.publicKey};
  for(const [label,o,reason] of [
    ['no attestation',{fmt:'none'},'attestation_failed'],
    ['self attestation',{self:true},'attestation_failed'],
    ['foreign manufacturer',{ca:alienCA},'attestation_failed'],
    ['model not listed',{aaguid:'00000000-1111-2222-3333-444444444444'},'attestation_failed'],
    ['chain without its intermediate',{leafOnly:true},'attestation_failed'],
    ['signature by another key',{signer:ec()},'local_verification_failed'],
  ]) assert.equal((await f.reg(securityKey(f.pki,o),req)).reason,reason,label);
  // A genuine U2F attestation with a valid chain: only the configured-format rule refuses it.
  const any=fixture(t,{aaguids:undefined}), r=await any.start();
  assert.equal((await any.reg(securityKey(any.pki,{fmt:'fido-u2f'}),r)).reason,'attestation_failed');
  assert.equal((await f.reg(securityKey(f.pki),req,f.other)).reason,'device_proof_unexpected_identity');
  assert.equal((await f.reg(securityKey(f.pki),req)).status,'accepted');
});
test('FIDO2 attestation: revoked batch, stale status or expired chain stop the next action; no credential crosses policies',async t=>{
  const f=fixture(t), k=securityKey(f.pki), req=await f.start();
  const c=await f.reg(k,req);assert.equal(c.status,'accepted');
  await assert.rejects(f.plain.beginVerification({account,device:'desk-a',action}),/no active credential/);
  const v=await f.begin();
  f.setStatus({fetchedAt:f.now-10,expiresAt:f.now+10,entries:{[k.serial]:{status:'REVOKED'}}});
  assert.equal((await f.verify(k,v,1)).reason,'attestation_failed');
  f.setStatus({fetchedAt:f.now-10,expiresAt:f.now,entries:{}});
  assert.equal((await f.verify(k,v,1)).reason,'attestation_failed');
  const later=f.now+3*86_400_000;                // the batch chain lasts two days
  f.setStatus({fetchedAt:later-10,expiresAt:later+30_000,entries:{}});f.setTime(later);
  assert.equal((await f.verify(k,await f.begin(),1)).reason,'attestation_failed');
  const g=fixture(t), r=await g.start();
  const revokedAtEnrollment=securityKey(g.pki);
  g.setStatus({fetchedAt:g.now-10,expiresAt:g.now+10,entries:{[revokedAtEnrollment.serial]:{status:'REVOKED'}}});
  assert.equal((await g.reg(revokedAtEnrollment,r)).reason,'attestation_failed');
});
test('FIDO2 attestation configuration refuses unsupported formats, malformed models and mixing with hardware profiles',t=>{
  const f=fixture(t);
  const make=over=>createPresence(f.store,{...f.base,attestation:{...f.attestation,...over}});
  assert.ok(make({}));
  assert.ok(make({formats:['packed','tpm'],aaguids:undefined,authenticatorAttachment:'platform'}));
  for(const over of [{formats:[]},{formats:['none']},{formats:['android-safetynet']},{formats:['packed','packed']},
    {aaguids:[]},{aaguids:['not-a-uuid']},{aaguids:[AAGUID.toUpperCase()]},{aaguids:['00000000-0000-0000-0000-000000000000']},
    {aaguids:[AAGUID,AAGUID]},{authenticatorAttachment:'roaming'},{getRevocationStatus:undefined},{roots:[]}])
    assert.throws(()=>make(over),/WebAuthn attestation rejected/,JSON.stringify(over));
  const tpm=tpmPolicy({roots:[f.pki.root.pem],authPolicy:'ab'.repeat(32),getRevocationStatus:async()=>null,authorizeRegistration:()=>true});
  assert.ok(createHardwarePresence(f.store,f.base,tpm));
  assert.throws(()=>createHardwarePresence(f.store,{...f.base,attestation:f.attestation},tpm),/WebAuthn presence only/);
});

test('FIDO2 attestation rules on the verifier output refuse with their own label',async t=>{
  const f=fixture(t,{aaguids:undefined});
  const policy=webauthnAttestationPolicy({...f.attestation,aaguids:undefined});
  const exact=e=>e instanceof Error&&e.message==='WebAuthn attestation rejected';
  const k=ec(), leaf=issue(f.pki.inter,SUBJECT,k);
  const info=(fmt,statement)=>({fmt:'packed',aaguid:AAGUID,attestationObject:cbor(new Map([['fmt',fmt],['attStmt',statement],['authData',Buffer.alloc(37)]]))});
  const good=new Map([['x5c',[leaf,f.pki.inter.cert]]]);
  assert.equal((await policy.attest(info('packed',good),f.now)).format,'packed');
  await assert.rejects(policy.attest(info('tpm',good),f.now),exact);
  await assert.rejects(policy.attest(info('packed',[['x5c',[leaf]]]),f.now),exact);
  await assert.rejects(policy.attest(info('packed',new Map()),f.now),exact);
  await assert.rejects(policy.attest(info('packed',new Map([['x5c',[leaf.toString('base64')]]])),f.now),exact);
  await assert.rejects(policy.attest(null,f.now),exact);
});

test("FIDO2 attestation in 'tpm' format (Windows Hello): accepted only when configured and chained to the pinned root",async t=>{
  const only=fixture(t,{formats:['tpm']}), r=await only.start();
  const c=await only.reg(securityKey(only.pki,{fmt:'tpm'}),r);
  assert.equal(c.status,'accepted',JSON.stringify(c));assert.equal(c.attestationFormat,'tpm');
  const def=fixture(t), q=await def.start();
  assert.equal((await def.reg(securityKey(def.pki,{fmt:'tpm'}),q)).reason,'attestation_failed','packed only by default');
  const alien=makeCA('alien'), ak=rsa(), alienCA={cert:issue(alien,[['2.5.4.3','alien']],ak,{ca:true}),key:ak.privateKey,publicKey:ak.publicKey};
  const foreign=fixture(t,{formats:['tpm']}), p=await foreign.start();
  assert.equal((await foreign.reg(securityKey(foreign.pki,{fmt:'tpm',tpmIssuer:alienCA}),p)).reason,'attestation_failed',
    'a genuine attestation under another root');
});
