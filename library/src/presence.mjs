import {androidPolicy} from './android-attestation.mjs';
import {tpmPolicy} from './tpm-attestation.mjs';
import {appleAttestPolicy} from './apple-attestation.mjs';
import {webauthnAttestationPolicy} from './webauthn-attestation.mjs';
import {withStore} from './store-private.mjs';
import {
  generateRegistrationOptions, verifyRegistrationResponse,
  generateAuthenticationOptions, verifyAuthenticationResponse
} from '@simplewebauthn/server';
import {canonicalB64,digest,identifier,inspect,millis,nonce,result,signLocalPacket} from './proof.mjs';
import {HYBRID_KEY_BYTES} from './hybrid.mjs';
import {managedAudience} from './trust.mjs';
import {agilePin} from './agility.mjs';
import {signNewProfile,signNewProfileWithProvider,verifyNewProfile} from './new-profile.mjs';

const evidencePurpose='identity-local-verification-v1';
const authenticatorTypes = new Set(['installation','device']);
const finiteCredential = c => c && c.credentialDeviceType==='singleDevice' && !c.credentialBackedUp;
const intentDigest = b => {
  if (!(b instanceof Uint8Array) || b.length<1 || b.length>65536) throw new TypeError('action must be 1–65536 bytes');
  return digest(b);
};
function binding(data) {
  return Buffer.from(JSON.stringify([data.kind,data.ticket,data.challenge,data.account,data.device,data.deviceKid,data.actionHash]));
}
// The hardware payload names its attestation family, so a signature made for one profile never serves another.
function hardwareBinding(data,profile) {
  return Buffer.from(JSON.stringify([profile.marker,data.policy,binding(data).toString('base64url')]));
}
function pair(a,b) { return a?.account===b.account && a?.device===b.device; }
function boundDevice(tx,device,realm,now,minimumProfile) {
  if(realm!==undefined) {
    const d=agilePin(tx,realm,device,now,{minimumProfile});
    return d.status==='accepted'&&authenticatorTypes.has(d.role)?d:null;
  }
  const d=tx.entity(device);
  if(!(d?.status==='active' && d.kid && authenticatorTypes.has(d.role))) return null;
  // A local store holds profile 1 (Ed25519) or profile 3 (composite) keys; a floor of 3 admits only the latter.
  return minimumProfile<3||tx.pin(d.kid)?.raw?.length===HYBRID_KEY_BYTES ? d : null;
}
function checkedResponse(response) {
  if(!response || typeof response!=='object' || Array.isArray(response))
    throw new TypeError('invalid credential response');
  const serialized=JSON.stringify(response);
  if(typeof serialized!=='string'||serialized.length>32_768) throw new TypeError('invalid credential response');
  const copy=JSON.parse(serialized);
  canonicalB64(copy.id,1,1024);
  if(copy.id!==copy.rawId) throw new TypeError('credential identifiers disagree');
  const client=JSON.parse(canonicalB64(copy.response?.clientDataJSON,1,4096).toString('utf8'));
  if(!client || typeof client!=='object' || Array.isArray(client) ||
     (client.crossOrigin!==undefined&&client.crossOrigin!==false) || client.topOrigin!==undefined)
    throw new TypeError('cross-origin credential response');
  return copy;
}
export function signDeviceBinding(identity,request,{now=Date.now()}={}) {
  if (!authenticatorTypes.has(identity.role)) throw new TypeError('device or installation required');
  return signLocalPacket(identity,{purpose:evidencePurpose,audience:request.audience,
    body:canonicalB64(request.devicePayload,1,1024),now,ttlMs:120_000});
}

function migratedBinding(identity,request,now) {
  if(!authenticatorTypes.has(identity.role)) throw new TypeError('device role required');
  return {purpose:evidencePurpose,audience:request.audience,body:canonicalB64(request.devicePayload,1,1024),now,ttlMs:120_000};
}
export function signMigratedDeviceBinding(identity,request,{now=Date.now()}={}) {
  return signNewProfile(identity,migratedBinding(identity,request,now));
}
export function signMigratedDeviceBindingWithProvider(identity,request,{now=Date.now()}={}) {
  return signNewProfileWithProvider(identity,migratedBinding(identity,request,now));
}
export function createPresence(store,options) {
  return createVerifier(store,options,null);
}
export function createAndroidPresence(store,options) {
  return createVerifier(store,options,androidPolicy(options.android));
}
export function createTpmPresence(store,options) {
  return createVerifier(store,options,tpmPolicy(options.tpm));
}
export function createAppleAttestPresence(store,options) {
  return createVerifier(store,options,appleAttestPolicy(options.apple));
}
// Any hardware family built on the shared profile interface: {key,status,authorizeRegistration,profile}.
export function createHardwarePresence(store,options,policy) {
  if(!policy||typeof policy.key!=='string'||typeof policy.status!=='function'||typeof policy.authorizeRegistration!=='function'||
     !policy.profile||typeof policy.profile.register!=='function'||typeof policy.profile.assert!=='function')
    throw new TypeError('hardware policy required');
  return createVerifier(store,options,policy);
}
function createVerifier(store,{rpID,origin,rpName='Local identity',audience,managedRealm,minimumProfile=1,now=Date.now,ttlMs=120_000,attestation},hardware) {
  const u=new URL(origin);
  if(u.protocol!=='https:'||u.origin!==origin || typeof rpID!=='string' ||
    !(u.hostname===rpID || u.hostname.endsWith('.'+rpID))) throw new TypeError('configured HTTPS origin and RP ID required');
  identifier(audience,'audience');
  if(managedRealm!==undefined) identifier(managedRealm,'managed realm');
  // A managed realm reaches profile 2 or 3 after its switch-over; a local store has profiles 1 and 3, never 2.
  if(![1,2,3].includes(minimumProfile)||(minimumProfile===2&&managedRealm===undefined)) throw new TypeError('invalid presence profile floor');
  const bindingAudience=managedRealm===undefined?audience:managedAudience(managedRealm,audience);
  if(!Number.isSafeInteger(ttlMs)||ttlMs<1000||ttlMs>300_000) throw new TypeError('invalid challenge TTL');
  if(hardware&&attestation!==undefined) throw new TypeError('WebAuthn attestation applies to WebAuthn presence only');
  // Optional FIDO2 attestation: every credential must come with a certificate chain to an operator-pinned root.
  const attested=attestation===undefined?null:webauthnAttestationPolicy(attestation);
  const policy = digest(Buffer.from(JSON.stringify(hardware?[rpID,origin,bindingAudience,hardware.key]:
    attested?[rpID,origin,bindingAudience,'webauthn-attested',attested.key]:[rpID,origin,bindingAudience])));
  // The proof of the enrolled device, judged without being consumed: signature, context and session.
  function deviceVerdict(tx,d,data,deviceProof,t) {
    const expected={subject:data.device,role:d.role,purpose:evidencePurpose,audience:bindingAudience};
    const pins=managedRealm===undefined?tx:{pin:k=>k===d.kid?d:null};
    // After a switch-over: profile 2 or 3, as the pinned key decides. Before it, profile 1; in a local store, 1 or 3.
    const device=d.profile>=2 ? verifyNewProfile(deviceProof,k=>k===d.kid?d:null,expected,t)
      : inspect(pins,deviceProof,expected,t,managedRealm===undefined);
    if(device.status!=='accepted') return {expected,verdict:result(device.status,'device_proof_'+device.reason)};
    if(!device.proof.body.equals(binding(data))) return {expected,verdict:result('refused','device_proof_wrong_session')};
    return {expected,device};
  }
  // Returns the pending challenge, or the verdict that ends the attempt. The device proof is checked here, before any
  // costly verification (WebAuthn, certificate chain, OpenSSL processes): only the enrolled device can make the server
  // spend that work.
  function lookup(input,kind,ts) {
    canonicalB64(input.ticket,24,24);identifier(input.account);identifier(input.device);
    const actionHash=kind==='register' ? null : intentDigest(input.action);
    return withStore(store,tx=>{
      ts=tx.clock(ts);
      const c=tx.challenge(input.ticket,ts);
      if(!pair(c,input)||c.policy!==policy||c.kind!==kind||c.actionHash!==actionHash) return {verdict:null};
      const d=boundDevice(tx,c.device,managedRealm,ts,minimumProfile);
      if(!d||d.kid!==c.deviceKid) return {verdict:null};
      const seen=deviceVerdict(tx,d,c,input.deviceProof,ts);
      if(seen.verdict) return {verdict:tx.record({kind:'device-binding',token:input.deviceProof,...seen.expected},seen.verdict,ts)};
      return {data:c};
    });
  }

  async function begin(input,kind) {
    const {account,device,action}=input;
    identifier(account);identifier(device);
    const actionHash=kind==='register' ? null : intentDigest(action);
    const ticket=nonce();
    let beforeOptions=millis(now());
    const snapshot=withStore(store,tx=>{
      beforeOptions=tx.clock(beforeOptions);
      const d=boundDevice(tx,device,managedRealm,beforeOptions,minimumProfile);
      if(!d) throw new Error('device is not enrolled');
      const owner=tx.credentialOwner(device);
      if(owner!==null&&owner!==account) throw new Error('device is bound to another account');
      const keys=tx.credentials(account,device);
      if(keys.length>=10 && kind==='register') throw new Error('credential capacity reached');
      return {deviceKid:d.kid,keys:keys.filter(k=>k.deviceKid===d.kid&&k.policy===policy)};
    });
    const challengeBytes=Buffer.from(nonce(),'base64url');
    const common={rpID,timeout:ttlMs,challenge:challengeBytes};
    const list=snapshot.keys.map(c=>({id:c.id}));
    if(kind==='verify'&&!list.length) throw new Error('no active credential for this account and device');
    const options=hardware ? {challenge:challengeBytes.toString('base64url')} : kind==='register' ? await generateRegistrationOptions({
      ...common,rpName,userName:account,
      userID:new Uint8Array(Buffer.from(digest(Buffer.from(JSON.stringify([rpID,account]))),'base64url')),
      attestationType:attested?'direct':'none',
      preferredAuthenticatorType:attested?.authenticatorAttachment==='cross-platform'?'securityKey':'localDevice',
      authenticatorSelection:{authenticatorAttachment:attested?.authenticatorAttachment??'platform',residentKey:'discouraged',userVerification:'required'},
      excludeCredentials:list
    }) : await generateAuthenticationOptions({...common,allowCredentials:list,userVerification:'required'});
    const data={kind,ticket,challenge:options.challenge,account:account,device:device,
      deviceKid:snapshot.deviceKid,actionHash,policy};
    let t=millis(now());
    withStore(store,tx=>{
      t=tx.clock(t);
      if(boundDevice(tx,data.device,managedRealm,t,minimumProfile)?.kid!==data.deviceKid) throw new Error('device changed during enrollment');
      tx.addChallenge(ticket,t+ttlMs,data,t);
    });
    const payload=binding(data);
    const native=hardware?{hardwarePayload:hardwareBinding(data,hardware.profile).toString('base64url'),
      attestationChallenge:hardware.profile.challenge(hardwareBinding(data,hardware.profile)).toString('base64url')}:null;
    return {ticket,options,audience:bindingAudience,devicePayload:payload.toString('base64url'),expiresAt:t+ttlMs,...native};
  }
  async function finish(input,kind) {
    const {account,device,ticket,action,response,deviceProof}=input;
    const found=lookup({account,device,ticket,action,deviceProof},kind,millis(now()));
    if(!found.data) return found.verdict??result('not_established','challenge_unknown_expired_or_changed');
    const data=found.data;
    let state, prior, evidence, statusUntil;
    if(hardware) {
      try {
        const payload=hardwareBinding(data,hardware.profile);
        const copy=response&&typeof response==='object'&&!Array.isArray(response)?JSON.parse(JSON.stringify(response)):null;
        if(copy===null||JSON.stringify(copy).length>65_536) throw new Error('invalid hardware response');
        if(kind==='register') {
          const out=await hardware.profile.register(copy,payload,millis(now()));
          evidence=out.evidence;
          const authorization=Object.freeze({account,device,deviceKid:data.deviceKid,keyDigest:evidence.keyDigest,ticket});
          if(await hardware.authorizeRegistration(authorization)!==true)
            return result('refused','hardware_registration_not_authorized');
          state={credential:{id:out.credentialId,publicKey:out.publicKey,counter:out.counter}};
        } else {
          const id=hardware.profile.credentialId(copy);
          prior=withStore(store,tx=>tx.credential(id));
          if(!pair(prior,data)||prior.state!=='active'||prior.deviceKid!==data.deviceKid||prior.policy!==policy||!prior.hardware)
            return result('not_established','credential_not_bound');
          evidence=prior.hardware;
          const next=await hardware.profile.assert(evidence,copy,payload,prior.counter);
          if(!Number.isSafeInteger(next)||next<=prior.counter) throw new Error('hardware counter did not advance');
          state={newCounter:next};
        }
        statusUntil=await hardware.status(evidence,millis(now()));
      } catch {return result('refused','hardware_evidence_failed');}
    } else try {
      const confirmed=checkedResponse(response);
      const common={response:confirmed,expectedChallenge:data.challenge,expectedOrigin:origin,expectedRPID:rpID,requireUserVerification:true};
      if(kind==='register') {
        const out=await verifyRegistrationResponse({...common,expectedType:'webauthn.create',requireUserPresence:true});
        if(!out.verified) return result('refused','local_verification_failed');
        state=out.registrationInfo;
        if(attested) try {
          evidence=await attested.attest(state,millis(now()));
          statusUntil=await attested.status(evidence,millis(now()));
        } catch {return result('refused','attestation_failed');}
      } else {
        prior=withStore(store,tx=>tx.credential(confirmed.id));
        if(!pair(prior,data)||prior.state!=='active'||prior.deviceKid!==data.deviceKid||prior.policy!==policy||(attested&&!prior.attestation))
          return result('not_established','credential_not_bound');
        if(attested) try {
          evidence=prior.attestation;
          statusUntil=await attested.status(evidence,millis(now()));
        } catch {return result('refused','attestation_failed');}
        const out=await verifyAuthenticationResponse({...common,expectedType:'webauthn.get',
          credential:{id:prior.id,publicKey:new Uint8Array(canonicalB64(prior.publicKey,1,2048)),
            counter:prior.counter}});
        if(!out.verified) return result('refused','local_verification_failed');
        state=out.authenticationInfo;
      }
    } catch {return result('refused','local_verification_failed');}
    if(!hardware&&(!finiteCredential(state)||!state.userVerified))
      return result('refused','local_non_synced_verification_required');
    let t=millis(now());
    if(evidence&&(t>=statusUntil||t>=evidence.validUntil))
      return result('refused',hardware?'hardware_evidence_stale':'attestation_stale');
    return withStore(store,tx=>{
      t=tx.clock(t);
      if(evidence&&(t>=statusUntil||t>=evidence.validUntil)) return result('refused',hardware?'hardware_evidence_stale':'attestation_stale');
      const c=tx.challenge(data.ticket,t);
      const d=boundDevice(tx,data.device,managedRealm,t,minimumProfile);
      if(!c || c.policy!==policy || !d || d.kid!==data.deviceKid) return result('not_established','challenge_or_device_changed');
      // From here on the device proof is the thing judged: every verdict below is journaled against it. It is judged
      // again in this transaction, since the state may have changed while the costly checks were running.
      const {expected,device,verdict}=deviceVerdict(tx,d,data,deviceProof,t);
      const judge=()=>{
      if(verdict) return verdict;
      if(kind==='register') {
        const owner=tx.credentialOwner(data.device);
        if(owner!==null&&owner!==data.account) return result('refused','device_bound_to_other_account');
        if(tx.credential(state.credential.id)) return result('refused','credential_already_registered');
        if(tx.credentials(data.account,data.device).length>=10) return result('refused','credential_capacity');
      } else {
        const current=tx.credential(prior.id);
        if(current?.state!=='active'||current.counter!==prior.counter||current.deviceKid!==prior.deviceKid)
          return result('not_established','credential_changed_retry');
      }
      if(!tx.consume(device.proof,t)) return result('refused','device_proof_already_received');
      if(!tx.consumeChallenge(data.ticket,t)) throw new Error('challenge changed; transaction rolled back');
      if(kind==='register') {
        const {id,publicKey,counter}=state.credential;
        canonicalB64(id,1,1024);
        const encoded=Buffer.from(publicKey).toString('base64url');canonicalB64(encoded,1,2048);
        tx.saveCredential(data.account,data.device,id,{deviceKid:data.deviceKid,publicKey:encoded,counter,policy,
          ...(hardware?{hardware:evidence}:attested?{attestation:evidence}:{})});
        return result('accepted',hardware?'hardware_credential_enrolled':'credential_enrolled',{credentialId:id,
          ...(hardware?{securityLevel:evidence.level}:attested?{attestationFormat:evidence.format,aaguid:evidence.aaguid}:{})});
      }
      tx.counter(prior.id,state.newCounter);
      return result('accepted',hardware?'hardware_user_verified':'local_user_verified',{account:data.account,device:data.device,
        actionDigest:data.actionHash,verification:hardware?hardware.profile.verification:attested?'webauthn-attested-user-verification':'webauthn-user-verification',
        ...(hardware?{securityLevel:evidence.level}:{}),verifiedAt:t});
      };
      return tx.record({kind:'device-binding',token:deviceProof,...expected},judge(),t);
    });
  }
  return Object.freeze({
    beginRegistration:input=>begin(input,'register'),
    finishRegistration:input=>finish(input,'register'),
    beginVerification:input=>begin(input,'verify'),
    finishVerification:input=>finish(input,'verify')
  });
}
