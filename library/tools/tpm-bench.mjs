// End-to-end bench of the TPM 2.0 profile against a complete software TPM (swtpm/libtpms) in Docker, driven by the
// device scripts of native/tpm (tpm2-tools + tpm2-pytss). Every step is real: EK and AIK created by the TPM, credential
// activation, AIK certificate issued by a test attestation CA, key created and certified by the TPM, PIN checked by the
// TPM through the policy session, verdicts given by the library itself.
// Usage: node tools/tpm-bench.mjs   (needs Docker; builds the image native/tpm on first run)
import {execFileSync} from 'node:child_process';
import {createPublicKey,randomBytes} from 'node:crypto';
import {fileURLToPath} from 'node:url';
import {IdentityStore,createIdentity,createTpmPresence,signDeviceBinding} from '../src/index.mjs';
import {makeCA,issue,rsa} from '../test/support/certs.mjs';
import {san} from '../test/support/tpm.mjs';
import {shellWord} from './shell-word.mjs';

const image='hua-proof-tpm-bench', name='hua-proof-tpm-bench-'+randomBytes(4).toString('hex');
const docker=(...args)=>execFileSync('docker',args,{encoding:'utf8',stdio:['pipe','pipe','pipe'],maxBuffer:1<<20});
const device=(...args)=>JSON.parse(docker('exec',name,...args).trim().split('\n').at(-1));
const shell=script=>docker('exec',name,'sh','-c',script);
const b64=b=>Buffer.from(b).toString('base64url');
let failures=0;
const step=(label,ok,detail='')=>{console.log((ok?'OK    ':'FAIL  ')+label+(detail?' — '+detail:''));if(!ok) failures++;};

docker('build','-q','-t',image,fileURLToPath(new URL('../native/tpm/',import.meta.url)));
docker('run','-d','--rm','--name',name,image);
try {
  for(let i=0;i<50;i++){try{shell('tpm2_getcap properties-fixed >/dev/null');break;}catch{await new Promise(r=>setTimeout(r,100));}}
  const manufacturer='id:'+shell("tpm2_getcap properties-fixed | grep -A1 TPM2_PT_MANUFACTURER | sed -n 's/.*raw: 0x//p'").trim().padStart(8,'0');
  // 1. The device creates its EK and AIK.
  const aik=device('provision-aik','create');
  // 2. The attestation CA (here the bench) challenges the AIK through the EK, with public data only (no TPM: -T none).
  const secret=randomBytes(32);
  shell(`umask 077; printf %s ${shellWord(aik.ekPublic,'base64url','EK public key')} | tr '_-' '/+' | base64 -d > /tmp/ek.pub 2>/dev/null || true; printf %s ${shellWord(b64(secret),'base64url','secret')} | tr '_-' '/+' | base64 -d > /tmp/s.bin 2>/dev/null || true; `+
    `tpm2_makecredential -T none -e /tmp/ek.pub -s /tmp/s.bin -n ${shellWord(aik.aikName,'hex','AIK name')} -o /tmp/cred.blob >/dev/null`);
  const blob=shell("base64 -w0 /tmp/cred.blob | tr '+/' '-_' | tr -d '='").trim();
  const answer=device('provision-aik','activate',blob);
  step('credential activation: only the TPM holding the EK and the AIK recovers the secret',Buffer.from(answer.secret,'base64url').equals(secret));
  // 3. The CA issues the AIK certificate (TCG profile) under its RSA intermediate, chained to the pinned root.
  const root=makeCA('Bench TPM Attestation Root',rsa()), ik=rsa();
  const ca={cert:issue(root,[['2.5.4.3','Bench TPM Attestation CA']],ik,{ca:true}),key:ik.privateKey,publicKey:ik.publicKey};
  const aikKey=createPublicKey(Buffer.from(aik.aikPem,'base64').toString());
  const aikCert=issue(ca,[],{publicKey:aikKey},{eku:['2.23.133.8.3'],
    extensions:[san([['2.23.133.2.1',manufacturer],['2.23.133.2.2','swtpm'],['2.23.133.2.3','id:00020000']])]});
  const certificates=[aikCert,ca.cert].map(b64);
  // 4. The relying service: policy digest computed on the TPM, verifier configured with the pinned root.
  const {authPolicy}=device('hua-proof-tpm','policy');
  const store=new IdentityStore();
  try {
    const identity=createIdentity({id:'bench-pc',role:'device'});store.enroll(identity);
    const now=Date.now()+120_000;let time=now;
    const status={fetchedAt:now-10,expiresAt:now+600_000,entries:{}};
    const presence=createTpmPresence(store,{rpID:'example.test',origin:'https://example.test',audience:'bench',now:()=>time,
      tpm:{roots:[root.pem],authPolicy,manufacturers:[manufacturer],getRevocationStatus:async()=>status,authorizeRegistration:()=>true}});
    const actor={account:'bench',device:identity.id};
    shell('umask 077; printf 4826 > ~/pin; printf 0000 > ~/wrong');
    const req=await presence.beginRegistration(actor);
    const reg=device('hua-proof-tpm','register',req.hardwarePayload,'/home/device/pin');
    const enrolled=await presence.finishRegistration({...actor,ticket:req.ticket,deviceProof:signDeviceBinding(identity,req,{now:time}),
      response:{certificates,...reg}});
    step('registration: key created and certified by the TPM, accepted by the library',enrolled.status==='accepted',JSON.stringify(enrolled));
    const action=Buffer.from('sign|document=bench');
    const v=await presence.beginVerification({...actor,action});
    const used=device('hua-proof-tpm','sign',v.hardwarePayload,'/home/device/pin');
    const done=await presence.finishVerification({...actor,action,ticket:v.ticket,deviceProof:signDeviceBinding(identity,v,{now:time}),
      response:{credentialId:enrolled.credentialId,signature:used.signature}});
    step('action signed by the TPM with the right PIN: accepted',done.status==='accepted'&&done.verification==='tpm-policy-per-use',JSON.stringify(done));
    let refusedByTpm=false;
    try{device('hua-proof-tpm','sign',v.hardwarePayload,'/home/device/wrong');}catch(e){refusedByTpm=/authorization|auth|TSS2/i.test(String(e.stderr));}
    step('wrong PIN: the TPM refuses to sign',refusedByTpm);
    const replay=await presence.finishVerification({...actor,action,ticket:v.ticket,deviceProof:signDeviceBinding(identity,v,{now:time}),
      response:{credentialId:enrolled.credentialId,signature:used.signature}});
    step('replay of the same signature: refused',replay.status!=='accepted',replay.reason);
    // A key made outside the profile by the same TPM (usable with the bare PIN: userWithAuth set) is refused.
    shell(`sed 's/TPMA_OBJECT.SENSITIVEDATAORIGIN | TPMA_OBJECT.SIGN_ENCRYPT)/TPMA_OBJECT.SENSITIVEDATAORIGIN | TPMA_OBJECT.SIGN_ENCRYPT | TPMA_OBJECT.USERWITHAUTH)/' /usr/local/bin/hua-proof-tpm > /tmp/weak.py`);
    const r2=await presence.beginRegistration(actor);
    const weak=JSON.parse(shell(`HUA_PROOF_TPM_STATE=/tmp/weak python3 /tmp/weak.py register ${shellWord(r2.hardwarePayload,'base64url','hardware payload')} /home/device/pin`).trim());
    const refused=await presence.finishRegistration({...actor,ticket:r2.ticket,deviceProof:signDeviceBinding(identity,r2,{now:time}),
      response:{certificates,...weak}});
    step('key of the same TPM usable without the policy (userWithAuth): refused',refused.reason==='hardware_evidence_failed',refused.reason);
  } finally {store.close();}
} finally {try{docker('rm','-f',name);}catch{}}
console.log(failures?failures+' step(s) failed':'TPM bench: all steps passed');
process.exitCode=failures?1:0;
