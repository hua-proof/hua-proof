import {IdentityStore,createIdentity,createPresence,signPacket,verifyPacket} from 'hua-proof';
import {openBrowserIdentityVault,browserPublicKey,startBrowserRegistration} from 'hua-proof/browser';
const identities = new IdentityStore();
const srv=createIdentity({id:'service',role:'service'});
identities.enroll(srv);
const packet=signPacket(srv,{purpose:'notice',audience:'app',body:Buffer.from('test')});
const result=verifyPacket(identities,packet,{subject:'service',role:'service',purpose:'notice',audience:'app'});
if(result.status==='accepted') result.body.subarray(0,1);
const local=await openBrowserIdentityVault();
const identity=await local.create({id:'dev'});
await browserPublicKey(identity);
const verifier=createPresence(identities,{rpID:'example.test',origin:'https://example.test',audience:'app'});
const r=await verifier.beginRegistration({account:'abc',device:'dev'});
await startBrowserRegistration(r.options);
const agility=await import('hua-proof');
const pq=agility.createMigrationIdentity({id:'test-service',role:'service'});
const exported=agility.exportMigrationPublicKey(pq.publicKey);
agility.importMigrationPublicKey(exported);
const legacyContext={subject:pq.id,role:'service',purpose:'notice',audience:'client',realm:'example',minimumProfile:2} as const;
const signed=agility.signMigratedPacket(pq,{...legacyContext,body:new Uint8Array([1])});
agility.verifyAgilePacket(identities,signed,legacyContext);
const privateDir:string=agility.createPrivateDirectory('./never-created-by-typecheck');
const rec=agility.createMigratedRecoveryProposal(identities,{realm:'example',subject:'dev',replacementPublicKey:pq.publicKey});
if(rec.status==='accepted') {
  const proposal=rec.proposal;
  const stage=agility.prepareMigratedRecoveryTransition(identities,{proposal,approvals:[agility.approveMigratedRecovery(pq,proposal)],possession:agility.proveMigratedRecovery(pq,proposal)});
  if(stage.status==='accepted') agility.completeMigratedRecovery(identities,{proposal,approvals:[],possession:'',document:stage.document,
    snapshotApprovals:[agility.signNewProfileTrustDocument(pq,stage.document)]});
}
await agility.refreshNewProfileTrustFromSource(identities,{realm:'example',source:'https://example.test/trust'});
void privateDir;
const status=async()=>({fetchedAt:0,expiresAt:1,entries:{}});
const approve=()=>true;
const tpm=agility.createTpmPresence(identities,{rpID:'example.test',origin:'https://example.test',audience:'app',
  tpm:{roots:['pem'],authPolicy:'ab'.repeat(32),getRevocationStatus:status,authorizeRegistration:approve}});
const tpmDone=await tpm.finishVerification({account:'a',device:'d',action:new Uint8Array([1]),ticket:'t',deviceProof:'p',response:{credentialId:'c',signature:'s'}});
if(tpmDone.status==='accepted') { const level:'tpm'=tpmDone.securityLevel; void level; }
const apple=agility.createAppleAttestPresence(identities,{rpID:'example.test',origin:'https://example.test',audience:'app',
  apple:{roots:['pem'],teamId:'ABCDE12345',bundleId:'com.example.app',getRevocationStatus:status,authorizeRegistration:approve}});
await apple.finishRegistration({account:'a',device:'d',ticket:'t',deviceProof:'p',response:{keyId:'k',attestationObject:'o',assertion:'a'}});
const attested=createPresence(identities,{rpID:'example.test',origin:'https://example.test',audience:'app',
  attestation:{roots:['pem'],formats:['packed','tpm'],authenticatorAttachment:'cross-platform',getRevocationStatus:status}});
void attested;
// @ts-expect-error: 'none' is never an accepted attestation format
createPresence(identities,{rpID:'x',origin:'https://x',audience:'a',attestation:{roots:[],formats:['none'],getRevocationStatus:status}});
// @ts-expect-error: a TPM policy without authorization policy is not a policy
agility.tpmPolicy({roots:['pem'],getRevocationStatus:status,authorizeRegistration:approve});
const health=agility.checkHealth(identities,{hardware:true,language:'fr'});
if(health.status==='to_correct') for(const p of health.points) { const where:string=p.name+p.reason+p.meaning+p.action; void where; }
const why=agility.explainReason(result,{language:'en'});
if(why.known) { const level:'none'|'action'|'refusal'|'alarm'=why.attention; void level; }
const all:readonly string[]=[...agility.REASONS,...agility.HEALTH_REASONS]; void all;
// @ts-expect-error: the sentences exist in English and in French only
agility.explainReason('verified',{language:'de'});
const ending=agility.upcomingExpirations(identities,{within:7*86_400_000,roots:['pem'],limit:10});
for(const e of ending.items) { const line:string=e.kind+e.reason+e.meaning+(e.expired?e.at:e.remainingMs); void line; }
const fit=agility.assertConfiguration(identities,{hardware:true,roots:['pem'],allow:['memory_store_in_production']});
if(fit.status!=='to_correct') for(const p of fit.points) { const allowed:true|undefined=p.allowed; void allowed; }
// @ts-expect-error: an expired root cannot be allowed by name
agility.checkConfiguration(identities,{allow:['pinned_root_expired']});
const watched=agility.watchJournal(identities,{window:600_000,refusalsPerIdentity:20,replaysPerProof:3,budgetShare:0.8});
for(const f of watched.findings) if(f.kind==='identity') { const who:string|undefined=f.subject; void who; }
// Profile 3: one identity, two signatures (RFC 10073).
const both=agility.createHybridIdentity({id:'agent-x',role:'agent'});
identities.enroll({id:both.id,role:both.role,publicKey:agility.importHybridPublicKey(agility.exportHybridPublicKey(both.publicKey))});
const twice:string=agility.signHybridPacket(both,{purpose:'notice',audience:'app',body:new Uint8Array([1])});
verifyPacket(identities,twice,{subject:both.id,role:'agent',purpose:'notice',audience:'app'});
const kept:typeof both.privateKey=agility.importEncryptedHybridKey(agility.exportEncryptedKey(both.privateKey,'a passphrase of sixteen bytes'),'a passphrase of sixteen bytes');
void kept; void agility.hybridFingerprint(both.publicKey);
await agility.signHybridPacketWithProvider({id:both.id,role:'agent',publicKey:both.publicKey,
  sign:{mldsa65:(m,c)=>new Uint8Array(m.length+c.length),ed25519:m=>new Uint8Array(m.length)}},{purpose:'notice',audience:'app',body:new Uint8Array([1])});
// @ts-expect-error: a profile-3 provider needs both signers
await agility.signHybridPacketWithProvider({id:both.id,role:'agent',publicKey:both.publicKey,sign:{ed25519:(m:Uint8Array)=>m}},{purpose:'notice',audience:'app',body:new Uint8Array([1])});
// @ts-expect-error: a composite key is not an Ed25519 key
agility.keyFingerprint(both.publicKey);
// Profile 3 everywhere a managed realm signs after its switch-over, and in the browser.
const realmContext={subject:both.id,role:'agent',purpose:'notice',audience:'client',realm:'example',minimumProfile:3} as const;
agility.signMigratedPacket(both,{...realmContext,body:new Uint8Array([1])});
agility.verifyAgilePacket(identities,twice,realmContext);
agility.signArtifactManifest({...both,role:'service'},{realm:'example',audience:'client',artifactId:'a',version:'1',sha256:'x',profile:3});
agility.createMigratedRecoveryProposal(identities,{realm:'example',subject:both.id,replacementPublicKey:both.publicKey});
agility.createNewProfileTrustDocument({realm:'example',sequence:2,entries:[{id:both.id,role:'agent',publicKey:both.publicKey},{id:pq.id,role:'service',publicKey:pq.publicKey}]});
// @ts-expect-error: an emergency stop names a group of authorities, 1 or 2, never an algorithm
agility.approveMigrationSuspension(both,{body:'x'},{profile:3});
const twoKeys=await local.create({id:'dev-3',profile:3});
await browserPublicKey(twoKeys);
// @ts-expect-error: a browser identity has profile 1 or 3
await local.create({id:'dev-2',profile:2});
