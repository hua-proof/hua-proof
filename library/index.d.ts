import type {KeyObject} from 'node:crypto';
import type {RegistrationResponseJSON, AuthenticationResponseJSON,
  PublicKeyCredentialCreationOptionsJSON,PublicKeyCredentialRequestOptionsJSON} from '@simplewebauthn/server';
export type Role='service'|'installation'|'device'|'agent';
export type Identity={id:string;role:Role;publicKey:KeyObject;privateKey:KeyObject};
export type Entity={id:string;role:Role;issuer:string|null;canEnroll:boolean;status:'active'|'revoked'};
export type Enrollment={id:string;role:Role;issuer:string|null;canEnroll:boolean;kid:string};
export type Verdict<T={}>={status:'accepted';reason:string}&T | {status:'refused'|'not_established';reason:string};
export type Context={subject:string;role:Role;purpose:string;audience:string};
export type PacketInput={purpose:string;audience:string;body:Uint8Array;now?:number;ttlMs?:number;id?:string};
export type VerifiedPacket=Context&{id:string;body:Buffer};
export type Principal={account:string;device:string};
export type Intent=Principal&{action:Uint8Array};
export type Ticket<T>={ticket:string;options:T;audience:string;devicePayload:string;expiresAt:number};
export type DeviceBinding=Pick<Ticket<unknown>,'audience'|'devicePayload'>;
/** Creates a directory only the current account (and the system) can reach: mode 0700 on Unix, a protected ACL on Windows. Refuses links. */
export function createPrivateDirectory(path:string):string;
/** One line of the traceability journal. The content of the exchange is never stored, only the digest of the signed proof. */
export type JournalEntry={
  seq:number;at:number;direction:'received'|'issued';
  kind:'packet'|'managed'|'agile'|'media'|'artifact'|'enrollment-endorsement'|'enrollment-possession'|'device-binding'|'quorum-document'|'proof';
  subject:string;role:Role;purpose:string;audience:string;profile:1|2|3;kid:string;
  status:'accepted'|'refused'|'not_established'|'issued';reason:string;proof:string;prev:string;hash:string;
};
export type JournalPoint={seq:number;hash:string};
export type JournalExport={format:'hua-proof-journal-v1';id:string;base:JournalPoint;head:JournalPoint;entries:JournalEntry[];
  unreadable?:{period:number;count:number}[];
  /** Written by export(): false for a slice that does not reach the end of the journal. */
  complete?:boolean};
/** A checkpoint signed by the journal holder, and the holder's public key obtained out of band. */
export type JournalAnchor={checkpoint:string;publicKey:KeyObject};
export type JournalState=
  |{status:'intact';reason:'matches_checkpoint';entries:number;head:number;sealedThrough:number;signer:string}
  |{status:'broken';reason:string;seq:number}
  |{status:'not_evaluated';reason:'no_checkpoint'|'checkpoint_signature_invalid'|'checkpoint_before_retained_history';entries:number;head:number};
export type JournalFilter={subject?:string;audience?:string;purpose?:string;status?:JournalEntry['status'];direction?:JournalEntry['direction'];
  kind?:JournalEntry['kind'];from?:number;to?:number;afterSeq?:number;limit?:number};
export type Journal=Readonly<{
  enabled:boolean;
  entries(filter?:JournalFilter):JournalEntry[];
  verify(anchor?:JournalAnchor):JournalState;
  checkpoint(identity:Identity,options?:{now?:number}):string;
  /** The whole journal (at most 1,000,000 lines), or one slice of it when afterSeq or limit is given. */
  export(slice?:{afterSeq?:number;limit?:number}):JournalExport;
  prune(anchor:JournalAnchor):JournalState&{removed:number};
  recordIssued(token:string,options?:{now?:number}):JournalEntry|null;
}>;
/** One export, or the slices of one journal in order (an array or any iterable). */
export function verifyJournalExport(exported:JournalExport|Iterable<JournalExport>,anchor?:JournalAnchor|null):JournalState;
/** The journal of a store, for callers that can call functions but cannot read a property (the bridge). */
export function journalOf(store:IdentityStore):Journal;
/** How much the operator should care about a reason. 'unknown' answers a reason the library does not give. */
export type Attention='none'|'action'|'refusal'|'alarm';
export type ExplainedReason=
  |{reason:string;known:true;attention:Attention;meaning:string;action:string}
  |{reason:string|null;known:false;attention:'unknown';meaning:string;action:string};
/** Every reason a verdict of the library can carry, in alphabetical order. */
export const REASONS:readonly string[];
/** What a reason (or the reason of a verdict) means and what to do, for the operator. Never send it to whoever presented the proof. */
export function explainReason(reason:string|{reason:string},options?:{language?:'en'|'fr'}):ExplainedReason;
export type HealthStatus='healthy'|'to_correct'|'not_evaluated';
/** One point of the health check, with the facts that go with it (times, counts, trust domain; never a key or a folder). */
export type HealthPoint=Readonly<{
  name:'clock'|'storage'|'journal'|'journal_budget'|'trust'|'openssl';
  status:HealthStatus;reason:string;meaning:string;action:string;
  lastRecordedTime?:number|null;proofsRefusedBefore?:number|null;
  lines?:number;lastLine?:number;line?:number;sealedThrough?:number;checkpointAt?:number;
  refusalsThisHour?:number;refusalsPerHour?:number;notWrittenThisHour?:number;
  realm?:string;profile?:1|2|3;sequence?:number|null;expiresAt?:number|null;
  switchOver?:{at:number;stopped:boolean}|null;stopsWaitingForAPlan?:number;
  version?:string;
}>;
export type Health=Readonly<{status:HealthStatus;at:number;points:readonly HealthPoint[]}>;
/** The reasons that only the health check gives. */
export const HEALTH_REASONS:readonly string[];
/** Says whether an installation is sound. It only reads: no verdict changes, nothing is repaired or written. See OPERATIONS.md. */
export function checkHealth(store:IdentityStore,options?:{now?:number;checkpoint?:JournalAnchor;hardware?:boolean;opensslPath?:string;
  maxJournalLines?:number;language?:'en'|'fr'}):Health;
/** One thing that ends inside the delay, or has ended. `at` is the date from which it no longer works. */
export type Expiration=Readonly<{
  kind:'pinned_root'|'attested_key'|'switch_over';status:'to_correct';reason:string;at:number;remainingMs:number;expired:boolean;
  meaning:string;action:string;
  subject?:string;fingerprint?:string;account?:string;device?:string;level?:string;realm?:string;
}>;
export type Expirations=Readonly<{status:HealthStatus;at:number;until:number;
  examined:Readonly<{pinnedRoots:number|null;attestedKeys:number;scheduledSwitchOvers:number}>;
  items:readonly Expiration[];truncated:boolean}>;
export const EXPIRATION_REASONS:readonly string[];
/** What ends inside a delay (30 days by default), soonest first: pinned roots given, attested device keys, a scheduled switch-over. See OPERATIONS.md. */
export function upcomingExpirations(store:IdentityStore,options?:{now?:number;within?:number;roots?:string[];limit?:number;language?:'en'|'fr'}):Expirations;
/** One sign seen by the watch. `alarm` carries a reason of the library; the others a reason of the watch. */
export type WatchFinding=Readonly<{
  kind:'alarm'|'identity'|'replay'|'budget'|'not_written'|'journal';
  status:'to_correct'|'not_evaluated';reason:string;meaning:string;action:string;
  count?:number;firstAt?:number;lastAt?:number;subject?:string;mainReason?:string;proof?:string;
  refusalsThisHour?:number;refusalsPerHour?:number;
}>;
export type WatchReport=Readonly<{status:HealthStatus;at:number;from:number;examined:Readonly<{lines:number;notAccepted:number}>;
  findings:readonly WatchFinding[];truncated:boolean}>;
export const WATCH_REASONS:readonly string[];
/** Reads the journal and tells the signs of an attack inside a window. It signals, it never blocks. See OPERATIONS.md. */
export function watchJournal(store:IdentityStore,options?:{now?:number;window?:number;refusalsPerIdentity?:number;replaysPerProof?:number;
  budgetShare?:number;limit?:number;language?:'en'|'fr'}):WatchReport;
export type AllowableReason='memory_store_in_production'|'journal_off_in_production';
export type ConfigurationPoint=Readonly<{
  name:'store'|'journal'|'identities'|'pinned_roots'|'openssl';
  status:HealthStatus;reason:string;meaning:string;action:string;allowed?:true;
  identities?:number;trustDomains?:number;roots?:number;version?:string;
}>;
export type ConfigurationReport=Readonly<{status:HealthStatus;at:number;points:readonly ConfigurationPoint[]}>;
export type ConfigurationOptions={now?:number;hardware?:boolean;roots?:string[];opensslPath?:string;allow?:AllowableReason[];language?:'en'|'fr'};
export const CONFIGURATION_REASONS:readonly string[];
export const ALLOWABLE_REASONS:readonly AllowableReason[];
/** Says whether the settings are fit for production. It only reads. See OPERATIONS.md. */
export function checkConfiguration(store:IdentityStore,options?:ConfigurationOptions):ConfigurationReport;
/** The same control as a gate: returns the report, or throws an Error carrying it (`error.report`) when a setting is to correct. */
export function assertConfiguration(store:IdentityStore,options?:ConfigurationOptions):ConfigurationReport;
export function readCheckpoint(token:string):{id:string;seq:number;hash:string;at:number;signer:string;kid:string;signed:Buffer;signature:Buffer};
export class IdentityStore {
  /** journalRefusalsPerHour: lines written per hour for verdicts other than accepted (default 1000); beyond it they are counted. */
  constructor(path?:string,options?:{journal?:boolean;journalRefusalsPerHour?:number});
  /** The decision time recorded by the store, and the date before which proofs are refused after a clock repair. */
  clockState():{seen:number|null;proofsRefusedBefore:number|null};
  /** Administrative repair of a store whose recorded time ran ahead of real time. Never expose it to a client. See SECURITY.md. */
  repairClock(input:{seen:number;now?:number}):{previous:number;now:number;proofsRefusedBefore:number;journal:JournalExport};
  readonly journal:Journal;
  close():void;
  get(id:string):Entity|null;
  /** publicKey: an Ed25519 key (profile 1) or a composite key (profile 3). A key, or a half of a composite key, already known to the store is refused. */
  enroll(data:{id:string;role:Role;publicKey:KeyObject|HybridPublicKey;issuer?:string|null;allowEnrollment?:boolean}):Enrollment;
  rotate(id:string,publicKey:KeyObject|HybridPublicKey):Enrollment;
  revoke(id:string):boolean;
  revokeCredential(id:string):boolean;
}
export const roles:readonly Role[];
export function createIdentity(spec:{id:string;role:Role}):Identity;
export function keyFingerprint(publicKey:KeyObject):string;
export function rawPublicKey(publicKey:KeyObject):Buffer;
export function toPublicKey(raw:Uint8Array):KeyObject;
/** An encrypted key file (text): scrypt with 128 MiB per passphrase attempt, then AES-256-GCM. The passphrase must be at least 16 bytes. */
export function exportEncryptedKey(privateKey:KeyObject|HybridPrivateKey,password:string):string;
/** Reads a file written by exportEncryptedKey; the encrypted PEM of earlier releases is still read. The file never chooses the derivation cost. */
export function importEncryptedKey(file:string,password:string):KeyObject;
export function signPacket(identity:Identity,input:PacketInput):string;
/** Profile 3 (RFC 10073, id-MLDSA65-Ed25519-SHA512): one identity, one ML-DSA-65 key and one Ed25519 key; a proof is valid only if both signatures are. */
export type HybridPublicKey=Readonly<{mldsa65:KeyObject;ed25519:KeyObject}>;
export type HybridPrivateKey=Readonly<{mldsa65:KeyObject;ed25519:KeyObject}>;
export type HybridIdentity={id:string;role:Role;publicKey:HybridPublicKey;privateKey:HybridPrivateKey};
/** mldsa65 must sign the message under the context it is given (pure ML-DSA-65 with context); ed25519 signs the message as is. */
export type HybridSigningProvider={id:string;role:Role;publicKey:HybridPublicKey;
  sign:{mldsa65(message:Uint8Array,context:Uint8Array):Uint8Array|Promise<Uint8Array>;ed25519(message:Uint8Array):Uint8Array|Promise<Uint8Array>}};
export function createHybridIdentity(spec:{id:string;role:Role}):HybridIdentity;
/** The 1,984-byte composite public key of RFC 10073 (ML-DSA-65 key, then Ed25519 key), unpadded base64url. */
export function exportHybridPublicKey(publicKey:HybridPublicKey):string;
/** The reverse; refuses a wrong length, a non-canonical text and a weak Ed25519 half. */
export function importHybridPublicKey(text:string):HybridPublicKey;
export function hybridFingerprint(publicKey:HybridPublicKey):string;
/** Reads a profile-3 key file written by exportEncryptedKey; importEncryptedKey refuses such a file, and this function refuses the others. */
export function importEncryptedHybridKey(file:string,password:string):HybridPrivateKey;
export function signHybridPacket(identity:HybridIdentity,input:PacketInput):string;
export function signHybridPacketWithProvider(identity:HybridSigningProvider,input:PacketInput):Promise<string>;
export function verifyPacket(store:IdentityStore,token:string,context:Context,options?:{now?:number}):Verdict<VerifiedPacket>;
export function approveEnrollment(issuer:Identity|HybridIdentity,input:{id:string;role:Exclude<Role,'service'>;publicKey:KeyObject|HybridPublicKey;audience:string;now?:number;ttlMs?:number}):string;
export function proveEnrollment(candidate:Identity|HybridIdentity,endorsement:string,input:{audience:string;now?:number;ttlMs?:number}):string;
export function enrollFromProofs(store:IdentityStore,input:{endorsement:string;possession:string;issuer:string;audience:string;now?:number}):Verdict<{identity:Enrollment}>;
export function signDeviceBinding(identity:Identity|HybridIdentity,request:DeviceBinding,clock?:{now?:number}):string;
/**
 * Revocation status of attestation certificates, at most one day fresh. `entries` is a plain object whose keys are the revoked
 * serials in lowercase hexadecimal without leading zeros ("3ea", not "03EA"); any other shape makes the whole status refused.
 */
export type RevocationStatusSource=()=>Promise<{fetchedAt:number;expiresAt:number;entries:Readonly<Record<string,unknown>>}>;
/** Optional FIDO2 attestation for createPresence: every credential must chain to an operator-pinned root. */
export type WebAuthnAttestationPolicy={
  roots:readonly string[];
  formats?:readonly ('packed'|'tpm')[];
  aaguids?:readonly string[];
  authenticatorAttachment?:'platform'|'cross-platform';
  getRevocationStatus:RevocationStatusSource;
  /** Absolute path of the OpenSSL executable. Without it, the first openssl in the absolute directories of PATH (current directory excluded). */
  opensslPath?:string;
};
export function createPresence(store:IdentityStore,input:{rpID:string;origin:string;rpName?:string;audience:string;managedRealm?:string;minimumProfile?:1|2|3;now?:()=>number;ttlMs?:number;attestation?:WebAuthnAttestationPolicy}):Readonly<{
  beginRegistration(input:Principal):Promise<Ticket<PublicKeyCredentialCreationOptionsJSON>>;
  finishRegistration(input:Principal&{ticket:string;deviceProof:string;response:RegistrationResponseJSON}):Promise<Verdict<{credentialId:string;attestationFormat?:'packed'|'tpm';aaguid?:string}>>;
  beginVerification(input:Intent):Promise<Ticket<PublicKeyCredentialRequestOptionsJSON>>;
  finishVerification(input:Intent&{ticket:string;deviceProof:string;response:AuthenticationResponseJSON}):Promise<Verdict<Principal&{
    actionDigest:string;verification:'webauthn-user-verification'|'webauthn-attested-user-verification';verifiedAt:number
  }>>;
}>;
export type PublicAuthority={id:string;publicKey:KeyObject};
export type SigningProvider=PublicAuthority&{role:Role;sign(message:Uint8Array):Uint8Array|Promise<Uint8Array>};
export type TrustPolicy={realm:string;authorities:PublicAuthority[];threshold?:number;
  recoveryAuthorities?:PublicAuthority[];recoveryThreshold?:number;minSequence?:number;maxAgeMs?:number};
export type TrustedEntry=PublicAuthority&{role:Role;issuer?:string|null};
/** After the switch-over a key is an ML-DSA-65 key (profile 2) or a composite key (profile 3); the key decides the profile. */
export type NewProfileKey=KeyObject|HybridPublicKey;
export type NewAuthority={id:string;publicKey:NewProfileKey};
export type NewProfileEntry=NewAuthority&{role:Role;issuer?:string|null};
export type NewProfileIdentity=Identity|HybridIdentity;
export type NewProfileProvider=SigningProvider|HybridSigningProvider;
export type NewProfileDraft={realm:string;sequence:number;entries:NewProfileEntry[];closed?:string[];now?:number;ttlMs?:number};
export type TrustDraft={realm:string;sequence:number;entries:TrustedEntry[];closed?:string[];now?:number;ttlMs?:number};
export type TrustDocument={body:string;realm:string;sequence:number;expiresAt:number;digest:string};
export type ManagedContext=Context&{realm:string;minSequence?:number;minimumProfile?:1|2|3};
export function configureTrustRealm(store:IdentityStore,policy:TrustPolicy):string;
export function replaceTrustAuthorities(store:IdentityStore,policy:TrustPolicy&{expectedConfigDigest:string}):string;
export function createTrustDocument(draft:TrustDraft):Readonly<TrustDocument>;
export function signTrustDocument(signer:Identity,document:TrustDocument):string;
export function signTrustDocumentWithProvider(signer:SigningProvider,document:TrustDocument):Promise<string>;
export function makeTrustSnapshot(signers:Identity[],draft:TrustDraft):string[];
export function applyTrustSnapshot(store:IdentityStore,request:{realm:string;tokens:string[];now?:number}):Verdict<{sequence:number;expiresAt?:number}>;
export function refreshTrustFromSource(store:IdentityStore,input:{realm:string;source:string|URL;timeoutMs?:number;fetcher?:typeof fetch;now?:()=>number}):Promise<Verdict<{sequence:number;expiresAt?:number}>>;
export function signPacketWithProvider(identity:SigningProvider,input:PacketInput):Promise<string>;
export function signManagedPacket(identity:Identity,input:PacketInput&{realm:string}):string;
export function signManagedPacketWithProvider(identity:SigningProvider,input:PacketInput&{realm:string}):Promise<string>;
export function verifyManagedPacket(store:IdentityStore,token:string,context:ManagedContext,options?:{now?:number}):Verdict<VerifiedPacket>;
export type RecoveryProposal={realm:string;subject:string;role:Exclude<Role,'service'>;priorSequence:number;priorDigest:string;
  previousPublicKey:string;replacementPublicKey:string;ticket:string;issuedAt:number;expiresAt:number};
export type RecoveryChallenge=Pick<RecoveryProposal,'realm'|'subject'|'role'|'issuedAt'|'expiresAt'>&{digest:string};
export type RecoveryInput={proposal:RecoveryProposal;approvals:string[];possession:string;now?:number};
export function createRecoveryProposal(store:IdentityStore,input:{realm:string;subject:string;replacementPublicKey:KeyObject;now?:number;ttlMs?:number}):Verdict<{proposal:Readonly<RecoveryProposal>}>;
export function approveManagedRecovery(authority:Identity,proposal:RecoveryProposal):string;
export function managedRecoveryChallenge(proposal:RecoveryProposal):RecoveryChallenge;
export function proveManagedRecovery(replacement:Identity,proposal:RecoveryProposal):string;
export function prepareManagedRecoveryTransition(store:IdentityStore,input:RecoveryInput):Verdict<{document:TrustDocument;recoveryEvidenceDigest:string}>;
export function completeManagedRecovery(store:IdentityStore,input:RecoveryInput&{snapshotTokens:string[]}):Verdict<{sequence:number;tokens:string[];recoveryEvidenceDigest:string}>;
export type ArtifactContext={realm:string;audience:string;artifactId:string;version:string;now?:number};
/** profile 1 signs with Ed25519 before the switch-over; 2 and 3 require a key of that very profile (ML-DSA-65, composite). */
export function signArtifactManifest(signer:NewProfileIdentity,input:ArtifactContext&{sha256:string;ttlMs?:number;profile?:1|2|3}):string;
export function verifyArtifactManifest(store:IdentityStore,token:string,input:ArtifactContext&{publisher:string;artifactBytes:Uint8Array;minimumProfile?:1|2|3}):Verdict<{artifactId:string;version:string;sha256:string}>;
export type MediaContext={realm:string;audience:string;session:string;sequence:number;previous:string|null;media:Uint8Array;now?:number};
export function signMediaCommitment(signer:NewProfileIdentity,input:MediaContext&{profile?:1|2|3}):string;
export function verifyMediaCommitment(store:IdentityStore,token:string,input:MediaContext&{subject:string;role:'installation'|'device';minimumProfile?:1|2|3}):Verdict<{session:string;sequence:number;digest:string}>;
export type ProfileDocument={body:string;directory:string};
export type ProfileSuspension={body:string};
export function createMigrationIdentity(input:{id:string;role:Role}):Identity;
export function exportMigrationPublicKey(key:KeyObject):string;
export function importMigrationPublicKey(key:string):KeyObject;
/** recoveryAuthorities: a distinct ML-DSA quorum (identities and keys never shared with publication) for lost-device recovery after the cutover. */
export type RecoveryRole={recoveryAuthorities?:PublicAuthority[];recoveryThreshold?:number};
export function preprovisionMigrationAuthorities(store:IdentityStore,input:{realm:string;authorities:NewAuthority[];threshold?:number;
  /** Replaces roots pinned by mistake, while no plan is committed: the fingerprint returned when they were pinned. */
  replaceConfigDigest?:string}&RecoveryRole):string;
export function createProfileMigration(store:IdentityStore,input:{realm:string;replacements:NewProfileEntry[];now?:number;ttlMs?:number}):Verdict<{document:ProfileDocument;cutover:number}>;
export function approveLegacyProfileMigration(authority:Identity,document:ProfileDocument):string;
export function approveLegacyProfileMigrationWithProvider(authority:SigningProvider,document:ProfileDocument):Promise<string>;
export function approveNewProfileMigration(authority:NewProfileIdentity,document:ProfileDocument):string;
export function approveNewProfileMigrationWithProvider(authority:NewProfileProvider,document:ProfileDocument):Promise<string>;
export function proveProfileMigration(identity:NewProfileIdentity,document:ProfileDocument):string;
export function proveProfileMigrationWithProvider(identity:NewProfileProvider,document:ProfileDocument):Promise<string>;
export function commitProfileMigration(store:IdentityStore,input:{document:ProfileDocument;legacyApprovals:string[];newApprovals:string[];possessions:string[];now?:number}):Verdict<{cutover:number;sequence:number;
  /** true when an emergency stop verified before the plan arrived made it start suspended. */
  suspended?:true}>;
export function replaceMigratedAuthorities(store:IdentityStore,input:{realm:string;expectedConfigDigest:string;authorities:NewAuthority[];threshold?:number;minSequence:number;now?:number}&RecoveryRole):string;
export function createNewProfileTrustDocument(draft:NewProfileDraft):ProfileDocument;
export function signNewProfileTrustDocument(authority:NewProfileIdentity,document:ProfileDocument):string;
export function signNewProfileTrustDocumentWithProvider(authority:NewProfileProvider,document:ProfileDocument):Promise<string>;
export function applyNewProfileTrustDocument(store:IdentityStore,input:{document:ProfileDocument;approvals:string[];now?:number}):Verdict<{sequence?:number}>;
/** Bounded HTTPS refresh after the cutover: the source serves {document,approvals}; no redirect, no cookies, 2 MB at most. */
export function refreshNewProfileTrustFromSource(store:IdentityStore,input:{realm:string;source:string|URL;timeoutMs?:number;fetcher?:typeof fetch;now?:()=>number}):Promise<Verdict<{sequence?:number}>>;
export type MigratedRecoveryProposal={realm:string;subject:string;role:Exclude<Role,'service'>;priorSequence:number;priorDigest:string;
  previousKid:string|null;replacementPublicKey:string;ticket:string;issuedAt:number;expiresAt:number};
export type MigratedRecoveryInput={proposal:MigratedRecoveryProposal;approvals:string[];possession:string;now?:number};
export function createMigratedRecoveryProposal(store:IdentityStore,input:{realm:string;subject:string;replacementPublicKey:NewProfileKey;now?:number;ttlMs?:number}):Verdict<{proposal:Readonly<MigratedRecoveryProposal>}>;
export function approveMigratedRecovery(authority:NewProfileIdentity,proposal:MigratedRecoveryProposal):string;
export function approveMigratedRecoveryWithProvider(authority:NewProfileProvider,proposal:MigratedRecoveryProposal):Promise<string>;
export function proveMigratedRecovery(replacement:NewProfileIdentity,proposal:MigratedRecoveryProposal):string;
export function proveMigratedRecoveryWithProvider(replacement:NewProfileProvider,proposal:MigratedRecoveryProposal):Promise<string>;
export function prepareMigratedRecoveryTransition(store:IdentityStore,input:MigratedRecoveryInput):Verdict<{document:ProfileDocument;recoveryEvidenceDigest:string}>;
/** The publication quorum signs the prepared document (signNewProfileTrustDocument); everything is re-verified and applied atomically. */
export function completeMigratedRecovery(store:IdentityStore,input:MigratedRecoveryInput&{document:ProfileDocument;snapshotApprovals:string[]}):Verdict<{sequence:number;recoveryEvidenceDigest:string}>;
export function signMigratedPacket(identity:NewProfileIdentity,input:Omit<PacketInput,'id'>&{realm:string}):string;
export function signMigratedPacketWithProvider(identity:NewProfileProvider,input:Omit<PacketInput,'id'>&{realm:string}):Promise<string>;
export function verifyAgilePacket(store:IdentityStore,token:string,context:ManagedContext,options?:{now?:number}):Verdict<VerifiedPacket>;
export function createMigrationSuspension(store:IdentityStore,input:{realm:string;reason:string;now?:number;ttlMs?:number}):Verdict<{document:ProfileSuspension}>;
/** profile names a group of authorities: 1 for the first profile, 2 for the new ones, whether ML-DSA-65 or composite. */
export function approveMigrationSuspension(authority:NewProfileIdentity,document:ProfileSuspension,options?:{profile?:1|2}):string;
export function applyMigrationSuspension(store:IdentityStore,input:{document:ProfileSuspension;approvals:string[];profile?:1|2;now?:number}):Verdict;
export function signMigratedDeviceBinding(identity:NewProfileIdentity,request:DeviceBinding,clock?:{now?:number}):string;
export function signMigratedDeviceBindingWithProvider(identity:NewProfileProvider,request:DeviceBinding,clock?:{now?:number}):Promise<string>;

export type AndroidHardwarePolicy={
  roots:readonly string[];
  packageName:string;
  signingCertSha256:string;
  minOsPatchLevel:number;
  requireStrongBox?:boolean;
  getRevocationStatus:RevocationStatusSource;
  /** Absolute path of the OpenSSL executable. Without it, the first openssl in the absolute directories of PATH (current directory excluded). */
  opensslPath?:string;
  authorizeRegistration:RegistrationApproval;
};
/** Independent approval of a new hardware key (the integration's own enrollment decision). */
export type RegistrationApproval=(input:Readonly<Principal&{deviceKid:string;keyDigest:string;ticket:string}>)=>boolean|Promise<boolean>;
export type AndroidHardwareTicket=Ticket<{challenge:string}>&{hardwarePayload:string;attestationChallenge:string};
export type AndroidHardwareLevel='tee'|'strongbox';
export function createAndroidPresence(store:IdentityStore,input:{
  rpID:string;origin:string;audience:string;managedRealm?:string;minimumProfile?:1|2|3;now?:()=>number;ttlMs?:number;
  android:AndroidHardwarePolicy
}):Readonly<{
  beginRegistration(input:Principal):Promise<AndroidHardwareTicket>;
  finishRegistration(input:Principal&{ticket:string;deviceProof:string;response:{certificates:readonly string[];signature:string}}):
    Promise<Verdict<{credentialId:string;securityLevel:AndroidHardwareLevel}>>;
  beginVerification(input:Intent):Promise<AndroidHardwareTicket>;
  finishVerification(input:Intent&{ticket:string;deviceProof:string;response:{credentialId:string;signature:string}}):
    Promise<Verdict<Principal&{actionDigest:string;verification:'android-hardware-auth-per-use';securityLevel:AndroidHardwareLevel;verifiedAt:number}>>;
}>;
export function createGoogleAndroidRevocationSource(options?:{fetcher?:typeof fetch;now?:()=>number}):
  AndroidHardwarePolicy['getRevocationStatus'];

type HardwarePresenceOptions={rpID:string;origin:string;audience:string;managedRealm?:string;minimumProfile?:1|2|3;now?:()=>number;ttlMs?:number};
type HardwarePresence<Level extends string,Label extends string,Reg,Use>=Readonly<{
  beginRegistration(input:Principal):Promise<AndroidHardwareTicket>;
  finishRegistration(input:Principal&{ticket:string;deviceProof:string;response:Reg}):Promise<Verdict<{credentialId:string;securityLevel:Level}>>;
  beginVerification(input:Intent):Promise<AndroidHardwareTicket>;
  finishVerification(input:Intent&{ticket:string;deviceProof:string;response:Use}):
    Promise<Verdict<Principal&{actionDigest:string;verification:Label;securityLevel:Level;verifiedAt:number}>>;
}>;
/** TPM 2.0: a P-256 signing key created in the TPM, certified by an AIK chained to a pinned root, usable only through authPolicy. */
export type TpmHardwarePolicy={
  roots:readonly string[];
  /** SHA-256 policy digest (hex) the key must carry, e.g. PolicyAuthValue + PolicyCommandCode(TPM2_Sign). */
  authPolicy:string;
  /** Optional allowed TPM manufacturers, e.g. 'id:414D4400'. */
  manufacturers?:readonly string[];
  getRevocationStatus:RevocationStatusSource;
  /** Absolute path of the OpenSSL executable. Without it, the first openssl in the absolute directories of PATH (current directory excluded). */
  opensslPath?:string;
  authorizeRegistration:RegistrationApproval;
};
/** All binary fields are base64url: AIK chain (leaf first), TPMS_ATTEST, its TPMT_SIGNATURE, TPMT_PUBLIC, TPMT_SIGNATURE over the payload. */
export type TpmRegistration={certificates:readonly string[];certInfo:string;certSignature:string;pubArea:string;signature:string};
export function createTpmPresence(store:IdentityStore,input:HardwarePresenceOptions&{tpm:TpmHardwarePolicy}):
  HardwarePresence<'tpm','tpm-policy-per-use',TpmRegistration,{credentialId:string;signature:string}>;
export function tpmPolicy(policy:TpmHardwarePolicy):HardwarePolicy;
/** Apple App Attest: Secure Enclave key attested by Apple; proves a genuine app instance, not a person or a biometric. */
export type AppleAttestPolicy={
  roots:readonly string[];
  teamId:string;
  bundleId:string;
  environment?:'production'|'development';
  getRevocationStatus:RevocationStatusSource;
  /** Absolute path of the OpenSSL executable. Without it, the first openssl in the absolute directories of PATH (current directory excluded). */
  opensslPath?:string;
  authorizeRegistration:RegistrationApproval;
};
/** keyId, attestationObject and assertion (CBOR {signature, authenticatorData}) in base64url. */
export type AppleAttestRegistration={keyId:string;attestationObject:string;assertion:string};
export function createAppleAttestPresence(store:IdentityStore,input:HardwarePresenceOptions&{apple:AppleAttestPolicy}):
  HardwarePresence<'secure-enclave','apple-app-attest-per-use',AppleAttestRegistration,{keyId:string;assertion:string}>;
export function appleAttestPolicy(policy:AppleAttestPolicy):HardwarePolicy;
export function androidPolicy(policy:AndroidHardwarePolicy):HardwarePolicy;
/** A hardware family built on the shared profile interface (opaque; obtained from tpmPolicy, appleAttestPolicy, androidPolicy). */
export type HardwarePolicy=Readonly<{key:string;status:unknown;authorizeRegistration:RegistrationApproval;profile:unknown}>;
export function createHardwarePresence(store:IdentityStore,input:HardwarePresenceOptions,policy:HardwarePolicy):
  HardwarePresence<string,string,Record<string,unknown>,Record<string,unknown>>;
