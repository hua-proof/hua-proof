import {traced,withStore} from './store-private.mjs';
import {canonicalB64,digest,identifier,keyFingerprint,millis,result,roleName,toPublicKey,signPacket,signPacketWithProvider,validateExpected} from './proof.mjs';
import {assessManaged,managedAudience,signManagedPacket,signedByRoster,trustState} from './trust.mjs';
import {exportNewProfileKey,importNewProfileKey,newProfileComponents,newProfileKid,newProfileOf,readNewProfile,signNewProfile,
  signNewProfileWithProvider,verifyNewProfile} from './new-profile.mjs';

const TRANSFER='profile-transfer-v1', HOLDER='profile-key-possession-v1', SNAPSHOT='mldsa-trust-snapshot-v1';
const MAX_REFS=256, MAX_DIR=900_000, MAX_TTL=1_800_000, LIMIT=Number.MAX_SAFE_INTEGER;
const cmp=(a,b)=>a<b?-1:a>b?1:0;
const json=x=>Buffer.from(JSON.stringify(x));
const floor=n=>{if(!Number.isSafeInteger(n)||n<1||n>=LIMIT) throw new TypeError('invalid sequence');return n;};
// The halves a key brings (RFC 10073, section 9.3): its ML-DSA-65 key, and for a composite key its Ed25519 key too.
const components=key=>{const c=newProfileComponents(key);return c.ed25519?['mldsa:'+c.mldsa65,'ed:'+c.ed25519]:['mldsa:'+c.mldsa65];};
const rawComponents=raw=>components(importNewProfileKey(raw));
// No half may appear twice in a list of keys (a directory, or the authorities of a configuration).
function distinctHalves(raws) {
  const seen=new Set();
  for(const raw of raws) for(const c of rawComponents(raw)) {
    if(seen.has(c)) return false;
    seen.add(c);
  }
  return true;
}
function duration(issued,expires) {
  millis(issued);millis(expires);
  if(expires-issued<1000||expires-issued>MAX_TTL) throw new TypeError('invalid profile interval');
  return expires-issued;
}
function strictBody(body) {
  const p=JSON.parse(body.toString('utf8'));
  if(!json(p).equals(body)) throw new TypeError('noncanonical profile data');
  return p;
}
function makeDirectory(entries,closed=[]) {
  if(!Array.isArray(entries)||entries.length>MAX_REFS||!Array.isArray(closed)||closed.length>MAX_REFS)
    throw new TypeError('directory size limit');
  const rows=entries.map(x=>[identifier(x.id),roleName(x.role),exportNewProfileKey(x.publicKey),x.issuer==null?null:identifier(x.issuer)]);
  return json([rows.sort((a,b)=>cmp(a[0],b[0])),[...closed].sort(cmp)]).toString('base64url');
}
function unpackDirectory(encoded) {
  const raw=canonicalB64(encoded,1,MAX_DIR), p=strictBody(raw);
  if(!Array.isArray(p)||p.length!==2) throw new TypeError('invalid directory');
  const [entries,closed]=p;
  if(!Array.isArray(entries)||entries.length>MAX_REFS||!Array.isArray(closed)||closed.length>MAX_REFS)
    throw new TypeError('directory size limit');
  for(let i=0;i<closed.length;i++) {
    identifier(closed[i]);
    if(i&&cmp(closed[i-1],closed[i])>=0) throw new TypeError('invalid closed subjects');
  }
  const pins=new Map(), roles=new Map(), closedSet=new Set(closed), halves=new Set();
  for(const e of entries) {
    if(!Array.isArray(e)||e.length!==4) throw new TypeError('invalid directory entry');
    const [id,role,raw,issuer]=e;identifier(id);roleName(role);
    if(issuer!==null) identifier(issuer);
    if(closedSet.has(id)||(role==='service'&&issuer!==null)) throw new TypeError('invalid closed identity or issuer');
    if(roles.size && cmp([...roles.keys()].at(-1),id)>=0) throw new TypeError('unordered identity');
    const publicKey=importNewProfileKey(raw), kid=newProfileKid(publicKey);
    if(pins.has(kid)) throw new TypeError('duplicate public key');
    for(const c of components(publicKey)) {
      if(halves.has(c)) throw new TypeError('duplicate public key');
      halves.add(c);
    }
    roles.set(id,role);pins.set(kid,{id,role,publicKey,issuer,raw});
  }
  for(const [id,,,issuer] of entries) if(id===issuer||(issuer!==null&&roles.get(issuer)!=='service'))
    throw new TypeError('issuer unavailable');
  return {entries,closed,pins,digest:digest(raw)};
}
function pqRoster(list,threshold) {
  if(!Array.isArray(list)||list.length<2||list.length>7||!Number.isSafeInteger(threshold)||threshold<2||threshold>list.length)
    throw new TypeError('two or more independent ML-DSA authorities required');
  const rows=list.map(e=>[identifier(e.id),exportNewProfileKey(e.publicKey)]).sort((a,b)=>cmp(a[0],b[0]));
  if(new Set(rows.map(r=>r[0])).size!==rows.length||!distinctHalves(rows.map(r=>r[1]))) throw new TypeError('duplicate migration authority');
  return rows;
}
function rosterPins(rows) {
  return new Map(rows.map(([id,raw])=>{
    const publicKey=importNewProfileKey(raw);return [newProfileKid(publicKey),{id,role:'service',publicKey}];
  }));
}
// Publication quorum only.
const authorityPins=cfg=>rosterPins(cfg.roster);
// Every control key (publication and recovery): never accepted as a workload identity.
const controlRows=cfg=>[...cfg.roster,...(cfg.recovery??[])];
// A configuration without recovery authorities keeps exactly its previous shape (and digest).
export function makeMigrationConfig({authorities,threshold=2,minSequence=1,recoveryAuthorities=[],recoveryThreshold=2}) {
  const configuration={roster:pqRoster(authorities,threshold),threshold,minSequence:floor(minSequence)};
  if(!Array.isArray(recoveryAuthorities)) throw new TypeError('invalid recovery authorities');
  if(recoveryAuthorities.length) {
    const recovery=pqRoster(recoveryAuthorities,recoveryThreshold);
    const ids=new Set(configuration.roster.map(r=>r[0])), keys=new Set(configuration.roster.map(r=>r[1]));
    if(recovery.some(([id,raw])=>ids.has(id)||keys.has(raw))||!distinctHalves(controlRows(configuration).concat(recovery).map(r=>r[1])))
      throw new TypeError('recovery authorities must use identities and keys distinct from publication authorities');
    configuration.recovery=recovery;configuration.recoveryThreshold=recoveryThreshold;
  }
  return configuration;
}
export function recoveryQuorumConfig(cfg) {
  return cfg.recovery?{roster:cfg.recovery,threshold:cfg.recoveryThreshold}:null;
}
export function preprovisionMigrationAuthorities(store,{realm,authorities,threshold=2,recoveryAuthorities=[],recoveryThreshold=2,
  replaceConfigDigest}) {
  identifier(realm);
  if(replaceConfigDigest!==undefined) canonicalB64(replaceConfigDigest,32,32);
  const configuration=makeMigrationConfig({authorities,threshold,minSequence:1,recoveryAuthorities,recoveryThreshold});
  return withStore(store,tx=>{
    if(!tx.trustRealm(realm)) throw new Error('an existing legacy trust realm is required');
    const old=tx.migration(realm), same=old&&JSON.stringify(old.config)===JSON.stringify(configuration);
    if(same) return digest(json(configuration));
    // Roots pinned by mistake can be replaced by the administrator, who names the configuration being replaced,
    // but only while no switch-over plan has been committed under them.
    if(old&&(old.plan||replaceConfigDigest===undefined||digest(json(old.config))!==replaceConfigDigest))
      throw new Error('migration roots already pinned; no automatic replacement');
    // An authority that carries the name of a workload identity could never approve a plan: refuse it now, not at commit.
    for(const [id] of controlRows(configuration))
      if(tx.trustSubject(realm,id)||tx.trustSubjectClosed(realm,id)||tx.migrationSubject(realm,id))
        throw new Error('migration authority must not use the identifier of a workload identity');
    if(old) tx.setMigrationConfig(realm,configuration); else tx.insertMigration(realm,configuration);
    for(const [id,raw] of controlRows(configuration)) {
      const kid=newProfileKid(importNewProfileKey(raw));
      claimHalves(tx,realm,raw,kid);
      tx.rememberMigrationAuthority(realm,id,kid);
    }
    return digest(json(configuration));
  });
}
// `eager` (signers, creators) decodes the whole directory at once. A verifier passes false: the directory is hashed, but its
// keys are only imported when first read, which the verifier does after the authorities' signatures have been checked,
// so that an unsigned document cannot make it import hundreds of keys.
function parseDocument(doc,kind,eager=true) {
  if(!doc||typeof doc!=='object') throw new TypeError('missing document');
  const body=canonicalB64(doc.body,1,4096), p=strictBody(body);
  if(!Array.isArray(p)) throw new TypeError('invalid descriptor');
  let realm,sequence,previousDigest,issuedAt,cutover,expiresAt,dirDigest;
  if(kind===TRANSFER&&p[0]===1&&p.length===8) {
    [,realm,sequence,previousDigest,issuedAt,cutover,expiresAt,dirDigest]=p;
    canonicalB64(previousDigest,32,32);
    duration(issuedAt,cutover);duration(cutover,expiresAt);
  } else if(kind===SNAPSHOT&&p[0]===2&&p.length===6) {
    [,realm,sequence,issuedAt,expiresAt,dirDigest]=p;
    duration(issuedAt,expiresAt);
  } else throw new TypeError('invalid descriptor version');
  identifier(realm);floor(sequence);
  if(dirDigest!==digest(canonicalB64(doc.directory,1,MAX_DIR))) throw new TypeError('directory hash mismatch');
  const bodyDigest=digest(body), encoded=doc.directory;
  let directory;
  const parsed={realm,sequence,previousDigest,issuedAt,cutover,expiresAt,body,bodyDigest,
    get directory() {return directory??=unpackDirectory(encoded);}};
  if(eager) void parsed.directory;
  return parsed;
}
// Records the halves of a control key; one that already belongs to another key of the realm is refused (RFC 10073, 9.3).
function claimHalves(tx,realm,raw,kid) {
  const parts=rawComponents(raw);
  for(const c of parts) {
    const owner=tx.componentOwner(realm,c);
    if((owner&&owner!==kid)||(c.startsWith('ed:')&&(tx.trustKeyOwner(realm,c.slice(3))||tx.wasAuthority(realm,'',c.slice(3)))))
      throw new Error('a half of this key is already used in this realm');
  }
  if(halfKnownAlone(tx,realm,importNewProfileKey(raw))) throw new Error('a half of this key is already used in this realm');
  for(const c of parts) tx.rememberComponent(realm,c,kid);
}
const makeDoc=(value,directory)=>Object.freeze({body:json(value).toString('base64url'),directory});
export function createProfileMigration(store,{realm,replacements,now=Date.now(),ttlMs=300_000}) {
  identifier(realm);millis(now);
  return withStore(store,tx=>{
    now=tx.clock(now);
    const legacy=trustState(tx,realm,now);
    if(legacy.status!=='accepted') return legacy;
    if(!tx.migration(realm)) return result('not_established','migration_authorities_not_pinned');
    if(tx.migration(realm).plan) return result('refused','migration_already_planned');
    const {snapshot}=legacy;
    const cutover=snapshot.expiresAt;
    if(cutover-now<1000) return result('not_established','legacy_snapshot_too_close_to_expiry');
    if(ttlMs>legacy.policy.maxAgeMs) ttlMs=legacy.policy.maxAgeMs;
    const directory=makeDirectory(replacements,snapshot.closed);
    const doc=makeDoc([1,realm,snapshot.sequence,snapshot.digest,now,cutover,cutover+ttlMs,
      digest(canonicalB64(directory,1,MAX_DIR))],directory);
    parseDocument(doc,TRANSFER);
    return result('accepted','migration_awaiting_approvals',{document:doc,cutover});
  });
}
const transferInput=p=>({purpose:TRANSFER,audience:p.realm,body:p.body,now:p.issuedAt,ttlMs:p.cutover-p.issuedAt});
export function approveLegacyProfileMigration(authority,document) {
  if(authority.role!=='service') throw new TypeError('legacy authority required');
  return signPacket(authority,transferInput(parseDocument(document,TRANSFER)));
}
export function approveLegacyProfileMigrationWithProvider(authority,document) {
  if(authority.role!=='service') throw new TypeError('legacy authority required');
  return signPacketWithProvider(authority,transferInput(parseDocument(document,TRANSFER)));
}
export function approveNewProfileMigration(authority,document) {
  if(authority.role!=='service') throw new TypeError('new authority required');
  return signNewProfile(authority,transferInput(parseDocument(document,TRANSFER)));
}
export function approveNewProfileMigrationWithProvider(authority,document) {
  if(authority.role!=='service') throw new TypeError('new authority required');
  return signNewProfileWithProvider(authority,transferInput(parseDocument(document,TRANSFER)));
}
function possessionInput(identity,document) {
  const p=parseDocument(document,TRANSFER);
  const pin=p.directory.pins.get(newProfileKid(identity.publicKey));
  if(!pin||pin.id!==identity.id||pin.role!==identity.role) throw new TypeError('replacement key not in directory');
  return {...transferInput(p),purpose:HOLDER,body:Buffer.from(p.bodyDigest)};
}
export function proveProfileMigration(identity,document) {
  return signNewProfile(identity,possessionInput(identity,document));
}
export function proveProfileMigrationWithProvider(identity,document) {
  return signNewProfileWithProvider(identity,possessionInput(identity,document));
}
export function pqQuorum(cfg,tokens,purpose,p,now,body,expiry) {
  if(!Array.isArray(tokens)||tokens.length<cfg.threshold||tokens.length>7)
    return result('not_established','insufficient_new_profile_signatures');
  const pins=authorityPins(cfg), seen=new Set();
  for(const token of tokens) {
    let envelope;
    try {envelope=readNewProfile(token);} catch {return result('refused','malformed_new_authority_packet');}
    const x=pins.get(envelope.kid);
    if(!x) return result('refused','unapproved_new_authority');
    if(seen.has(x.id)) return result('refused','duplicate_new_authority');
    seen.add(x.id);
    const v=verifyNewProfile(token,k=>pins.get(k),{subject:x.id,role:'service',purpose,audience:p.realm},now);
    if(v.status!=='accepted') return v;
    if(!v.proof.body.equals(body)||v.proof.issuedAt!==p.issuedAt||v.proof.expiresAt!==expiry)
      return result('refused','new_authority_document_mismatch');
  }
  return result('accepted','new_authority_quorum');
}
/**
 * RFC 10073, section 9.3: true when a half of this key belongs to another key of the realm (an identity's or an
 * authority's, current or retired), or when its Ed25519 half served the realm's first profile.
 */
export function halvesReused(tx,realm,key,kid) {
  if(halfKnownAlone(tx,realm,key)) return true;
  for(const c of components(key)) {
    const owner=tx.componentOwner(realm,c);
    if(owner&&owner!==kid) return true;
    if(c.startsWith('ed:')&&(tx.trustKeyOwner(realm,c.slice(3))||tx.wasAuthority(realm,'',c.slice(3)))) return true;
  }
  return false;
}
/**
 * The ML-DSA-65 half of a composite key, when that same key is known to the realm on its own: as the key of an
 * identity, current or retired, or of an authority. Read from the fingerprints the realm has always kept, so that a key
 * retired before halves were recorded is refused as well.
 */
function halfKnownAlone(tx,realm,key) {
  if(newProfileOf(key)!==3) return false;
  const alone=newProfileKid(key.mldsa65);
  return !!tx.migrationKey(realm,alone)||tx.wasMigrationAuthority(realm,'',alone);
}
/**
 * An identity that held a composite key keeps two signatures: no later key of it may be ML-DSA-65 alone, whether the
 * composite key is the one in place, or an earlier one, the identity having left the directory in between.
 */
export const lowersProfile=(tx,realm,subject,key)=>newProfileOf(key)!==3&&tx.heldCompositeKey(realm,subject);
function validContinuity(old,dir) {
  const actors=rows=>rows.map(([id,role,,issuer])=>[id,role,issuer]);
  return json(actors(old.entries)).equals(json(actors(dir.entries)))&&json(old.closed).equals(json(dir.closed));
}
function updateHistory(tx,realm,cfg,directory,old) {
  const authorities=new Set(controlRows(cfg).map(r=>r[0])), keys=rosterPins(controlRows(cfg));
  const controlHalves=new Set(controlRows(cfg).flatMap(r=>rawComponents(r[1])));
  const current=new Set(directory.pins.keys());
  const closed=new Set(directory.closed);
  if(old?.closed.some(id=>!closed.has(id))) return result('refused','closed_history_rollback');
  for(const [kid,pin] of directory.pins) {
    if(authorities.has(pin.id)||keys.has(kid)||tx.wasMigrationAuthority(realm,pin.id,kid)) return result('refused','control_key_used_as_workload');
    const previous=tx.migrationKey(realm,kid), who=tx.migrationSubject(realm,pin.id);
    if(previous&&(previous.retired===1||previous.subject!==pin.id)) return result('refused','retired_or_reassigned_key');
    if(who&&(who.role!==pin.role||who.issuer!==pin.issuer)) return result('refused','identity_binding_changed');
    // The history of the first profile still binds the second: an identity keeps the role and issuer it had there,
    // a closed identity stays closed, and a former Ed25519 authority never becomes a workload.
    const legacy=tx.trustSubject(realm,pin.id);
    if(legacy&&(legacy.role!==pin.role||legacy.issuer!==pin.issuer)) return result('refused','identity_binding_changed');
    if(tx.trustSubjectClosed(realm,pin.id)) return result('refused','trust_subject_permanently_closed');
    if(tx.wasAuthority(realm,pin.id,'')) return result('refused','control_key_used_as_workload');
    // RFC 10073, section 9.3: a half of this key may belong to no other key of the realm, now or before, nor to an
    // authority, nor (for the Ed25519 half of a composite key) to the realm's first profile.
    if(components(pin.publicKey).some(c=>controlHalves.has(c))) return result('refused','control_key_used_as_workload');
    if(halvesReused(tx,realm,pin.publicKey,kid)) return result('refused','component_key_reused');
    if(lowersProfile(tx,realm,pin.id,pin.publicKey)) return result('refused','subject_profile_downgrade');
  }
  for(const [id,role,raw,issuer] of directory.entries) {
    const kid=newProfileKid(importNewProfileKey(raw));
    for(const c of rawComponents(raw)) tx.rememberComponent(realm,c,kid);
    tx.rememberMigrationKey(realm,kid,id);
    tx.rememberMigrationSubject(realm,id,role,issuer);
  }
  for(const [,,raw] of old?.entries??[]) {
    const kid=newProfileKid(importNewProfileKey(raw));
    if(!current.has(kid)) tx.retireMigrationKey(realm,kid);
  }
  return result('accepted','history_current');
}
export function commitProfileMigration(store,{document,legacyApprovals,newApprovals,possessions,now=Date.now()}) {
  millis(now); let p;
  try {p=parseDocument(document,TRANSFER,false);} catch {return result('refused','malformed_document');}
  return withStore(store,traced(()=>[{realm:p.realm,purpose:TRANSFER,tokens:[legacyApprovals,newApprovals],now}],tx=>{
    now=tx.clock(now);
    const m=tx.migration(p.realm);
    if(!m) return result('not_established','migration_authorities_not_pinned');
    if(m.plan) return result('refused','migration_already_planned');
    const l=trustState(tx,p.realm,now);
    if(l.status!=='accepted') return l;
    if(l.policy.threshold<2) return result('refused','legacy_quorum_below_migration_minimum');
    if(l.snapshot.sequence!==p.sequence||l.snapshot.digest!==p.previousDigest||l.snapshot.expiresAt!==p.cutover||
      p.issuedAt>now||now>=p.cutover||p.expiresAt-p.cutover>l.policy.maxAgeMs)
      return result('refused','migration_continuity_or_schedule_mismatch');
    const a=signedByRoster(legacyApprovals,l.policy.a,l.policy.threshold,TRANSFER,p.realm,now);
    if(a.status!=='accepted') return a;
    if(!a.body.equals(p.body)||a.proof.issuedAt!==p.issuedAt||a.proof.expiresAt!==p.cutover)
      return result('refused','legacy_authority_document_mismatch');
    const b=pqQuorum(m.config,newApprovals,TRANSFER,p,now,p.body,p.cutover);
    if(b.status!=='accepted') return b;
    // Only now, with both quorums verified, is the directory decoded and each identity's proof checked.
    let directory;
    try {directory=p.directory;} catch {return result('refused','malformed_document');}
    if(!validContinuity(l.snapshot,directory)) return result('refused','migration_continuity_or_schedule_mismatch');
    if(!Array.isArray(possessions)||possessions.length!==directory.entries.length)
      return result('not_established','replacement_possession_missing');
    const seen=new Set();
    for(const proof of possessions) {
      let h;
      try {h=readNewProfile(proof);} catch {return result('refused','invalid_replacement_proof');}
      const key=directory.pins.get(h.kid);
      if(!key||seen.has(key.id)) return result('refused','unexpected_replacement_key');
      const got=verifyNewProfile(proof,k=>directory.pins.get(k),{subject:key.id,role:key.role,purpose:HOLDER,audience:p.realm},now);
      if(got.status!=='accepted') return got;
      if(!got.proof.body.equals(Buffer.from(p.bodyDigest))||got.proof.issuedAt!==p.issuedAt||got.proof.expiresAt!==p.cutover)
        return result('refused','replacement_proof_mismatch');
      seen.add(key.id);
    }
    const updated=updateHistory(tx,p.realm,m.config,p.directory,null);
    if(updated.status!=='accepted') return updated;
    // An emergency stop that arrived and was verified before this plan makes the plan start suspended.
    const stop=tx.pendingStop(p.realm,p.bodyDigest);
    tx.planMigration(p.realm,{cutover:p.cutover,digest:p.bodyDigest,maxAgeMs:l.policy.maxAgeMs,
      ...(stop?{suspended:true,suspensionReason:stop.reason}:{})}, {
      sequence:p.sequence+1,digest:p.bodyDigest,issuedAt:p.cutover,expiresAt:p.expiresAt,
      entries:p.directory.entries,closed:p.directory.closed
    });
    if(stop) return result('accepted','migration_scheduled_suspended',{cutover:p.cutover,sequence:p.sequence+1,suspended:true});
    return result('accepted','migration_scheduled',{cutover:p.cutover,sequence:p.sequence+1});
  }));
}
export function replaceMigratedAuthorities(store,{realm,expectedConfigDigest,authorities,threshold=2,minSequence,
  recoveryAuthorities=[],recoveryThreshold=2,now=Date.now()}) {
  identifier(realm);canonicalB64(expectedConfigDigest,32,32);floor(minSequence);millis(now);
  const next=makeMigrationConfig({authorities,threshold,minSequence,recoveryAuthorities,recoveryThreshold});
  return withStore(store,tx=>{
    now=tx.clock(now);
    const m=tx.migration(realm);
    if(!m?.plan||m.plan.suspended||now<m.plan.cutover||digest(json(m.config))!==expectedConfigDigest)
      throw new Error('active configuration does not match the trusted administration request');
    if(minSequence<=Math.max(m.config.minSequence,m.snapshot.sequence)) throw new Error('new authority floor must increase');
    for(const [id,raw] of controlRows(next)) {
      const kid=newProfileKid(importNewProfileKey(raw));
      if(tx.migrationSubject(realm,id)||tx.migrationKey(realm,kid)) throw new Error('workload identity cannot become a migration authority');
      claimHalves(tx,realm,raw,kid);
      tx.rememberMigrationAuthority(realm,id,kid);
    }
    tx.setMigrationConfig(realm,next);
    return digest(json(next));
  });
}
export function createNewProfileTrustDocument({realm,sequence,entries,closed=[],now=Date.now(),ttlMs=300_000}) {
  const directory=makeDirectory(entries,closed);
  const doc=makeDoc([2,realm,sequence,now,now+ttlMs,digest(canonicalB64(directory,1,MAX_DIR))],directory);
  parseDocument(doc,SNAPSHOT);return doc;
}
function snapshotInput(document) {
  const p=parseDocument(document,SNAPSHOT);
  return {purpose:SNAPSHOT,audience:p.realm,body:p.body,now:p.issuedAt,ttlMs:p.expiresAt-p.issuedAt};
}
export function signNewProfileTrustDocument(authority,document) {
  if(authority.role!=='service') throw new TypeError('new authority required');
  return signNewProfile(authority,snapshotInput(document));
}
export function signNewProfileTrustDocumentWithProvider(authority,document) {
  if(authority.role!=='service') throw new TypeError('new authority required');
  return signNewProfileWithProvider(authority,snapshotInput(document));
}
export function applyNewProfileTrustDocument(store,{document,approvals,now=Date.now()}) {
  millis(now); let p;
  try {p=parseDocument(document,SNAPSHOT,false);} catch {return result('refused','malformed_document');}
  return withStore(store,traced(()=>[{realm:p.realm,purpose:SNAPSHOT,tokens:approvals,now}],tx=>{
    now=tx.clock(now);
    return commitNewProfile(tx,p,approvals,now);
  }));
}
export function parseNewProfileDocument(document) {return parseDocument(document,SNAPSHOT);}
export function commitNewProfile(tx,p,approvals,now) {
  {
    const m=tx.migration(p.realm);
    if(!m?.plan||now<m.plan.cutover||m.plan.suspended) return result('not_established','new_profile_not_active');
    const v=pqQuorum(m.config,approvals,SNAPSHOT,p,now,p.body,p.expiresAt);
    if(v.status!=='accepted') return v;
    const old=m.snapshot;
    if(p.issuedAt<m.plan.cutover||p.issuedAt>now||p.expiresAt<=now||p.expiresAt-p.issuedAt>m.plan.maxAgeMs) return result('refused','invalid_snapshot_time');
    if(p.sequence<m.config.minSequence||p.sequence<old.sequence||p.issuedAt<old.issuedAt) return result('refused','trust_rollback');
    if(p.sequence===old.sequence) return p.bodyDigest===old.digest ? result('accepted','trust_already_current') : result('refused','conflicting_trust_sequence');
    try {void p.directory;} catch {return result('refused','malformed_document');}
    const h=updateHistory(tx,p.realm,m.config,p.directory,old);
    if(h.status!=='accepted') return h;
    tx.setMigratedSnapshot(p.realm,{sequence:p.sequence,digest:p.bodyDigest,issuedAt:p.issuedAt,expiresAt:p.expiresAt,
      entries:p.directory.entries,closed:p.directory.closed});
    return result('accepted','new_profile_trust_updated',{sequence:p.sequence});
  }
}
export function signMigratedPacket(identity,{realm,audience,...input}) {
  return signNewProfile(identity,{...input,audience:managedAudience(realm,audience)});
}
/**
 * Signs under the profile asked for: 1 (Ed25519, before the switch-over), 2 (ML-DSA-65) or 3 (composite ML-DSA-65 and
 * Ed25519, RFC 10073). Profiles 2 and 3 require a key of that very profile, so that a request for two signatures never
 * silently yields one.
 */
export function signForProfile(identity,input,profile) {
  if(![1,2,3].includes(profile)) throw new TypeError('unsupported signing profile');
  if(profile===1) return signManagedPacket(identity,input);
  if(newProfileOf(identity.publicKey)!==profile) throw new TypeError('the key does not belong to the requested signing profile');
  return signMigratedPacket(identity,input);
}
export function signMigratedPacketWithProvider(identity,{realm,audience,...input}) {
  return signNewProfileWithProvider(identity,{...input,audience:managedAudience(realm,audience)});
}
export function agilePin(tx,realm,subject,now,{minimumProfile=1,minSequence=1}={}) {
  if(![1,2,3].includes(minimumProfile)) throw new TypeError('invalid profile floor');
  floor(minSequence);
  const m=tx.migration(realm);
  if(m?.plan?.suspended) return result('not_established','migration_emergency_suspension');
  const switched=m?.plan&&now>=m.plan.cutover;
  if(!switched&&minimumProfile>1) return result('not_established','required_profile_unavailable');
  if(!switched) {
    const profile=1;
    const old=trustState(tx,realm,now,minSequence);
    if(old.status!=='accepted') return old;
    const row=old.snapshot.entries.find(r=>r[0]===subject);
    if(!row) return result('not_established','unknown_signer');
    const raw=canonicalB64(row[2],32,32), publicKey=toPublicKey(raw);
    return result('accepted','legacy_profile',{profile,id:row[0],role:row[1],keyStatus:'active',entityStatus:'active',kid:keyFingerprint(publicKey),raw,publicKey});
  }
  const s=m.snapshot;
  if(!s||s.issuedAt>now||s.expiresAt<=now||s.sequence<Math.max(minSequence,m.config.minSequence))
    return result('not_established','trust_state_missing_or_stale');
  const row=s.entries.find(r=>r[0]===subject);
  if(!row) return result('not_established','unknown_signer');
  const publicKey=importNewProfileKey(row[2]), profile=newProfileOf(publicKey);
  // After the switch-over each identity holds an ML-DSA-65 key (profile 2) or a composite key (profile 3).
  if(profile<minimumProfile) return result('not_established','required_profile_unavailable');
  return result('accepted','new_profile',{profile,id:row[0],role:row[1],kid:newProfileKid(publicKey),publicKey});
}
export function assessAgilePacket(tx,token,input,now) {
  const pin=agilePin(tx,input.realm,input.subject,now,input);
  if(pin.status!=='accepted') return pin;
  if(pin.profile===1) {
    const v=assessManaged(tx,token,input,now);
    return v.status==='accepted'?{...v,profile:1}:v;
  }
  const expected={...input,audience:managedAudience(input.realm,input.audience)};
  const v=verifyNewProfile(token,k=>k===pin.kid?pin:null,expected,now);
  return v.status==='accepted'?{...v,profile:pin.profile}:v;
}
export function verifyAgilePacket(store,token,input,{now=Date.now()}={}) {
  validateExpected(input);identifier(input.realm);millis(now);
  return withStore(store,tx=>{
    now=tx.clock(now);
    const v=assessAgilePacket(tx,token,input,now);
    const note=verdict=>tx.record({kind:'agile',token,...input,audience:managedAudience(input.realm,input.audience)},verdict,now);
    if(v.status!=='accepted') return note(v);
    if(!tx.consume(v.proof,now)) return note(result('refused','already_received'));
    const {subject,role,purpose,id,body}=v.proof;
    const accepted=result('accepted',v.profile===3?'verified_with_composite':v.profile===2?'verified_with_mldsa65':'verified_with_fresh_trust',
      {subject,role,purpose,audience:input.audience,id,body});
    note({...v,reason:accepted.reason});   // the journal line carries the reason the caller receives
    return accepted;
  });
}
const STOP='profile-emergency-suspension-v1';
function parseStop(document) {
  const body=canonicalB64(document?.body,1,2048), value=strictBody(body);
  if(!Array.isArray(value)||value.length!==6||value[0]!==1) throw new TypeError('invalid emergency document');
  const [,realm,planDigest,issuedAt,expiresAt,reason]=value;
  identifier(realm);canonicalB64(planDigest,32,32);identifier(reason);duration(issuedAt,expiresAt);
  return {realm,planDigest,issuedAt,expiresAt,reason,body};
}
export function createMigrationSuspension(store,{realm,reason,now=Date.now(),ttlMs=60_000}) {
  identifier(realm);identifier(reason);millis(now);
  return withStore(store,tx=>{
    now=tx.clock(now);
    const m=tx.migration(realm);
    if(!m?.plan) return result('not_established','migration_not_planned');
    const document={body:json([1,realm,m.plan.digest,now,now+ttlMs,reason]).toString('base64url')};
    parseStop(document);
    return result('accepted','emergency_document_ready',{document});
  });
}
// Here the profile names a group of authorities, not an algorithm: 1 for the authorities of the first profile, 2 for the
// new authorities, whether each holds an ML-DSA-65 key or a composite key (its proof then carries both signatures).
const stopProfile=profile=>{
  if(profile===3) throw new TypeError('use profile 2: it names the new authorities, composite keys included');
  if(![1,2].includes(profile)) throw new TypeError('invalid emergency profile');
};
export function approveMigrationSuspension(authority,document,{profile=2}={}) {
  stopProfile(profile);
  if(authority.role!=='service') throw new TypeError('invalid emergency signer profile');
  const p=parseStop(document), fn=profile===1?signPacket:signNewProfile;
  return fn(authority,{purpose:STOP,audience:p.realm,body:p.body,now:p.issuedAt,ttlMs:p.expiresAt-p.issuedAt});
}
export function applyMigrationSuspension(store,{document,approvals,profile=2,now=Date.now()}) {
  stopProfile(profile);
  millis(now);let p;
  try {p=parseStop(document);} catch {return result('refused','malformed_document');}
  return withStore(store,traced(()=>[{realm:p.realm,purpose:STOP,tokens:approvals,now}],tx=>{
    now=tx.clock(now);
    const m=tx.migration(p.realm);
    if((m?.plan&&m.plan.digest!==p.planDigest)||now<p.issuedAt)
      return result('refused','emergency_plan_or_time_mismatch');
    if(profile===1&&m?.plan&&now>=m.plan.cutover) return result('refused','legacy_authority_retired');
    // A brake that whoever carries messages can defeat by delaying it is no brake: a stop is bound to one plan and
    // nothing lifts it, so a late stop is still applied. Its signatures are judged inside their own validity window.
    const at=Math.min(now,p.expiresAt-1);
    if(profile===2) {
      if(!m) return result('not_established','migration_authorities_not_pinned');
      const q=pqQuorum(m.config,approvals,STOP,p,at,p.body,p.expiresAt);
      if(q.status!=='accepted') return q;
    } else {
      const legacy=tx.trustRealm(p.realm);
      if(!legacy) return result('not_established','unknown_trust_realm');
      const q=signedByRoster(approvals,legacy.policy.a,legacy.policy.threshold,STOP,p.realm,at);
      if(q.status!=='accepted') return q;
      if(!q.body.equals(p.body)||q.proof.issuedAt!==p.issuedAt||q.proof.expiresAt!==p.expiresAt)
        return result('refused','legacy_authority_document_mismatch');
    }
    if(!m?.plan) {
      // The stop travelled faster than its plan: it is kept, and the plan will be born suspended.
      if(!tx.rememberPendingStop(p.realm,p.planDigest,p.reason)) return result('refused','pending_suspension_capacity');
      return result('accepted','migration_suspension_pending');
    }
    tx.setMigrationPlan(p.realm,{...m.plan,suspended:true,suspensionReason:p.reason});
    return result('accepted','migration_suspended');
  }));
}
