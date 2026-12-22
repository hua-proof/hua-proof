import {traced,withStore} from './store-private.mjs';
import {assertStrongEd25519} from './ed25519-key.mjs';
import {canonicalB64,digest,identifier,inspect,keyFingerprint,millis,rawPublicKey,roleName,
  result,signPacket,signPacketWithProvider,toPublicKey,validateExpected} from './proof.mjs';

const PURPOSE='distributed-trust-snapshot-v1', MAX_ENTRIES=256, MAX_KEYS=7;
const cmp=(a,b)=>a<b?-1:a>b?1:0;
const serial=value=>JSON.stringify(value);
const contextHash=value=>digest(Buffer.from(serial(value)));
const cfgHash=cfg=>contextHash(cfg);
function int(n,lo,hi,label) {
  // The message gives the value and the range: "invalid trust lifetime" alone sends the reader to guess the limit.
  if(!Number.isSafeInteger(n)||n<lo||n>hi)
    throw new TypeError('invalid '+label+': '+(typeof n==='number'?String(n):typeof n)+' (an integer from '+lo+' to '+hi+' is expected)');
  return n;
}
function canonicalBody(body) {
  const value=JSON.parse(body.toString('utf8'));
  if(!Buffer.from(serial(value)).equals(body)) throw new TypeError('noncanonical management body');
  return value;
}
function roster(values) {
  if(!Array.isArray(values)||values.length>MAX_KEYS) throw new TypeError('invalid authority roster');
  return values.map(x=>[identifier(x.id),rawPublicKey(x.publicKey).toString('base64url')]).sort((a,b)=>cmp(a[0],b[0]));
}
function makeConfig({authorities,recoveryAuthorities=[],threshold=2,recoveryThreshold=2,
  minSequence=1,maxAgeMs=900_000}) {
  const a=roster(authorities), r=roster(recoveryAuthorities);
  int(threshold,1,a.length,'threshold');
  if(r.length) int(recoveryThreshold,2,r.length,'recovery threshold');
  else recoveryThreshold=0;
  const both=[...a,...r];
  if(new Set(both.map(x=>x[0])).size!==both.length || new Set(both.map(x=>x[1])).size!==both.length)
    throw new TypeError('authority roles must use distinct identities and keys');
  return {a,r,threshold,recoveryThreshold,minSequence:int(minSequence,1,Number.MAX_SAFE_INTEGER,'sequence floor'),
    maxAgeMs:int(maxAgeMs,1000,1_800_000,'maximum trust document age')};
}
export function configureTrustRealm(store,{realm,...policy}) {
  identifier(realm,'realm');
  const cfg=makeConfig(policy);
  return withStore(store,tx=>{
    const existing=tx.trustRealm(realm);
    if(existing && cfgHash(existing.policy)!==cfgHash(cfg)) throw new Error('realm already configured; explicit rotation required');
    if(!existing) {
      tx.insertTrustRealm(realm,cfg);
      for(const [id,pub] of [...cfg.a,...cfg.r]) tx.rememberAuthority(realm,id,pub);
    }
    return cfgHash(cfg);
  });
}
export function replaceTrustAuthorities(store,{realm,expectedConfigDigest,...policy}) {
  identifier(realm,'realm');canonicalB64(expectedConfigDigest,32,32);
  const next=makeConfig(policy);
  return withStore(store,tx=>{
    const record=tx.trustRealm(realm);
    if(tx.migration(realm)?.plan) throw new Error('legacy authorities frozen by migration');
    if(!record || cfgHash(record.policy)!==expectedConfigDigest) throw new Error('trust configuration changed');
    if(next.minSequence<=Math.max(record.policy.minSequence,record.snapshot?.sequence??0))
      throw new Error('replacement must raise the minimum sequence');
    for(const [id,pub] of [...next.a,...next.r]) {
      if(tx.trustSubject(realm,id)||tx.trustKeyOwner(realm,pub)) throw new Error('workload identities or keys cannot be promoted to management');
      tx.rememberAuthority(realm,id,pub);
    }
    tx.updateTrustPolicy(realm,next);
    return cfgHash(next);
  });
}

function rows(entries) {
  if(!Array.isArray(entries)||entries.length>MAX_ENTRIES) throw new TypeError('invalid trust entries');
  const out=entries.map(e=>[identifier(e.id),roleName(e.role),rawPublicKey(e.publicKey).toString('base64url'),
    e.issuer==null?null:identifier(e.issuer)]);
  out.sort((a,b)=>cmp(a[0],b[0]));
  return rowsFromWire(out);
}
function rowsFromWire(values) {
  if(!Array.isArray(values)||values.length>MAX_ENTRIES) throw new TypeError('invalid entries');
  let prev;
  const publicKeys=new Set(), known=new Map();
  for(const row of values) {
    if(!Array.isArray(row)||row.length!==4) throw new TypeError('invalid trust entry');
    const [id,role,key,issuer]=row;
    identifier(id);roleName(role);assertStrongEd25519(canonicalB64(key,32,32));
    if(issuer!==null) identifier(issuer);
    if((prev!==undefined&&cmp(prev,id)>=0)||publicKeys.has(key)) throw new TypeError('duplicate or unordered entry');
    if(issuer===id||(role==='service'&&issuer!==null)) throw new TypeError('invalid issuer');
    prev=id;publicKeys.add(key);known.set(id,role);
  }
  for(const row of values) if(row[3]!==null&&known.get(row[3])!=='service') throw new TypeError('issuer not active in snapshot');
  return values;
}
function closedSubjects(values) {
  if(!Array.isArray(values)||values.length>256) throw new TypeError('invalid closed subjects');
  let prev;
  for(const subject of values) {
    identifier(subject);
    if(prev!==undefined&&cmp(prev,subject)>=0) throw new TypeError('duplicate or unordered closed subject');
    prev=subject;
  }
  return values;
}
function bodySnapshot(body) {
  const parsed=canonicalBody(body);
  if(!Array.isArray(parsed)||parsed.length!==7||parsed[0]!==1) throw new TypeError('invalid trust metadata');
  const [,realm,sequence,issuedAt,expiresAt,entries,closed]=parsed;
  identifier(realm);int(sequence,1,Number.MAX_SAFE_INTEGER,'sequence');millis(issuedAt);millis(expiresAt);
  int(expiresAt-issuedAt,1000,1_800_000,'trust lifetime');
  return {realm,sequence,issuedAt,expiresAt,entries:rowsFromWire(entries),closed:closedSubjects(closed),digest:digest(body)};
}
export function createTrustDocument({realm,sequence,entries,closed=[],now=Date.now(),ttlMs=300_000}) {
  const body=Buffer.from(serial([1,realm,sequence,now,now+ttlMs,rows(entries),closedSubjects([...closed].sort(cmp))]));
  const info=bodySnapshot(body);
  return Object.freeze({body:body.toString('base64url'),realm:info.realm,sequence:info.sequence,
    expiresAt:info.expiresAt,digest:info.digest});
}
function documentInput(document) {
  const body=canonicalB64(document.body,1,65_536), info=bodySnapshot(body);
  if(info.realm!==document.realm||info.sequence!==document.sequence||info.expiresAt!==document.expiresAt||info.digest!==document.digest)
    throw new TypeError('document metadata does not match its signed body');
  return {purpose:PURPOSE,audience:info.realm,body,now:info.issuedAt,ttlMs:info.expiresAt-info.issuedAt};
}
export function signTrustDocument(signer,document) {
  if(signer.role!=='service') throw new TypeError('snapshot authority required');
  return signPacket(signer,documentInput(document));
}
export async function signTrustDocumentWithProvider(signer,document) {
  if(signer.role!=='service') throw new TypeError('snapshot authority required');
  return signPacketWithProvider(signer,documentInput(document));
}
export function makeTrustSnapshot(signers,options) {
  if(!Array.isArray(signers)||signers.length===0||signers.length>MAX_KEYS) throw new TypeError('invalid snapshot signers');
  const document=createTrustDocument(options);
  return signers.map(s=>signTrustDocument(s,document));
}
function pins(rows) {
  const out=new Map();
  for(const [id,role,raw] of rows) {
    let key;
    // A weak key kept by an older release is never a usable pin (unknown signer, never an exception).
    try {key=toPublicKey(canonicalB64(raw,32,32));} catch {continue;}
    out.set(keyFingerprint(key),{id,role,raw:rawPublicKey(key),entityStatus:'active',keyStatus:'active'});
  }
  return out;
}
export function authorityPins(configRows) {
  return pins(configRows.map(([id,raw])=>[id,'service',raw,null]));
}
export function signedByRoster(tokens,configRows,threshold,purpose,realm,now) {
  if(!Array.isArray(tokens)||tokens.length<threshold||tokens.length>MAX_KEYS||threshold<1)
    return result('not_established','insufficient_authority_signatures');
  const p=authorityPins(configRows), subjects=new Set();
  let body,first;
  for(const token of tokens) {
    let kid;
    try {
      if(typeof token!=='string'||token.length>120_000) throw new Error();
      const h=token.split('.',1)[0];
      kid=JSON.parse(canonicalB64(h,1,256).toString('utf8')).kid;
    } catch {return result('refused','malformed_authority_proof');}
    const actor=p.get(kid);
    if(!actor) return result('refused','unapproved_authority');
    const v=inspect({pin:k=>p.get(k)},token,{subject:actor.id,role:'service',purpose,audience:realm},now);
    if(v.status!=='accepted') return v;
    if(subjects.has(actor.id)) return result('refused','duplicate_authority');
    if(body&&(!body.equals(v.proof.body)||first.issuedAt!==v.proof.issuedAt||first.expiresAt!==v.proof.expiresAt)) return result('refused','authority_payloads_disagree');
    body=v.proof.body;first??=v.proof;subjects.add(actor.id);
  }
  if(subjects.size<threshold) return result('not_established','insufficient_authority_signatures');
  return result('accepted','authority_quorum',{body,proof:first});
}
export function trustState(tx,realm,now,minSequence=1) {
  const migration=tx.migration(realm);
  if (migration?.plan?.suspended) return result('not_established','migration_emergency_suspension');
  if (migration?.plan && now>=migration.plan.cutover) return result('not_established','legacy_profile_retired');
  const record=tx.trustRealm(realm);
  if(!record) return result('not_established','unknown_trust_realm');
  const s=record.snapshot;
  if(!s||s.sequence<Math.max(record.policy.minSequence,minSequence)||s.issuedAt>now||s.expiresAt<=now)
    return result('not_established','trust_state_missing_or_stale');
  return {status:'accepted',reason:'trust_fresh',...record};
}
export function commitSnapshot(tx,realm,tokens,now) {
  if(tx.migration(realm)?.plan) return result('refused','legacy_trust_frozen_for_migration');
  const rec=tx.trustRealm(realm);
  if(!rec) return result('not_established','unknown_trust_realm');
  const v=signedByRoster(tokens,rec.policy.a,rec.policy.threshold,PURPOSE,realm,now);
  if(v.status!=='accepted') return v;
  let s;
  try {s=bodySnapshot(v.body);} catch {return result('refused','invalid_trust_metadata');}
  if(s.realm!==realm||s.issuedAt>now||s.expiresAt<=now||s.expiresAt-s.issuedAt>rec.policy.maxAgeMs ||
      s.issuedAt!==v.proof.issuedAt||s.expiresAt!==v.proof.expiresAt)
    return result('refused','unacceptable_trust_validity');
  const old=rec.snapshot;
  if(s.sequence<rec.policy.minSequence||(old&&s.sequence<old.sequence)) return result('refused','trust_rollback');
  if(old&&s.sequence===old.sequence)
    return s.digest===old.digest ? result('accepted','trust_already_current',{sequence:s.sequence}) :
      result('refused','conflicting_trust_sequence');
  if(old&&s.issuedAt<old.issuedAt) return result('refused','trust_issued_before_previous');
  const privileged=[...rec.policy.a,...rec.policy.r];
  const actors=new Set(privileged.map(x=>x[0])), keys=new Set(privileged.map(x=>x[1]));
  const latest=new Set(s.entries.map(x=>x[2])), closed=new Set(s.closed);
  if(old?.closed.some(id=>!closed.has(id))) return result('refused','closed_history_rollback');
  for(const [id,role,key,issuer] of s.entries) {
    if(closed.has(id)||tx.trustSubjectClosed(realm,id)) return result('refused','trust_subject_permanently_closed');
    if(actors.has(id)||keys.has(key)||tx.wasAuthority(realm,id,key)) return result('refused','authority_key_used_as_workload');
    const retired=tx.trustKeyOwner(realm,key);
    if(retired && (retired.retired===1 || retired.subject!==id)) return result('refused','retired_or_reassigned_trust_key');
    const known=tx.trustSubject(realm,id);
    if(known&&(known.role!==role||known.issuer!==issuer)) return result('refused','trust_subject_changed_role_or_issuer');
  }
  for(const [, ,key] of old?.entries??[]) if(!latest.has(key)) tx.retireTrustKey(realm,key);
  for(const id of s.closed) tx.closeTrustSubject(realm,id);
  for(const [id,role,key,issuer] of s.entries) {
    tx.rememberTrustSubject(realm,id,role,issuer,key);
    tx.rememberTrustKey(realm,key,id);
  }
  tx.saveTrustSnapshot(realm,s);
  return result('accepted','trust_updated',{sequence:s.sequence,expiresAt:s.expiresAt});
}
export function applyTrustSnapshot(store,{realm,tokens,now=Date.now()}) {
  identifier(realm);millis(now);
  return withStore(store,traced(()=>[{realm,purpose:PURPOSE,tokens,now}],tx=>{now=tx.clock(now);return commitSnapshot(tx,realm,tokens,now);}));
}
export function managedAudience(realm,audience) {
  return 'managed-v1:'+contextHash([identifier(realm),identifier(audience)]);
}
export function signManagedPacket(identity,{realm,audience,...options}) {
  return signPacket(identity,{...options,audience:managedAudience(realm,audience)});
}
// Pins of the latest trust states, by state digest: importing every key of a full state on each verification would let
// anyone who sends well-formed junk spend that work each time. Public keys only; bounded.
const pinCache=new Map();
function statePins(snapshot) {
  let map=pinCache.get(snapshot.digest);
  if(!map) {
    map=pins(snapshot.entries);
    if(pinCache.size>=16) pinCache.delete(pinCache.keys().next().value);
    pinCache.set(snapshot.digest,map);
  }
  return map;
}
export function assessManaged(tx,token,input,now) {
  const trust=trustState(tx,input.realm,now,input.minSequence);
  if(trust.status!=='accepted') return trust;
  let map;
  return inspect({pin:k=>(map??=statePins(trust.snapshot)).get(k)},token,{subject:input.subject,role:input.role,purpose:input.purpose,
    audience:managedAudience(input.realm,input.audience)},now);
}
export function signManagedPacketWithProvider(identity,{realm,audience,...options}) {
  return signPacketWithProvider(identity,{...options,audience:managedAudience(realm,audience)});
}
export function verifyManagedPacket(store,token,input,{now=Date.now()}={}) {
  validateExpected(input);identifier(input.realm);millis(now);
  if(input.minSequence!==undefined) int(input.minSequence,1,Number.MAX_SAFE_INTEGER,'sequence floor');
  return withStore(store,tx=>{
    now=tx.clock(now);const v=assessManaged(tx,token,input,now);
    const note=verdict=>tx.record({kind:'managed',token,...input,audience:managedAudience(input.realm,input.audience)},verdict,now);
    if(v.status!=='accepted') return note(v);
    if(!tx.consume(v.proof,now)) return note(result('refused','already_received'));
    const {subject,role,purpose,id,body}=v.proof;
    // The journal line carries the reason the caller receives, so that the two can be compared word for word.
    note({...v,reason:'verified_with_fresh_trust'});
    return result('accepted','verified_with_fresh_trust',{subject,role,purpose,audience:input.audience,id,body});
  });
}
