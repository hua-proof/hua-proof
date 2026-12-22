import {DatabaseSync} from 'node:sqlite';
import {openSync,closeSync,constants,realpathSync} from 'node:fs';
import {dirname,basename,resolve,join} from 'node:path';
import {bindInspection,bindStore} from './store-private.mjs';
import {assertPrivateFiles,assertPrivateStorage} from './private-storage.mjs';
import {DEFAULT_REFUSALS_PER_HOUR,journalBudgetSchema,journalOperations,journalSchema} from './journal.mjs';

const APPLICATION_ID=0x49445052, CLOCK_SLACK_MS=30_000;
function protectDB(path) {
  if(path===':memory:') return path;
  if(typeof path!=='string'||!path.length) throw new TypeError('store path required');
  const requested=resolve(path), dir=realpathSync(dirname(requested));
  const target=join(dir,basename(requested));
  // The directory is verified before anything is created inside it, on every platform.
  const sidecars=['-wal','-shm','-journal'].map(s=>({name:target+s,optional:true}));
  const found=assertPrivateStorage(dir,[{name:target,optional:true},...sidecars]);
  if(!found.has(target)) {
    try {
      const fd=openSync(target,constants.O_CREAT|constants.O_EXCL|constants.O_WRONLY|(constants.O_NOFOLLOW??0),0o600);
      closeSync(fd);
    } catch(error) {if(error.code!=='EEXIST') throw error;}
    assertPrivateFiles([{name:target,optional:false},...sidecars]);
  }
  return target;
}

import {canonicalB64, identifier, millis, pinnedBytes, pinnedKid, roleName} from './proof.mjs';
import {HYBRID_KEY_BYTES} from './hybrid.mjs';

const schema = `
CREATE TABLE IF NOT EXISTS entities (id TEXT PRIMARY KEY, role TEXT NOT NULL, issuer TEXT, status TEXT NOT NULL, canEnroll INTEGER NOT NULL DEFAULT 0 CHECK(canEnroll IN (0,1)));
CREATE TABLE IF NOT EXISTS keys (kid TEXT PRIMARY KEY, entity TEXT NOT NULL REFERENCES entities(id), raw BLOB NOT NULL, status TEXT NOT NULL);
CREATE UNIQUE INDEX IF NOT EXISTS one_active_key ON keys(entity) WHERE status='active';
CREATE TABLE IF NOT EXISTS receipts (actor TEXT NOT NULL, audience TEXT NOT NULL, nonce TEXT NOT NULL, expiry INTEGER NOT NULL, PRIMARY KEY(actor,audience,nonce));
CREATE INDEX IF NOT EXISTS receipt_expiry ON receipts(expiry);
CREATE TABLE IF NOT EXISTS clock (slot INTEGER PRIMARY KEY CHECK(slot=1), seen INTEGER NOT NULL);
CREATE TABLE IF NOT EXISTS challenges (id TEXT PRIMARY KEY, expiry INTEGER NOT NULL, data TEXT NOT NULL);
CREATE INDEX IF NOT EXISTS challenge_expiry ON challenges(expiry);
CREATE TABLE IF NOT EXISTS credentials (id TEXT PRIMARY KEY, account TEXT NOT NULL, device TEXT NOT NULL, data TEXT NOT NULL, state TEXT NOT NULL);
CREATE INDEX IF NOT EXISTS credential_owner ON credentials(account,device,state);
`;

const realmSchema = `
CREATE TABLE trust_realms (realm TEXT PRIMARY KEY, policy TEXT NOT NULL, snapshot TEXT);
CREATE TABLE trust_actors (realm TEXT NOT NULL REFERENCES trust_realms(realm), subject TEXT NOT NULL, role TEXT NOT NULL, issuer TEXT, last_key TEXT NOT NULL, PRIMARY KEY(realm,subject));
CREATE TABLE trust_authorities_seen (realm TEXT NOT NULL REFERENCES trust_realms(realm), authority TEXT NOT NULL, public_key TEXT NOT NULL, PRIMARY KEY(realm,authority,public_key));
CREATE TABLE trust_closed_subjects (realm TEXT NOT NULL REFERENCES trust_realms(realm), subject TEXT NOT NULL, PRIMARY KEY(realm,subject));
CREATE TABLE trust_key_history (realm TEXT NOT NULL REFERENCES trust_realms(realm), public_key TEXT NOT NULL, subject TEXT NOT NULL, retired INTEGER NOT NULL DEFAULT 0, PRIMARY KEY(realm,public_key));
`;

const CHALLENGES_PER_OWNER=4;
const migrationSchema = `
CREATE TABLE migration_realms (realm TEXT PRIMARY KEY REFERENCES trust_realms(realm), config TEXT NOT NULL, plan TEXT, snapshot TEXT);
CREATE TABLE migration_authority_history (realm TEXT NOT NULL REFERENCES migration_realms(realm), authority TEXT NOT NULL, fingerprint TEXT NOT NULL, PRIMARY KEY(realm,authority,fingerprint));
CREATE TABLE migration_subjects (realm TEXT NOT NULL REFERENCES migration_realms(realm), subject TEXT NOT NULL, role TEXT NOT NULL, issuer TEXT, PRIMARY KEY(realm,subject));
CREATE TABLE migration_keys (realm TEXT NOT NULL REFERENCES migration_realms(realm), fingerprint TEXT NOT NULL, subject TEXT NOT NULL, retired INTEGER NOT NULL DEFAULT 0, PRIMARY KEY(realm,fingerprint));
`;
// An emergency stop verified before its plan is known waits here, so that the plan is born suspended.
const stopSchema = `
CREATE TABLE migration_pending_stops (realm TEXT NOT NULL REFERENCES trust_realms(realm), plan_digest TEXT NOT NULL, reason TEXT NOT NULL, PRIMARY KEY(realm,plan_digest));
ALTER TABLE challenges ADD COLUMN owner TEXT;
CREATE INDEX challenge_owner ON challenges(owner);
CREATE TABLE clock_floor (slot INTEGER PRIMARY KEY CHECK(slot=1), floor INTEGER NOT NULL);
` + journalBudgetSchema + `
`;
// RFC 10073, section 9.3, inside a managed realm after its switch-over: each half of a key (the ML-DSA-65 half and the
// Ed25519 half of a composite key, or an ML-DSA-65 key itself) belongs to one key for ever, whether that key is an
// identity's or an authority's, current or retired.
const componentSchema = `
CREATE TABLE migration_components (realm TEXT NOT NULL REFERENCES migration_realms(realm), component TEXT NOT NULL, owner TEXT NOT NULL, PRIMARY KEY(realm,component));
`;

export class IdentityStore {
  #db;
  #journal;
  #refusals;
  constructor(path=':memory:',{journal=true,journalRefusalsPerHour=DEFAULT_REFUSALS_PER_HOUR}={}) {
    if(typeof journal!=='boolean') throw new TypeError('journal option must be a boolean');
    if(!Number.isSafeInteger(journalRefusalsPerHour)||journalRefusalsPerHour<0||journalRefusalsPerHour>1_000_000)
      throw new TypeError('journalRefusalsPerHour must be an integer from 0 to 1000000');
    this.#journal=journal;this.#refusals=journalRefusalsPerHour;
    const target=protectDB(path);
    this.#db=new DatabaseSync(target,{timeout:5000,enableForeignKeyConstraints:true,defensive:true});
    try {
      this.#db.exec('BEGIN IMMEDIATE');
      const ver=this.#db.prepare('PRAGMA user_version').get().user_version;
      const kind=this.#db.prepare('PRAGMA application_id').get().application_id;
      if(ver===0 && kind===0 && this.#db.prepare("SELECT count(*) n FROM sqlite_schema WHERE name NOT LIKE 'sqlite_%'").get().n===0) {
        this.#db.exec(schema+realmSchema+migrationSchema+journalSchema+stopSchema+componentSchema+'PRAGMA application_id='+APPLICATION_ID+'; PRAGMA user_version=7;');
      } else if(ver===2 && kind===APPLICATION_ID) {
        this.#db.exec(realmSchema+migrationSchema+journalSchema+stopSchema+componentSchema+'PRAGMA user_version=7;');
      } else if(ver===3 && kind===APPLICATION_ID) {
        this.#db.exec(migrationSchema+journalSchema+stopSchema+componentSchema+'PRAGMA user_version=7;');
      } else if(ver===4 && kind===APPLICATION_ID) {
        this.#db.exec(journalSchema+stopSchema+componentSchema+'PRAGMA user_version=7;');
      } else if(ver===5 && kind===APPLICATION_ID) {
        this.#db.exec(stopSchema+componentSchema+'PRAGMA user_version=7;');
      } else if(ver===6 && kind===APPLICATION_ID) {
        this.#db.exec(componentSchema+'PRAGMA user_version=7;');
      } else if(ver!==7 || kind!==APPLICATION_ID) throw new Error('unknown SQLite store; use a fresh library database');
      this.#db.exec('COMMIT');
      if(target!==':memory:') this.#db.exec('PRAGMA journal_mode=WAL');
      bindStore(this,operation=>this.#transaction(operation));
      const run=operation=>this.#transaction(operation);
      // Reading the journal never takes the write lock: other processes keep verifying meanwhile.
      const read=operation=>this.#transaction(operation,'DEFERRED');
      bindInspection(this,Object.freeze({path:target,journal,read}));
      /** Traceability journal: who spoke to whom, for what, when, and with which verdict. See JOURNAL.md. */
      this.journal=Object.freeze({
        enabled:journal,
        entries:filter=>read(tx=>tx.journalEntries(filter)),
        verify:anchor=>read(tx=>tx.journalVerify(anchor)),
        checkpoint:(identity,{now=Date.now()}={})=>run(tx=>tx.journalCheckpoint(identity,tx.clock(millis(now)))),
        export:slice=>read(tx=>tx.journalExport(slice)),
        prune:anchor=>{
          const state=read(tx=>tx.journalVerify(anchor));
          return state.status==='intact'?run(tx=>tx.journalPrune(anchor,state)):{...state,removed:0};
        },
        recordIssued:(token,{now=Date.now()}={})=>run(tx=>tx.recordIssued(token,tx.clock(millis(now))))
      });
    } catch(error) { this.#db.close(); throw error; }
  }
  close() { this.#db.close(); }
  enroll(data) { return this.#transaction(tx=>tx.enroll(data)); }
  rotate(id,publicKey) { return this.#transaction(tx=>tx.rotate(id,publicKey)); }
  revoke(id) { return this.#transaction(tx=>tx.revoke(id)); }
  get(id) {
    identifier(id); const row=this.#db.prepare('SELECT * FROM entities WHERE id=?').get(id);
    return row ? {...row,canEnroll:row.canEnroll===1} : null;
  }
  revokeCredential(id) {
    canonicalB64(id,1,1024);
    return this.#transaction(tx=>tx.revokeCredential(id));
  }
  /** The decision time recorded by this store, and the date before which proofs are refused after a clock repair (or null). */
  clockState() {
    return this.#transaction(tx=>tx.clockState(),'DEFERRED');
  }
  /**
   * Administrative repair, never to be exposed to a client: realigns a store whose recorded time ran ahead of the real
   * time (a host clock that was wrong for a moment). `seen` must be the recorded time, as read with clockState().
   * Every proof issued before the new time plus the tolerated skew is refused from then on, since the store can no longer
   * tell whether it had already received it. The journal restarts from its present head: the lines written so far are
   * removed and returned, to be archived by the caller.
   */
  repairClock({seen,now=Date.now()}) {
    millis(seen);millis(now);
    return this.#transaction(tx=>tx.repairClock(seen,now));
  }
  #transaction(operation,mode='IMMEDIATE') {
    const d=this.#db;
    d.exec('BEGIN '+mode);
    let open=true;
    const tx={
      ...journalOperations(d,this.#journal,this.#refusals),
      clockState() {
        return {seen:d.prepare('SELECT seen FROM clock WHERE slot=1').get()?.seen??null,
          proofsRefusedBefore:d.prepare('SELECT floor FROM clock_floor WHERE slot=1').get()?.floor??null};
      },
      // Facts for the health check: read only, nothing here changes a decision.
      healthFacts(now) {
        const brief=s=>s?{sequence:s.sequence,issuedAt:s.issuedAt,expiresAt:s.expiresAt}:null;
        return {clock:tx.clockState(),slack:CLOCK_SLACK_MS,journal:tx.journalState(now),
          realms:d.prepare('SELECT realm,snapshot FROM trust_realms ORDER BY realm').all().map(r=>{
            const m=tx.migration(r.realm);
            return {realm:r.realm,snapshot:brief(r.snapshot?JSON.parse(r.snapshot):null),
              // Whether every identity of the new state holds a composite key: a yes or no, never a key.
              migration:m?{plan:m.plan?{cutover:m.plan.cutover,suspended:m.plan.suspended===true}:null,snapshot:brief(m.snapshot),
                composite:!!m.snapshot?.entries?.length&&m.snapshot.entries.every(e=>Buffer.from(e[2],'base64url').length===HYBRID_KEY_BYTES)}:null,
              pendingStops:d.prepare('SELECT count(*) n FROM migration_pending_stops WHERE realm=?').get(r.realm).n};
          })};
      },
      // Facts for the alerts before expiry and for the start-up control: read only. The attested keys that end at or
      // before `until` come soonest first, one more than `limit` so that the caller knows when the list was cut.
      operatorFacts(until,limit) {
        const ends="COALESCE(json_extract(data,'$.hardware.validUntil'),json_extract(data,'$.attestation.validUntil'))";
        const level="COALESCE(json_extract(data,'$.hardware.level'),json_extract(data,'$.attestation.format'))";
        return {identities:d.prepare('SELECT count(*) n FROM entities').get().n,
          realms:d.prepare('SELECT count(*) n FROM trust_realms').get().n,
          attested:d.prepare("SELECT count(*) n FROM credentials WHERE state='active' AND "+ends+' IS NOT NULL').get().n,
          ending:d.prepare('SELECT account,device,'+ends+' ends,'+level+" level FROM credentials WHERE state='active' AND "+ends+
            '<=? ORDER BY ends,id LIMIT ?').all(until,limit+1)};
      },
      repairClock(seen,now) {
        const row=d.prepare('SELECT seen FROM clock WHERE slot=1').get();
        if(!row||row.seen!==seen) throw new Error('recorded time does not match the administration request');
        if(now>=seen) throw new Error('the recorded time is not ahead of the new time: nothing to repair');
        const floor=Math.max(now+CLOCK_SLACK_MS,d.prepare('SELECT floor FROM clock_floor WHERE slot=1').get()?.floor??0);
        d.prepare('INSERT INTO clock_floor VALUES(1,?) ON CONFLICT(slot) DO UPDATE SET floor=excluded.floor').run(floor);
        d.prepare('UPDATE clock SET seen=? WHERE slot=1').run(now);
        // Receipts and challenges were purged against the wrong time; what remains is kept until its own expiry.
        return {previous:seen,now,proofsRefusedBefore:floor,journal:tx.journalRestart()};
      },
      // Monotonic decision time. A small backward step (ordinary clock correction, at most the
      // accepted future skew) is evaluated at the latest time already observed, which can only
      // make proofs older, never valid again. A larger rewind is refused as tampering.
      clock(now) {
        millis(now); const row=d.prepare('SELECT seen FROM clock WHERE slot=1').get();
        if(row && now<row.seen) {
          if(row.seen-now>CLOCK_SLACK_MS) throw new Error('verification clock moved backwards');
          return row.seen;
        }
        d.prepare('INSERT INTO clock VALUES(1,?) ON CONFLICT(slot) DO UPDATE SET seen=excluded.seen').run(now);
        return now;
      },
      pin(kid) {
        return d.prepare('SELECT e.id,e.role,e.issuer,e.canEnroll,e.status entityStatus,k.status keyStatus,k.raw FROM keys k JOIN entities e ON e.id=k.entity WHERE k.kid=?').get(kid);
      },
      entity(id) {
        return d.prepare('SELECT e.*,k.kid FROM entities e LEFT JOIN keys k ON k.entity=e.id AND k.status=\'active\' WHERE e.id=?').get(id);
      },
      enroll({id,role,publicKey,issuer=null,allowEnrollment=false}) {
        identifier(id);roleName(role);
        if(typeof allowEnrollment!=='boolean'||(allowEnrollment && role!=='service')) throw new TypeError('only an explicitly authorized service can enroll');
        if(issuer!==null) {
          identifier(issuer,'issuer'); const parent=tx.entity(issuer);
          if(role==='service'||parent?.role!=='service'||parent.status!=='active'||parent.canEnroll!==1)
            throw new Error('active service issuer required');
        }
        const kid=pinnedKid(publicKey);
        tx.refuseKeyReuse(publicKey);
        d.prepare("INSERT INTO entities VALUES(?,?,?,'active',?)").run(id,role,issuer,allowEnrollment?1:0);
        d.prepare('INSERT INTO keys VALUES(?,?,?,\'active\')').run(kid,id,pinnedBytes(publicKey));
        return {id,role,kid,issuer,canEnroll:allowEnrollment};
      },
      // RFC 10073, section 9.3: a component key of a composite key must never be used anywhere else, or a signature can
      // be stripped from one context and replayed in another. A key, or either half of a composite key, already known to
      // this store (active, retired or revoked, alone or inside another composite key) is refused.
      keyReused(publicKey) {
        const bytes=pinnedBytes(publicKey);
        const hybrid=bytes.length===HYBRID_KEY_BYTES, ed=hybrid?bytes.subarray(1952):bytes, ml=hybrid?bytes.subarray(0,1952):null;
        const used=hybrid
          ? d.prepare('SELECT 1 FROM keys WHERE raw=? OR raw=? OR (length(raw)=? AND (substr(raw,1,1952)=? OR substr(raw,1953,32)=?)) LIMIT 1').get(bytes,ed,HYBRID_KEY_BYTES,ml,ed)
          : d.prepare('SELECT 1 FROM keys WHERE raw=? OR (length(raw)=? AND substr(raw,1953,32)=?) LIMIT 1').get(bytes,HYBRID_KEY_BYTES,bytes);
        return !!used;
      },
      refuseKeyReuse(publicKey) {
        if(tx.keyReused(publicKey)) throw new Error('this key, or a half of it, is already used by an identity of this store');
      },
      rotate(id,publicKey) {
        identifier(id);const e=tx.entity(id);
        if(!e||e.status!=='active') throw new Error('identity is not active');
        const kid=pinnedKid(publicKey);
        if(e.kid===kid) throw new Error('rotation requires a different key');
        // An identity that signed twice keeps signing twice: its retired and revoked keys are remembered here too.
        if(pinnedBytes(publicKey).length!==HYBRID_KEY_BYTES&&
          d.prepare('SELECT 1 FROM keys WHERE entity=? AND length(raw)=? LIMIT 1').get(id,HYBRID_KEY_BYTES))
          throw new Error('this identity holds a composite key: its next key must be a composite key too');
        tx.refuseKeyReuse(publicKey);
        d.prepare("UPDATE keys SET status='retired' WHERE entity=? AND status='active'").run(id);
        d.prepare("INSERT INTO keys VALUES(?,?,?,'active')").run(kid,id,pinnedBytes(publicKey));
        return {id,role:e.role,kid,issuer:e.issuer,canEnroll:e.canEnroll===1};
      },
      revoke(id) {
        identifier(id);
        const r=d.prepare("UPDATE entities SET status='revoked' WHERE id=? AND status='active'").run(id);
        if(r.changes) {
          d.prepare("UPDATE entities SET status='revoked' WHERE issuer=? AND status='active'").run(id);
          d.prepare("UPDATE keys SET status='revoked' WHERE status='active' AND entity IN (SELECT id FROM entities WHERE id=? OR issuer=?)").run(id,id);
        }
        return r.changes===1;
      },
      consume(p,now) {
        // After a clock repair the store cannot tell whether an older proof was already received: it is refused.
        const floor=d.prepare('SELECT floor FROM clock_floor WHERE slot=1').get()?.floor;
        if(floor!==undefined&&p.issuedAt<floor) return false;
        d.prepare('DELETE FROM receipts WHERE expiry<=?').run(now);
        return d.prepare('INSERT INTO receipts VALUES(?,?,?,?) ON CONFLICT DO NOTHING')
          .run(p.subject,p.audience,p.id,p.expiresAt).changes===1;
      },
      trustRealm(realm) {
        const row=d.prepare('SELECT policy,snapshot FROM trust_realms WHERE realm=?').get(realm);
        return row ? {policy:JSON.parse(row.policy),snapshot:row.snapshot?JSON.parse(row.snapshot):null} : null;
      },
      insertTrustRealm(realm,policy) {
        d.prepare('INSERT INTO trust_realms(realm,policy) VALUES(?,?)').run(realm,JSON.stringify(policy));
      },
      updateTrustPolicy(realm,policy) {
        d.prepare('UPDATE trust_realms SET policy=? WHERE realm=?').run(JSON.stringify(policy),realm);
      },
      saveTrustSnapshot(realm,snapshot) {
        d.prepare('UPDATE trust_realms SET snapshot=? WHERE realm=?').run(JSON.stringify(snapshot),realm);
      },
      trustSubject(realm,subject) {
        return d.prepare('SELECT role,issuer,last_key lastKey FROM trust_actors WHERE realm=? AND subject=?').get(realm,subject);
      },
      rememberTrustSubject(realm,subject,role,issuer,key) {
        d.prepare('INSERT INTO trust_actors VALUES(?,?,?,?,?) ON CONFLICT(realm,subject) DO UPDATE SET last_key=excluded.last_key').run(realm,subject,role,issuer,key);
      },
      rememberAuthority(realm,authority,raw) {
        d.prepare('INSERT INTO trust_authorities_seen VALUES(?,?,?) ON CONFLICT DO NOTHING').run(realm,authority,raw);
      },
      wasAuthority(realm,id,raw) {
        return !!d.prepare('SELECT 1 FROM trust_authorities_seen WHERE realm=? AND (authority=? OR public_key=?) LIMIT 1').get(realm,id,raw);
      },
      trustSubjectClosed(realm,subject) {
        return !!d.prepare('SELECT 1 FROM trust_closed_subjects WHERE realm=? AND subject=?').get(realm,subject);
      },
      closeTrustSubject(realm,subject) {
        d.prepare('INSERT INTO trust_closed_subjects VALUES(?,?) ON CONFLICT DO NOTHING').run(realm,subject);
      },
      trustKeyOwner(realm,raw) {
        return d.prepare('SELECT subject,retired FROM trust_key_history WHERE realm=? AND public_key=?').get(realm,raw);
      },
      rememberTrustKey(realm,raw,subject) {
        d.prepare('INSERT INTO trust_key_history(realm,public_key,subject) VALUES(?,?,?) ON CONFLICT DO NOTHING').run(realm,raw,subject);
      },
      retireTrustKey(realm,raw) {
        d.prepare('UPDATE trust_key_history SET retired=1 WHERE realm=? AND public_key=?').run(realm,raw);
      },
      migration(realm) {
        const row=d.prepare('SELECT config,plan,snapshot FROM migration_realms WHERE realm=?').get(realm);
        return row ? {config:JSON.parse(row.config),plan:row.plan?JSON.parse(row.plan):null,
          snapshot:row.snapshot?JSON.parse(row.snapshot):null} : null;
      },
      insertMigration(realm,config) {
        d.prepare('INSERT INTO migration_realms(realm,config) VALUES (?,?)').run(realm,JSON.stringify(config));
      },
      setMigrationConfig(realm,config) {
        d.prepare('UPDATE migration_realms SET config=? WHERE realm=?').run(JSON.stringify(config),realm);
      },
      rememberMigrationAuthority(realm,id,kid) {
        d.prepare('INSERT INTO migration_authority_history VALUES(?,?,?) ON CONFLICT DO NOTHING').run(realm,id,kid);
      },
      wasMigrationAuthority(realm,id,kid) {
        return !!d.prepare('SELECT 1 FROM migration_authority_history WHERE realm=? AND (authority=? OR fingerprint=?) LIMIT 1').get(realm,id,kid);
      },
      planMigration(realm,plan,snapshot) {
        d.prepare('UPDATE migration_realms SET plan=?,snapshot=? WHERE realm=?')
          .run(JSON.stringify(plan),JSON.stringify(snapshot),realm);
      },
      setMigrationPlan(realm,plan) {
        d.prepare('UPDATE migration_realms SET plan=? WHERE realm=?').run(JSON.stringify(plan),realm);
      },
      setMigratedSnapshot(realm,snapshot) {
        d.prepare('UPDATE migration_realms SET snapshot=? WHERE realm=?').run(JSON.stringify(snapshot),realm);
      },
      pendingStop(realm,planDigest) {
        return d.prepare('SELECT reason FROM migration_pending_stops WHERE realm=? AND plan_digest=?').get(realm,planDigest)??null;
      },
      rememberPendingStop(realm,planDigest,reason) {
        if(d.prepare('SELECT count(*) n FROM migration_pending_stops WHERE realm=?').get(realm).n>=16) return false;
        d.prepare('INSERT INTO migration_pending_stops VALUES(?,?,?) ON CONFLICT DO NOTHING').run(realm,planDigest,reason);
        return true;
      },
      migrationSubject(realm,subject) {
        return d.prepare('SELECT role,issuer FROM migration_subjects WHERE realm=? AND subject=?').get(realm,subject);
      },
      rememberMigrationSubject(realm,subject,role,issuer) {
        d.prepare('INSERT INTO migration_subjects VALUES(?,?,?,?) ON CONFLICT DO NOTHING').run(realm,subject,role,issuer);
      },
      migrationKey(realm,kid) {
        return d.prepare('SELECT subject,retired FROM migration_keys WHERE realm=? AND fingerprint=?').get(realm,kid);
      },
      rememberMigrationKey(realm,kid,subject) {
        d.prepare('INSERT INTO migration_keys(realm,fingerprint,subject) VALUES (?,?,?) ON CONFLICT DO NOTHING')
          .run(realm,kid,subject);
      },
      // True when a key of this subject, current or retired, was a composite key: its Ed25519 half is recorded.
      heldCompositeKey(realm,subject) {
        return !!d.prepare("SELECT 1 FROM migration_keys k JOIN migration_components c ON c.realm=k.realm AND c.owner=k.fingerprint "+
          "WHERE k.realm=? AND k.subject=? AND substr(c.component,1,3)='ed:' LIMIT 1").get(realm,subject);
      },
      componentOwner(realm,component) {
        return d.prepare('SELECT owner FROM migration_components WHERE realm=? AND component=?').get(realm,component)?.owner;
      },
      rememberComponent(realm,component,owner) {
        d.prepare('INSERT INTO migration_components VALUES(?,?,?) ON CONFLICT DO NOTHING').run(realm,component,owner);
      },
      retireMigrationKey(realm,kid) {
        d.prepare('UPDATE migration_keys SET retired=1 WHERE realm=? AND fingerprint=?').run(realm,kid);
      },
      challenge(id,now) {
        const row=d.prepare('SELECT data,expiry FROM challenges WHERE id=? AND expiry>?').get(id,now);
        return row ? {...JSON.parse(row.data),expiry:row.expiry} : null;
      },
      addChallenge(id,expiry,data,now) {
        d.prepare('DELETE FROM challenges WHERE expiry<=?').run(now);
        // One account on one device keeps at most four pending challenges: a fifth replaces the oldest, so that a single
        // device can never exhaust the shared capacity and lock everybody else out.
        const owner=JSON.stringify([data.account,data.device]);
        d.prepare('DELETE FROM challenges WHERE id IN (SELECT id FROM challenges WHERE owner=? ORDER BY rowid DESC LIMIT -1 OFFSET ?)')
          .run(owner,CHALLENGES_PER_OWNER-1);
        if(d.prepare('SELECT count(*) n FROM challenges').get().n>=10_000) throw new Error('challenge capacity reached');
        d.prepare('INSERT INTO challenges(id,expiry,data,owner) VALUES(?,?,?,?)').run(id,expiry,JSON.stringify(data),owner);
      },
      consumeChallenge(id,now) {
        return d.prepare('DELETE FROM challenges WHERE id=? AND expiry>?').run(id,now).changes===1;
      },
      credentialOwner(device) {
        return d.prepare("SELECT account FROM credentials WHERE device=? LIMIT 1").get(device)?.account??null;
      },
      credentials(account,device) {
        return d.prepare("SELECT id,data FROM credentials WHERE account=? AND device=? AND state='active' ORDER BY id")
          .all(account,device).map(v=>({id:v.id,...JSON.parse(v.data)}));
      },
      credential(id) {
        const c=d.prepare('SELECT * FROM credentials WHERE id=?').get(id);
        return c ? {id:c.id,account:c.account,device:c.device,state:c.state,...JSON.parse(c.data)} : null;
      },
      saveCredential(account,device,id,data) {
        d.prepare("INSERT INTO credentials VALUES(?,?,?,?,'active')").run(id,account,device,JSON.stringify(data));
      },
      counter(id,counter) {
        const c=tx.credential(id);
        if(!c||c.state!=='active') throw new Error('credential is not active');
        const {account,device,state,id:oldId,...data}=c;
        d.prepare('UPDATE credentials SET data=? WHERE id=?').run(JSON.stringify({...data,counter}),id);
      },
      revokeCredential(id) {
        return d.prepare("UPDATE credentials SET state='revoked' WHERE id=? AND state='active'").run(id).changes===1;
      }
    };
    const scoped=new Proxy(tx,{get(target,key) {
      const fn=target[key];
      if(typeof fn!=='function') return undefined;
      return (...args)=>{ if(!open) throw new Error('transaction is closed'); return fn(...args); };
    }});
    try {
      const v=operation(scoped);
      if(v?.then) throw new TypeError('storage transactions must be synchronous');
      d.exec('COMMIT');return v;
    } catch(error) {d.exec('ROLLBACK');throw error;}
    finally {open=false;}
  }
}
/**
 * The journal of a store, as a function: a program that reaches the library through the bridge can call functions and
 * methods but cannot read a property.
 */
export function journalOf(store) {
  if(!(store instanceof IdentityStore)) throw new TypeError('an IdentityStore created by this library is required');
  return store.journal;
}
