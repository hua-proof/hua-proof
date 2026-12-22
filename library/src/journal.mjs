// Traceability journal: one hash-chained line per verdict, written in the same SQLite transaction as the verdict.
// Format and limits: JOURNAL.md.
import {createHash,createPublicKey,sign,verify} from 'node:crypto';
import {canonicalB64,identifier,keyFingerprint,millis,nonce,readHybridPacket,readPacket,roleName} from './proof.mjs';
import {readPQ} from './pq.mjs';

export const JOURNAL='hua-proof-journal-v1', CHECKPOINT='hua-proof-checkpoint-v1';
const PROFILES=new Map([['hua-proof-v1',1],['hua-proof-v2',2],['hua-proof-v3',3]]);
const READERS={1:token=>readPacket(token),2:token=>readPQ(token),3:token=>readHybridPacket(token)};
const KINDS=new Set(['packet','managed','agile','media','artifact','enrollment-endorsement','enrollment-possession','device-binding','quorum-document','proof']);
const STATUS=new Set(['accepted','refused','not_established','issued']);
const ROLES=new Set(['service','installation','device','agent']);
const MAX_TOKEN=125_000, HOUR=3_600_000, MAX_EXPORT=1_000_000, MAX_SIGNATURES=16;
const idRE=/^[A-Za-z0-9][A-Za-z0-9._:/@-]{0,127}$/, reasonRE=/^[a-z0-9_]{1,96}$/, hashRE=/^[A-Za-z0-9_-]{43}$/, idJournalRE=/^[A-Za-z0-9_-]{32}$/;
const sha=text=>createHash('sha256').update(text,'utf8').digest('base64url');
const encode=value=>Buffer.from(JSON.stringify(value)).toString('base64url');

export const journalSchema=`
CREATE TABLE journal (seq INTEGER PRIMARY KEY, at INTEGER NOT NULL, direction TEXT NOT NULL, kind TEXT NOT NULL,
  subject TEXT NOT NULL, role TEXT NOT NULL, purpose TEXT NOT NULL, audience TEXT NOT NULL, profile INTEGER NOT NULL,
  kid TEXT NOT NULL, status TEXT NOT NULL, reason TEXT NOT NULL, proof TEXT NOT NULL, prev TEXT NOT NULL, hash TEXT NOT NULL);
CREATE INDEX journal_subject ON journal(subject,seq);
CREATE INDEX journal_at ON journal(at);
CREATE TABLE journal_head (slot INTEGER PRIMARY KEY CHECK(slot=1), id TEXT NOT NULL, seq INTEGER NOT NULL, hash TEXT NOT NULL,
  base_seq INTEGER NOT NULL, base_hash TEXT NOT NULL);
CREATE TABLE journal_unreadable (period INTEGER PRIMARY KEY, count INTEGER NOT NULL);
`;
/** Lines written this hour for verdicts other than "accepted": the budget that keeps unauthenticated input from filling the journal. */
export const journalBudgetSchema=`
CREATE TABLE journal_budget (period INTEGER PRIMARY KEY, count INTEGER NOT NULL);
`;
export const DEFAULT_REFUSALS_PER_HOUR=1000;

export const genesis=id=>sha(JSON.stringify([JOURNAL,'genesis',id]));
const FIELDS=['seq','at','direction','kind','subject','role','purpose','audience','profile','kid','status','reason','proof','prev'];
/** The hash of a line covers every field, the format label and the hash of the previous line. */
export const lineHash=e=>sha(JSON.stringify([JOURNAL,...FIELDS.map(f=>e[f])]));

/**
 * What a token says about itself, without verifying its signature: its digest, the key it names and its profile.
 * Only a token that passes the complete strict reading of its profile is described; anything else is unreadable.
 */
function describe(token) {
  if(typeof token!=='string'||token.length>MAX_TOKEN) return null;
  try {
    const meta=JSON.parse(canonicalB64(token.slice(0,Math.max(0,token.indexOf('.'))),1,256).toString('utf8'));
    const profile=PROFILES.get(meta?.typ);
    if(!profile) return null;
    const {kid}=READERS[profile](token);
    return {proof:createHash('sha256').update(token,'ascii').digest('base64url'),kid,profile};
  } catch {return null;}
}

class Broken extends Error { constructor(reason,seq) {super(reason);this.reason=reason;this.seq=seq;} }
function check(ok,reason,seq) { if(!ok) throw new Broken(reason,seq); }
const safe=n=>Number.isSafeInteger(n)&&n>=0;
function wellFormed(e) {
  return !!e&&typeof e==='object'&&safe(e.seq)&&safe(e.at)&&(e.direction==='received'||e.direction==='issued')&&KINDS.has(e.kind)&&
    [e.subject,e.purpose,e.audience].every(v=>typeof v==='string'&&idRE.test(v))&&ROLES.has(e.role)&&(e.profile===1||e.profile===2||e.profile===3)&&
    STATUS.has(e.status)&&(e.status==='issued')===(e.direction==='issued')&&typeof e.reason==='string'&&reasonRE.test(e.reason)&&
    [e.kid,e.proof,e.prev,e.hash].every(v=>typeof v==='string'&&hashRE.test(v));
}

export function readCheckpoint(token) {
  if(typeof token!=='string'||token.length>2048) throw new TypeError('invalid checkpoint');
  const parts=token.split('.');
  if(parts.length!==3) throw new TypeError('not a compact checkpoint');
  const [h,p,s]=parts;
  const meta=JSON.parse(canonicalB64(h,1,256).toString('utf8'));
  canonicalB64(meta?.kid,32,32);
  if(h!==encode({alg:'Ed25519',typ:CHECKPOINT,kid:meta.kid})) throw new TypeError('unsupported checkpoint profile or noncanonical header');
  const payload=JSON.parse(canonicalB64(p,1,1024).toString('utf8'));
  if(p!==encode(payload)||!Array.isArray(payload)||payload.length!==6||payload[0]!==1) throw new TypeError('invalid checkpoint payload');
  const [,id,seq,hash,at,signer]=payload;
  if(typeof id!=='string'||!idJournalRE.test(id)||!safe(seq)||typeof hash!=='string'||!hashRE.test(hash)||!safe(at)) throw new TypeError('invalid checkpoint fields');
  identifier(signer,'checkpoint signer');
  return {id,seq,hash,at,signer,kid:meta.kid,signed:Buffer.from(h+'.'+p,'ascii'),signature:canonicalB64(s,64,64)};
}

/**
 * Walks a journal and compares it with a signed checkpoint.
 * `journal` = {id, base:{seq,hash}, head:{seq,hash}, entries:iterable}; `anchor` = {checkpoint, publicKey} or nothing.
 */
function evaluate(journal,anchor) {
  let seq=journal.base.seq, prev=journal.base.hash, at=0, count=0, seal=null, sealed;
  if(anchor?.checkpoint!==undefined) {
    try {
      seal=readCheckpoint(anchor.checkpoint);
      if(seal.kid!==keyFingerprint(anchor.publicKey)||!verify(null,seal.signed,anchor.publicKey,seal.signature)) seal=null;
    } catch {seal=null;}
    if(!seal) sealed={status:'not_evaluated',reason:'checkpoint_signature_invalid'};
  }
  try {
    check(journal.base.seq>0||journal.base.hash===genesis(journal.id),'genesis_mismatch',0);
    for(const e of journal.entries) {
      check(wellFormed(e),'line_malformed',seq+1);
      check(e.seq===seq+1,'sequence_gap',seq+1);
      check(e.prev===prev,'chain_link_mismatch',e.seq);
      check(e.at>=at,'time_reversed',e.seq);
      check(lineHash(e)===e.hash,'line_altered',e.seq);
      check(!seal||seal.id!==journal.id||e.seq!==seal.seq||e.hash===seal.hash,'checkpoint_mismatch',e.seq);
      seq=e.seq;prev=e.hash;at=e.at;count++;
    }
    check(journal.head.seq===seq&&journal.head.hash===prev,'head_mismatch',seq);
    if(seal) {
      check(seal.id===journal.id,'checkpoint_for_another_journal',seal.seq);
      check(seal.seq<=seq,'truncated_after_checkpoint',seq);
      check(seal.seq!==journal.base.seq||seal.hash===journal.base.hash,'checkpoint_mismatch',seal.seq);
    }
  } catch(error) {
    if(!(error instanceof Broken)) throw error;
    return {status:'broken',reason:error.reason,seq:error.seq};
  }
  const facts={entries:count,head:seq};
  if(sealed) return {...sealed,...facts};
  if(!seal) return {status:'not_evaluated',reason:'no_checkpoint',...facts};
  if(seal.seq<journal.base.seq) return {status:'not_evaluated',reason:'checkpoint_before_retained_history',...facts};
  return {status:'intact',reason:'matches_checkpoint',...facts,sealedThrough:seal.seq,signer:seal.signer};
}

function exportShape(e) {
  const point=p=>!!p&&safe(p.seq)&&typeof p.hash==='string'&&hashRE.test(p.hash);
  if(!e||typeof e!=='object'||e.format!==JOURNAL||typeof e.id!=='string'||!idJournalRE.test(e.id)||!point(e.base)||!point(e.head)||
    !Array.isArray(e.entries)||e.entries.length>MAX_EXPORT) throw new TypeError('invalid journal export');
  return e;
}
/**
 * Verifies an exported journal anywhere, without the store that produced it. A journal exported in slices is given as
 * the sequence of its slices, in order (an array, or any iterable that reads them one at a time): each slice must start
 * exactly where the previous one ended.
 */
export function verifyJournalExport(exported,anchor) {
  if(exported&&typeof exported==='object'&&exported.format===undefined&&typeof exported[Symbol.iterator]==='function') {
    const slices=exported[Symbol.iterator](), opening=slices.next();
    if(opening.done) throw new TypeError('invalid journal export');
    const first=exportShape(opening.value), journal={id:first.id,base:first.base,head:first.head};
    journal.entries=(function*() {
      yield* first.entries;
      for(const slice of {[Symbol.iterator]:()=>slices}) {
        const next=exportShape(slice);
        check(next.id===journal.id&&next.base.seq===journal.head.seq&&next.base.hash===journal.head.hash,'slice_link_mismatch',next.base.seq);
        yield* next.entries;
        journal.head=next.head;
      }
    })();
    return evaluate(journal,anchor);
  }
  const e=exportShape(exported);
  return evaluate({id:e.id,base:e.base,head:e.head,entries:e.entries},anchor);
}

const row=r=>({...r});
/** Storage operations, bound to one open transaction by the store. */
export function journalOperations(d,enabled,refusalsPerHour=DEFAULT_REFUSALS_PER_HOUR) {
  const uncounted=now=>d.prepare('INSERT INTO journal_unreadable VALUES(?,1) ON CONFLICT(period) DO UPDATE SET count=count+1').run(Math.floor(now/HOUR));
  const head=()=>{
    let h=d.prepare('SELECT id,seq,hash,base_seq baseSeq,base_hash baseHash FROM journal_head WHERE slot=1').get();
    if(!h) {
      const id=nonce(), g=genesis(id);
      d.prepare('INSERT INTO journal_head VALUES(1,?,0,?,0,?)').run(id,g,g);
      h={id,seq:0,hash:g,baseSeq:0,baseHash:g};
    }
    return h;
  };
  const append=line=>{
    // The last link is read and replaced under the write lock of this transaction, never derived from the highest number.
    const h=head(), e={...line,seq:h.seq+1,prev:h.hash};
    e.hash=lineHash(e);
    if(!wellFormed(e)) throw new TypeError('invalid journal line');
    d.prepare('INSERT INTO journal VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)')
      .run(e.seq,e.at,e.direction,e.kind,e.subject,e.role,e.purpose,e.audience,e.profile,e.kid,e.status,e.reason,e.proof,e.prev,e.hash);
    if(d.prepare('UPDATE journal_head SET seq=?,hash=? WHERE slot=1 AND seq=? AND hash=?').run(e.seq,e.hash,h.seq,h.hash).changes!==1)
      throw new Error('journal head changed; transaction rolled back');
    return e;
  };
  const snapshot=()=>{
    const h=head();
    return {id:h.id,base:{seq:h.baseSeq,hash:h.baseHash},head:{seq:h.seq,hash:h.hash}};
  };
  const record=(context,verdict,now)=>{
      if(!enabled) return verdict;
      const {kind,token,subject,role,purpose,audience}=context, seen=describe(token);
      if(!seen) {
        // Unreadable input carries nothing to trace: it is counted per hour instead of filling the journal.
        uncounted(now);
        return verdict;
      }
      if(verdict.status!=='accepted') {
        // A verdict other than "accepted" can be provoked by anyone, with no key at all (a well-formed token with a random
        // signature is enough). These lines have an hourly budget; beyond it the attempt is counted, not written.
        const period=Math.floor(now/HOUR);
        if((d.prepare('SELECT count FROM journal_budget WHERE period=?').get(period)?.count??0)>=refusalsPerHour) {
          uncounted(now);
          return verdict;
        }
        d.prepare('DELETE FROM journal_budget WHERE period<?').run(period);
        d.prepare('INSERT INTO journal_budget VALUES(?,1) ON CONFLICT(period) DO UPDATE SET count=count+1').run(period);
      }
      append({at:now,direction:'received',kind,subject,role,purpose,audience,...seen,
        kid:verdict.status==='accepted'&&verdict.proof?verdict.proof.kid:seen.kid,status:verdict.status,reason:verdict.reason});
      return verdict;
  };
  return {
    /** Journals one verdict about one received proof and returns the verdict unchanged. */
    record,
    /**
     * Journals a document signed by a quorum: one line per signature presented, each naming the key that signed and
     * carrying the verdict of the whole document. The subject and the audience are the realm.
     */
    recordDocument({realm,purpose,tokens,now},verdict) {
      if(!enabled||typeof realm!=='string'||!idRE.test(realm)||!STATUS.has(verdict?.status)||!reasonRE.test(verdict.reason??'')) return verdict;
      const outcome={status:verdict.status,reason:verdict.reason};
      for(const token of [tokens].flat(2).slice(0,MAX_SIGNATURES))
        record({kind:'quorum-document',token,subject:realm,role:'service',purpose,audience:realm},outcome,now);
      return verdict;
    },
    recordIssued(token,now) {
      if(!enabled) return null;
      const seen=describe(token);
      if(!seen) throw new TypeError('not a proof of this library');
      const p=READERS[seen.profile](token);
      return append({at:now,direction:'issued',kind:'proof',subject:p.subject,role:p.role,purpose:p.purpose,audience:p.audience,
        ...seen,status:'issued',reason:'signed'});
    },
    journalEntries({subject,audience,purpose,status,direction,kind,from,to,afterSeq,limit=1000}={}) {
      const where=[],args=[];
      const text={subject,audience,purpose,status,direction,kind};
      for(const [name,value] of Object.entries(text)) if(value!==undefined) {
        if(typeof value!=='string') throw new TypeError('invalid journal filter');
        where.push(name+'=?');args.push(value);
      }
      for(const [sql,value] of [['at>=?',from],['at<?',to],['seq>?',afterSeq]]) if(value!==undefined) {where.push(sql);args.push(millis(value,'journal bound'));}
      if(!Number.isSafeInteger(limit)||limit<1||limit>100_000) throw new TypeError('invalid journal limit');
      return d.prepare('SELECT * FROM journal'+(where.length?' WHERE '+where.join(' AND '):'')+' ORDER BY seq LIMIT ?').all(...args,limit).map(row);
    },
    /** Size of the journal and use of this hour's budget of refusals. */
    journalState(now) {
      const period=Math.floor(now/HOUR);
      return {enabled,...snapshot(),refusalsPerHour,
        refusalsThisHour:d.prepare('SELECT count FROM journal_budget WHERE period=?').get(period)?.count??0,
        notWrittenThisHour:d.prepare('SELECT count FROM journal_unreadable WHERE period=?').get(period)?.count??0};
    },
    /**
     * What the watch needs from one stretch of time, counted by the database: the identities and the proofs that reach a
     * threshold among the verdicts other than "accepted", every reason with its count, and the attempts that were
     * counted without being written in the hours this stretch touches. Read only.
     */
    journalWatch(from,to,{perIdentity,perProof,replayReasons,limit}) {
      const scope=" FROM journal WHERE at>=? AND at<=? AND direction='received' AND status<>'accepted'";
      const marks=replayReasons.map(()=>'?').join(',');
      return {
        lines:d.prepare('SELECT count(*) n FROM journal WHERE at>=? AND at<=?').get(from,to).n,
        refusals:d.prepare('SELECT count(*) n'+scope).get(from,to).n,
        identities:d.prepare('SELECT subject,count(*) n,min(at) firstAt,max(at) lastAt'+scope+' GROUP BY subject HAVING n>=? ORDER BY n DESC,subject LIMIT ?')
          .all(from,to,perIdentity,limit+1).map(r=>({...r,mainReason:d.prepare('SELECT reason'+scope+' AND subject=? GROUP BY reason ORDER BY count(*) DESC,reason LIMIT 1')
            .get(from,to,r.subject).reason})),
        replays:d.prepare('SELECT proof,min(subject) subject,count(*) n,min(at) firstAt,max(at) lastAt'+scope+' AND reason IN ('+marks+
          ') GROUP BY proof HAVING n>=? ORDER BY n DESC,proof LIMIT ?').all(from,to,...replayReasons,perProof,limit+1).map(row),
        reasons:d.prepare('SELECT reason,count(*) n,min(at) firstAt,max(at) lastAt'+scope+' GROUP BY reason ORDER BY reason').all(from,to).map(row),
        notWritten:d.prepare('SELECT sum(count) n FROM journal_unreadable WHERE period>=? AND period<=?').get(Math.floor(from/HOUR),Math.floor(to/HOUR)).n??0};
    },
    journalVerify(anchor) {
      return evaluate({...snapshot(),entries:d.prepare('SELECT * FROM journal ORDER BY seq').iterate()},anchor);
    },
    journalCheckpoint(identity,now) {
      if(identity?.privateKey?.type!=='private'||identity.privateKey.asymmetricKeyType!=='ed25519') throw new TypeError('expected Ed25519 private KeyObject');
      identifier(identity.id);roleName(identity.role);
      const kid=keyFingerprint(identity.publicKey);
      if(keyFingerprint(createPublicKey(identity.privateKey))!==kid) throw new TypeError('mismatched key pair');
      const s=snapshot(), signed=encode({alg:'Ed25519',typ:CHECKPOINT,kid})+'.'+encode([1,s.id,s.head.seq,s.head.hash,now,identity.id]);
      return signed+'.'+sign(null,Buffer.from(signed,'ascii'),identity.privateKey).toString('base64url');
    },
    /**
     * The whole journal, or one slice of it when `afterSeq` or `limit` is given. A slice is itself a verifiable export:
     * it starts after line `afterSeq` and its `head` is its own last line; `complete` says whether it reaches the end.
     */
    journalExport({afterSeq,limit}={}) {
      const s=snapshot(), unreadable=d.prepare('SELECT period,count FROM journal_unreadable ORDER BY period').all().map(row);
      if(afterSeq===undefined&&limit===undefined) {
        if(s.head.seq-s.base.seq>MAX_EXPORT) throw new RangeError('journal too large for a single export: export it in slices with {afterSeq,limit}');
        return {format:JOURNAL,...s,entries:d.prepare('SELECT * FROM journal ORDER BY seq').all().map(row),unreadable,complete:true};
      }
      afterSeq??=s.base.seq;limit??=100_000;
      if(!safe(afterSeq)||afterSeq<s.base.seq||afterSeq>s.head.seq||!Number.isSafeInteger(limit)||limit<1||limit>MAX_EXPORT)
        throw new TypeError('invalid journal slice');
      const base=afterSeq===s.base.seq?s.base:{seq:afterSeq,hash:d.prepare('SELECT hash FROM journal WHERE seq=?').get(afterSeq).hash};
      const entries=d.prepare('SELECT * FROM journal WHERE seq>? ORDER BY seq LIMIT ?').all(afterSeq,limit).map(row);
      const last=entries.at(-1), head=last?{seq:last.seq,hash:last.hash}:base;
      return {format:JOURNAL,id:s.id,base,head,entries,unreadable,complete:head.seq===s.head.seq};
    },
    /** Removes every line and makes the present head the new start; the removed lines are returned. Used by the clock repair. */
    journalRestart() {
      const exported=this.journalExport(), s=snapshot();
      d.prepare('DELETE FROM journal').run();
      d.prepare('UPDATE journal_head SET base_seq=?,base_hash=? WHERE slot=1').run(s.head.seq,s.head.hash);
      d.prepare('DELETE FROM journal_budget').run();
      return exported;
    },
    /**
     * Deletes the lines up to a checkpoint; the checkpoint becomes the new start. `state` is the verdict of a complete
     * verification made just before, outside the write lock; here only the line the checkpoint seals is read again.
     */
    journalPrune(anchor,state) {
      if(state?.status!=='intact') return {...state,removed:0};
      const seal=readCheckpoint(anchor.checkpoint), s=snapshot();
      if(seal.id!==s.id||seal.seq<=s.base.seq) return {...state,removed:0};
      if(d.prepare('SELECT hash FROM journal WHERE seq=?').get(seal.seq)?.hash!==seal.hash)
        return {status:'broken',reason:'checkpoint_mismatch',seq:seal.seq,removed:0};
      const last=d.prepare('SELECT at FROM journal WHERE seq=?').get(seal.seq);
      const removed=d.prepare('DELETE FROM journal WHERE seq<=?').run(seal.seq).changes;
      d.prepare('UPDATE journal_head SET base_seq=?,base_hash=? WHERE slot=1').run(seal.seq,seal.hash);
      d.prepare('DELETE FROM journal_unreadable WHERE period<?').run(Math.floor(last.at/HOUR));
      return {...state,removed};
    }
  };
}
