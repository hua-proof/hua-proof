// Health check: one call that says whether an installation is sound, before a failure says it.
// It only reads. It never changes a verdict, never repairs, never writes to the journal, and sends nothing anywhere.
// Each point has one of three states: 'healthy', 'to_correct', or 'not_evaluated' (with the reason it could not be
// judged). The whole is 'to_correct' as soon as one point is, 'healthy' only when every point is.
// The result is for the operator: it names trust domains and times, never a key, a secret or a folder.
import {execFileSync} from 'node:child_process';
import {dirname} from 'node:path';
import {millis} from './proof.mjs';
import {assertPrivateStorage} from './private-storage.mjs';
import {inspectStore} from './store-private.mjs';
import {opensslExecutable} from './hardware-common.mjs';
import {sentences,known,checkLanguage} from './operator-text.mjs';
import {readCheckpoint} from './journal.mjs';

// Reasons of the health check itself; the journal and trust points reuse the reasons of the library.
/** The reasons that only the health check gives, in alphabetical order. */
export const HEALTH_REASONS=known([
  'clock_behind_recorded_time','clock_consistent','journal_disabled','journal_too_long_for_health_check',
  'memory_store','openssl_not_found','openssl_not_working','openssl_ready','openssl_unsupported_version',
  'private_storage','refusal_budget_exhausted','refusals_within_budget','storage_not_private']);
const MAX_LINES=200_000;

/** Finds OpenSSL and judges its answer: [status,reason,facts]. Internal, shared with the start-up control. */
export function openssl(path) {
  let program;
  try {program=opensslExecutable(path);} catch {return ['to_correct','openssl_not_found',{}];}
  let answer;
  try {answer=execFileSync(program,['version'],{encoding:'utf8',timeout:4000,maxBuffer:4096,windowsHide:true,stdio:['ignore','pipe','ignore']});}
  catch {return ['to_correct','openssl_not_working',{}];}
  return opensslAnswer(answer);
}
/** Judges what `openssl version` printed. Internal, exported for the tests only. */
export function opensslAnswer(answer) {
  const version=/^OpenSSL (\d+)\.(\d+)\.(\d+)/.exec(String(answer));
  if(!version||Number(version[1])<3) return ['to_correct','openssl_unsupported_version',{}];
  return ['healthy','openssl_ready',{version:version.slice(1).join('.')}];
}

/**
 * Says whether this installation is sound. Options:
 *   now            decision time (default: the clock of the machine);
 *   checkpoint     {checkpoint,publicKey}: a journal checkpoint kept elsewhere, to prove the journal was not rewritten;
 *   hardware       true to check OpenSSL too (needed by the hardware profiles); opensslPath gives its full path;
 *   maxJournalLines above this size the journal is not verified here (default and maximum 200,000);
 *   language       'en' (default) or 'fr', for the sentences of each point.
 * Returns {status,at,points}; each point is {name,status,reason,meaning,action,...facts}.
 */
export function checkHealth(store,{now=Date.now(),checkpoint,hardware=false,opensslPath,maxJournalLines=MAX_LINES,language='en'}={}) {
  millis(now);
  checkLanguage(language);
  if(typeof hardware!=='boolean') throw new TypeError('hardware must be a boolean');
  if(!Number.isSafeInteger(maxJournalLines)||maxJournalLines<1||maxJournalLines>MAX_LINES) throw new TypeError('maxJournalLines must be an integer from 1 to 200000');
  if(checkpoint!==undefined&&(checkpoint===null||typeof checkpoint!=='object'||typeof checkpoint.checkpoint!=='string'))
    throw new TypeError('checkpoint must be {checkpoint,publicKey}');
  const {path,read}=inspectStore(store);
  const points=[];
  const point=(name,status,reason,facts={})=>points.push(Object.freeze({name,status,reason,...sentences(reason,language),...facts}));

  const {facts,journal}=read(tx=>{
    const f=tx.healthFacts(now);
    const lines=f.journal.head.seq-f.journal.base.seq;
    return {facts:f,journal:f.journal.enabled&&lines<=maxJournalLines?tx.journalVerify(checkpoint):null};
  });

  // 1. Clock: beyond the tolerance, every verification of this store throws.
  const {seen,proofsRefusedBefore}=facts.clock;
  point('clock',seen!==null&&seen-now>facts.slack?'to_correct':'healthy',seen!==null&&seen-now>facts.slack?'clock_behind_recorded_time':'clock_consistent',
    {lastRecordedTime:seen,proofsRefusedBefore});

  // 2. Storage: the same control as when the store was opened, done again now.
  if(path===':memory:') point('storage','not_evaluated','memory_store');
  else {
    let isPrivate=true;
    try {assertPrivateStorage(dirname(path),[{name:path,optional:false},...['-wal','-shm','-journal'].map(s=>({name:path+s,optional:true}))]);}
    catch {isPrivate=false;}
    point('storage',isPrivate?'healthy':'to_correct',isPrivate?'private_storage':'storage_not_private');
  }

  // 3. Journal: its chain, against a checkpoint when one is given; then the budget of refusals of this hour.
  const j=facts.journal, size={lines:j.head.seq-j.base.seq,lastLine:j.head.seq};
  if(!j.enabled) point('journal','not_evaluated','journal_disabled');
  else if(journal===null) point('journal','not_evaluated','journal_too_long_for_health_check',size);
  else point('journal',journal.status==='intact'?'healthy':journal.status==='broken'?'to_correct':'not_evaluated',journal.reason,
    {...size,...(journal.seq!==undefined?{line:journal.seq}:{}),...(journal.sealedThrough!==undefined?{sealedThrough:journal.sealedThrough}:{}),
      // The date of the checkpoint is told only once its signature has been verified: an old one proves little about today.
      ...(journal.status==='intact'?{checkpointAt:readCheckpoint(checkpoint.checkpoint).at}:{})});
  if(j.enabled) {
    const exhausted=j.refusalsThisHour>=j.refusalsPerHour;
    point('journal_budget',exhausted?'to_correct':'healthy',exhausted?'refusal_budget_exhausted':'refusals_within_budget',
      {refusalsThisHour:j.refusalsThisHour,refusalsPerHour:j.refusalsPerHour,notWrittenThisHour:j.notWrittenThisHour});
  }

  // 4. Trust domains, when there are any: the state in force must be present and inside its validity; a stopped
  // switch-over is said. A store that only holds directly enrolled identities has no point here.
  for(const r of facts.realms) {
    const plan=r.migration?.plan??null, switched=plan!==null&&now>=plan.cutover;
    const state=switched?r.migration.snapshot:r.snapshot;
    // After the switch-over: profile 3 when every identity of the state in force holds a composite key, 2 otherwise.
    const about={realm:r.realm,profile:switched?(r.migration.composite?3:2):1,sequence:state?.sequence??null,expiresAt:state?.expiresAt??null,
      switchOver:plan?{at:plan.cutover,stopped:plan.suspended}:null,stopsWaitingForAPlan:r.pendingStops};
    if(plan?.suspended) point('trust','to_correct','migration_emergency_suspension',about);
    else if(!state||state.issuedAt>now||state.expiresAt<=now) point('trust','to_correct','trust_state_missing_or_stale',about);
    else point('trust','healthy','trust_fresh',about);
  }

  // 5. OpenSSL, only when hardware profiles are used.
  if(hardware||opensslPath!==undefined) {
    const [status,reason,about]=openssl(opensslPath);
    point('openssl',status,reason,about);
  }

  const status=points.some(p=>p.status==='to_correct')?'to_correct':points.every(p=>p.status==='healthy')?'healthy':'not_evaluated';
  return Object.freeze({status,at:now,points:Object.freeze(points)});
}
