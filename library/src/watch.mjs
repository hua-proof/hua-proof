// Watch: reads the journal that already exists and tells the signs of an attack in progress. It signals, it never
// blocks: blocking stays the decision of the operator. It only reads, changes no verdict and sends nothing anywhere.
// Four signs: many proofs not accepted in the name of one identity; one proof replayed again and again; a reason that
// means something was altered or contradicted; the budget of refusals of the hour nearly used up.
// The thresholds are starting values, to be set on the traffic of each service: a threshold too low cries wolf.
import {millis} from './proof.mjs';
import {inspectStore} from './store-private.mjs';
import {explainReason} from './reasons.mjs';
import {sentences,known,checkLanguage} from './operator-text.mjs';

const MINUTE=60_000, MAX_WINDOW=24*60*MINUTE, MAX_LIMIT=1000;
// The reasons that say a proof had already been received: only these count as replays.
const REPLAYS=Object.freeze(['already_received','device_proof_already_received','endorsement_already_used']);
/** The reasons the watch itself gives, in alphabetical order; a reason of alarm is told under its own name. */
export const WATCH_REASONS=known([
  'attempts_not_written','journal_disabled','proof_replayed','refusal_budget_exhausted','refusal_budget_nearly_exhausted',
  'refusals_for_one_identity']);

const whole=(value,low,high)=>Number.isSafeInteger(value)&&value>=low&&value<=high;
/**
 * Says whether the journal shows the signs of an attack inside a window. Options:
 *   now                  decision time (default: the clock of the machine);
 *   window               how far back to look, in milliseconds (default 10 minutes, at most 24 hours);
 *   refusalsPerIdentity  proofs not accepted in the name of one identity before it is told (default 20);
 *   replaysPerProof      refused replays of one proof before it is told (default 3);
 *   budgetShare          share of the hourly budget of refusals from which it is told (default 0.8);
 *   limit                at most this many identities and this many proofs are told (default 100, at most 1000);
 *   language             'en' (default) or 'fr'.
 * Returns {status,at,from,examined,findings,truncated}; each finding is {kind,status,reason,meaning,action,...facts}.
 * status is 'to_correct' when a sign is seen, 'not_evaluated' when the journal is off or attempts were not written,
 * 'healthy' when the journal of the window shows none of these signs.
 */
export function watchJournal(store,{now=Date.now(),window=10*MINUTE,refusalsPerIdentity=20,replaysPerProof=3,budgetShare=0.8,limit=100,language='en'}={}) {
  millis(now);
  checkLanguage(language);
  if(!whole(window,1000,MAX_WINDOW)) throw new TypeError('window must be a number of milliseconds from one second to 24 hours');
  if(!whole(refusalsPerIdentity,1,1_000_000)) throw new TypeError('refusalsPerIdentity must be an integer from 1 to 1000000');
  if(!whole(replaysPerProof,1,1_000_000)) throw new TypeError('replaysPerProof must be an integer from 1 to 1000000');
  if(typeof budgetShare!=='number'||!(budgetShare>0&&budgetShare<=1)) throw new TypeError('budgetShare must be a number above 0, at most 1');
  if(!whole(limit,1,MAX_LIMIT)) throw new TypeError('limit must be an integer from 1 to 1000');
  const from=Math.max(0,now-window);
  const {read}=inspectStore(store);
  const {state,seen}=read(tx=>{
    const s=tx.journalState(now);
    return {state:s,seen:s.enabled?tx.journalWatch(from,now,{perIdentity:refusalsPerIdentity,perProof:replaysPerProof,replayReasons:REPLAYS,limit}):null};
  });
  const findings=[];
  const finding=(kind,status,reason,facts)=>findings.push(Object.freeze({kind,status,reason,...sentences(reason,language),...facts}));
  if(!seen) {
    finding('journal','not_evaluated','journal_disabled',{});
    return Object.freeze({status:'not_evaluated',at:now,from,examined:Object.freeze({lines:0,notAccepted:0}),findings:Object.freeze(findings),truncated:false});
  }
  // 1. Something altered or contradicted: one line is enough.
  for(const r of seen.reasons) if(explainReason(r.reason).attention==='alarm')
    finding('alarm','to_correct',r.reason,{count:r.n,firstAt:r.firstAt,lastAt:r.lastAt});
  // 2. One identity that gathers the refusals.
  for(const r of seen.identities.slice(0,limit))
    finding('identity','to_correct','refusals_for_one_identity',{subject:r.subject,count:r.n,mainReason:r.mainReason,firstAt:r.firstAt,lastAt:r.lastAt});
  // 3. One proof presented again and again.
  for(const r of seen.replays.slice(0,limit))
    finding('replay','to_correct','proof_replayed',{proof:r.proof,subject:r.subject,count:r.n,firstAt:r.firstAt,lastAt:r.lastAt});
  // 4. The budget of refusals of this hour.
  const used={refusalsThisHour:state.refusalsThisHour,refusalsPerHour:state.refusalsPerHour};
  if(state.refusalsThisHour>=state.refusalsPerHour) finding('budget','to_correct','refusal_budget_exhausted',used);
  else if(state.refusalsThisHour>=state.refusalsPerHour*budgetShare) finding('budget','to_correct','refusal_budget_nearly_exhausted',used);
  // What was counted without being written cannot be watched: it is said, and the whole is then never called healthy.
  if(seen.notWritten>0) finding('not_written','not_evaluated','attempts_not_written',{count:seen.notWritten});
  const status=findings.some(f=>f.status==='to_correct')?'to_correct':findings.length?'not_evaluated':'healthy';
  return Object.freeze({status,at:now,from,examined:Object.freeze({lines:seen.lines,notAccepted:seen.refusals}),findings:Object.freeze(findings),
    truncated:seen.identities.length>limit||seen.replays.length>limit});
}
