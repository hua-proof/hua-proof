// Alerts before expiry: what will stop working inside a delay, soonest first, so that the operator hears it before
// the day it fails. It only reads, changes no verdict, writes nothing and sends nothing anywhere.
// Examined: the pinned roots given in the options (the store does not hold them), the attested device keys the store
// holds, and a scheduled switch-over. A trust state is not listed here: it lives a few minutes by design and the health
// check watches it.
import {X509Certificate} from 'node:crypto';
import {millis} from './proof.mjs';
import {inspectStore} from './store-private.mjs';
import {sentences,known,checkLanguage} from './operator-text.mjs';

const DAY=86_400_000, MAX_WITHIN=3660*DAY, MAX_LIMIT=10_000, MAX_ROOTS=64;
/** The reasons the alerts before expiry give, in alphabetical order. */
export const EXPIRATION_REASONS=known([
  'attested_key_expired','attested_key_expires_soon','pinned_root_expired','pinned_root_expires_soon',
  'switch_over_scheduled']);

function certificates(roots) {
  if(roots===undefined) return null;
  try {
    if(!Array.isArray(roots)||roots.length<1||roots.length>MAX_ROOTS||!roots.every(x=>typeof x==='string'&&x.length<=16_384)) throw new Error();
    return roots.map(pem=>new X509Certificate(pem));
  } catch {throw new TypeError('roots must be a list of 1 to 64 certificates in PEM');}
}
// The subject of a certificate on one line, without anything that could break a log line.
const oneLine=text=>String(text).split(/\r?\n/).join(', ').replace(/[^\x20-\x7e -￿]/g,'?').slice(0,200);

/**
 * Says what ends inside a delay, soonest first. Options:
 *   now       decision time (default: the clock of the machine);
 *   within    the delay in milliseconds (default 30 days, at most ten years);
 *   roots     the pinned root certificates in PEM, to have them examined too (the store does not hold them);
 *   limit     at most this many attested keys are listed (default 1000, at most 10,000); `truncated` says when more exist;
 *   language  'en' (default) or 'fr'.
 * Returns {status,at,until,examined,items,truncated}; each item is {kind,status,reason,at,remainingMs,expired,meaning,action,...facts}.
 * status is 'to_correct' when something ends inside the delay or has ended, 'healthy' when what was examined holds
 * beyond the delay, 'not_evaluated' when there was nothing to examine.
 */
export function upcomingExpirations(store,{now=Date.now(),within=30*DAY,roots,limit=1000,language='en'}={}) {
  millis(now);
  checkLanguage(language);
  if(!Number.isSafeInteger(within)||within<0||within>MAX_WITHIN) throw new TypeError('within must be a number of milliseconds from 0 to ten years');
  if(!Number.isSafeInteger(limit)||limit<1||limit>MAX_LIMIT) throw new TypeError('limit must be an integer from 1 to 10000');
  const pinned=certificates(roots), until=now+within;
  const {read}=inspectStore(store);
  const {facts,health}=read(tx=>({facts:tx.operatorFacts(until,limit),health:tx.healthFacts(now)}));
  const items=[];
  const item=(kind,soon,ended,at,about)=>{
    const expired=at<=now, reason=expired?ended:soon;
    items.push(Object.freeze({kind,status:'to_correct',reason,at,remainingMs:at-now,expired,
      ...sentences(reason,language),...about}));
  };
  for(const c of pinned??[]) {
    const at=Date.parse(c.validTo);
    if(at<=until) item('pinned_root','pinned_root_expires_soon','pinned_root_expired',at,{subject:oneLine(c.subject),fingerprint:c.fingerprint256});
  }
  const truncated=facts.ending.length>limit;
  for(const k of facts.ending.slice(0,limit))
    item('attested_key','attested_key_expires_soon','attested_key_expired',k.ends,{account:k.account,device:k.device,level:k.level});
  let plans=0;
  for(const r of health.realms) {
    const plan=r.migration?.plan;
    if(!plan||plan.suspended||plan.cutover<=now) continue;
    plans++;
    if(plan.cutover<=until) item('switch_over','switch_over_scheduled','switch_over_scheduled',plan.cutover,{realm:r.realm});
  }
  items.sort((a,b)=>a.at-b.at);
  const examined=Object.freeze({pinnedRoots:pinned?pinned.length:null,attestedKeys:facts.attested,scheduledSwitchOvers:plans});
  const something=(pinned?.length??0)+facts.attested+plans>0;
  return Object.freeze({status:items.length?'to_correct':something?'healthy':'not_evaluated',at:now,until,examined,items:Object.freeze(items),truncated});
}
