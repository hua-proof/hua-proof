// Start-up control: says, before the service opens, whether its settings are fit for production, and can refuse to
// start on a dangerous one. It only reads. What the constructors already refuse (an empty audience, a hardware profile
// without a revocation source, an origin that is not HTTPS) is not repeated here: those never get this far.
import {millis} from './proof.mjs';
import {inspectStore} from './store-private.mjs';
import {pinnedRoots} from './hardware-common.mjs';
import {openssl} from './health.mjs';
import {sentences,known,checkLanguage} from './operator-text.mjs';
/** The reasons the start-up control gives, in alphabetical order. */
export const CONFIGURATION_REASONS=known([
  'identities_present','journal_off_in_production','journal_on','memory_store_in_production','nothing_enrolled_yet',
  'openssl_not_found','openssl_not_working','openssl_ready','openssl_unsupported_version','pinned_root_expired',
  'pinned_root_not_yet_valid','pinned_roots_invalid','pinned_roots_not_given','pinned_roots_valid','store_on_file']);
/** The only dangers that can be allowed by name: both are legitimate in a test, never by accident in production. */
export const ALLOWABLE_REASONS=Object.freeze(['journal_off_in_production','memory_store_in_production']);

/**
 * Says whether the settings are fit for production. Options:
 *   now          decision time (default: the clock of the machine);
 *   hardware     true when a hardware profile is used: OpenSSL and the pinned roots are then expected;
 *   roots        the pinned roots of one hardware profile, in PEM, exactly as given to that profile;
 *   opensslPath  the full path of OpenSSL, when it is not found through PATH;
 *   allow        the dangers accepted by name, among ALLOWABLE_REASONS: the point is then 'not_evaluated', never 'healthy';
 *   language     'en' (default) or 'fr'.
 * Returns {status,at,points}; each point is {name,status,reason,meaning,action,...facts}.
 */
export function checkConfiguration(store,{now=Date.now(),hardware=false,roots,opensslPath,allow=[],language='en'}={}) {
  millis(now);
  checkLanguage(language);
  if(typeof hardware!=='boolean') throw new TypeError('hardware must be a boolean');
  if(!Array.isArray(allow)||!allow.every(reason=>ALLOWABLE_REASONS.includes(reason))||new Set(allow).size!==allow.length)
    throw new TypeError('allow must list reasons among: '+ALLOWABLE_REASONS.join(', '));
  const {path,journal,read}=inspectStore(store);
  const facts=read(tx=>tx.operatorFacts(now,1));
  const points=[];
  const point=(name,status,reason,about={})=>{
    const allowed=status==='to_correct'&&allow.includes(reason);
    points.push(Object.freeze({name,status:allowed?'not_evaluated':status,reason,...sentences(reason,language),
      ...(allowed?{allowed:true}:{}),...about}));
  };
  if(path===':memory:') point('store','to_correct','memory_store_in_production'); else point('store','healthy','store_on_file');
  if(journal) point('journal','healthy','journal_on'); else point('journal','to_correct','journal_off_in_production');
  if(facts.identities+facts.realms>0) point('identities','healthy','identities_present',{identities:facts.identities,trustDomains:facts.realms});
  else point('identities','not_evaluated','nothing_enrolled_yet');
  if(roots!==undefined) {
    let anchors=null;
    try {anchors=pinnedRoots(roots,'roots');} catch {/* said below */}
    if(!anchors) point('pinned_roots','to_correct','pinned_roots_invalid');
    else if(anchors.some(c=>Date.parse(c.validTo)<=now)) point('pinned_roots','to_correct','pinned_root_expired',{roots:anchors.length});
    else if(anchors.some(c=>Date.parse(c.validFrom)>now)) point('pinned_roots','to_correct','pinned_root_not_yet_valid',{roots:anchors.length});
    else point('pinned_roots','healthy','pinned_roots_valid',{roots:anchors.length});
  } else if(hardware) point('pinned_roots','not_evaluated','pinned_roots_not_given');
  if(hardware||opensslPath!==undefined) {
    const [status,reason,about]=openssl(opensslPath);
    point('openssl',status,reason,about);
  }
  const status=points.some(p=>p.status==='to_correct')?'to_correct':points.every(p=>p.status==='healthy')?'healthy':'not_evaluated';
  return Object.freeze({status,at:now,points:Object.freeze(points)});
}
/**
 * The same control, as a gate: returns the report, or throws when a setting is to correct. The error names the reasons
 * and carries the report (`error.report`). A danger leaves the gate open only when it is allowed by name.
 */
export function assertConfiguration(store,options) {
  const report=checkConfiguration(store,options);
  if(report.status!=='to_correct') return report;
  const error=new Error('configuration refused: '+report.points.filter(p=>p.status==='to_correct').map(p=>p.reason).join(', '));
  error.report=report;
  throw error;
}
