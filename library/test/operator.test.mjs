// Alerts before expiry and start-up control: each alert and each refusal is seen, each boundary on both sides.
import {test} from 'node:test';
import assert from 'node:assert/strict';
import {join} from 'node:path';
import {privateTestDir} from './helpers.mjs';
import {makeCA,makeCert,ec} from './support/certs.mjs';
import {IdentityStore,createIdentity,upcomingExpirations,EXPIRATION_REASONS,checkConfiguration,assertConfiguration,
  CONFIGURATION_REASONS,ALLOWABLE_REASONS,HEALTH_REASONS,REASONS} from '../src/index.mjs';
import {withStore} from '../src/store-private.mjs';

const DAY=86_400_000, T=Math.floor(Date.now()/1000)*1000;
const bank=createIdentity({id:'atlas-bank',role:'service'});
const root=(name,from,to)=>makeCA(name,ec(),{notBefore:new Date(from),notAfter:new Date(to)});
const brief=report=>report.items.map(i=>[i.kind,i.reason,i.at-T,i.expired]);
const states=report=>Object.fromEntries(report.points.map(p=>[p.name,p.status+' '+p.reason]));
const one=(report,name)=>{const found=report.points.filter(p=>p.name===name);assert.equal(found.length,1,name);return found[0];};

test('with nothing to examine, the alerts say so instead of saying that all is well',t=>{
  const store=new IdentityStore();t.after(()=>store.close());
  const report=upcomingExpirations(store,{now:T});
  assert.deepEqual(report,{status:'not_evaluated',at:T,until:T+30*DAY,examined:{pinnedRoots:null,attestedKeys:0,scheduledSwitchOvers:0},items:[],truncated:false});
  assert.ok(Object.isFrozen(report)&&Object.isFrozen(report.items)&&Object.isFrozen(report.examined));
});

test('pinned roots: the one that ended and the one that ends inside the delay are told, soonest first',t=>{
  const store=new IdentityStore();t.after(()=>store.close());
  const ended=root('ended',T-10*DAY,T-DAY), soon=root('soon',T-DAY,T+10*DAY), far=root('far',T-DAY,T+40*DAY);
  const roots=[far.pem,soon.pem,ended.pem];
  const report=upcomingExpirations(store,{now:T,roots});
  assert.equal(report.status,'to_correct');
  assert.deepEqual(brief(report),[['pinned_root','pinned_root_expired',-DAY,true],['pinned_root','pinned_root_expires_soon',10*DAY,false]]);
  assert.deepEqual([report.items[1].subject,report.items[1].remainingMs,report.items[1].status],['CN=soon',10*DAY,'to_correct']);
  assert.match(report.items[1].fingerprint,/^([0-9A-F]{2}:){31}[0-9A-F]{2}$/);
  assert.deepEqual(report.examined,{pinnedRoots:3,attestedKeys:0,scheduledSwitchOvers:0});
  assert.ok(report.items.every(Object.isFrozen));
  // The delay is a boundary on both sides: the last instant is inside, one millisecond less is outside.
  assert.deepEqual(brief(upcomingExpirations(store,{now:T,roots:[soon.pem],within:10*DAY})),[['pinned_root','pinned_root_expires_soon',10*DAY,false]]);
  const before=upcomingExpirations(store,{now:T,roots:[soon.pem],within:10*DAY-1});
  assert.deepEqual([before.status,before.items.length,before.examined.pinnedRoots],['healthy',0,1]);
  // A certificate is no longer valid at the very instant it ends: it is told as ended, not as ending.
  assert.deepEqual(upcomingExpirations(store,{now:T+10*DAY,roots:[soon.pem],within:0}).items.map(i=>[i.reason,i.remainingMs]),[['pinned_root_expired',0]]);
  assert.deepEqual(upcomingExpirations(store,{now:T+10*DAY-1,roots:[soon.pem],within:1}).items.map(i=>[i.reason,i.remainingMs]),[['pinned_root_expires_soon',1]]);
  assert.equal(upcomingExpirations(store,{now:T+10*DAY-1,roots:[soon.pem],within:0}).status,'healthy');
});

test('attested device keys: only the active ones that carry evidence, soonest first, and a cut list says it was cut',t=>{
  const store=new IdentityStore();t.after(()=>store.close());
  withStore(store,tx=>{
    tx.saveCredential('alice','phone-a','Y3JlZC1h',{deviceKid:'k',publicKey:'cA',counter:0,policy:'p',hardware:{level:'strongbox',validUntil:T+5*DAY}});
    tx.saveCredential('bob','key-b','Y3JlZC1i',{deviceKid:'k',publicKey:'cA',counter:0,policy:'p',attestation:{format:'packed',validUntil:T+2*DAY}});
    tx.saveCredential('carol','phone-c','Y3JlZC1j',{deviceKid:'k',publicKey:'cA',counter:0,policy:'p'});
    tx.saveCredential('dave','phone-d','Y3JlZC1k',{deviceKid:'k',publicKey:'cA',counter:0,policy:'p',hardware:{level:'tee',validUntil:T-DAY}});
    tx.saveCredential('erin','phone-e','Y3JlZC1l',{deviceKid:'k',publicKey:'cA',counter:0,policy:'p',hardware:{level:'tee',validUntil:T+DAY}});
    tx.revokeCredential('Y3JlZC1l');
  });
  const report=upcomingExpirations(store,{now:T});
  assert.deepEqual(report.items.map(i=>[i.kind,i.reason,i.account,i.device,i.level,i.at-T,i.expired]),[
    ['attested_key','attested_key_expired','dave','phone-d','tee',-DAY,true],
    ['attested_key','attested_key_expires_soon','bob','key-b','packed',2*DAY,false],
    ['attested_key','attested_key_expires_soon','alice','phone-a','strongbox',5*DAY,false]]);
  assert.deepEqual([report.status,report.truncated,report.examined.attestedKeys],['to_correct',false,3]);
  assert.equal(JSON.stringify(report).includes('Y3JlZC'),false,'a credential identifier is not needed to act, and is not told');
  const cut=upcomingExpirations(store,{now:T,limit:2});
  assert.deepEqual([cut.items.map(i=>i.account),cut.truncated],[['dave','bob'],true]);
  assert.equal(upcomingExpirations(store,{now:T,limit:3}).truncated,false);
  // Boundaries of the delay, as for the roots.
  assert.deepEqual(upcomingExpirations(store,{now:T,within:2*DAY}).items.map(i=>i.account),['dave','bob']);
  assert.deepEqual(upcomingExpirations(store,{now:T,within:2*DAY-1}).items.map(i=>i.account),['dave']);
  const calm=upcomingExpirations(store,{now:T-2*DAY,within:DAY-1});
  assert.deepEqual([calm.status,calm.items.length],['healthy',0]);
});

test('the alerts speak both languages, name no folder, and refuse wrong options',t=>{
  const store=new IdentityStore();t.after(()=>store.close());
  withStore(store,tx=>{
    tx.saveCredential('alice','phone-a','Y3JlZC1h',{hardware:{level:'tee',validUntil:T+DAY}});
    tx.saveCredential('dave','phone-d','Y3JlZC1k',{hardware:{level:'tee',validUntil:T-DAY}});
  });
  const roots=[root('ended',T-10*DAY,T-DAY).pem,root('soon',T-DAY,T+DAY).pem];
  const seen=new Set();
  for(const language of ['en','fr']) for(const item of upcomingExpirations(store,{now:T,roots,language}).items) {
    seen.add(item.reason);
    for(const text of [item.meaning,item.action]) assert.ok(typeof text==='string'&&text.length>=10&&text.endsWith('.'),item.reason);
    assert.doesNotMatch(item.meaning+item.action,/[A-Za-z]:[\\/]|[\r\n]/);
  }
  // The fifth reason, a scheduled switch-over, is seen in the tests of the switch-over itself.
  assert.deepEqual([...seen].sort(),EXPIRATION_REASONS.filter(reason=>reason!=='switch_over_scheduled'));
  const en=upcomingExpirations(store,{now:T}).items[0], fr=upcomingExpirations(store,{now:T,language:'fr'}).items[0];
  assert.notEqual(en.meaning,fr.meaning);
  const notACertificate='-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n';
  for(const bad of [{language:'de'},{within:-1},{within:3661*DAY},{within:1.5},{limit:0},{limit:10_001},{now:'today'},
    {roots:[]},{roots:'pem'},{roots:[1]},{roots:[notACertificate]},{roots:Array(65).fill(roots[0])}])
    assert.throws(()=>upcomingExpirations(store,bad),TypeError,JSON.stringify(bad).slice(0,80));
  assert.throws(()=>upcomingExpirations({}),/IdentityStore/);
  // The language is refused even when there would be nothing to say.
  const empty=new IdentityStore();t.after(()=>empty.close());
  assert.throws(()=>upcomingExpirations(empty,{language:'de'}),/language must be/);
});

test('start-up control: a store in memory is refused for production, and opens only when allowed by name',t=>{
  const store=new IdentityStore();t.after(()=>store.close());
  const report=checkConfiguration(store,{now:T});
  assert.deepEqual(states(report),{store:'to_correct memory_store_in_production',journal:'healthy journal_on',identities:'not_evaluated nothing_enrolled_yet'});
  assert.deepEqual([report.status,report.at],['to_correct',T]);
  assert.ok(Object.isFrozen(report)&&Object.isFrozen(report.points)&&report.points.every(Object.isFrozen));
  assert.throws(()=>assertConfiguration(store,{now:T}),error=>error.message==='configuration refused: memory_store_in_production'&&
    error.report.status==='to_correct'&&error.report.points.length===3);
  store.enroll({id:bank.id,role:bank.role,publicKey:bank.publicKey});
  const allowed=assertConfiguration(store,{now:T,allow:['memory_store_in_production']});
  // An allowed danger is never called healthy: the point says it was allowed, and the whole stays unproven.
  assert.deepEqual(states(allowed),{store:'not_evaluated memory_store_in_production',journal:'healthy journal_on',identities:'healthy identities_present'});
  assert.deepEqual([allowed.status,one(allowed,'store').allowed,one(allowed,'journal').allowed],['not_evaluated',true,undefined]);
  assert.deepEqual([one(allowed,'identities').identities,one(allowed,'identities').trustDomains],[1,0]);
  // Allowing one danger does not allow another.
  const silent=new IdentityStore(':memory:',{journal:false});t.after(()=>silent.close());
  assert.throws(()=>assertConfiguration(silent,{allow:['memory_store_in_production']}),/^Error: configuration refused: journal_off_in_production$/);
  assert.throws(()=>assertConfiguration(silent),/^Error: configuration refused: memory_store_in_production, journal_off_in_production$/);
  assert.equal(assertConfiguration(silent,{allow:[...ALLOWABLE_REASONS]}).status,'not_evaluated');
});

test('start-up control: a store on a file, with its journal and an identity, is fit; the journal off is not',t=>{
  const {dir,keep}=privateTestDir(t,'config-');
  const store=keep(new IdentityStore(join(dir,'state.sqlite')));
  assert.equal(checkConfiguration(store,{now:T}).status,'not_evaluated','nothing enrolled yet: not refused, not proven');
  assert.equal(assertConfiguration(store,{now:T}).status,'not_evaluated');
  store.enroll({id:bank.id,role:bank.role,publicKey:bank.publicKey});
  const report=assertConfiguration(store,{now:T});
  assert.deepEqual(states(report),{store:'healthy store_on_file',journal:'healthy journal_on',identities:'healthy identities_present'});
  assert.equal(report.status,'healthy');
  const quiet=keep(new IdentityStore(join(dir,'quiet.sqlite'),{journal:false}));
  quiet.enroll({id:bank.id,role:bank.role,publicKey:bank.publicKey});
  assert.deepEqual(states(checkConfiguration(quiet,{now:T})),{store:'healthy store_on_file',journal:'to_correct journal_off_in_production',identities:'healthy identities_present'});
  assert.throws(()=>assertConfiguration(quiet,{now:T}),/journal_off_in_production/);
  assert.equal(assertConfiguration(quiet,{now:T,allow:['journal_off_in_production']}).status,'not_evaluated');
});

test('start-up control: pinned roots and OpenSSL are judged when a hardware profile is announced',t=>{
  const {dir,keep}=privateTestDir(t,'config-');
  const store=keep(new IdentityStore(join(dir,'state.sqlite')));
  store.enroll({id:bank.id,role:bank.role,publicKey:bank.publicKey});
  const good=root('good',T-DAY,T+DAY), ended=root('ended',T-10*DAY,T-DAY), future=root('future',T+DAY,T+10*DAY);
  const pin=(roots,now=T)=>{const p=one(checkConfiguration(store,{now,roots}),'pinned_roots');return [p.status,p.reason,p.roots];};
  assert.deepEqual(pin([good.pem]),['healthy','pinned_roots_valid',1]);
  assert.equal(checkConfiguration(store,{now:T,roots:[good.pem]}).status,'healthy');
  assert.deepEqual(pin([good.pem,ended.pem]),['to_correct','pinned_root_expired',2]);
  assert.deepEqual(pin([good.pem,future.pem]),['to_correct','pinned_root_not_yet_valid',2]);
  // Both ends of the validity are exact: valid from its first instant, no longer valid at its last.
  assert.deepEqual(pin([good.pem],T-DAY),['healthy','pinned_roots_valid',1]);
  assert.deepEqual(pin([good.pem],T-DAY-1),['to_correct','pinned_root_not_yet_valid',1]);
  assert.deepEqual(pin([good.pem],T+DAY-1),['healthy','pinned_roots_valid',1]);
  assert.deepEqual(pin([good.pem],T+DAY),['to_correct','pinned_root_expired',1]);
  const k=ec(), leaf=makeCert({subject:[['2.5.4.3','leaf']],publicKey:k.publicKey,privateKey:k.privateKey,ca:false});
  const leafPem='-----BEGIN CERTIFICATE-----\n'+leaf.toString('base64')+'\n-----END CERTIFICATE-----\n';
  for(const roots of [[],[leafPem],[good.pem,good.pem],['not a certificate'],'pem',Array(9).fill(good.pem)])
    assert.deepEqual(pin(roots),['to_correct','pinned_roots_invalid',undefined],JSON.stringify(roots).slice(0,60));
  assert.throws(()=>assertConfiguration(store,{now:T,roots:[ended.pem]}),/^Error: configuration refused: pinned_root_expired$/);
  // A hardware profile announced without its roots: they were not examined, and the whole is not called healthy.
  const announced=checkConfiguration(store,{now:T,hardware:true});
  assert.deepEqual(states(announced),{store:'healthy store_on_file',journal:'healthy journal_on',identities:'healthy identities_present',
    pinned_roots:'not_evaluated pinned_roots_not_given',openssl:'healthy openssl_ready'});
  assert.equal(announced.status,'not_evaluated');
  assert.equal(checkConfiguration(store,{now:T,hardware:true,roots:[good.pem]}).status,'healthy');
  assert.equal(checkConfiguration(store,{now:T}).points.some(p=>p.name==='openssl'||p.name==='pinned_roots'),false);
  const missing=checkConfiguration(store,{now:T,roots:[good.pem],opensslPath:join(process.cwd(),'no-such-openssl-here')});
  assert.deepEqual([one(missing,'openssl').status,one(missing,'openssl').reason,missing.status],['to_correct','openssl_not_found','to_correct']);
  assert.equal(one(checkConfiguration(store,{now:T,opensslPath:process.execPath}),'openssl').reason,'openssl_not_working');
});

test('start-up control: both languages, no folder named, wrong options refused, reasons never mixed with verdict reasons',t=>{
  const store=new IdentityStore();t.after(()=>store.close());
  const quiet=new IdentityStore(':memory:',{journal:false});t.after(()=>quiet.close());
  const ended=root('ended',T-10*DAY,T-DAY).pem;
  for(const language of ['en','fr']) for(const [s,options] of [[store,{}],[quiet,{hardware:true}],[store,{roots:[ended]}],[store,{roots:[]}],
    [store,{opensslPath:process.execPath}],[store,{opensslPath:join(process.cwd(),'no-such-openssl-here')}]])
    for(const p of checkConfiguration(s,{...options,now:T,language}).points) {
      for(const text of [p.meaning,p.action]) assert.ok(typeof text==='string'&&text.length>=10&&text.endsWith('.'),p.reason);
      assert.doesNotMatch(p.meaning+p.action,/[A-Za-z]:[\\/]|[\r\n]/);
      assert.ok(CONFIGURATION_REASONS.includes(p.reason),p.reason);
    }
  assert.notEqual(checkConfiguration(store,{language:'fr'}).points[0].meaning,checkConfiguration(store).points[0].meaning);
  for(const bad of [{language:'de'},{hardware:'yes'},{now:'today'}]) {
    assert.throws(()=>checkConfiguration(store,bad),TypeError,JSON.stringify(bad));
    assert.throws(()=>assertConfiguration(store,bad),TypeError,JSON.stringify(bad));
  }
  for(const allow of ['memory_store_in_production',['pinned_root_expired'],['openssl_not_found'],[1],null,
    ['memory_store_in_production','memory_store_in_production']]) {
    assert.throws(()=>checkConfiguration(store,{allow}),/^TypeError: allow must list reasons among: /,JSON.stringify(allow));
    assert.throws(()=>assertConfiguration(store,{allow}),/^TypeError: allow must list reasons among: /,JSON.stringify(allow));
  }
  assert.throws(()=>checkConfiguration({}),/IdentityStore/);
  assert.ok(ALLOWABLE_REASONS.every(reason=>CONFIGURATION_REASONS.includes(reason))&&Object.isFrozen(ALLOWABLE_REASONS));
  // A reason of these functions never reuses the name of a verdict reason: explainReason and these tables never disagree.
  for(const reason of [...EXPIRATION_REASONS,...CONFIGURATION_REASONS,...HEALTH_REASONS]) assert.equal(REASONS.includes(reason),false,reason);
});
