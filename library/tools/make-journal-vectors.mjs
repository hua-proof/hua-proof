// Writes vectors/journal-v1.json: exported journals, checkpoints and the verdict of the reference for each case.
// Every native port replays these cases with its own verifier (see JOURNAL.md). Usage: node tools/make-journal-vectors.mjs
import {writeFileSync} from 'node:fs';
import {IdentityStore,createIdentity,signPacket,verifyPacket,rawPublicKey,verifyJournalExport,readCheckpoint,
  configureTrustRealm,makeTrustSnapshot,applyTrustSnapshot,createHybridIdentity,signHybridPacket} from '../src/index.mjs';
import {genesis,lineHash} from '../src/journal.mjs';

const T=1_800_000_000_000;
const bank=createIdentity({id:'atlas-bank',role:'service'}), stranger=createIdentity({id:'atlas-bank',role:'service'});
const holder=createIdentity({id:'ledger-holder',role:'service'}), other=createIdentity({id:'ledger-holder',role:'service'});
const ctx={subject:bank.id,role:'service',purpose:'bank-alert',audience:'phone-a'};
const signed=(actor=bank,now=T)=>signPacket(actor,{...ctx,now,body:Buffer.from('fictional statement')});
const key=identity=>rawPublicKey(identity.publicKey).toString('base64url');

const store=new IdentityStore();
store.enroll(bank);
const first=signed();
verifyPacket(store,first,ctx,{now:T});
verifyPacket(store,first,ctx,{now:T+1});
verifyPacket(store,signed(),{...ctx,purpose:'other'},{now:T+2});
verifyPacket(store,signed(stranger),ctx,{now:T+3});
store.journal.recordIssued(signed(bank,T+4),{now:T+4});
const early=store.journal.checkpoint(holder,{now:T+5});
verifyPacket(store,signed(bank,T+6),ctx,{now:T+6});
verifyPacket(store,'not.a.proof',ctx,{now:T+6});
const late=store.journal.checkpoint(holder,{now:T+7});
const full=()=>structuredClone(store.journal.export());
function rechain(x,from=0) {
  for(let i=from;i<x.entries.length;i++) {const e=x.entries[i];e.prev=i?x.entries[i-1].hash:x.base.hash;e.hash=lineHash(e);}
  if(x.entries.length) x.head={seq:x.entries.at(-1).seq,hash:x.entries.at(-1).hash};
  return x;
}
const edit=(f,from)=>{const x=full();f(x);return from===undefined?x:rechain(x,from);};
const forged=(()=>{
  const [h,p,s]=late.split('.'), body=JSON.parse(Buffer.from(p,'base64url'));
  body[2]=4;body[3]=full().entries[3].hash;
  return [h,Buffer.from(JSON.stringify(body)).toString('base64url'),s].join('.');
})();

// [name, export, checkpoint, signer of the public key handed to the verifier, expected status and reason]
const cases=[
  ['intact up to the latest checkpoint',full(),late,holder,'intact matches_checkpoint'],
  ['intact up to an earlier checkpoint, later lines unsealed',full(),early,holder,'intact matches_checkpoint'],
  ['consistent chain without a checkpoint',full(),null,null,'not_evaluated no_checkpoint'],
  ['checkpoint verified with another key',full(),late,other,'not_evaluated checkpoint_signature_invalid'],
  ['checkpoint moved to another line',full(),forged,holder,'not_evaluated checkpoint_signature_invalid'],
  ['checkpoint that is not a checkpoint',full(),first,holder,'not_evaluated checkpoint_signature_invalid'],
  ['refusal turned into an acceptance',edit(x=>{x.entries[2].status='accepted';x.entries[2].reason='verified';}),late,holder,'broken line_altered'],
  ['line removed',edit(x=>{x.entries.splice(2,1);}),late,holder,'broken sequence_gap'],
  ['two lines swapped',edit(x=>{[x.entries[1],x.entries[2]]=[x.entries[2],x.entries[1]];}),late,holder,'broken sequence_gap'],
  ['line attached to another predecessor',edit(x=>{x.entries[3].prev=x.entries[1].hash;x.entries[3].hash=lineHash(x.entries[3]);}),late,holder,'broken chain_link_mismatch'],
  ['time going backwards',edit(x=>{x.entries[3].at=T-1;},3),late,holder,'broken time_reversed'],
  ['unknown role',edit(x=>{x.entries[3].role='root';},3),late,holder,'broken line_malformed'],
  ['negative time',edit(x=>{x.entries[0].at=-1;},0),late,holder,'broken line_malformed'],
  ['profile written as text',edit(x=>{x.entries[1].profile='1';},1),late,holder,'broken line_malformed'],
  ['issued status on a received line',edit(x=>{x.entries[1].status='issued';},1),late,holder,'broken line_malformed'],
  ['identifier with a forbidden character',edit(x=>{x.entries[1].subject='atlas bank';},1),late,holder,'broken line_malformed'],
  ['full rewrite, caught by the checkpoint',edit(x=>{x.entries[2].status='accepted';x.entries[2].reason='verified';},2),late,holder,'broken checkpoint_mismatch'],
  ['full rewrite, without any checkpoint',edit(x=>{x.entries[2].status='accepted';x.entries[2].reason='verified';},2),null,null,'not_evaluated no_checkpoint'],
  ['last lines cut, caught by the checkpoint',edit(x=>{x.entries.length=3;x.head={seq:3,hash:x.entries[2].hash};}),late,holder,'broken truncated_after_checkpoint'],
  ['last lines cut, without any checkpoint',edit(x=>{x.entries.length=3;x.head={seq:3,hash:x.entries[2].hash};}),null,null,'not_evaluated no_checkpoint'],
  ['stored end different from the lines',edit(x=>{x.head={seq:4,hash:x.entries[3].hash};}),late,holder,'broken head_mismatch'],
  ['foreign start',edit(x=>{x.base.hash=x.entries[0].hash;},0),late,holder,'broken genesis_mismatch'],
  ['checkpoint of another journal',edit(x=>{x.id=Buffer.alloc(24,1).toString('base64url');x.base.hash=genesis(x.id);},0),late,holder,'broken checkpoint_for_another_journal'],
];
const original=full();
store.journal.prune({checkpoint:early,publicKey:holder.publicKey});
const pruned=()=>structuredClone(store.journal.export());
cases.push(
  ['pruned journal, later checkpoint',pruned(),late,holder,'intact matches_checkpoint'],
  ['pruned journal, the checkpoint that became its start',pruned(),early,holder,'intact matches_checkpoint'],
  ['pruned journal rewritten from a false start',rechain((x=>{x.base.hash=x.entries[0].hash;return x;})(pruned()),0),early,holder,'broken checkpoint_mismatch'],
);
const later=store.journal.checkpoint(holder,{now:T+8});
store.journal.prune({checkpoint:later,publicKey:holder.publicKey});
cases.push(['checkpoint older than the retained lines',pruned(),early,holder,'not_evaluated checkpoint_before_retained_history']);
store.close();

// A journal that also holds a document signed by a quorum: one line per signature.
const realmStore=new IdentityStore(), roots=['a','b'].map(x=>createIdentity({id:'authority-'+x,role:'service'}));
configureTrustRealm(realmStore,{realm:'atlas',authorities:roots.map(x=>({id:x.id,publicKey:x.publicKey})),threshold:2});
const state=(sequence,now)=>makeTrustSnapshot(roots,{realm:'atlas',sequence,entries:[{id:bank.id,role:'service',publicKey:bank.publicKey}],now});
applyTrustSnapshot(realmStore,{realm:'atlas',tokens:state(2,T),now:T});
applyTrustSnapshot(realmStore,{realm:'atlas',tokens:state(1,T+1),now:T+1});
const realmSeal=realmStore.journal.checkpoint(holder,{now:T+2}), withQuorum=structuredClone(realmStore.journal.export());
realmStore.close();
if(withQuorum.entries.length!==4||withQuorum.entries.some(e=>e.kind!=='quorum-document')) throw new Error('quorum lines missing');
cases.push(
  ['documents signed by a quorum, accepted then refused',withQuorum,realmSeal,holder,'intact matches_checkpoint'],
  ['unknown kind of line',rechain((x=>{x.entries[1].kind='secret-kind';return x;})(structuredClone(withQuorum)),1),realmSeal,holder,'broken line_malformed'],
);

// A journal that holds profile-3 proofs (one proof, two signatures): each line names profile 3.
const hybridStore=new IdentityStore(), both=createHybridIdentity({id:'atlas-hybrid',role:'service'});
hybridStore.enroll(both);
const twice=(now=T)=>signHybridPacket(both,{purpose:ctx.purpose,audience:ctx.audience,now,body:Buffer.from('fictional statement')});
const hybridProof=twice();
verifyPacket(hybridStore,hybridProof,{...ctx,subject:both.id},{now:T});
verifyPacket(hybridStore,hybridProof,{...ctx,subject:both.id},{now:T+1});
hybridStore.journal.recordIssued(twice(T+2),{now:T+2});
const hybridSeal=hybridStore.journal.checkpoint(holder,{now:T+3}), withHybrid=structuredClone(hybridStore.journal.export());
hybridStore.close();
if(withHybrid.entries.length!==3||withHybrid.entries.some(e=>e.profile!==3)) throw new Error('profile-3 lines missing');
cases.push(
  ['profile-3 proofs, accepted, replayed and issued',withHybrid,hybridSeal,holder,'intact matches_checkpoint'],
  ['unknown profile 4',rechain((x=>{x.entries[0].profile=4;return x;})(structuredClone(withHybrid)),0),hybridSeal,holder,'broken line_malformed'],
);

const invalid=[
  ['not an object',null],['unknown format',{...original,format:'other'}],['entries not a list',{...original,entries:'x'}],
  ['negative head',{...original,head:{seq:-1,hash:original.head.hash}}],['journal identifier too short',{...original,id:'abc'}],
];
const out={format:'hua-proof-journal-vectors-v1',note:'Verdicts produced by the JavaScript reference; see JOURNAL.md.',cases:[],invalid:[]};
for(const [name,exported,checkpoint,signer,want] of cases) {
  const publicKey=signer?key(signer):null;
  const expected=verifyJournalExport(exported,checkpoint?{checkpoint,publicKey:signer.publicKey}:null);
  if(expected.status+' '+expected.reason!==want) throw new Error(name+': the reference says '+expected.status+' '+expected.reason+', expected '+want);
  out.cases.push({name,export:exported,checkpoint,publicKey,expected});
}
for(const [name,exported] of invalid) {
  let threw=false;
  try {verifyJournalExport(exported);} catch(error) {threw=error instanceof TypeError;}
  if(!threw) throw new Error(name+': the reference accepted an invalid export');
  out.invalid.push({name,export:exported});
}
out.checkpoint={token:late,fields:(({id,seq,hash,at,signer,kid})=>({id,seq,hash,at,signer,kid}))(readCheckpoint(late))};
writeFileSync(new URL('../vectors/journal-v1.json',import.meta.url),JSON.stringify(out,null,1)+'\n');
console.log('vectors/journal-v1.json: '+out.cases.length+' cases, '+out.invalid.length+' invalid exports');
