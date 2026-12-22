// Child process of recovery-pq.test.mjs: started with NODE_EXTRA_CA_CERTS so the real fetch trusts the local test certificate.
import {createServer} from 'node:https';
import {readFileSync} from 'node:fs';
import {
  IdentityStore,createIdentity,createMigrationIdentity,configureTrustRealm,applyTrustSnapshot,makeTrustSnapshot,
  preprovisionMigrationAuthorities,createProfileMigration,approveLegacyProfileMigration,approveNewProfileMigration,
  proveProfileMigration,commitProfileMigration,signMigratedPacket,verifyAgilePacket,
  createNewProfileTrustDocument,signNewProfileTrustDocument,refreshNewProfileTrustFromSource
} from '../../src/index.mjs';

const [keyFile,certFile]=process.argv.slice(2);
const T=1_800_000_000_000, cutoff=T+10_000, realm='local-tls-realm';
const oldRoots=['old-a','old-b'].map(id=>createIdentity({id,role:'service'}));
const pubRoots=['pq-a','pq-b'].map(id=>createMigrationIdentity({id,role:'service'}));
const intruders=['pq-x','pq-y'].map(id=>createMigrationIdentity({id,role:'service'}));
const center=createIdentity({id:'control-center',role:'service'}), newCenter=createMigrationIdentity({id:center.id,role:center.role});
const s=new IdentityStore();
configureTrustRealm(s,{realm,authorities:oldRoots});
preprovisionMigrationAuthorities(s,{realm,authorities:pubRoots});
applyTrustSnapshot(s,{realm,tokens:makeTrustSnapshot(oldRoots,{realm,sequence:1,entries:[center],now:T,ttlMs:10_000}),now:T});
const d=createProfileMigration(s,{realm,replacements:[newCenter],now:T,ttlMs:60_000}).document;
commitProfileMigration(s,{document:d,legacyApprovals:oldRoots.map(k=>approveLegacyProfileMigration(k,d)),
  newApprovals:pubRoots.map(k=>approveNewProfileMigration(k,d)),possessions:[proveProfileMigration(newCenter,d)],now:T});

const bundle=(sequence,list,{signers=pubRoots,forRealm=realm,now=cutoff+1}={})=>{
  const document=createNewProfileTrustDocument({realm:forRealm,sequence,entries:list,now,ttlMs:60_000});
  return {document,approvals:signers.map(k=>signNewProfileTrustDocument(k,document))};
};
let reply={status:200,type:'application/json',body:''};
const server=createServer({key:readFileSync(keyFile),cert:readFileSync(certFile)},(_req,res)=>{
  res.writeHead(reply.status,{'content-type':reply.type,...(reply.location?{location:reply.location}:{})});res.end(reply.body);
});
await new Promise((resolve,reject)=>{server.once('error',reject);server.listen(0,'127.0.0.1',resolve);});
const source='https://127.0.0.1:'+server.address().port+'/trust';
const serve=value=>{reply={status:200,type:'application/json',body:typeof value==='string'?value:JSON.stringify(value)};};
const refresh=now=>refreshNewProfileTrustFromSource(s,{realm,source,timeoutMs:15_000,now:()=>now}).then(r=>r.reason);
const out={};
try {
  // Revocation: the control center disappears from the ML-DSA directory.
  serve(bundle(3,[]));
  out.revoked=await refresh(cutoff+2);
  const p=signMigratedPacket(newCenter,{realm,audience:'machine',purpose:'command',body:Buffer.from('stop'),now:cutoff+3});
  out.afterRevocation=verifyAgilePacket(s,p,{realm,subject:center.id,role:'service',audience:'machine',purpose:'command'},{now:cutoff+3}).status;
  serve(bundle(4,[newCenter],{forRealm:'another-realm'}));
  out.otherRealm=await refresh(cutoff+4);
  serve('['+'"x",'.repeat(700_000)+'"x"]');
  out.tooLarge=await refresh(cutoff+4);
  reply={status:302,type:'application/json',body:'',location:'https://127.0.0.1:1/elsewhere'};
  out.redirect=await refresh(cutoff+4);
  serve({document:{body:'e30',directory:'e30',extra:1},approvals:[]});
  out.malformed=await refresh(cutoff+4);
  serve(bundle(4,[newCenter],{signers:intruders}));
  out.wrongSigners=await refresh(cutoff+4);
  serve(bundle(2,[newCenter],{now:cutoff+1}));
  out.rollback=await refresh(cutoff+4);
} finally {
  server.close();s.close();
}
process.stdout.write(JSON.stringify(out));
