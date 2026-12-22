// Two linked systems that verify each other: a control centre and a physical machine.
// Each keeps its own private store; the machine's key never leaves its component (simulated here by a
// signing callback, like a secure element or an HSM). Entirely fictitious data.
import {createHash,generateKeyPairSync,sign} from 'node:crypto';
import {rmSync} from 'node:fs';
import {tmpdir} from 'node:os';
import {join} from 'node:path';
import {
  IdentityStore,createPrivateDirectory,createIdentity,configureTrustRealm,makeTrustSnapshot,applyTrustSnapshot,
  signManagedPacket,signManagedPacketWithProvider,verifyManagedPacket,signArtifactManifest,verifyArtifactManifest, verifyJournalExport
} from 'hua-proof';

const realm='fictitious-workshop', t0=Date.now();
const dir=createPrivateDirectory(join(tmpdir(),'linked-systems-'+process.pid+'-'+t0));
const centreStore=new IdentityStore(join(dir,'centre.sqlite'));
const machineStore=new IdentityStore(join(dir,'machine.sqlite'));
const line=(label,verdict)=>console.log(label.padEnd(58),verdict.status,verdict.reason);
try {
  // 1. Two independent authorities (quorum of 2) publish who belongs to the system.
  const authorities=['authority-a','authority-b'].map(id=>createIdentity({id,role:'service'}));
  for(const s of [centreStore,machineStore]) configureTrustRealm(s,{realm,authorities,threshold:2});

  // 2. The centre has a protected software key; the machine signs inside its hardware component (callback).
  const centre=createIdentity({id:'control-centre',role:'service'});
  const component=generateKeyPairSync('ed25519');
  const machine={id:'machine-17',role:'installation',publicKey:component.publicKey,
    sign:bytes=>sign(null,bytes,component.privateKey)};          // the private key stays in the component
  const publish=(sequence,entries,now)=>{
    const tokens=makeTrustSnapshot(authorities,{realm,sequence,entries,now,ttlMs:600_000});
    for(const s of [centreStore,machineStore]) applyTrustSnapshot(s,{realm,tokens,now});
  };
  publish(1,[centre,{id:machine.id,role:machine.role,publicKey:machine.publicKey,issuer:centre.id}],t0);

  // 3. Command signed by the centre, verified by the machine with its own expected configuration.
  const command=Buffer.from(JSON.stringify({action:'move',to:'station-3',number:41}));
  const expectedByMachine={realm,subject:centre.id,role:'service',purpose:'command',audience:machine.id};
  const token=signManagedPacket(centre,{realm,audience:machine.id,purpose:'command',body:command,now:t0+1});
  line('Machine: command from the centre',verifyManagedPacket(machineStore,token,expectedByMachine,{now:t0+2}));
  line('Machine: the same command replayed',verifyManagedPacket(machineStore,token,expectedByMachine,{now:t0+3}));
  const impostor=createIdentity({id:centre.id,role:'service'});
  const forged=signManagedPacket(impostor,{realm,audience:machine.id,purpose:'command',body:command,now:t0+4});
  line('Machine: same name, other key',verifyManagedPacket(machineStore,forged,expectedByMachine,{now:t0+5}));

  // 4. Acknowledgement from the machine, bound to the exact digest of the command, verified by the centre.
  const ack=Buffer.from(JSON.stringify({command:createHash('sha256').update(command).digest('base64url'),state:'done'}));
  const ackToken=await signManagedPacketWithProvider(machine,{realm,audience:centre.id,purpose:'ack',body:ack,now:t0+6});
  const expectedByCentre={realm,subject:machine.id,role:'installation',purpose:'ack',audience:centre.id};
  const received=verifyManagedPacket(centreStore,ackToken,expectedByCentre,{now:t0+7});
  line('Centre: ack signed inside the machine component',received);
  if(received.status==='accepted') console.log('  ack bound to the command:',JSON.parse(received.body).command===
    createHash('sha256').update(command).digest('base64url'));

  // 5. Firmware: the machine installs only the bytes announced by the approved publisher.
  const firmware=Buffer.from('fictitious firmware v2');
  const batch={realm,audience:machine.id,artifactId:'arm-firmware',version:'2.0.0'};
  const manifest=signArtifactManifest(centre,{...batch,sha256:createHash('sha256').update(firmware).digest('base64url'),now:t0+8});
  line('Machine: announced firmware',verifyArtifactManifest(machineStore,manifest,{...batch,publisher:centre.id,artifactBytes:firmware,now:t0+9}));
  line('Machine: modified firmware',verifyArtifactManifest(machineStore,manifest,
    {...batch,publisher:centre.id,artifactBytes:Buffer.from('trapped firmware'),now:t0+10}));

  // 6. The quorum removes the machine; its next messages are refused by the centre.
  publish(2,[centre],t0+11);
  const after=await signManagedPacketWithProvider(machine,{realm,audience:centre.id,purpose:'ack',body:ack,now:t0+12});
  line('Centre: machine removed by the quorum',verifyManagedPacket(centreStore,after,expectedByCentre,{now:t0+13}));

  // 7. Traceability: each side kept one line per verdict, and the centre seals its journal for a third party.
  centreStore.journal.recordIssued(token,{now:t0+14});
  const sent=centreStore.journal.entries({direction:'issued'})[0], got=machineStore.journal.entries({status:'accepted'}).find(e=>e.kind==='managed'&&e.purpose==='command');
  console.log('Journal: the command is the same proof on both sides:',sent.proof===got.proof);
  for(const e of machineStore.journal.entries()) console.log('  machine journal',e.seq,e.kind,e.subject,e.purpose,e.status,e.reason);
  const checkpoint=centreStore.journal.checkpoint(centre,{now:t0+15});
  const state=verifyJournalExport(centreStore.journal.export(),{checkpoint,publicKey:centre.publicKey});
  console.log('Journal of the centre, verified without its store:',state.status,'through line',state.sealedThrough);
} finally {
  centreStore.close();machineStore.close();
  rmSync(dir,{recursive:true,force:true});
}
