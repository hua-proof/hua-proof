// Post-quantum switch-over: the same identities move from Ed25519 to ML-DSA-65, approved by the old and the new
// authority quorums, with possession of every new key proven; after the cutover the old profile is refused.
import {
  IdentityStore,createIdentity,configureTrustRealm,makeTrustSnapshot,applyTrustSnapshot,
  createMigrationIdentity,preprovisionMigrationAuthorities,createProfileMigration,proveProfileMigration,
  approveLegacyProfileMigration,approveNewProfileMigration,commitProfileMigration,signManagedPacket,signMigratedPacket,verifyAgilePacket
} from 'hua-proof';

const now=1_800_000_000_000;
const realm='fictitious-workshop', sender='control-centre';
const control=(generator,prefix)=>['a','b'].map(x=>generator({id:prefix+x,role:'service'}));
const before=control(createIdentity,'old-'), after=control(createMigrationIdentity,'new-');
const legacy=createIdentity({id:sender,role:'service'}), replacement=createMigrationIdentity({id:sender,role:'service'});
const s=new IdentityStore();
try {
  configureTrustRealm(s,{realm,authorities:before});
  preprovisionMigrationAuthorities(s,{realm,authorities:after});
  applyTrustSnapshot(s,{realm,tokens:makeTrustSnapshot(before,{realm,sequence:1,entries:[legacy],now,ttlMs:10_000}),now});
  const plan=createProfileMigration(s,{realm,replacements:[replacement],now});
  const document=plan.document;
  const ready=commitProfileMigration(s,{document,now,legacyApprovals:before.map(k=>approveLegacyProfileMigration(k,document)),
    newApprovals:after.map(k=>approveNewProfileMigration(k,document)),possessions:[proveProfileMigration(replacement,document)]});
  const scope={realm,audience:'machine-17',purpose:'command',subject:sender,role:'service'};
  const body=Buffer.from('move:station-3');
  const old=at=>signManagedPacket(legacy,{...scope,now:at,body}), pq=at=>signMigratedPacket(replacement,{...scope,now:at,body});
  console.log('Switch-over prepared:',ready.reason);
  console.log('Before, Ed25519 profile:',verifyAgilePacket(s,old(now),scope,{now}).reason);
  console.log('After, old profile:',verifyAgilePacket(s,old(ready.cutover),scope,{now:ready.cutover}).reason);
  console.log('After, same identity with ML-DSA-65:',verifyAgilePacket(s,pq(ready.cutover),scope,{now:ready.cutover}).subject);
} finally {s.close();}
