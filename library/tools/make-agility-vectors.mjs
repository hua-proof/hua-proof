// Writes the switch-over vectors read by tools/verify-agility-vectors.py.
// Usage: node tools/make-agility-vectors.mjs             vectors/agility-mldsa65.json   (Ed25519 → ML-DSA-65)
//        node tools/make-agility-vectors.mjs composite   vectors/agility-composite.json (Ed25519 → composite, RFC 10073)
import {writeFileSync} from 'node:fs';
import {
  IdentityStore,createIdentity,createMigrationIdentity,createHybridIdentity,configureTrustRealm,applyTrustSnapshot,makeTrustSnapshot,
  preprovisionMigrationAuthorities,createProfileMigration,approveLegacyProfileMigration,approveNewProfileMigration,
  proveProfileMigration,commitProfileMigration,signManagedPacket,signMigratedPacket,verifyAgilePacket
} from '../src/index.mjs';
import {exportNewProfileKey} from '../src/new-profile.mjs';

const composite=process.argv[2]==='composite';
if(process.argv.length>3||(process.argv[2]!==undefined&&!composite)) {console.error('usage: node tools/make-agility-vectors.mjs [composite]');process.exit(2);}
const realm='synthetic-migration',now=1_800_000_000_000,cutover=now+10_000;
const old=['left-ed','right-ed'].map(id=>createIdentity({id,role:'service'}));
// The composite set mixes a composite authority and an ML-DSA-65 authority: the pinned key decides each one's profile.
const newer=composite?[createHybridIdentity({id:'left-composite',role:'service'}),createMigrationIdentity({id:'right-pq',role:'service'})]
  :['left-pq','right-pq'].map(id=>createMigrationIdentity({id,role:'service'}));
const one=createIdentity({id:'atlas-fictional',role:'service'});
const two=composite?createHybridIdentity({id:one.id,role:one.role}):createMigrationIdentity({id:one.id,role:one.role});
const s=new IdentityStore();
const expected={realm,subject:one.id,role:'service',purpose:'statement',audience:'client'};
try {
  configureTrustRealm(s,{realm,authorities:old});
  preprovisionMigrationAuthorities(s,{realm,authorities:newer});
  const legacy=makeTrustSnapshot(old,{realm,sequence:1,entries:[one],now,ttlMs:10_000});
  const status=applyTrustSnapshot(s,{realm,tokens:legacy,now});
  if(status.status!=='accepted') throw new Error(status.reason);
  const {document}=createProfileMigration(s,{realm,replacements:[two],now,ttlMs:10_000});
  const legacyApprovals=old.map(k=>approveLegacyProfileMigration(k,document));
  const newApprovals=newer.map(k=>approveNewProfileMigration(k,document));
  const possessions=[proveProfileMigration(two,document)];
  const applied=commitProfileMigration(s,{document,legacyApprovals,newApprovals,possessions,now});
  if(applied.status!=='accepted') throw new Error(applied.reason);
  const body=Buffer.from('Device identity survives a signature algorithm migration.');
  const wire1=signManagedPacket(one,{...expected,body,now});
  const wire2=signMigratedPacket(two,{...expected,body,now:cutover});
  const steps=[
    {token:wire1,now,expected:'accepted'},
    {token:wire2,now,expected:'refused'},
    {token:wire1,now:cutover,expected:'refused'}
  ];
  if(composite) {
    // One half alone is not the identity, and a composite proof whose Ed25519 signature is altered is refused.
    const half={id:one.id,role:one.role,publicKey:two.publicKey.mldsa65,privateKey:two.privateKey.mldsa65};
    const [h,p,sig]=signMigratedPacket(two,{...expected,body,now:cutover}).split('.');
    const altered=Buffer.from(sig,'base64url');altered[altered.length-1]^=1;
    steps.push({token:signMigratedPacket(half,{...expected,body,now:cutover}),now:cutover,expected:'refused'},
      {token:h+'.'+p+'.'+altered.toString('base64url'),now:cutover,expected:'refused'});
  }
  steps.push({token:wire2,now:cutover,expected:'accepted'});
  // A vector says only accepted or refused: an unknown signer (not_established) is a refusal for the reader.
  for(const step of steps) if((verifyAgilePacket(s,step.token,expected,{now:step.now}).status==='accepted'?'accepted':'refused')!==step.expected)
    throw new Error('profile migration fixture mismatch');
  const legacyRecord=a=>({id:a.id,der:a.publicKey.export({type:'spki',format:'der'}).toString('base64url')});
  // After the switch-over a key is given in its directory form: the SPKI of an ML-DSA-65 key, or the composite key.
  const newRecord=a=>composite?{id:a.id,key:exportNewProfileKey(a.publicKey)}:legacyRecord(a);
  writeFileSync(new URL(composite?'../vectors/agility-composite.json':'../vectors/agility-mldsa65.json',import.meta.url),
    JSON.stringify({realm,now,cutover,expected,legacy,document,legacyAuthorities:old.map(legacyRecord),
      newAuthorities:newer.map(newRecord),legacyApprovals,newApprovals,possessions,steps},null,2)+'\n');
} finally {s.close();}
