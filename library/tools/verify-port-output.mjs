// Checks, with the reference implementation, what a port signed: deterministic Ed25519 tokens must be
// byte-identical, its ML-DSA-65 token, its profile-3 token and its managed packet must verify here.
// Usage: node tools/verify-port-output.mjs <port-output.json> [...]
import {readFileSync} from 'node:fs';
import {IdentityStore,configureTrustRealm,applyTrustSnapshot,verifyManagedPacket,toPublicKey,importMigrationPublicKey,
  importHybridPublicKey,hybridFingerprint} from '../src/index.mjs';
import {verifyPQ,pqFingerprint} from '../src/pq.mjs';
import {verifyHybridPinned} from '../src/proof.mjs';

const vectors=JSON.parse(readFileSync(new URL('../vectors/conformance-v1.json',import.meta.url),'utf8'));
let failures=0;
const check=(ok,label)=>{console.log((ok?'OK  ':'FAIL')+' '+label);if(!ok) failures++;};
for(const file of process.argv.slice(2)) {
  const out=JSON.parse(readFileSync(file,'utf8'));
  console.log('--- '+out.language);
  const total=vectors.ed25519.signing.length+vectors.ed25519.verification.length+vectors.managedAudience.length+
    vectors.trust.steps.length+vectors.mldsa65.verification.length+2*(vectors.weakKeys?.length??0)+
    vectors.composite.verification.length+vectors.composite.weakKeys.length;
  check(out.conformance?.failed===0&&out.conformance?.passed===total,'the port reports '+total+' of '+total+' cases passed');
  vectors.ed25519.signing.forEach((c,i)=>check(out.ed25519?.signing?.[i]===c.token,'Ed25519 signature identical to the reference (case '+(i+1)+')'));
  try {
    const key=importMigrationPublicKey(out.mldsa65.publicKey), kid=pqFingerprint(key);
    const r=verifyPQ(out.mldsa65.token,k=>k===kid?{id:out.mldsa65.id,role:out.mldsa65.role,publicKey:key}:null,out.mldsa65.expected,out.mldsa65.now);
    check(r.status==='accepted','ML-DSA-65 proof signed by the port verified by the reference');
    const tampered=out.mldsa65.token.slice(0,-4)+(out.mldsa65.token.endsWith('AAAA')?'BBBB':'AAAA');
    check(verifyPQ(tampered,k=>k===kid?{id:out.mldsa65.id,role:out.mldsa65.role,publicKey:key}:null,out.mldsa65.expected,out.mldsa65.now).status!=='accepted','the same proof, tampered with, is refused');
  } catch(error) {check(false,'ML-DSA-65 proof readable ('+error.message+')');}
  try {
    const c=out.composite, key=importHybridPublicKey(c.publicKey), kid=hybridFingerprint(key);
    const pin=k=>k===kid?{id:c.id,role:c.role,publicKey:key}:null;
    check(verifyHybridPinned(c.token,pin,c.expected,c.now).status==='accepted','profile-3 proof (two signatures) signed by the port verified by the reference');
    const [h,p,s]=c.token.split('.'), sig=Buffer.from(s,'base64url');
    for(const [at,half] of [[10,'post-quantum'],[sig.length-10,'classical']]) {
      const bad=Buffer.from(sig);bad[at]^=1;
      check(verifyHybridPinned(h+'.'+p+'.'+bad.toString('base64url'),pin,c.expected,c.now).reason==='invalid_signature','the same proof, its '+half+' half altered, is refused');
    }
  } catch(error) {check(false,'profile-3 proof readable ('+error.message+')');}
  const s=new IdentityStore();
  try {
    const p=vectors.trust.policy;
    configureTrustRealm(s,{realm:vectors.trust.realm,threshold:p.threshold,maxAgeMs:p.maxAgeMs,minSequence:p.minSequence,
      authorities:p.authorities.map(a=>({id:a.id,publicKey:toPublicKey(Buffer.from(a.publicKey,'base64url'))}))});
    const first=vectors.trust.steps[0];
    applyTrustSnapshot(s,{realm:vectors.trust.realm,tokens:first.tokens,now:first.now});
    const r=verifyManagedPacket(s,out.managed.token,{...out.managed.expected,realm:vectors.trust.realm},{now:out.managed.now});
    check(r.status==='accepted','managed packet signed by the port verified by the reference');
  } catch(error) {check(false,'managed packet readable ('+error.message+')');}
  finally {s.close();}
}
console.log(failures?failures+' failure(s)':'All cross-checks passed.');
process.exitCode=failures?1:0;
