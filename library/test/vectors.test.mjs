import assert from 'node:assert/strict';
import {test} from 'node:test';
import {readFileSync} from 'node:fs';
import {IdentityStore,toPublicKey,verifyPacket,keyFingerprint} from 'hua-proof';
const vectors=JSON.parse(readFileSync(new URL('../vectors/origin-v1.json',import.meta.url),'utf8'));
test('the Node verifier matches the cross-language origin-v1 vector sequence',()=>{
  const s=new IdentityStore();
  try {
    const publicKey=toPublicKey(Buffer.from(vectors.key,'base64url'));
    assert.equal(keyFingerprint(publicKey),vectors.id);
    s.enroll({id:vectors.context.subject,role:vectors.context.role,publicKey});
    for (const [token,status,reason,now=vectors.now] of vectors.rows) {
      const r=verifyPacket(s,token,vectors.context,{now});
      assert.deepEqual([r.status,r.reason],[status,reason]);
    }
  } finally {s.close();}
});

test('the JavaScript verifier matches the Python distributed trust fixture',async()=>{
  const {configureTrustRealm,applyTrustSnapshot}=await import('../src/index.mjs');
  const v=JSON.parse(readFileSync(new URL('../vectors/distributed-trust-v1.json',import.meta.url),'utf8'));
  const s=new IdentityStore();
  const reasons={accepted:'trust_updated',quorum_missing:'insufficient_authority_signatures',
    trust_rollback:'trust_rollback',retired_key:'retired_or_reassigned_trust_key'};
  try {
    configureTrustRealm(s,{realm:v.realm,authorities:v.authorities.map(a=>({id:a.id,publicKey:toPublicKey(Buffer.from(a.raw,'base64url'))}))});
    for(const c of v.conditions) assert.equal(applyTrustSnapshot(s,{realm:v.realm,tokens:c.tokens,now:v.at}).reason,reasons[c.after]);
  } finally {s.close();}
});
