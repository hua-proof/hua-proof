// Public attack vectors. Project Wycheproof (C2SP) publishes signatures built to catch a verifier that accepts what it
// must refuse: truncated, padded, malleable or re-encoded signatures, weak public keys, boundary values. The files in
// test/vectors-real/wycheproof are theirs, unchanged, at the commit named below (Apache-2.0, see THIRD-PARTY-NOTICES).
// What is replayed is the path of the library: its own admission of a public key (toPublicKey, importMigrationPublicKey),
// then the verification call it makes, with the signature length it requires.
import {test} from 'node:test';
import assert from 'node:assert/strict';
import {createHash,verify} from 'node:crypto';
import {readFileSync} from 'node:fs';
import {toPublicKey,importMigrationPublicKey} from '../src/index.mjs';

const COMMIT='cb2308fa39a7451e03405ef4796d62dc9924d82d';
const FILES=Object.freeze({
  'ed25519_test.json':'ea80ffebac085e21cb9d3e903e7fa2b448d96702da5b31f061d0b83b430b74b3',
  'mldsa_65_verify_test.json':'1ca235f61928421a173a171780beb00264ae9155dc33c52a11e1766cc7979034'
});
function load(name) {
  const bytes=readFileSync(new URL('vectors-real/wycheproof/'+name,import.meta.url));
  assert.equal(createHash('sha256').update(bytes).digest('hex'),FILES[name],name+' is not the file of Wycheproof commit '+COMMIT);
  return JSON.parse(bytes.toString('utf8'));
}
const hex=text=>Buffer.from(text,'hex');
const admitted=make=>{try {return make();} catch(error) {if(error instanceof TypeError||error?.code?.startsWith?.('ERR_OSSL')) return null;throw error;}};

test('Ed25519: every Wycheproof vector gets the answer it must, and no weak public key is admitted',()=>{
  const file=load('ed25519_test.json');
  const count={valid:0,invalid:0,weakKeysRefused:0,vectorsBehindWeakKeys:0};
  for(const group of file.testGroups) {
    const weak=group.tests.some(t=>t.flags.includes('SmallOrderPublicKey')||t.flags.includes('MixedOrderPublicKey'));
    const key=admitted(()=>toPublicKey(hex(group.publicKey.pk)));
    if(weak) {
      // Wycheproof marks these "acceptable": a verifier may take them. The library does not: with such a key, a signature
      // can be valid for several messages, or forged without any private key.
      assert.equal(key,null,'a public key that is not of prime order was admitted: '+group.publicKey.pk);
      count.weakKeysRefused++;count.vectorsBehindWeakKeys+=group.tests.length;
      continue;
    }
    assert.ok(key,'a sound public key was refused: '+group.publicKey.pk);
    for(const t of group.tests) {
      const signature=hex(t.sig), accepted=signature.length===64&&verify(null,hex(t.msg),key,signature);
      assert.ok(t.result==='valid'||t.result==='invalid','vector '+t.tcId+' has an unexpected expected result: '+t.result);
      assert.equal(accepted,t.result==='valid','Wycheproof Ed25519 vector '+t.tcId+' ('+t.comment+'; '+t.flags.join(', ')+') must be '+t.result);
      count[t.result]++;
    }
  }
  assert.equal(count.valid+count.invalid+count.vectorsBehindWeakKeys,file.numberOfTests,'every vector of the file was replayed');
  assert.ok(count.valid>=100&&count.invalid>=60&&count.weakKeysRefused>=20,'vectors replayed: '+JSON.stringify(count));
});

test('ML-DSA-65: every Wycheproof verification vector gets the answer it must',()=>{
  const file=load('mldsa_65_verify_test.json');
  const count={valid:0,invalid:0,keysRefused:0,vectorsBehindRefusedKeys:0,withContext:0};
  for(const group of file.testGroups) {
    const key=admitted(()=>importMigrationPublicKey(hex(group.publicKeyDer).toString('base64url')));
    const keyMustFail=group.tests.every(t=>t.flags.includes('IncorrectPublicKeyLength'));
    if(!key) {
      // A key the library refuses can verify nothing: every vector behind it must be one that Wycheproof wants refused.
      for(const t of group.tests) assert.equal(t.result,'invalid','the key of group with vector '+t.tcId+' was refused, but Wycheproof expects this vector to be valid');
      count.keysRefused++;count.vectorsBehindRefusedKeys+=group.tests.length;
      continue;
    }
    assert.ok(!keyMustFail,'a public key of the wrong length was admitted (vector '+group.tests[0].tcId+')');
    for(const t of group.tests) {
      const signature=hex(t.sig), context=t.ctx?hex(t.ctx):Buffer.alloc(0);
      // The library always verifies with an empty context: a signature made for another context must therefore be refused.
      const accepted=signature.length===3309&&verify(null,hex(t.msg),key,signature);
      const expected=t.result==='valid'&&context.length===0;
      if(context.length) count.withContext++;
      assert.equal(accepted,expected,'Wycheproof ML-DSA-65 vector '+t.tcId+' ('+t.comment+'; '+t.flags.join(', ')+') must be '+(expected?'accepted':'refused'));
      count[expected?'valid':'invalid']++;
    }
  }
  assert.equal(count.valid+count.invalid+count.vectorsBehindRefusedKeys,file.numberOfTests,'every vector of the file was replayed');
  assert.ok(count.valid>=60&&count.invalid>=100,'vectors replayed: '+JSON.stringify(count));
});
