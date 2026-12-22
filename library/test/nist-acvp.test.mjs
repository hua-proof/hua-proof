// Official vectors. NIST's ACVP vectors for ML-DSA-65 (FIPS 204), extracted unchanged by tools/extract-nist-acvp.mjs from
// usnistgov/ACVP-Server at the commit it names (see THIRD-PARTY-NOTICES.txt): key generation from a seed, and the pure
// external interface with a context string, which is the one the library uses (signPQ and verifyPQ, empty context).
// What is replayed is the engine the library calls (node:crypto, OpenSSL), through the public-key admission of the library.
import {test} from 'node:test';
import assert from 'node:assert/strict';
import {createHash,createPrivateKey,createPublicKey,sign,verify} from 'node:crypto';
import {readFileSync} from 'node:fs';
import {importMigrationPublicKey} from '../src/index.mjs';

const SHA256='0f59c201009b32383b011f91b33a744fc8824ab367d124023bb8417a11cbac51';
const bytes=readFileSync(new URL('vectors-real/nist-acvp/ml-dsa-65.json',import.meta.url));
const hex=text=>Buffer.from(text,'hex');
const der=(tag,body)=>{const n=body.length;const len=n<128?Buffer.from([n]):n<256?Buffer.from([0x81,n]):Buffer.from([0x82,n>>8,n&255]);return Buffer.concat([Buffer.from([tag]),len,body]);};
const ALGID=hex('300b0609608648016503040312');   // id-ml-dsa-65, 2.16.840.1.101.3.4.3.18
const pkcs8=inner=>createPrivateKey({key:der(0x30,Buffer.concat([hex('020100'),ALGID,der(0x04,inner)])),format:'der',type:'pkcs8'});
const spki=pk=>der(0x30,Buffer.concat([ALGID,der(0x03,Buffer.concat([Buffer.from([0]),pk]))]));
const rawPublic=key=>{const d=key.export({format:'der',type:'spki'});return d.subarray(d.length-1952);};

test('the NIST ACVP extract is the one written by the extraction tool, with every kept case',()=>{
  assert.equal(createHash('sha256').update(bytes).digest('hex'),SHA256,'test/vectors-real/nist-acvp/ml-dsa-65.json changed');
  const v=JSON.parse(bytes.toString('utf8'));
  assert.deepEqual([v.keyGen.length,v.sigVer.length,v.sigGen.length],[25,15,30]);
  assert.ok(v.sigVer.some(t=>t.testPassed)&&v.sigVer.some(t=>!t.testPassed),'the verification cases hold both answers');
  assert.ok(v.sigGen.some(t=>t.deterministic)&&v.sigGen.some(t=>!t.deterministic),'deterministic and hedged signing');
});
const V=JSON.parse(bytes.toString('utf8'));

test('ML-DSA-65 key generation: every NIST seed gives exactly the NIST public key',()=>{
  for(const t of V.keyGen) {
    const pk=rawPublic(createPublicKey(pkcs8(der(0x80,hex(t.seed)))));
    assert.ok(pk.equals(hex(t.pk)),'NIST keyGen case '+t.tcId);
  }
  // Witness: the comparison sees a single flipped byte.
  const t=V.keyGen[0], wrong=hex(t.pk); wrong[700]^=1;
  assert.ok(!rawPublic(createPublicKey(pkcs8(der(0x80,hex(t.seed))))).equals(wrong));
});

test('ML-DSA-65 verification: every NIST case gets the answer NIST expects, through the key admission of the library',()=>{
  let accepted=0, refused=0;
  for(const t of V.sigVer) {
    const encoded=spki(hex(t.pk)).toString('base64url');
    const key=importMigrationPublicKey(encoded);
    const ok=verify(null,hex(t.message),{key,context:hex(t.context)},hex(t.signature));
    assert.equal(ok,t.testPassed,'NIST sigVer case '+t.tcId+' ('+t.reason+') must be '+(t.testPassed?'accepted':'refused'));
    ok?accepted++:refused++;
  }
  assert.ok(accepted>0&&refused>0,'accepted '+accepted+', refused '+refused);
});

test('ML-DSA-65 signing: every NIST signature verifies under the key derived from the NIST private key, and only with its context',()=>{
  for(const t of V.sigGen) {
    const priv=pkcs8(hex(t.sk)), pub=createPublicKey(priv);
    const message=hex(t.message), context=hex(t.context), expected=hex(t.signature);
    assert.ok(verify(null,message,{key:pub,context},expected),'NIST sigGen case '+t.tgId+'/'+t.tcId);
    const other=Buffer.concat([context,Buffer.from([0])]);
    if(other.length<=255) assert.ok(!verify(null,message,{key:pub,context:other},expected),'another context must fail: '+t.tcId);
    const altered=Buffer.from(message); if(altered.length) {altered[0]^=1; assert.ok(!verify(null,altered,{key:pub,context},expected),'altered message: '+t.tcId);}
    // The engine signs with fresh randomness (hedged, as the library does): its signature is new, and verifies.
    const mine=sign(null,message,{key:priv,context});
    assert.ok(verify(null,message,{key:pub,context},mine),'own signature, case '+t.tcId);
    if(t.deterministic) assert.ok(!mine.equals(expected),'a hedged signature never repeats the deterministic one: '+t.tcId);
  }
});
