import {test} from 'node:test';
import assert from 'node:assert/strict';
import {randomBytes} from 'node:crypto';
import {createHybridIdentity,createMigrationIdentity} from '../src/index.mjs';
import {exportNewProfileKey,importNewProfileKey,newProfileKid,newProfileOf,readNewProfile,signNewProfile,verifyNewProfile} from '../src/new-profile.mjs';
import {hybridFingerprint} from '../src/index.mjs';

const T=1_800_000_000_000;
test('a new-profile key is read by its length: ML-DSA-65 (profile 2) or composite (profile 3), nothing in between',()=>{
  const post=createMigrationIdentity({id:'one',role:'device'}), both=createHybridIdentity({id:'two',role:'device'});
  assert.equal(newProfileOf(importNewProfileKey(exportNewProfileKey(post.publicKey))),2);
  assert.equal(newProfileOf(importNewProfileKey(exportNewProfileKey(both.publicKey))),3);
  // The kid of a composite key is the kid its profile-3 proofs carry.
  assert.equal(newProfileKid(both.publicKey),hybridFingerprint(both.publicKey));
  for(const length of [1975,1980,1983])
    assert.throws(()=>importNewProfileKey(randomBytes(length).toString('base64url')),/invalid new-profile public key/);
  assert.throws(()=>importNewProfileKey(randomBytes(1985).toString('base64url')));
});
test('a token that is not a compact proof is refused before any reading',()=>{
  for(const token of [42,null,'','no-dot-at-all','.starts-with-a-dot'])
    assert.throws(()=>readNewProfile(token),/invalid compact signature/);
  const both=createHybridIdentity({id:'two',role:'device'});
  const proof=signNewProfile(both,{purpose:'notice',audience:'app',body:new Uint8Array([1]),now:T});
  const pin=k=>k===newProfileKid(both.publicKey)?{id:both.id,role:both.role,publicKey:both.publicKey}:null;
  const expected={subject:both.id,role:both.role,purpose:'notice',audience:'app'};
  assert.equal(verifyNewProfile(proof,pin,expected,T).status,'accepted');
  assert.equal(verifyNewProfile('no-dot-at-all',pin,expected,T).reason,'unsupported_profile_or_malformed');
});
