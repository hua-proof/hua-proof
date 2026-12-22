import {createPrivateKey,createPublicKey} from 'node:crypto';
import {writeFileSync} from 'node:fs';
import {keyFingerprint,makeTrustSnapshot,rawPublicKey} from '../src/index.mjs';
function key(id,n) {
  // Synthetic public fixtures only. Never use the fixed seeds outside these tests.
  const privateKey=createPrivateKey({type:'pkcs8',format:'der',key:Buffer.concat([
    Buffer.from('302e020100300506032b657004220420','hex'),Buffer.alloc(32,n)])});
  return {id,role:'service',privateKey,publicKey:createPublicKey(privateKey)};
}
const realm='synthetic-realm',at=1_800_000_000_000;
const a=key('root-a',25),b=key('root-b',26),issuer=key('bank-atlas',27);
const snaps=(sequence,entries)=>makeTrustSnapshot([a,b],{realm,sequence,entries,now:at,ttlMs:5_000});
const initial=snaps(1,[issuer]), revoke=snaps(2,[]);
writeFileSync(new URL('../vectors/distributed-trust-v1.json',import.meta.url),JSON.stringify({
  realm,at,authorities:[a,b].map(x=>({id:x.id,kid:keyFingerprint(x.publicKey),raw:rawPublicKey(x.publicKey).toString('base64url')})),
  conditions:[
    {tokens:initial,after:'accepted',workloadCount:1},
    {tokens:revoke.slice(0,1),after:'quorum_missing',workloadCount:1},
    {tokens:revoke,after:'accepted',workloadCount:0},
    {tokens:initial,after:'trust_rollback',workloadCount:0},
    {tokens:snaps(3,[issuer]),after:'retired_key',workloadCount:0}
  ]
},null,2)+'\n');
