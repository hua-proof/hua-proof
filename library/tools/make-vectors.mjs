import {createPrivateKey,createPublicKey} from 'node:crypto';
import {writeFileSync} from 'node:fs';
import {keyFingerprint,rawPublicKey,signPacket} from '../src/index.mjs';

const now=1_800_000_000_000;
function fixture(n) {
  // Fixed synthetic seed, deliberately public; not usable as a protected identity.
  const privateKey=createPrivateKey({type:'pkcs8',format:'der',key:Buffer.concat([
    Buffer.from('302e020100300506032b657004220420','hex'),Buffer.alloc(32,n)
  ])});
  return {privateKey,publicKey:createPublicKey(privateKey),role:'service',id:'atlas-synthetic'};
}
const issuer=fixture(7),other=fixture(8);
const context={subject:issuer.id,role:'service',purpose:'notice',audience:'installation-a'};
const id=Buffer.alloc(24,2).toString('base64url');
const token=(bank,extra={})=>signPacket(bank,{...context,id,now,ttlMs:2000,body:Buffer.from('Atlas: fictional statement'),...extra});
const good=token(issuer);
const [h,p,s]=good.split('.');
const bad=JSON.parse(Buffer.from(p,'base64url')); bad[8]=Buffer.from('modified').toString('base64url');
const modified=h+'.'+Buffer.from(JSON.stringify(bad)).toString('base64url')+'.'+s;
const rows=[
  [token(other),'not_established','unknown_signer'],
  [modified,'refused','invalid_signature'],
  [token(issuer,{audience:'installation-b'}),'refused','wrong_context'],
  [good,'accepted','verified'],
  [good,'refused','already_received'],
  [good,'refused','outside_validity_window',now+2000],
];
writeFileSync(new URL('../vectors/origin-v1.json',import.meta.url),JSON.stringify({
  id:keyFingerprint(issuer.publicKey),key:rawPublicKey(issuer.publicKey).toString('base64url'),context,now,rows
},null,2)+'\n');
