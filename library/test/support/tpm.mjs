// Synthetic TPM 2.0 structures (TPMT_PUBLIC, TPMS_ATTEST, TPMT_SIGNATURE) and AIK certificate parts, shared by the
// TPM profile tests and the WebAuthn 'tpm' attestation tests.
import {createHash,randomBytes,sign} from 'node:crypto';
import {AsnSerializer} from '@peculiar/asn1-schema';
import {SubjectAlternativeName,GeneralName} from '@peculiar/asn1-x509';
import {TPMA} from '../../src/tpm-attestation.mjs';
import {name} from './certs.mjs';

export const sha256=b=>createHash('sha256').update(b).digest();
export const u16=v=>{const b=Buffer.alloc(2);b.writeUInt16BE(v);return b;};
export const u32=v=>{const b=Buffer.alloc(4);b.writeUInt32BE(v>>>0);return b;};
export const b2=x=>Buffer.concat([u16(x.length),x]);
export const policy=sha256(Buffer.from('operator policy: PolicyAuthValue + PolicyCommandCode(TPM2_Sign)'));
export const GOOD=TPMA.fixedTPM|TPMA.fixedParent|TPMA.sensitiveDataOrigin|TPMA.sign;
export const MANUFACTURER='id:414D4400';

export function pubArea(key,{attributes=GOOD,authPolicy=policy,curve=0x0003,scheme=[0x0018,0x000b],symmetric=0x0010,nameAlg=0x000b,suffix=Buffer.alloc(0)}={}) {
  const {x,y}=key.publicKey.export({format:'jwk'});
  return Buffer.concat([u16(0x0023),u16(nameAlg),u32(attributes),b2(authPolicy),u16(symmetric),
    ...scheme.map(u16),u16(curve),u16(0x0010),
    b2(Buffer.from(x,'base64url')),b2(Buffer.from(y,'base64url')),suffix]);
}
export function certifyInfo(extraData,area,{magic=0xff544347,type=0x8017,suffix=Buffer.alloc(0)}={}) {
  const name=Buffer.concat([u16(0x000b),sha256(area)]);
  return Buffer.concat([u32(magic),u16(type),b2(randomBytes(34)),b2(extraData),randomBytes(17),randomBytes(8),b2(name),b2(randomBytes(34)),suffix]);
}
// TPMT_SIGNATURE as a TPM returns it; relabel lets a test claim another scheme or hash for the same bytes.
export function tpmSign(privateKey,data,{alg,hash=0x000b}={}) {
  if(privateKey.asymmetricKeyType==='rsa') return Buffer.concat([u16(alg??0x0014),u16(hash),b2(sign('sha256',data,privateKey))]);
  const rs=sign('sha256',data,{key:privateKey,dsaEncoding:'ieee-p1363'});
  return Buffer.concat([u16(alg??0x0018),u16(hash),b2(rs.subarray(0,32)),b2(rs.subarray(32))]);
}
export const san=(attrs,critical=true)=>({oid:'2.5.29.17',critical,der:Buffer.from(AsnSerializer.serialize(new SubjectAlternativeName([
  new GeneralName({directoryName:name(attrs)})])))});
export const TCG=[['2.23.133.2.1',MANUFACTURER],['2.23.133.2.2','Model'],['2.23.133.2.3','id:00010002']];
