// TPM 2.0 hardware profile (PC, server, Linux or Windows machine with a TPM).
// Registration: the application creates a P-256 signing key inside the TPM, then TPM2_Certify signs a TPMS_ATTEST
// with an attestation identity key (AIK) whose certificate chains to a root pinned by the operator. The key must be
// non-exportable (fixedTPM, fixedParent, sensitiveDataOrigin), usable only for signing, protected by the TPM's
// dictionary-attack lockout, and usable ONLY through the authorization policy pinned by the operator (userWithAuth
// cleared, authPolicy equal to the pinned digest) — for example a PIN checked by the TPM itself on every use.
// Every use: TPM2_Sign over SHA-256 of the session payload. What a TPM does not prove: who typed the PIN, or a biometric.
import {createHash,createPublicKey,verify,constants} from 'node:crypto';
import {AsnParser} from '@peculiar/asn1-schema';
import {Certificate,SubjectAlternativeName,ExtendedKeyUsage,BasicConstraints,
  id_ce_subjectAltName,id_ce_extKeyUsage,id_ce_basicConstraints} from '@peculiar/asn1-x509';
import {canonicalB64,digest} from './proof.mjs';
import {opensslExecutable,pinnedRoots,revocationSource,chainToPinnedRoot,rejectUnless} from './hardware-common.mjs';

const LABEL='TPM hardware evidence rejected';
const check=x=>rejectUnless(x,LABEL);
const sha256=b=>createHash('sha256').update(b).digest();
const TPM_GENERATED=0xff544347, ST_ATTEST_CERTIFY=0x8017;
const ALG={RSA:0x0001,SHA256:0x000b,NULL:0x0010,RSASSA:0x0014,ECDSA:0x0018,ECC:0x0023}, NIST_P256=0x0003;
export const TPMA={fixedTPM:1<<1,stClear:1<<2,fixedParent:1<<4,sensitiveDataOrigin:1<<5,userWithAuth:1<<6,
  adminWithPolicy:1<<7,noDA:1<<10,encryptedDuplication:1<<11,restricted:1<<16,decrypt:1<<17,sign:1<<18};
// adminWithPolicy is deliberately neither required nor forbidden: TPM2_Certify needs the ADMIN role, and with it set the
// operator policy would have to authorize TPM2_Certify too (seen failing on a real TPM 2.0). Signing stays bound to the
// policy by userWithAuth being clear; admin actions on a fixedTPM/fixedParent key cannot sign or export it.
const REQUIRED=TPMA.fixedTPM|TPMA.fixedParent|TPMA.sensitiveDataOrigin|TPMA.sign;
const FORBIDDEN=TPMA.userWithAuth|TPMA.noDA|TPMA.restricted|TPMA.decrypt;
const OID={manufacturer:'2.23.133.2.1',model:'2.23.133.2.2',version:'2.23.133.2.3',aikEku:'2.23.133.8.3'};

// Strict big-endian reader: every structure must be consumed exactly.
export function reader(buf) {
  let at=0;
  const need=n=>{check(Number.isInteger(n)&&n>=0&&at+n<=buf.length);};
  const r={
    u8(){need(1);return buf[at++];},
    u16(){need(2);const v=buf.readUInt16BE(at);at+=2;return v;},
    u32(){need(4);const v=buf.readUInt32BE(at);at+=4;return v;},
    bytes(n){need(n);const v=buf.subarray(at,at+n);at+=n;return Buffer.from(v);},
    tpm2b(){return r.bytes(r.u16());},
    end(){check(at===buf.length);}
  };
  return r;
}
// TPMT_SIGNATURE -> {alg, value}; ECDSA is returned as IEEE P1363 r||s (32 bytes each).
export function tpmSignature(buf) {
  const r=reader(buf), alg=r.u16();
  check(r.u16()===ALG.SHA256);
  if(alg===ALG.RSASSA){const sig=r.tpm2b();r.end();check(sig.length>=256&&sig.length<=512);return {alg,value:sig};}
  check(alg===ALG.ECDSA);
  const x=r.tpm2b(), y=r.tpm2b();r.end();
  check(x.length>=1&&x.length<=32&&y.length>=1&&y.length<=32);
  return {alg,value:Buffer.concat([Buffer.alloc(32-x.length),x,Buffer.alloc(32-y.length),y])};
}
export function verifyTpmSignature(key,data,encoded) {
  const s=tpmSignature(encoded);
  if(s.alg===ALG.RSASSA){
    check(key.asymmetricKeyType==='rsa'&&key.asymmetricKeyDetails.modulusLength>=2048);
    return verify('sha256',data,{key,padding:constants.RSA_PKCS1_PADDING},s.value);
  }
  check(key.asymmetricKeyType==='ec'&&key.asymmetricKeyDetails.namedCurve==='prime256v1');
  return verify('sha256',data,{key,dsaEncoding:'ieee-p1363'},s.value);
}
// TPMT_PUBLIC of the credential key: ECC P-256, SHA-256 name, ECDSA-SHA256 or unrestricted scheme, no symmetric part.
export function parsePubArea(buf,authPolicy) {
  const r=reader(buf);
  check(r.u16()===ALG.ECC&&r.u16()===ALG.SHA256);
  const attributes=r.u32();
  check((attributes&REQUIRED)===REQUIRED&&(attributes&FORBIDDEN)===0);
  check(r.tpm2b().equals(authPolicy));
  check(r.u16()===ALG.NULL);
  const scheme=r.u16();
  if(scheme===ALG.ECDSA) check(r.u16()===ALG.SHA256); else check(scheme===ALG.NULL);
  check(r.u16()===NIST_P256&&r.u16()===ALG.NULL);
  const x=r.tpm2b(), y=r.tpm2b();r.end();
  check(x.length===32&&y.length===32);
  return createPublicKey({key:{kty:'EC',crv:'P-256',x:x.toString('base64url'),y:y.toString('base64url')},format:'jwk'});
}
// TPMS_ATTEST produced by TPM2_Certify.
export function parseCertifyInfo(buf) {
  const r=reader(buf);
  check(r.u32()===TPM_GENERATED&&r.u16()===ST_ATTEST_CERTIFY);
  r.tpm2b(); // qualifiedSigner: the AIK name; the AIK signature over this structure is what binds it.
  const extraData=r.tpm2b();
  r.bytes(8);r.u32();r.u32();r.u8(); // clockInfo
  r.bytes(8); // firmwareVersion
  const name=r.tpm2b(); r.tpm2b(); // attested name, qualifiedName
  r.end();
  return {extraData,name};
}
export function aikRules(leaf) {
  const tbs=AsnParser.parse(leaf.raw,Certificate).tbsCertificate;
  check(tbs.version===2&&tbs.subject.length===0);
  const exts=tbs.extensions??[];
  const find=oid=>{const e=exts.filter(x=>x.extnID===oid);check(e.length===1);return e[0];};
  const san=find(id_ce_subjectAltName);
  check(san.critical===true);
  const names=AsnParser.parse(san.extnValue,SubjectAlternativeName);
  const attrs=new Map();
  for(const g of names) for(const rdn of g.directoryName??[]) for(const a of rdn){
    const v=a.value.utf8String??a.value.printableString??a.value.toString();
    check(!attrs.has(a.type));attrs.set(a.type,String(v));
  }
  check([OID.manufacturer,OID.model,OID.version].every(o=>attrs.has(o)));
  check(AsnParser.parse(find(id_ce_extKeyUsage).extnValue,ExtendedKeyUsage).includes(OID.aikEku));
  check(AsnParser.parse(find(id_ce_basicConstraints).extnValue,BasicConstraints).cA!==true);
  return attrs.get(OID.manufacturer);
}

export function tpmPolicy({roots,authPolicy,getRevocationStatus,authorizeRegistration,manufacturers,opensslPath}={}) {
  const anchors=pinnedRoots(roots,LABEL);
  // Found once, when the policy is built: an absolute path, never a bare name looked up at each check.
  const openssl=opensslExecutable(opensslPath);
  check(typeof authPolicy==='string'&&/^[0-9a-f]{64}$/.test(authPolicy)&&!/^0{64}$/.test(authPolicy));
  check(typeof authorizeRegistration==='function');
  check(manufacturers===undefined||Array.isArray(manufacturers)&&manufacturers.length>0&&manufacturers.length<=32&&
    manufacturers.every(m=>typeof m==='string'&&/^id:[0-9A-F]{8}$/.test(m)));
  const policyDigest=Buffer.from(authPolicy,'hex');
  const status=revocationSource(getRevocationStatus,LABEL);
  const key=digest(Buffer.from(JSON.stringify(['tpm-hardware-v1',anchors.map(c=>c.fingerprint256).sort(),authPolicy,
    manufacturers?[...manufacturers].sort():null])));
  async function attest(response,challenge,now) {
    const certInfo=canonicalB64(response.certInfo,32,1024), certSignature=canonicalB64(response.certSignature,8,600);
    const pubArea=canonicalB64(response.pubArea,32,1024);
    const {certs,serials,validUntil}=await chainToPinnedRoot(response.certificates,anchors,now,{label:LABEL,openssl});
    const [aik]=certs;
    const manufacturer=aikRules(aik);
    check(!manufacturers||manufacturers.includes(manufacturer));
    check(verifyTpmSignature(aik.publicKey,certInfo,certSignature));
    const info=parseCertifyInfo(certInfo);
    check(info.extraData.equals(challenge));
    const publicKey=parsePubArea(pubArea,policyDigest);
    const name=Buffer.concat([Buffer.from([0x00,0x0b]),sha256(pubArea)]);
    check(info.name.equals(name));
    const spki=publicKey.export({type:'spki',format:'der'});
    return {key:spki.toString('base64url'),keyDigest:digest(spki),level:'tpm',manufacturer,serials,validUntil};
  }
  const assertion=(evidence,payload,signature)=>verifyTpmSignature(
    createPublicKey({key:canonicalB64(evidence.key,1,512),format:'der',type:'spki'}),payload,canonicalB64(signature,8,200));
  const profile={
    marker:'tpm-hardware-action-v1', verification:'tpm-policy-per-use',
    challenge:sha256,
    credentialId:response=>canonicalB64(response?.credentialId,32,32)&&response.credentialId,
    async register(response,payload,now) {
      const evidence=await attest(response,sha256(payload),now);
      check(assertion(evidence,payload,response.signature));
      return {evidence,credentialId:evidence.keyDigest,publicKey:Buffer.from(evidence.key,'base64url'),counter:0};
    },
    assert(evidence,response,payload,counter) {
      check(assertion(evidence,payload,response.signature));
      return counter+1;
    }
  };
  return Object.freeze({key,attest,status,authorizeRegistration,profile:Object.freeze(profile)});
}
