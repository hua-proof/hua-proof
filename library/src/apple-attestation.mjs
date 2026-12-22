// Apple App Attest hardware profile (iPhone, iPad, Mac with Secure Enclave; DCAppAttestService).
// Registration: the app generates a key in the Secure Enclave, asks Apple to attest it with clientDataHash =
// SHA-256(session payload), then also signs the payload once (generateAssertion) to prove possession.
// Checked: chain to the operator-pinned Apple App Attestation root, the nonce extension equals
// SHA-256(authData || clientDataHash), keyId = SHA-256(public key point), App ID hash, environment AAGUID,
// zero counter, credential id = keyId, and the attested COSE key equals the certificate key.
// Every use: an assertion over the payload whose counter strictly increases.
// What App Attest does NOT prove: that a person was present, or any biometric. It proves a genuine app instance
// on genuine Apple hardware holds a non-exportable key.
import {createHash,createPublicKey,verify} from 'node:crypto';
import {isoCBOR,parseAuthenticatorData} from '@simplewebauthn/server/helpers';
import {AsnParser} from '@peculiar/asn1-schema';
import {Certificate} from '@peculiar/asn1-x509';
import {canonicalB64,digest} from './proof.mjs';
import {opensslExecutable,pinnedRoots,revocationSource,chainToPinnedRoot,rejectUnless} from './hardware-common.mjs';

const LABEL='Apple App Attest evidence rejected';
const check=x=>rejectUnless(x,LABEL);
const sha256=(...b)=>createHash('sha256').update(Buffer.concat(b)).digest();
const NONCE_OID='1.2.840.113635.100.8.2';
const AAGUID={production:Buffer.concat([Buffer.from('appattest'),Buffer.alloc(7)]),development:Buffer.from('appattestdevelop')};

// One CBOR item, nothing after it, re-encoding to the very same bytes.
export function strictCBOR(bytes) {
  let value, same=false;
  try {value=isoCBOR.decodeFirst(bytes);same=Buffer.from(isoCBOR.encode(value)).equals(bytes);} catch {}
  check(same);
  return value;
}
export const field=(map,key)=>{check(map instanceof Map&&map.has(key));return map.get(key);};
export const bytesOf=v=>{check(v instanceof Uint8Array);return Buffer.from(v);};
function authData(bytes) {
  const d=parseAuthenticatorData(new Uint8Array(bytes));
  check(!d.flags.ed);
  return d;
}
// The nonce extension, present once, not critical: SEQUENCE { [1] EXPLICIT OCTET STRING (32) } — exact DER.
export function nonceExtension(cert) {
  const found=(AsnParser.parse(cert.raw,Certificate).tbsCertificate.extensions??[]).filter(e=>e.extnID===NONCE_OID);
  check(found.length===1&&!found[0].critical);
  const v=Buffer.from(found[0].extnValue.buffer);
  check(v.length===38&&v.subarray(0,6).equals(Buffer.from('3024a1220420','hex')));
  return Buffer.from(v.subarray(6));
}
const point=key=>{const {x,y}=key.export({format:'jwk'});return Buffer.concat([Buffer.from([4]),Buffer.from(x,'base64url'),Buffer.from(y,'base64url')]);};

export function appleAttestPolicy({roots,teamId,bundleId,environment='production',getRevocationStatus,authorizeRegistration,opensslPath}={}) {
  const anchors=pinnedRoots(roots,LABEL);
  // Found once, when the policy is built: an absolute path, never a bare name looked up at each check.
  const openssl=opensslExecutable(opensslPath);
  check(typeof teamId==='string'&&/^[A-Z0-9]{10}$/.test(teamId));
  check(typeof bundleId==='string'&&/^[A-Za-z0-9-]+(\.[A-Za-z0-9-]+)+$/.test(bundleId)&&bundleId.length<=155);
  check(Object.hasOwn(AAGUID,environment));
  check(typeof authorizeRegistration==='function');
  const appIdHash=sha256(Buffer.from(teamId+'.'+bundleId));
  const status=revocationSource(getRevocationStatus,LABEL);
  const key=digest(Buffer.from(JSON.stringify(['apple-app-attest-v1',anchors.map(c=>c.fingerprint256).sort(),teamId,bundleId,environment])));
  async function attest(response,clientDataHash,now) {
    const keyId=canonicalB64(response.keyId,32,32);
    const object=strictCBOR(canonicalB64(response.attestationObject,64,16_384));
    check(field(object,'fmt')==='apple-appattest');
    const statement=field(object,'attStmt'), raw=bytesOf(field(object,'authData'));
    check(object.size===3&&statement instanceof Map);
    const x5c=field(statement,'x5c');
    check(Array.isArray(x5c)&&x5c.length>=1&&x5c.length<=4);
    bytesOf(field(statement,'receipt'));
    const {certs,whole,serials}=await chainToPinnedRoot(x5c.map(bytesOf),anchors,now,{label:LABEL,leafWithoutKeyId:true,openssl});
    const [leaf]=certs;
    check(leaf.publicKey.asymmetricKeyType==='ec'&&leaf.publicKey.asymmetricKeyDetails.namedCurve==='prime256v1');
    check(nonceExtension(leaf).equals(sha256(raw,clientDataHash)));
    check(sha256(point(leaf.publicKey)).equals(keyId));
    const d=authData(raw);
    check(Buffer.from(d.rpIdHash).equals(appIdHash)&&d.counter===0&&d.flags.at);
    check(Buffer.from(d.aaguid).equals(AAGUID[environment]));
    check(Buffer.from(d.credentialID).equals(keyId));
    const cose=strictCBOR(Buffer.from(d.credentialPublicKey));
    const jwk=leaf.publicKey.export({format:'jwk'});
    check(cose.get(1)===2&&cose.get(3)===-7&&cose.get(-1)===1&&
      bytesOf(cose.get(-2)).equals(Buffer.from(jwk.x,'base64url'))&&bytesOf(cose.get(-3)).equals(Buffer.from(jwk.y,'base64url')));
    const spki=leaf.publicKey.export({type:'spki',format:'der'});
    // The leaf attests the key at creation and is checked then; afterwards the key lives while Apple's authorities
    // are valid and the operator's revocation status does not list them.
    const validUntil=Math.min(...whole.slice(1).map(c=>Date.parse(c.validTo)));
    return {key:spki.toString('base64url'),keyDigest:digest(spki),keyId:response.keyId,level:'secure-enclave',environment,serials,validUntil};
  }
  // Assertion: CBOR {signature, authenticatorData}; signature = ECDSA-SHA256 over SHA-256(authenticatorData || clientDataHash).
  function assertion(evidence,encoded,clientDataHash,counter) {
    const a=strictCBOR(canonicalB64(encoded,16,1024));
    check(a instanceof Map&&a.size===2);
    const raw=bytesOf(field(a,'authenticatorData')), signature=bytesOf(field(a,'signature'));
    check(raw.length===37);
    const d=authData(raw);
    check(Buffer.from(d.rpIdHash).equals(appIdHash)&&!d.flags.at&&d.counter>counter);
    const key=createPublicKey({key:canonicalB64(evidence.key,1,512),format:'der',type:'spki'});
    check(verify('sha256',sha256(raw,clientDataHash),key,signature));
    return d.counter;
  }
  const profile={
    marker:'apple-app-attest-action-v1', verification:'apple-app-attest-per-use',
    challenge:b=>sha256(b),
    credentialId:response=>canonicalB64(response?.keyId,32,32)&&response.keyId,
    async register(response,payload,now) {
      const clientDataHash=sha256(payload);
      const evidence=await attest(response,clientDataHash,now);
      const counter=assertion(evidence,response.assertion,clientDataHash,0);
      return {evidence,credentialId:evidence.keyId,publicKey:Buffer.from(evidence.key,'base64url'),counter};
    },
    assert(evidence,response,payload,counter) {
      return assertion(evidence,response.assertion,sha256(payload),counter);
    }
  };
  return Object.freeze({key,attest,status,authorizeRegistration,profile:Object.freeze(profile)});
}
