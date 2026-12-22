import {createHash, createPublicKey, verify} from 'node:crypto';
import {AsnParser, AsnProp, AsnPropTypes, OctetString} from '@peculiar/asn1-schema';
import {Certificate} from '@peculiar/asn1-x509';
import {KeyDescription, id_ce_keyDescription} from '@peculiar/asn1-android';
import {canonicalB64, digest} from './proof.mjs';
import {opensslExecutable,pinnedRoots, revocationSource, chainToPinnedRoot, rejectUnless} from './hardware-common.mjs';

const LABEL='Android hardware evidence rejected';
const hash=b=>createHash('sha256').update(b).digest();
const spki=c=>c.publicKey.export({type:'spki',format:'der'});
const level=n=>n===2?'strongbox':'tee';
const check=x=>rejectUnless(x,LABEL);
const has=(x,k)=>x[k]!==undefined;
class PackageInfo {}
AsnProp({type:AsnPropTypes.OctetString})(PackageInfo.prototype,'name');
AsnProp({type:AsnPropTypes.Integer})(PackageInfo.prototype,'version');
class AppId {}
AsnProp({type:PackageInfo,repeated:'set'})(AppId.prototype,'packages');
AsnProp({type:OctetString,repeated:'set'})(AppId.prototype,'digests');

const extensions=c=>AsnParser.parse(c.raw,Certificate).tbsCertificate.extensions
  ?.filter(e=>e.extnID===id_ce_keyDescription)??[];
const one=(a,n)=>a?.length===1&&a[0]===n;

export function androidPolicy({roots,packageName,signingCertSha256,getRevocationStatus,authorizeRegistration,requireStrongBox=false,minOsPatchLevel,opensslPath}={}) {
  const anchors=pinnedRoots(roots,LABEL);
  // Found once, when the policy is built: an absolute path, never a bare name looked up at each check.
  const openssl=opensslExecutable(opensslPath);
  check(typeof packageName==='string'&&/^[A-Za-z0-9_.]{1,200}$/.test(packageName));
  check(typeof signingCertSha256==='string'&&/^[0-9a-f]{64}$/.test(signingCertSha256));
  check(typeof authorizeRegistration==='function'&&typeof requireStrongBox==='boolean');
  check(Number.isInteger(minOsPatchLevel)&&minOsPatchLevel>=202001&&minOsPatchLevel<=999912&&minOsPatchLevel%100>=1&&minOsPatchLevel%100<=12);
  const status=revocationSource(getRevocationStatus,LABEL);
  const key=digest(Buffer.from(JSON.stringify(['android-hardware-v1',anchors.map(c=>c.fingerprint256).sort(),packageName,signingCertSha256,requireStrongBox,minOsPatchLevel])));
  async function attest(encoded,challenge,now){
    // Real Android Keystore leaves carry no Authority Key Identifier (seen on a Pixel 8a chain): tolerated for the leaf only.
    const {certs,whole,root,serials}=await chainToPinnedRoot(encoded,anchors,now,{label:LABEL,leafWithoutKeyId:true,openssl});
    const [leaf]=certs;
    const ext=extensions(leaf);
    check(ext.length===1&&whole.slice(1).every(c=>extensions(c).length===0));
    const d=AsnParser.parse(ext[0].extnValue,KeyDescription), hw=d.teeEnforced, sw=d.softwareEnforced;
    check(Buffer.from(d.attestationChallenge.buffer).equals(challenge)&&Buffer.from(d.uniqueId.buffer).length===0);
    check([1,2].includes(d.attestationSecurityLevel)&&d.attestationSecurityLevel===d.keymasterSecurityLevel&&
      (!requireStrongBox||d.keymasterSecurityLevel===2));
    check(hw.rootOfTrust?.deviceLocked===true&&hw.rootOfTrust.verifiedBootState===0&&hw.osPatchLevel>=minOsPatchLevel);
    check(hw.origin===0&&hw.algorithm===3&&hw.keySize===256&&hw.ecCurve===1&&one(hw.purpose,2)&&one(hw.digest,4));
    // Auth-per-operation with strong biometrics; zero/absent timeout both express no reusable window.
    check(hw.userAuthType===2 && (hw.authTimeout===undefined||hw.authTimeout===0) &&
      [hw,sw].every(a=>!['noAuthRequired','allowWhileOnBody','allApplications'].some(k=>has(a,k)))&&
      sw.userAuthType===undefined&&sw.authTimeout===undefined);
    const app=AsnParser.parse((sw.attestationApplicationId??hw.attestationApplicationId).buffer,AppId);
    check(app.packages.length===1&&Buffer.from(app.packages[0].name).equals(Buffer.from(packageName))&&
      app.digests.length===1&&Buffer.from(app.digests[0].buffer).toString('hex')===signingCertSha256);
    check(leaf.publicKey.asymmetricKeyType==='ec'&&leaf.publicKey.asymmetricKeyDetails.namedCurve==='prime256v1');
    // The whole chain is valid at registration. Remotely provisioned intermediates live a few weeks by design; afterwards the
    // key stays trusted while the pinned root and the key's own certificate are valid and a fresh status lists no serial.
    const validUntil=Math.min(Date.parse(root.validTo),Date.parse(leaf.validTo));
    return {key:spki(leaf).toString('base64url'),keyDigest:digest(spki(leaf)),level:level(d.keymasterSecurityLevel),serials,validUntil};
  }
  // Hardware profile interface shared by every attestation family (see presence.mjs).
  const profile={
    marker:'android-hardware-action-v1', verification:'android-hardware-auth-per-use',
    challenge:androidChallenge,
    credentialId:response=>canonicalB64(response?.credentialId,32,32)&&response.credentialId,
    async register(response,payload,now){
      const certs=Array.isArray(response?.certificates)&&response.certificates.length<=8?[...response.certificates]:null;
      const evidence=await attest(certs,androidChallenge(payload),now);
      check(androidAssertion(evidence.key,payload,response?.signature));
      return {evidence,credentialId:evidence.keyDigest,publicKey:Buffer.from(evidence.key,'base64url'),counter:0};
    },
    assert(evidence,response,payload,counter){
      check(androidAssertion(evidence.key,payload,response?.signature));
      return counter+1;
    }
  };
  return Object.freeze({key,attest,status,authorizeRegistration,profile:Object.freeze(profile)});
}
export function androidAssertion(key,payload,signature) {
  return verify('sha256',payload,createPublicKey({key:canonicalB64(key,1,512),format:'der',type:'spki'}),
    canonicalB64(signature,8,80));
}
export const androidChallenge=hash;
