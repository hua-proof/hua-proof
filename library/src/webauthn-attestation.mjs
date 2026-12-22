// WebAuthn / FIDO2 attestation profile: security keys (USB, NFC, BLE) and platform authenticators that return a
// full attestation ('packed' with a certificate chain, or 'tpm' from Windows Hello).
// The WebAuthn library verifies the ceremony and the attestation signature; this module adds what it skips when it
// is given no roots: the chain must end at a root pinned by the operator, at decision time, checked by Node and by
// OpenSSL, with a fresh revocation status. Self attestation and 'none' are refused. Optionally only listed AAGUIDs.
import {isoCBOR} from '@simplewebauthn/server/helpers';
import {digest} from './proof.mjs';
import {opensslExecutable,pinnedRoots,revocationSource,chainToPinnedRoot,rejectUnless} from './hardware-common.mjs';

const LABEL='WebAuthn attestation rejected';
const check=x=>rejectUnless(x,LABEL);
export const ATTESTATION_FORMATS=Object.freeze(['packed','tpm']);
const uuid=/^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/;

export function webauthnAttestationPolicy({roots,formats=['packed'],aaguids,getRevocationStatus,authenticatorAttachment='platform',opensslPath}={}) {
  const anchors=pinnedRoots(roots,LABEL);
  // Found once, when the policy is built: an absolute path, never a bare name looked up at each check.
  const openssl=opensslExecutable(opensslPath);
  check(Array.isArray(formats)&&formats.length>0&&new Set(formats).size===formats.length&&formats.every(f=>ATTESTATION_FORMATS.includes(f)));
  check(aaguids===undefined||Array.isArray(aaguids)&&aaguids.length>0&&aaguids.length<=256&&
    new Set(aaguids).size===aaguids.length&&aaguids.every(a=>typeof a==='string'&&uuid.test(a)&&!/^0{8}-0{4}-0{4}-0{4}-0{12}$/.test(a)));
  check(authenticatorAttachment==='platform'||authenticatorAttachment==='cross-platform');
  const status=revocationSource(getRevocationStatus,LABEL);
  const key=digest(Buffer.from(JSON.stringify(['webauthn-attestation-v1',anchors.map(c=>c.fingerprint256).sort(),[...formats].sort(),
    aaguids?[...aaguids].sort():null,authenticatorAttachment])));
  // info: registrationInfo returned by a successful verifyRegistrationResponse.
  async function attest(info,now) {
    check(info&&formats.includes(info.fmt));
    check(!aaguids||aaguids.includes(info.aaguid));
    const object=isoCBOR.decodeFirst(new Uint8Array(info.attestationObject));
    check(object instanceof Map&&object.get('fmt')===info.fmt);
    const statement=object.get('attStmt');
    check(statement instanceof Map);
    const x5c=statement.get('x5c');
    check(Array.isArray(x5c)&&x5c.length>=1&&x5c.every(c=>c instanceof Uint8Array));
    // Genuine security keys carry an attestation certificate without Authority Key Identifier, issued by the
    // manufacturer root itself (seen on YubiKey): tolerated for that leaf only, and only in the 'packed' format.
    const bare=info.fmt==='packed';
    const {serials,validUntil}=await chainToPinnedRoot(x5c.map(c=>Buffer.from(c)),anchors,now,
      {label:LABEL,leafWithoutKeyId:bare,leafUnderRoot:bare,openssl});
    return {format:info.fmt,aaguid:info.aaguid,serials,validUntil};
  }
  return Object.freeze({key,attest,status,authenticatorAttachment});
}
