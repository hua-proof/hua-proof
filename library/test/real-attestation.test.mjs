// Genuine attestations produced by real hardware (public samples, see the origin field of each vector): they keep the
// profiles honest about what manufacturers actually issue — certificates without Authority Key Identifier, a device
// certificate that lives three days, intermediates that live a few weeks.
import {test} from 'node:test';
import assert from 'node:assert/strict';
import {readFileSync} from 'node:fs';
import {createHash,X509Certificate} from 'node:crypto';
import {AsnParser} from '@peculiar/asn1-schema';
import {Certificate} from '@peculiar/asn1-x509';
import {KeyDescription,id_ce_keyDescription} from '@peculiar/asn1-android';
import {isoCBOR} from '@simplewebauthn/server/helpers';
import {appleAttestPolicy} from '../src/apple-attestation.mjs';
import {pinnedRoots,chainToPinnedRoot} from '../src/hardware-common.mjs';

const load=name=>JSON.parse(readFileSync(new URL('./vectors-real/'+name,import.meta.url),'utf8'));
const apple=load('apple-app-attest.json'), pixel=load('android-pixel8a-chain.json');
const REJECT=/Apple App Attest evidence rejected/;

test('a genuine Apple App Attest attestation is accepted only for its app, its challenge, its environment and its time',async ()=>{
  const policy=(over={})=>appleAttestPolicy({roots:[apple.appleRoot],teamId:apple.teamId,bundleId:apple.bundleId,
    environment:apple.environment,getRevocationStatus:async()=>null,authorizeRegistration:()=>true,...over});
  const chain=isoCBOR.decodeFirst(Buffer.from(apple.attestationObject,'base64url')).get('attStmt').get('x5c').map(c=>new X509Certificate(Buffer.from(c)));
  const leaf=chain[0], at=Date.parse(leaf.validFrom)+60_000;
  assert.equal(Date.parse(leaf.validTo)-Date.parse(leaf.validFrom),3*86_400_000,'Apple device certificates live three days');
  const clientDataHash=createHash('sha256').update(Buffer.from(apple.clientData,'base64url')).digest();
  const response={keyId:apple.keyId,attestationObject:apple.attestationObject};
  const evidence=await policy().attest(response,clientDataHash,at);
  assert.equal(evidence.level,'secure-enclave');assert.equal(evidence.environment,'development');
  assert.ok(evidence.validUntil>Date.parse(leaf.validTo),'the key outlives its three-day certificate');
  assert.equal(evidence.validUntil,Date.parse(chain[1].validTo),'until Apple\'s intermediate (then root) expires');
  await assert.rejects(policy({environment:'production'}).attest(response,clientDataHash,at),REJECT);
  await assert.rejects(policy({bundleId:'co.chiff.other'}).attest(response,clientDataHash,at),REJECT);
  await assert.rejects(policy({teamId:'ABCDE12345'}).attest(response,clientDataHash,at),REJECT);
  await assert.rejects(policy().attest(response,createHash('sha256').update('other').digest(),at),REJECT);
  await assert.rejects(policy().attest({...response,keyId:Buffer.alloc(32,1).toString('base64url')},clientDataHash,at),REJECT);
  await assert.rejects(policy().attest(response,clientDataHash,Date.parse(leaf.validTo)+1000),REJECT);
});

test('a genuine Android Keystore chain (Pixel 8a): leaf without key identifier, strict authorities, readable key description',async ()=>{
  const anchors=pinnedRoots(pixel.roots,'L'), at=Date.parse(pixel.at);
  const certs=pixel.chain.map(c=>new X509Certificate(Buffer.from(c,'base64url')));
  // Strict OpenSSL alone refuses every real phone: this is what the previous profile did.
  const strict=await chainToPinnedRoot(pixel.chain,anchors,at,{label:'L'}).then(()=>null,e=>e);
  assert.ok(strict&&/Missing Authority Key Identifier/.test(strict.message));
  const ok=await chainToPinnedRoot(pixel.chain,anchors,at,{label:'L',leafWithoutKeyId:true});
  assert.ok(anchors.includes(ok.root));assert.equal(ok.serials.length,ok.whole.length);
  assert.ok(certs.slice(1,3).some(c=>Date.parse(c.validTo)-Date.parse(c.validFrom)<70*86_400_000),'remotely provisioned intermediates are short-lived');
  await assert.rejects(chainToPinnedRoot(pixel.chain,anchors,Date.parse('2025-03-01T00:00:00Z'),{label:'L',leafWithoutKeyId:true}),/^Error: L$/);
  await assert.rejects(chainToPinnedRoot(pixel.chain,pinnedRoots([apple.appleRoot],'L'),at,{label:'L',leafWithoutKeyId:true}),/^Error: L$/);
  const ext=AsnParser.parse(certs[0].raw,Certificate).tbsCertificate.extensions.find(e=>e.extnID===id_ce_keyDescription);
  const d=AsnParser.parse(ext.extnValue,KeyDescription);
  assert.equal(d.attestationSecurityLevel,1);assert.equal(d.teeEnforced.algorithm,3);assert.equal(d.teeEnforced.ecCurve,1);
  // A passkey key: no per-operation strong biometric bound in hardware, so androidPolicy would refuse it (userAuthType 2 required).
  assert.notEqual(d.teeEnforced.userAuthType,2);
});

test('genuine YubiKey registrations (packed): a leaf without key identifier issued by the pinned root itself',async ()=>{
  const {webauthnAttestationPolicy}=await import('../src/webauthn-attestation.mjs');
  const yubi=load('fido2-yubikey-packed.json'), at=Date.parse(yubi.at);
  const REFUSED=/^Error: WebAuthn attestation rejected/;
  assert.equal(yubi.attestationObjects.length,2);
  for(const encoded of yubi.attestationObjects) {
    const attestationObject=Buffer.from(encoded,'base64url');
    const object=isoCBOR.decodeFirst(attestationObject), x5c=object.get('attStmt').get('x5c');
    const hex=Buffer.from(object.get('authData').slice(37,53)).toString('hex');
    const aaguid=[hex.slice(0,8),hex.slice(8,12),hex.slice(12,16),hex.slice(16,20),hex.slice(20)].join('-');
    const info={fmt:'packed',aaguid,attestationObject};
    const leaf=new X509Certificate(Buffer.from(x5c[0]));
    // What the manufacturer really issues: one certificate, no Authority Key Identifier, signed by the root itself.
    assert.equal(x5c.length,1);
    assert.match(leaf.subject,/OU=Authenticator Attestation/);
    assert.equal(/Authority Key Identifier/i.test(leaf.toString())||AsnParser.parse(leaf.raw,Certificate).tbsCertificate.extensions
      .some(e=>e.extnID==='2.5.29.35'),false);
    const anchors=pinnedRoots([yubi.root],'L');
    // The strict path refuses it, and so do the profiles that expect an authority between root and device.
    const strict=await chainToPinnedRoot(x5c.map(c=>Buffer.from(c)),anchors,at,{label:'L'}).then(()=>null,e=>e);
    assert.equal(strict?.message,'L (openssl verify: Missing Authority Key Identifier)');
    await assert.rejects(chainToPinnedRoot(x5c.map(c=>Buffer.from(c)),anchors,at,{label:'L',leafWithoutKeyId:true}),/^Error: L$/);
    const policy=(over={})=>webauthnAttestationPolicy({roots:[yubi.root],authenticatorAttachment:'cross-platform',
      getRevocationStatus:async()=>null,...over});
    const evidence=await policy().attest(info,at);
    assert.deepEqual([evidence.format,evidence.aaguid,evidence.serials.length],['packed',aaguid,2]);
    assert.equal(evidence.validUntil,Date.parse(leaf.validTo));
    assert.ok(await policy({aaguids:[aaguid]}).attest(info,at),'accepted when its model is listed');
    // Still refused: another root of the same manufacturer, a model that is not listed, a time outside the
    // certificate, the same certificate under a format that does not get the tolerance, one altered byte.
    await assert.rejects(policy({roots:[yubi.otherRoot]}).attest(info,at),REFUSED);
    await assert.rejects(policy({roots:[apple.appleRoot]}).attest(info,at),REFUSED);
    await assert.rejects(policy({aaguids:['11111111-2222-3333-4444-555555555555']}).attest(info,at),REFUSED);
    await assert.rejects(policy().attest(info,Date.parse('2051-01-01T00:00:00Z')),REFUSED);
    await assert.rejects(policy().attest(info,Date.parse('2014-01-01T00:00:00Z')),REFUSED);
    const asTpm=new Map(object);asTpm.set('fmt','tpm');
    await assert.rejects(policy({formats:['tpm']}).attest({...info,fmt:'tpm',attestationObject:Buffer.from(isoCBOR.encode(asTpm))},at),
      /Missing Authority Key Identifier/);
    const der=Buffer.from(x5c[0]);der[der.length-5]^=1;
    const altered=new Map(object);altered.set('attStmt',new Map([...object.get('attStmt')].map(([k,v])=>k==='x5c'?[k,[new Uint8Array(der)]]:[k,v])));
    await assert.rejects(policy().attest({...info,attestationObject:Buffer.from(isoCBOR.encode(altered))},at),REFUSED);
  }
});
