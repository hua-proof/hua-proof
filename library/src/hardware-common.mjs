// Shared rules for every hardware attestation profile (Android Keystore, TPM 2.0, Apple App Attest, FIDO2):
// a certificate chain that ends at an operator-pinned root, checked twice (Node and OpenSSL), every certificate
// valid at decision time, and a fresh revocation status before any positive result. No profile falls back to another.
import {X509Certificate} from 'node:crypto';
import {execFile} from 'node:child_process';
import {statSync} from 'node:fs';
import {mkdtemp,writeFile,rm} from 'node:fs/promises';
import {tmpdir} from 'node:os';
import {delimiter,isAbsolute,join,resolve} from 'node:path';
import {promisify} from 'node:util';
import {canonicalB64} from './proof.mjs';
import {AsnParser} from '@peculiar/asn1-schema';
import {Certificate,KeyUsage,KeyUsageFlags,id_ce_authorityKeyIdentifier,id_ce_keyUsage,id_ce_subjectKeyIdentifier} from '@peculiar/asn1-x509';

const exec=promisify(execFile);
export const DAY=86_400_000;
export const serialOf=c=>c.serialNumber.toLowerCase().replace(/^0+(?=.)/,'');
export const validAt=(c,t)=>Date.parse(c.validFrom)<=t&&t<Date.parse(c.validTo);
export function rejectUnless(ok,label='hardware evidence rejected') {if(!ok) throw new Error(label);}

// Operator-provisioned roots: self-signed CA certificates, distinct, at most eight.
export function pinnedRoots(roots,label) {
  rejectUnless(Array.isArray(roots)&&roots.length>0&&roots.length<=8&&roots.every(x=>typeof x==='string'&&x.length<=16_384),label);
  const anchors=roots.map(c=>new X509Certificate(c));
  rejectUnless(anchors.every(c=>c.ca&&c.checkIssued(c)&&c.verify(c.publicKey)),label);
  rejectUnless(new Set(anchors.map(c=>c.fingerprint256)).size===anchors.length,label);
  return anchors;
}
// OpenSSL is started by its absolute path, never by its bare name: a bare name is looked up in the current directory
// first on Windows, where a planted executable would run with the rights of the server and stand in for the strict check.
// Without an explicit path, the first openssl found in the absolute directories of PATH is taken, the current directory
// excluded, and remembered for the life of the process.
const isFile=path=>{try {return statSync(path).isFile();} catch {return false;}};
let located;
export function opensslExecutable(explicit) {
  if(explicit!==undefined) {
    if(typeof explicit!=='string'||!isAbsolute(explicit)||!isFile(explicit)) throw new TypeError('opensslPath must be the absolute path of the OpenSSL executable');
    return explicit;
  }
  located??=findOnPath(process.platform==='win32'?'openssl.exe':'openssl',process.env.PATH,process.cwd());
  if(!located) throw new Error('OpenSSL executable not found in the absolute directories of PATH; give its absolute path as opensslPath');
  return located;
}
/** The first file of that name in the absolute directories of a PATH value, the current directory excluded; or null. */
export function findOnPath(name,path,cwd) {
  const here=resolve(cwd);
  for(const dir of String(path??'').split(delimiter)) {
    if(!dir||!isAbsolute(dir)||resolve(dir)===here) continue;
    if(isFile(join(dir,name))) return join(dir,name);
  }
  return null;
}
// At most eight OpenSSL processes at a time, and a bounded line of waiting checks: a burst of attestations can slow the
// server down, never drown it in processes.
const OPENSSL_SLOTS=8, OPENSSL_WAITING=256;
let running=0;
const waiting=[];
async function slot(label,work) {
  if(running>=OPENSSL_SLOTS) {
    rejectUnless(waiting.length<OPENSSL_WAITING,label+' (too many certificate checks at once)');
    await new Promise(go=>waiting.push(go));
  } else running++;
  try {return await work();}
  finally {const next=waiting.shift();if(next) next(); else running--;}
}
/** How many OpenSSL checks run and wait at this instant. Internal, exported for the tests only. */
export const opensslLoad=()=>({running,waiting:waiting.length});
const SERIAL=/^(0|[1-9a-f][0-9a-f]*)$/;
const checkedLists=new WeakSet();
export function revocationSource(getRevocationStatus,label) {
  rejectUnless(typeof getRevocationStatus==='function',label);
  // The status lists revoked certificate serials: a plain object whose keys are lowercase hexadecimal without leading zeros
  // ("3ea", not "03EA"). A list in any other shape would silently revoke nothing, so the whole status is refused.
  // Stale or missing: no positive proof.
  return async function status(evidence,now) {
    const s=await getRevocationStatus();
    rejectUnless(s&&Number.isSafeInteger(s.fetchedAt)&&Number.isSafeInteger(s.expiresAt)&&s.fetchedAt<=now&&
      s.fetchedAt<s.expiresAt&&s.expiresAt-s.fetchedAt<=DAY&&now<s.expiresAt&&
      s.entries&&typeof s.entries==='object'&&!Array.isArray(s.entries),label);
    if(!checkedLists.has(s.entries)) {
      const proto=Object.getPrototypeOf(s.entries);
      rejectUnless((proto===Object.prototype||proto===null)&&Object.keys(s.entries).every(id=>SERIAL.test(id)),label+' (revocation list malformed)');
      checkedLists.add(s.entries);
    }
    rejectUnless(evidence.serials.every(id=>!Object.hasOwn(s.entries,id)),label);
    rejectUnless(now<evidence.validUntil,label);
    return s.expiresAt;
  };
}
// OpenSSL's failure keeps only its reason (e.g. "Missing Authority Key Identifier"): never the command line, whose
// temporary paths reveal the account name to whoever reads the message or a log.
async function opensslPath(openssl,certs,root,now,label,strict=true) {
  let dir;
  // A temporary folder that cannot be created says nothing but that: its path names the account of the server.
  try {dir=await mkdtemp(join(tmpdir(),'device-attestation-'));}
  catch {throw new Error(label+' (temporary folder unavailable)');}
  try {
    const leaf=join(dir,'leaf.pem'), anchors=join(dir,'roots.pem'), untrusted=join(dir,'chain.pem');
    const files=[writeFile(leaf,certs[0].toString(),{mode:0o600}),writeFile(anchors,root.toString(),{mode:0o600})];
    const args=['verify','-no-CAfile','-no-CApath','-no-CAstore',...(strict?['-x509_strict']:[]),'-auth_level','2',
      '-attime',String(Math.floor(now/1000)),'-trusted',anchors];
    if(certs.length>1){files.push(writeFile(untrusted,certs.slice(1).map(c=>c.toString()).join('\n'),{mode:0o600}));args.push('-untrusted',untrusted);}
    try {await Promise.all(files);}
    catch {throw new Error(label+' (temporary folder unavailable)');}
    try {await slot(label,()=>exec(openssl,[...args,leaf],{timeout:4000,maxBuffer:16_384}));}
    catch(error) {
      if(error?.message?.endsWith('(too many certificate checks at once)')) throw error;
      const reason=/^error \d+ at \d+ depth lookup: ?([^\r\n]{1,120})/m.exec(String(error.stderr??''))?.[1];
      throw new Error(label+' (openssl verify: '+(reason??(error.killed?'timed out':'verification failed'))+')');
    }
  } finally {await rm(dir,{recursive:true,force:true});}
}
// encoded: base64url DER certificates, leaf first. The pinned root may be sent last or omitted.
// Returns the chain without the root, the root, and every certificate's serial and the earliest expiry.
// leafWithoutKeyId: the manufacturer issues device-key certificates without Authority Key Identifier (Apple App Attest
// does). Only then, and only for a leaf that indeed has none, the authorities above it are still verified by OpenSSL in
// strict mode on their own, and the full path including the leaf without strict mode; every Node check still applies.
// leafUnderRoot: such a leaf may also be issued by the pinned root itself, with no authority in between (security keys:
// seen on genuine YubiKey attestations).
// OpenSSL applies its strict rules for an authority only to certificates above the one it is asked to verify, so the
// authority just above a spared leaf (or the root, when it issued the leaf) would escape them: those rules are
// checked here for every authority of the path, the pinned root included.
function strictAuthority(cert) {
  const extensions=AsnParser.parse(cert.raw,Certificate).tbsCertificate.extensions??[];
  const usage=extensions.find(e=>e.extnID===id_ce_keyUsage);
  return cert.ca===true&&extensions.some(e=>e.extnID===id_ce_subjectKeyIdentifier)&&usage!==undefined&&
    (AsnParser.parse(usage.extnValue,KeyUsage).toNumber()&KeyUsageFlags.keyCertSign)!==0;
}
export async function chainToPinnedRoot(encoded,anchors,now,{label,allowLeafCA=false,leafWithoutKeyId=false,leafUnderRoot=false,
  openssl=opensslExecutable()}={}) {
  rejectUnless(Array.isArray(encoded)&&encoded.length>=1&&encoded.length<=8,label);
  const certs=encoded.map(v=>new X509Certificate(typeof v==='string'?canonicalB64(v,1,8192):Buffer.from(v)));
  rejectUnless(new Set(certs.map(c=>c.fingerprint256)).size===certs.length,label);
  const last=certs.at(-1);
  const inChain=anchors.find(c=>c.raw.equals(last.raw));
  const root=inChain??anchors.find(c=>last.checkIssued(c)&&last.verify(c.publicKey));
  rejectUnless(root,label);
  if(inChain) certs.pop();
  rejectUnless(certs.length&&(allowLeafCA||!certs[0].ca)&&certs.slice(1).every(c=>c.ca),label);
  const whole=[...certs,root];
  rejectUnless(whole.every((c,i)=>validAt(c,now)&&(i===whole.length-1||c.checkIssued(whole[i+1])&&c.verify(whole[i+1].publicKey))),label);
  const keyIdMissing=leafWithoutKeyId&&!AsnParser.parse(certs[0].raw,Certificate).tbsCertificate.extensions
    ?.some(e=>e.extnID===id_ce_authorityKeyIdentifier);
  if(!keyIdMissing) await opensslPath(openssl,certs,root,now,label);
  else {
    rejectUnless(certs.length>=2||leafUnderRoot===true,label);
    rejectUnless(whole.slice(1).every(strictAuthority),label);
    if(certs.length>=2) await opensslPath(openssl,certs.slice(1),root,now,label);
    await opensslPath(openssl,certs,root,now,label,false);
  }
  return {certs,root,whole,serials:whole.map(serialOf),validUntil:Math.min(...whole.map(c=>Date.parse(c.validTo)))};
}
