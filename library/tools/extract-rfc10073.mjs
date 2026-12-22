// Extracts from RFC 10073 (Composite ML-DSA, IETF, November 2026), appendix E, the official test vector of the one
// composite algorithm the library uses, id-MLDSA65-Ed25519-SHA512: its composite public key, its composite private key,
// and its two signatures of the global message (empty context, and the given context). The self-signed certificate and
// the PKCS #8 form are not kept: the library reads neither. The RFC text must match the SHA-256 written here, or
// nothing is written. RFCs never change once published.
//   node tools/extract-rfc10073.mjs <path of rfc10073.txt, from https://www.rfc-editor.org/rfc/rfc10073.txt>
// Writes test/vectors-real/rfc10073/mldsa65-ed25519.json; test/hybrid-rfc10073.test.mjs pins the SHA-256 of that file.
import {createHash} from 'node:crypto';
import {readFileSync,writeFileSync,mkdirSync} from 'node:fs';

const RFC_SHA256='f3c1a1e2499eec60c54a6334281b3341307214c41938230a65dbb711dafb43c0';
const CASE='id-MLDSA65-Ed25519-SHA512';
const source=process.argv[2];
if(!source) {console.error('usage: node tools/extract-rfc10073.mjs <path of rfc10073.txt>');process.exit(2);}
const bytes=readFileSync(source);
if(createHash('sha256').update(bytes).digest('hex')!==RFC_SHA256) {console.error('this file is not the text of RFC 10073');process.exit(1);}
// The appendix is a JSON object folded at 72 columns inside base64 strings: joining the trimmed lines gives it back.
const lines=bytes.toString('utf8').split(/\r?\n/);
const appendix=lines.findIndex(l=>l.startsWith('Appendix E.'));
let i=lines.findIndex((l,k)=>k>appendix&&l.trim()==='{'), text='', depth=0;
for(;i<lines.length;i++) {
  const l=lines[i].trim(); text+=l;
  for(const c of l) {if(c==='{'||c==='[') depth++; if(c===']'||c==='}') depth--;}
  if(depth===0) break;
}
const all=JSON.parse(text);
const found=all.tests.filter(t=>t.tcId===CASE);
if(found.length!==1) {console.error('expected exactly one '+CASE+' case, found '+found.length);process.exit(1);}
const t=found[0], b64=s=>Buffer.from(s,'base64');
const sizes=[b64(t.pk).length,b64(t.sk).length,b64(t.s).length,b64(t.sWithContext).length];
if(sizes.join()!=='1984,64,3373,3373') {console.error('unexpected sizes '+sizes.join());process.exit(1);}
const out={source:'RFC 10073, appendix E',algorithm:CASE,message:all.m,context:all.ctx,
  publicKey:t.pk,privateKey:t.sk,signature:t.s,signatureWithContext:t.sWithContext};
mkdirSync(new URL('../test/vectors-real/rfc10073/',import.meta.url),{recursive:true});
const target=new URL('../test/vectors-real/rfc10073/mldsa65-ed25519.json',import.meta.url);
writeFileSync(target,JSON.stringify(out,null,1)+'\n');
console.log('kept '+CASE+' of '+all.tests.length+' cases; sha256 '+createHash('sha256').update(readFileSync(target)).digest('hex'));
