// Extracts from the official NIST ACVP vectors (usnistgov/ACVP-Server, pinned commit) the ML-DSA-65 cases that match what
// the library uses: key generation from a seed, and the pure external interface (FIPS 204 ML-DSA.Sign / ML-DSA.Verify
// with a context string). Pre-hash, external-mu and internal-interface groups are counted but not kept: the library and
// the Node.js API it calls never use them. Each source file must match the SHA-256 written here, or nothing is written.
//   node tools/extract-nist-acvp.mjs <folder holding the six ML-DSA-*-FIPS204 files>
// Writes test/vectors-real/nist-acvp/ml-dsa-65.json; test/nist-acvp.test.mjs pins the SHA-256 of that file.
import {createHash} from 'node:crypto';
import {readFileSync,writeFileSync,mkdirSync} from 'node:fs';
import {join} from 'node:path';

const COMMIT='975de31eb83d87039ec88934fdc47d8c312b892d';
const SOURCES=Object.freeze({
  'ML-DSA-keyGen-FIPS204--prompt.json':'43e81ad820e495dbcad086fe27c1008393a8c32100bbbff77c558c3f06dcefef',
  'ML-DSA-keyGen-FIPS204--expectedResults.json':'361f47ca19d592adcc66ff2cb591686ad785fea157b295648738bed6921a68df',
  'ML-DSA-sigGen-FIPS204--prompt.json':'447749d72817b211160d243311ce32302f3023e59c355b0f70be2bd3e9e7830d',
  'ML-DSA-sigGen-FIPS204--expectedResults.json':'228d011bbe274aeb93e22eea1e0d57b78f43795cf6a64fb5ef1e626485a0bedb',
  'ML-DSA-sigVer-FIPS204--prompt.json':'e2cba4589389756fa0bea1a7e6837138bf0a81f9d14234c9ee8f6d33caa1654e',
  'ML-DSA-sigVer-FIPS204--expectedResults.json':'e1d84ef1b2f35196278ab0b0ed6a46ec62cc03d2dfa92c564199e1999bfb8ea6'
});
const dir=process.argv[2];
if(!dir) {console.error('usage: node tools/extract-nist-acvp.mjs <folder of the ACVP files>');process.exit(2);}
const files={};
for(const [name,sha] of Object.entries(SOURCES)) {
  const bytes=readFileSync(join(dir,name));
  if(createHash('sha256').update(bytes).digest('hex')!==sha) {console.error(name+' is not the file of ACVP-Server commit '+COMMIT);process.exit(1);}
  files[name]=JSON.parse(bytes.toString('utf8'));
}
const pair=kind=>[files[`ML-DSA-${kind}-FIPS204--prompt.json`],files[`ML-DSA-${kind}-FIPS204--expectedResults.json`]];
const expected=(results,g,t)=>results.testGroups.find(x=>x.tgId===g.tgId).tests.find(x=>x.tcId===t.tcId);
const skipped={};
const count=(kind,g)=>{const k=kind+' '+[g.signatureInterface,g.preHash??(g.externalMu===undefined?'':g.externalMu?'external mu':'message')].filter(Boolean).join(' ');skipped[k]=(skipped[k]||0)+g.tests.length;};

const [kp,kr]=pair('keyGen');
const keyGen=[];
for(const g of kp.testGroups) if(g.parameterSet==='ML-DSA-65') for(const t of g.tests) {
  const e=expected(kr,g,t); keyGen.push({tcId:t.tcId,seed:t.seed,pk:e.pk});
}
const [vp,vr]=pair('sigVer');
const sigVer=[];
for(const g of vp.testGroups) if(g.parameterSet==='ML-DSA-65') {
  if(g.signatureInterface!=='external'||g.preHash!=='pure') {count('sigVer',g);continue;}
  for(const t of g.tests) {const e=expected(vr,g,t); sigVer.push({tcId:t.tcId,pk:t.pk,message:t.message,context:t.context,signature:t.signature,testPassed:e.testPassed,reason:e.reason??null});}
}
const [sp,sr]=pair('sigGen');
const sigGen=[];
for(const g of sp.testGroups) if(g.parameterSet==='ML-DSA-65') {
  if(g.signatureInterface!=='external'||g.preHash!=='pure') {count('sigGen',g);continue;}
  for(const t of g.tests) {const e=expected(sr,g,t); sigGen.push({tgId:g.tgId,tcId:t.tcId,deterministic:g.deterministic,sk:t.sk,message:t.message,context:t.context,signature:e.signature});}
}
const out={
  source:'NIST ACVP-Server, https://github.com/usnistgov/ACVP-Server, gen-val/json-files ML-DSA-*-FIPS204, commit '+COMMIT,
  changed:'Extract made on 21 December 2026 by tools/extract-nist-acvp.mjs: only the ML-DSA-65 cases of key generation and of the pure external interface are kept, prompt and expected result joined per case; no value is altered.',
  sources:SOURCES,
  notKept:skipped,
  keyGen,sigVer,sigGen
};
mkdirSync(new URL('../test/vectors-real/nist-acvp/',import.meta.url),{recursive:true});
const target=new URL('../test/vectors-real/nist-acvp/ml-dsa-65.json',import.meta.url);
const text=JSON.stringify(out,null,1)+'\n';
writeFileSync(target,text);
console.log('keyGen',keyGen.length,'sigVer',sigVer.length,'sigGen',sigGen.length,'not kept',JSON.stringify(skipped));
console.log('sha256',createHash('sha256').update(text).digest('hex'));
