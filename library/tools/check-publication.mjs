// Release gate: scans the tree that is about to be published and refuses anything that belongs to a workstation or
// to a private stage of the project. It reads the files themselves, never a list written by hand.
// Usage: node tools/check-publication.mjs [directory]   (default: the repository root, files tracked by git)
//        --packages: the directory holds the packages about to be sent to the registries, not a source tree.
//        --allow-email <address> may be repeated for the project's public contact addresses.
//        --never-published <path> may be repeated for a package that lives in the repository and is never sent to a
//        registry (the demonstrations): its "private" mark is a protection to keep, for that exact file only.
import {readFileSync,readdirSync,statSync,existsSync} from 'node:fs';
import {join,relative,resolve,sep} from 'node:path';
import {spawnSync} from 'node:child_process';
import {fileURLToPath} from 'node:url';
import {gunzipSync,inflateRawSync} from 'node:zlib';

const args=process.argv.slice(2), allowed=new Set(), neverPublished=new Set(), usedExceptions=new Set();
let root=fileURLToPath(new URL('../..',import.meta.url)), explicit=false, packages=false;
for(let i=0;i<args.length;i++) {
  if(args[i]==='--allow-email') allowed.add(String(args[++i]).toLowerCase());
  else if(args[i]==='--never-published') neverPublished.add(String(args[++i]).split('\\').join('/'));
  else if(args[i]==='--packages') packages=true;
  else {root=resolve(args[i]);explicit=true;}
}
function walk(dir) {
  return readdirSync(dir).flatMap(name=>{
    const p=join(dir,name);
    if(name==='.git') return [];
    return statSync(p).isDirectory()?walk(p):[p];
  });
}
function tracked() {
  const r=spawnSync('git',['ls-files','-z'],{cwd:root,encoding:'utf8',maxBuffer:64*1024*1024});
  if(r.status!==0) throw new Error('not a git repository: pass the directory to check');
  return r.stdout.split('\0').filter(Boolean).map(f=>join(root,f)).filter(existsSync);
}
const files=explicit?walk(root):tracked();
if(!files.length) {console.error('nothing to check in '+root);process.exit(2);}

// File names that must never be published.
const badPath=[
  [/(^|\/)_prive(\/|$)/,'private notes folder'],
  [/(^|\/)(node_modules|target|__pycache__|\.venv|artifacts)(\/|$)/,'build or dependency folder'],
  [/(^|\/)\.env(\.|$)/,'environment file'],
  [/\.(pem|key|p12|pfx|jks)$/i,'key material'],
  [/(^|\/)(\.vscode|\.idea)(\/|$)|(^|\/)(Thumbs\.db|\.DS_Store)$/,'workstation file'],
];
// Text that must never be published. Each rule is [pattern, what it is, optional exception by file name].
const badText=[
  [/\b[A-Za-z]:[\\/](?:Users|tmp|temp|Documents and Settings)[\\/][^\s"'`)]+/i,'path of a workstation'],
  // /home/device is the account inside the TPM bench container image, not a workstation.
  [/(?:\/home|\/Users)\/(?!device\/)[a-z][\w.-]+\//,'home folder of an account'],
  [/[\\/]AppData[\\/]/,'path of a workstation'],
  [/private candidate|candidat privé/i,'private-stage wording'],
  [/^\s*"private"\s*:\s*true/m,'package marked private',/package(-lock)?\.json$/],
  [/^\s*publish\s*=\s*false/m,'package marked unpublishable'],
  [/^\s*"Private :: Do Not Upload"/m,'package marked unpublishable'],
  // Not in a test project nor in the tool that writes the conformance output: those are rightly never packed.
  [/<IsPackable>\s*false\s*<\/IsPackable>/,'package marked unpublishable',/^(?!.*(?:Tests?\.csproj$|\/tests?\/|\/port-output\/)).*\.csproj$/],
  [/UNLICENSED/,'no licence declared'],
  [/project owner|propriétaire du projet/i,'private-stage wording'],
  [/\b(?:TODO|FIXME|XXX)\b/,'unfinished-work marker'],
  [/@localhost\b/,'placeholder address'],
  // Left behind when a mutation check is killed before it can restore the source: a guard that no longer guards.
  [/\b[A-Za-z_$][\w$]*\(true\|\|/,'guard neutralised by an interrupted mutation check'],
];
// The last label of a domain starts with a letter: "module@v1.2.0-rc.0" is a version, not an address.
const emailRE=/[A-Za-z0-9._%+-]+@[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)*\.[A-Za-z][A-Za-z0-9-]*/g;
// A vector file holds lines of several hundred thousand characters with no address in them: searching such a line
// from every position takes minutes. A line without "@" is skipped, and a long line is read around each "@" only
// (an address is at most 254 characters long).
function addresses(line) {
  if(!line.includes('@')) return [];
  if(line.length<=2000) return line.match(emailRE)??[];
  const found=new Set();
  for(let at=line.indexOf('@');at>=0;at=line.indexOf('@',at+1)) for(const a of line.slice(Math.max(0,at-256),at+256).match(emailRE)??[]) found.add(a);
  return [...found];
}
// Addresses that are part of third-party or specification text, not of this project.
const neutralEmail=/@(example\.(com|org|net)|users\.noreply\.github\.com)$|^noreply@/i;
// This file names the very patterns it looks for. It is skipped, and so is a byte-identical copy of it inside the checked tree.
const self=readFileSync(fileURLToPath(import.meta.url));
const findings=[];
const isPackage=b=>b.length>=4&&(b.readUInt32LE(0)===0x04034b50||b.readUInt16BE(0)===0x1f8b);
const isText=buffer=>!isPackage(buffer)&&!buffer.subarray(0,8000).includes(0);

// A binary file is read too: a compiler writes the folder of the build into the library it produces. Text sits there
// in one byte per character or in two, at an even or an odd position. Packages are opened, and what they hold is read.
const LARGEST=512*1024*1024, DEEPEST=4;
const binaryText=[...badText.filter(([,what])=>what==='path of a workstation'||what==='home folder of an account'),
  [/[A-Za-z]:\\(?:[\w .+-]+\\)+[\w.+-]+\.(?:pdb|cs|c|cc|cpp|h|rs|go|java|py|obj)\b/i,'path of a workstation']];
function zipEntries(b) {
  let end=b.length-22;
  while(end>=0&&b.readUInt32LE(end)!==0x06054b50) end--;
  if(end<0) throw new Error('no central directory');
  const entries=[];
  for(let i=b.readUInt16LE(end+10),at=b.readUInt32LE(end+16);i>0;i--) {
    if(b.readUInt32LE(at)!==0x02014b50) throw new Error('damaged central directory');
    const method=b.readUInt16LE(at+10), size=b.readUInt32LE(at+20), n=b.readUInt16LE(at+28), from=b.readUInt32LE(at+42);
    const name=b.toString('utf8',at+46,at+46+n), start=from+30+b.readUInt16LE(from+26)+b.readUInt16LE(from+28);
    const body=b.subarray(start,start+size);
    if(body.length!==size||(method!==0&&method!==8)) throw new Error('entry '+name);
    entries.push([name,method===8?inflateRawSync(body,{maxOutputLength:LARGEST}):body]);
    at+=46+n+b.readUInt16LE(at+30)+b.readUInt16LE(at+32);
  }
  return entries;
}
function readBinary(name,b,depth=0) {
  try {
    const zipped=b.length>=4&&b.readUInt32LE(0)===0x04034b50, gzipped=b.length>=2&&b.readUInt16BE(0)===0x1f8b;
    if(zipped||gzipped) {
      if(depth>=DEEPEST) throw new Error('nested too deep');
      if(gzipped) return readBinary(name,gunzipSync(b,{maxOutputLength:LARGEST}),depth+1);
      for(const [inner,data] of zipEntries(b)) readBinary(name+' > '+inner,data,depth+1);
      return;
    }
  } catch(error) {findings.push(name+': could not be read, so it was not checked — '+error.message);return;}
  // One line per file and per kind: the same path is matched by several patterns, in more than one reading.
  const found=new Map();
  for(const text of [b.toString('latin1'),b.toString('utf16le'),b.subarray(1).toString('utf16le')])
    for(const [pattern,what] of binaryText) {const m=pattern.exec(text);if(m&&!found.has(what)) found.set(what,m[0].split('\0')[0].slice(0,80));}
  for(const [what,text] of found) findings.push(name+': '+what+' — '+text);
}

for(const file of files) {
  const name=relative(root,file).split(sep).join('/');
  for(const [pattern,what] of badPath) if(pattern.test(name)) findings.push(name+': '+what);
  const buffer=readFileSync(file);
  if(buffer.equals(self)) continue;
  if(!isText(buffer)) {readBinary(name,buffer);continue;}
  const lines=buffer.toString('utf8').split('\n');
  lines.forEach((line,i)=>{
    for(const [pattern,what,only] of badText) {
      if(only&&!only.test(name)) continue;
      const m=pattern.exec(line);
      if(m&&what==='package marked private'&&neverPublished.has(name)) {usedExceptions.add(name);continue;}
      if(m) findings.push(name+':'+(i+1)+': '+what+' — '+m[0].trim().slice(0,80));
    }
    for(const address of addresses(line)) {
      if(neutralEmail.test(address)||allowed.has(address.toLowerCase())) continue;
      findings.push(name+':'+(i+1)+': e-mail address not declared as public — '+address);
    }
  });
}
// The front page of the repository is part of what is published: without it a visitor does not know where to start.
if(!packages) for(const required of ['LICENSE','NOTICE','THIRD-PARTY-NOTICES.txt','README.md','README.fr.md'])
  if(!files.some(f=>relative(root,f).split(sep).join('/')===required)) findings.push(required+': missing at the root');

// An exception that matched nothing protects nothing: it is reported instead of lingering.
for(const name of neverPublished) if(!usedExceptions.has(name)) findings.push(name+': declared never published, but no private mark was found there');
console.log(files.length+' files checked in '+root+', '+findings.length+' finding(s)');
for(const f of findings) console.log('  '+f);
process.exitCode=findings.length?1:0;
