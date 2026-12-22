// Release gate: scans the tree that is about to be published and refuses anything that belongs to a workstation or
// to a private stage of the project. It reads the files themselves, never a list written by hand.
// Usage: node tools/check-publication.mjs [directory]   (default: the repository root, files tracked by git)
//        --allow-email <address> may be repeated for the project's public contact addresses.
//        --never-published <path> may be repeated for a package that lives in the repository and is never sent to a
//        registry (the demonstrations): its "private" mark is a protection to keep, for that exact file only.
import {readFileSync,readdirSync,statSync,existsSync} from 'node:fs';
import {join,relative,resolve,sep} from 'node:path';
import {spawnSync} from 'node:child_process';
import {fileURLToPath} from 'node:url';

const args=process.argv.slice(2), allowed=new Set(), neverPublished=new Set(), usedExceptions=new Set();
let root=fileURLToPath(new URL('../..',import.meta.url)), explicit=false;
for(let i=0;i<args.length;i++) {
  if(args[i]==='--allow-email') allowed.add(String(args[++i]).toLowerCase());
  else if(args[i]==='--never-published') neverPublished.add(String(args[++i]).split('\\').join('/'));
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
const isText=buffer=>!buffer.subarray(0,8000).includes(0);

for(const file of files) {
  const name=relative(root,file).split(sep).join('/');
  for(const [pattern,what] of badPath) if(pattern.test(name)) findings.push(name+': '+what);
  const buffer=readFileSync(file);
  if(buffer.equals(self)||!isText(buffer)) continue;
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
for(const required of ['LICENSE','NOTICE','THIRD-PARTY-NOTICES.txt','README.md','README.fr.md'])
  if(!files.some(f=>relative(root,f).split(sep).join('/')===required)) findings.push(required+': missing at the root');

// An exception that matched nothing protects nothing: it is reported instead of lingering.
for(const name of neverPublished) if(!usedExceptions.has(name)) findings.push(name+': declared never published, but no private mark was found there');
console.log(files.length+' files checked in '+root+', '+findings.length+' finding(s)');
for(const f of findings) console.log('  '+f);
process.exitCode=findings.length?1:0;
