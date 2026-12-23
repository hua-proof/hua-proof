// Asks the official registries whether every version pinned by this project is the newest one published: the Node packages
// of package-lock.json, the dependencies of the five native ports (Cargo.lock entirely, go.sum, requirements.txt, the C#
// projects, Bouncy Castle for Java), the oldest Node.js accepted by `engines` and the Go version of go.mod.
// check-advisories.mjs only sees what was declared as an advisory; cryptographic libraries regularly publish security
// fixes without one (fips204 0.5.2, December 2026), so being behind is itself a failure here.
//   - a newer version in the same compatible line (same major, or same minor below 1.0) always fails: nothing stands in the way;
//   - a newer major fails unless tools/update-exceptions.json says why it cannot be taken (for instance a dependency that
//     still requires the older line); an exception that no longer matches what is pinned fails too, so the list stays true;
//   - the oldest Node.js accepted must be the latest security release of its line, and the Go version the latest patch of its line.
// Only package names and versions are sent. Exit code 1 when something is behind, 2 when a registry could not be reached.
// Usage: node tools/check-updates.mjs
import {readFileSync} from 'node:fs';

const read=path=>readFileSync(new URL(path,import.meta.url),'utf8');
const exceptions=JSON.parse(read('./update-exceptions.json')).exceptions;
const headers={'user-agent':'dependency-check'};
const fetchJson=async url=>{const r=await fetch(url,{headers,signal:AbortSignal.timeout(60_000)}); if(!r.ok) throw new Error('HTTP '+r.status+' for '+url); return r.json();};
const fetchText=async url=>{const r=await fetch(url,{headers,signal:AbortSignal.timeout(60_000)}); if(!r.ok) throw new Error('HTTP '+r.status+' for '+url); return r.text();};
const parse=v=>{const m=/^(\d+)\.(\d+)(?:\.(\d+))?(?:\.(\d+))?/.exec(v); return m?m.slice(1).map(x=>Number(x??0)):null;};   // Maven writes 1.87
const stable=v=>/^\d+\.\d+(\.\d+)?(\.\d+)?(\+[0-9A-Za-z.-]+)?$/.test(v);
const compare=(a,b)=>{const x=parse(a),y=parse(b); for(let i=0;i<4;i++) if(x[i]!==y[i]) return x[i]-y[i]; return 0;};
const line=v=>{const [a,b]=parse(v); return a>0?String(a):a+'.'+b;};
const newest=list=>list.filter(stable).sort(compare).at(-1);

const pinned=[];   // [ecosystem, name, version, published versions]
const problems=[], used=new Set();
const judge=(ecosystem,name,version,versions)=>{
  const all=newest(versions), sameLine=newest(versions.filter(v=>stable(v)&&line(v)===line(version)));
  const excepted=()=>{const e=exceptions.find(x=>x.ecosystem===ecosystem&&x.name===name&&x.version===version&&x.newest===all); if(e) used.add(e); return Boolean(e);};
  // In the same line, only an exact requirement of another dependency can hold a version back, and it must be written down.
  if(sameLine&&compare(sameLine,version)>0) {if(!excepted()) problems.push(`${ecosystem} ${name} ${version}: ${sameLine} is published in the same line`); return;}
  if(all&&compare(all,version)>0) {
    const e=exceptions.find(x=>x.ecosystem===ecosystem&&x.name===name&&x.version===version);
    if(e&&e.newest===all) {used.add(e); return;}
    problems.push(`${ecosystem} ${name} ${version}: ${all} is published`+(e?` (the exception was written for ${e.newest})`:'')+(e?'':' and no exception says why it is not taken'));
  }
};

try {
  const lock=JSON.parse(read('../package-lock.json')).packages;
  const npm=new Map();
  for(const [path,info] of Object.entries(lock)) if(path.startsWith('node_modules/')&&info.version) npm.set(path.slice(path.lastIndexOf('node_modules/')+13)+'@'+info.version,[path.slice(path.lastIndexOf('node_modules/')+13),info.version]);
  for(const [name,version] of npm.values()) judge('npm',name,version,Object.keys((await fetchJson('https://registry.npmjs.org/'+name.replaceAll('/','%2f'))).versions));
  for(const m of read('../../ports/python/requirements.txt').matchAll(/^([A-Za-z0-9_.-]+)==([0-9][^\s\\;]*)/gm))
    judge('PyPI',m[1],m[2],Object.entries((await fetchJson(`https://pypi.org/pypi/${m[1]}/json`)).releases).filter(([,files])=>files.length&&!files.every(f=>f.yanked)).map(([v])=>v));
  // The tool that builds the Python package is pinned in the package card.
  for(const m of read('../../ports/python/pyproject.toml').match(/^requires = \[(.*)\]$/m)[1].matchAll(/"([A-Za-z0-9_.-]+)==([0-9][^"]*)"/g))
    judge('PyPI',m[1],m[2],Object.entries((await fetchJson(`https://pypi.org/pypi/${m[1]}/json`)).releases).filter(([,files])=>files.length&&!files.every(f=>f.yanked)).map(([v])=>v));
  for(const m of read('../../ports/rust/Cargo.lock').matchAll(/\[\[package\]\]\s+name = "([^"]+)"\s+version = "([^"]+)"\s+source = "registry/g)) {
    judge('crates.io',m[1],m[2],(await fetchJson('https://crates.io/api/v1/crates/'+m[1])).versions.filter(v=>!v.yanked).map(v=>v.num));
    await new Promise(r=>setTimeout(r,1000));   // crates.io asks for at most one request per second
  }
  const seen=new Set();
  for(const entry of read('../../ports/go/go.sum').split('\n')) {
    const [name,version]=entry.trim().split(/\s+/);
    if(!name||!version||version.endsWith('/go.mod')||seen.has(name)) continue;
    seen.add(name);
    const escaped=name.replace(/[A-Z]/g,c=>'!'+c.toLowerCase());
    judge('Go',name,version.replace(/^v/,''),(await fetchText(`https://proxy.golang.org/${escaped}/@v/list`)).split('\n').filter(Boolean).map(v=>v.replace(/^v/,'')));
  }
  for(const project of ['src/HuaProof/HuaProof.csproj','tests/HuaProof.Tests.csproj'])
    for(const m of read('../../ports/csharp/'+project).matchAll(/PackageReference Include="([^"]+)" Version="\[?([^"\]]+)\]?"/g))
      judge('NuGet',m[1],m[2],(await fetchJson(`https://api.nuget.org/v3-flatcontainer/${m[1].toLowerCase()}/index.json`)).versions);
  const bouncy=/bcprov-jdk18on-([0-9.]+)\.jar/.exec(read('../../ports/java/build.sh'));
  if(!bouncy) throw new Error('Bouncy Castle version not found in ports/java/build.sh');
  judge('Maven','org.bouncycastle:bcprov-jdk18on',bouncy[1],[...(await fetchText('https://repo1.maven.org/maven2/org/bouncycastle/bcprov-jdk18on/maven-metadata.xml')).matchAll(/<version>([^<]+)<\/version>/g)].map(m=>m[1]));

  // Runtimes. Node: the oldest version accepted must carry every security release of its line.
  const engine=/^>=(\d+\.\d+\.\d+)$/.exec(JSON.parse(read('../package.json')).engines?.node??'');
  if(!engine) throw new Error('engines.node is not of the form >=x.y.z');
  const releases=(await fetchJson('https://nodejs.org/dist/index.json')).map(r=>({version:r.version.slice(1),security:r.security}));
  const security=newest(releases.filter(r=>r.security&&line(r.version)===line(engine[1])).map(r=>r.version));
  if(security&&compare(security,engine[1])>0) problems.push(`Node.js ${engine[1]} (oldest accepted by engines): the security release ${security} is published`);
  // Go: every patch release of Go fixes something; the version required by go.mod must be the latest one of its line,
  // and that line must still be one of the two supported by the Go project.
  const go=/^go (\d+\.\d+(?:\.\d+)?)$/m.exec(read('../../ports/go/go.mod'));
  if(!go) throw new Error('go directive not found in ports/go/go.mod');
  const goVersion=go[1].split('.').length===2?go[1]+'.0':go[1];
  const goReleases=(await fetchJson('https://go.dev/dl/?mode=json')).filter(r=>r.stable).map(r=>r.version.slice(2)).map(v=>v.split('.').length===2?v+'.0':v);
  const goLine=v=>v.split('.').slice(0,2).join('.');
  const goSame=newest(goReleases.filter(v=>goLine(v)===goLine(goVersion)));
  if(!goSame) problems.push(`Go ${go[1]}: its line is no longer among the supported releases (${goReleases.join(', ')})`);
  else if(compare(goSame,goVersion)>0) problems.push(`Go ${go[1]} (go.mod): ${goSame} is published in the same line`);
} catch(error) {
  console.log('NOT EVALUATED: a registry could not be reached ('+error.message+')');
  process.exit(2);
}
for(const e of exceptions) if(!used.has(e)) problems.push(`exception no longer needed or out of date: ${e.ecosystem} ${e.name} ${e.version} (written for ${e.newest})`);
for(const p of problems) console.log('BEHIND '+p);
for(const e of used) console.log(`KEPT ${e.ecosystem} ${e.name} ${e.version} (newest ${e.newest}): ${e.reason}`);
console.log(problems.length+' problem(s), '+used.size+' documented exception(s)');
process.exitCode=problems.length?1:0;
