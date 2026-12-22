// Asks the public OSV database (osv.dev) whether the exact versions pinned by this project carry a known advisory:
// the Node packages of package-lock.json and the dependencies of the five native ports. Only package names and
// versions are sent. Exit code 1 when an advisory exists, 2 when the database could not be reached (not evaluated).
// Usage: node tools/check-advisories.mjs
import {readFileSync} from 'node:fs';

const read=path=>readFileSync(new URL(path,import.meta.url),'utf8');
const queries=[];
const add=(ecosystem,name,version)=>{
  if(!queries.some(q=>q[0]===ecosystem&&q[1]===name&&q[2]===version)) queries.push([ecosystem,name,version]);
};

for(const [path,info] of Object.entries(JSON.parse(read('../package-lock.json')).packages))
  if(path.startsWith('node_modules/')&&info.version) add('npm',path.slice(path.lastIndexOf('node_modules/')+13),info.version);
for(const line of read('../../ports/go/go.sum').split('\n')) {
  const [name,version]=line.trim().split(/\s+/);
  if(name&&version&&!version.endsWith('/go.mod')) add('Go',name,version.replace(/^v/,''));
}
for(const m of read('../../ports/rust/Cargo.lock').matchAll(/\[\[package\]\]\s+name = "([^"]+)"\s+version = "([^"]+)"/g)) add('crates.io',m[1],m[2]);
for(const m of read('../../ports/python/requirements.txt').matchAll(/^([A-Za-z0-9_.-]+)==([0-9][^\s\\]*)/gm)) add('PyPI',m[1],m[2]);
for(const m of read('../../ports/python/pyproject.toml').match(/^requires = \[(.*)\]$/m)[1].matchAll(/"([A-Za-z0-9_.-]+)==([0-9][^"]*)"/g)) add('PyPI',m[1],m[2]);
for(const project of ['src/HuaProof/HuaProof.csproj','tests/HuaProof.Tests.csproj'])
  for(const m of read('../../ports/csharp/'+project).matchAll(/PackageReference Include="([^"]+)" Version="\[?([^"\]]+)\]?"/g)) add('NuGet',m[1],m[2]);
const bouncy=/bcprov-jdk18on-([0-9.]+)\.jar/.exec(read('../../ports/java/build.sh'));
if(!bouncy) throw new Error('Bouncy Castle version not found in ports/java/build.sh');
add('Maven','org.bouncycastle:bcprov-jdk18on',bouncy[1]);

let results;
try {
  const response=await fetch('https://api.osv.dev/v1/querybatch',{method:'POST',headers:{'content-type':'application/json','user-agent':'dependency-check'},
    body:JSON.stringify({queries:queries.map(([ecosystem,name,version])=>({package:{ecosystem,name},version}))}),signal:AbortSignal.timeout(60_000)});
  if(!response.ok) throw new Error('HTTP '+response.status);
  results=(await response.json()).results;
  if(!Array.isArray(results)||results.length!==queries.length) throw new Error('unexpected answer');
} catch(error) {
  console.log('NOT EVALUATED: the advisory database could not be reached ('+error.message+')');
  process.exit(2);
}
const found=queries.map((q,i)=>[q,(results[i].vulns??[]).map(v=>v.id)]).filter(([,ids])=>ids.length);
for(const [[ecosystem,name,version],ids] of found) console.log('ADVISORY '+ecosystem+' '+name+' '+version+': '+ids.join(', '));
console.log(queries.length+' pinned packages asked, '+found.length+' with a known advisory');
process.exitCode=found.length?1:0;
