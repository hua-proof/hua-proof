// Every package card says where the source lives and where to report a problem, and all of them name the same
// repository: a card without it leaves the reader of a registry page with nowhere to go.
import {test} from 'node:test';
import assert from 'node:assert/strict';
import {readFileSync} from 'node:fs';

const REPOSITORY='https://github.com/hua-proof/hua-proof';
const read=path=>readFileSync(new URL(path,import.meta.url),'utf8');

test('the npm card names the repository, its folder, the home page and the place for reports',()=>{
  const card=JSON.parse(read('../package.json'));
  assert.deepEqual(card.repository,{type:'git',url:'git+'+REPOSITORY+'.git',directory:'library'});
  assert.equal(card.homepage,REPOSITORY+'#readme');
  assert.deepEqual(card.bugs,{url:REPOSITORY+'/issues'});
});
test('the Rust, C# and Go cards name the same repository',()=>{
  assert.match(read('../../ports/rust/Cargo.toml'),new RegExp('^repository = "'+REPOSITORY+'"$','m'));
  const csharp=read('../../ports/csharp/src/HuaProof/HuaProof.csproj');
  assert.ok(csharp.includes('<RepositoryUrl>'+REPOSITORY+'</RepositoryUrl>'));
  assert.ok(csharp.includes('<PackageProjectUrl>'+REPOSITORY+'</PackageProjectUrl>'));
  // A Go module is fetched by its name: the name is the address of its folder in the repository.
  assert.match(read('../../ports/go/go.mod'),/^module github\.com\/hua-proof\/hua-proof\/ports\/go\r?\n/);
  for(const guide of ['README.md','README.fr.md'])
    assert.ok(read('../../ports/go/'+guide).includes('import huaproof "github.com/hua-proof/hua-proof/ports/go"'),guide);
});

// The three ports published on a registry (crates.io, PyPI, NuGet) each carry a lock that makes the registry or the
// packing tool refuse, and a sentence in their guide that says the port is not published. Both change together.
const LOCKS=[
  ['rust','Cargo.toml',/^publish = false$/m,'not published on crates.io yet',"n'est pas encore publiée sur crates.io",v=>'hua_proof = "'+v+'"'],
  ['python','pyproject.toml',new RegExp('^\\s*"Private :: '+'Do Not Upload",$','m'),'not published on PyPI yet',"n'est pas encore publié sur PyPI",v=>'pip install hua-proof=='+v.replace('-rc.','rc')],
  ['csharp','src/HuaProof/HuaProof.csproj',new RegExp('<IsPackable>'+'false</IsPackable>'),'not published on NuGet yet',"n'est pas encore publié sur NuGet",v=>'dotnet add package HuaProof --version '+v],
];
test('each port guide says the port is not published exactly as long as its package card is locked',()=>{
  const version=JSON.parse(read('../package.json')).version;
  for(const [port,card,lock,english,french,install] of LOCKS) {
    const locked=lock.test(read('../../ports/'+port+'/'+card));
    for(const [guide,sentence] of [['README.md',english],['README.fr.md',french]]) {
      const text=read('../../ports/'+port+'/'+guide);
      assert.equal(text.includes(sentence),locked,port+'/'+guide+': the sentence "'+sentence+'" must be there while the card is locked, and gone once it is not');
      // Once the lock is gone, the guide gives the command that installs this very version from the registry.
      assert.equal(text.includes(install(version)),!locked,port+'/'+guide+': "'+install(version)+'" must be there once the card is unlocked, and only then');
    }
  }
});
test('the Rust, Python and C# cards carry the version of the library and what a registry page needs',()=>{
  const version=JSON.parse(read('../package.json')).version;
  const rust=read('../../ports/rust/Cargo.toml');
  assert.match(rust,new RegExp('^version = "'+version.replaceAll('.','\\.')+'"$','m'));
  for(const field of ['readme = "README.md"','license = "Apache-2.0"','keywords = [','categories = [','description = "']) assert.ok(rust.includes(field),'Cargo.toml: '+field);
  // Python writes a release candidate without separators: 0.5.0-rc.0 is 0.5.0rc0.
  const python=read('../../ports/python/pyproject.toml');
  assert.match(python,new RegExp('^version = "'+version.replace('-rc.','rc').replaceAll('.','\\.')+'"$','m'));
  for(const field of ['name = "hua-proof"','readme = "README.md"','license = "Apache-2.0"','license-files = ["LICENSE", "NOTICE"]','Repository = "'+REPOSITORY+'"','Issues = "'+REPOSITORY+'/issues"','packages = ["hua_proof"]'])
    assert.ok(python.includes(field),'pyproject.toml: '+field);
  // The card installs exactly the version of cryptography that the tests ran with.
  const pinned=read('../../ports/python/requirements.txt').match(/^cryptography==([0-9.]+)/m)[1];
  assert.match(python,new RegExp('^dependencies = \\["cryptography=='+pinned.replaceAll('.','\\.')+'"\\]$','m'));
  const csharp=read('../../ports/csharp/src/HuaProof/HuaProof.csproj');
  for(const field of ['<PackageId>HuaProof</PackageId>','<Version>'+version+'</Version>','<PackageReadmeFile>README.md</PackageReadmeFile>','<PackageLicenseExpression>Apache-2.0</PackageLicenseExpression>','<Description>','<PackageTags>'])
    assert.ok(csharp.includes(field),'HuaProof.csproj: '+field);
});

// PyPI and NuGet show the guide of the package as it is and do not resolve a link to a neighbouring file:
// such a link would be dead on the page of the registry.
test('the guides shown by PyPI and NuGet contain no link to a neighbouring file',()=>{
  for(const port of ['python','csharp']) {
    const relative=[...read('../../ports/'+port+'/README.md').matchAll(/\]\(([^)#\s]+)[^)]*\)/g)].map(m=>m[1]).filter(target=>!/^https?:\/\//.test(target));
    assert.deepEqual(relative,[],'ports/'+port+'/README.md links to '+relative.join(', ')+': write the full address of the repository');
  }
});
