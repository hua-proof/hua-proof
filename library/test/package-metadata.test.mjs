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
