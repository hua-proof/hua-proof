// A port must not target a runtime whose maker has stopped its security fixes. The end-of-support dates are those of
// the official .NET release index (builds.dotnet.microsoft.com/dotnet/release-metadata/releases-index.json, read on
// 21 December 2026). A target missing from this table fails: its date must be read and written here first.
import {test} from 'node:test';
import assert from 'node:assert/strict';
import {readFileSync} from 'node:fs';

const DOTNET_END_OF_SUPPORT=Object.freeze({
  'net6.0':'2024-11-12','net7.0':'2024-05-14','net8.0':'2026-11-10','net9.0':'2026-11-10',
  'net10.0':'2028-11-14','net11.0':'2028-11-14'
});
const projects=['src/HuaProof/HuaProof.csproj','tests/HuaProof.Tests.csproj','port-output/PortOutput.csproj'];
const targets=file=>{
  const text=readFileSync(new URL('../../ports/csharp/'+file,import.meta.url),'utf8');
  const found=[...text.matchAll(/<TargetFrameworks?>([^<]+)<\/TargetFrameworks?>/g)].flatMap(m=>m[1].split(';').map(s=>s.trim()).filter(Boolean));
  assert.ok(found.length,'no target framework read in '+file);
  return found;
};

test('every target of the C# port is a .NET release still supported by Microsoft',()=>{
  const today=new Date().toISOString().slice(0,10);
  for(const file of projects) for(const target of targets(file)) {
    const end=DOTNET_END_OF_SUPPORT[target];
    assert.ok(end,file+': '+target+' has no end-of-support date in this test');
    assert.ok(today<end,file+': '+target+' is out of support since '+end);
  }
});
