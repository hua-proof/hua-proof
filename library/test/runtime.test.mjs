// An installation on a Node.js that is too old only warns, then the library half-works: seen on Node.js 22, where the
// first example passed and the post-quantum one failed deep inside. The library now refuses to load there, and says why.
import {test} from 'node:test';
import assert from 'node:assert/strict';
import {readFileSync} from 'node:fs';
import {spawnSync} from 'node:child_process';
import {assertSupportedNode,MINIMUM_NODE} from '../src/runtime.mjs';

const pkg=JSON.parse(readFileSync(new URL('../package.json',import.meta.url),'utf8'));

test('the minimum Node.js checked at load is the one the package and the guide announce',()=>{
  assert.equal(pkg.engines.node,'>='+MINIMUM_NODE);
  const short=MINIMUM_NODE.replace(/\.0$/,'');
  for(const name of ['README.md','README.fr.md','BRIDGE.md','BRIDGE.fr.md'])
    assert.ok(readFileSync(new URL('../'+name,import.meta.url),'utf8').includes('Node.js '+short),name+' does not announce Node.js '+short);
});
test('an older Node.js is refused with a sentence that names both versions',()=>{
  // 24.14.0 to 24.23.x lack security fixes of OpenSSL and of crypto (24.24.0, December 2026): they are refused too.
  for(const old of ['22.23.4','24.13.9','24.14.0','24.22.3','24.23.9','24.0.0','23.99.99','18.20.0','0.12.0'])
    assert.throws(()=>assertSupportedNode(old),{message:'hua-proof needs Node.js '+MINIMUM_NODE+' or newer; this is Node.js '+old},old);
});
test('the minimum itself and every newer Node.js load',()=>{
  for(const recent of [MINIMUM_NODE,'24.24.1','24.30.0','24.100.0','25.0.0','100.0.0','26.1.0-nightly20270101']) assert.doesNotThrow(()=>assertSupportedNode(recent),recent);
  assert.doesNotThrow(()=>assertSupportedNode());
});
test('a version that cannot be read is refused, never taken for a recent one',()=>{
  for(const odd of ['','latest','v24.24.0','24.24',undefined,null,'24.x.0']) assert.throws(()=>assertSupportedNode(odd===undefined?'undefined':odd),/hua-proof needs Node\.js/,String(odd));
});
// End to end, in a separate process that is told it is an older Node.js: the library and the bridge must both refuse.
test('on an older Node.js, importing the library or starting the bridge stops with that sentence',()=>{
  const sentence='hua-proof needs Node.js '+MINIMUM_NODE+' or newer; this is Node.js 22.23.4';
  for(const entry of ['../src/index.mjs','../bin/bridge.mjs']) {
    const code="Object.defineProperty(process,'versions',{value:{...process.versions,node:'22.23.4'}});"+
      "try{await import("+JSON.stringify(new URL(entry,import.meta.url).href)+");console.log('LOADED');}catch(e){console.log(e.message);}";
    const r=spawnSync(process.execPath,['--no-warnings','--input-type=module','-e',code],{encoding:'utf8',input:'',timeout:60_000});
    assert.equal(r.stdout.trim(),sentence,entry+': '+r.stdout+r.stderr);
  }
});
test('the check runs before anything else when the library is imported',()=>{
  const index=readFileSync(new URL('../src/index.mjs',import.meta.url),'utf8');
  assert.ok(index.startsWith("import './runtime.mjs';"),'src/index.mjs must import ./runtime.mjs first');
});
