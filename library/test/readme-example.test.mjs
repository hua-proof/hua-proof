// The code shown in the README must run as written: a documentation example that no longer works is a false promise.
import {test} from 'node:test';
import assert from 'node:assert/strict';
import {readFileSync,writeFileSync,rmSync,existsSync} from 'node:fs';
import {spawnSync} from 'node:child_process';
import {join} from 'node:path';
import {fileURLToPath} from 'node:url';
import {privateTestDir} from './helpers.mjs';

const text=readFileSync(new URL('../README.md',import.meta.url),'utf8').replace(/\r\n/g,'\n');
const blocks=[...text.matchAll(/^```js\n([\s\S]*?)^```$/gm)].map(m=>m[1]);
// The example is written inside the package so that it imports the library by its package name, as a user does; it runs
// from the folder given, as a user's program runs from their project.
function run(block,cwd) {
  const file=fileURLToPath(new URL('../examples/.readme-example-'+process.pid+'-'+Math.random().toString(16).slice(2)+'.mjs',import.meta.url));
  writeFileSync(file,block);
  try {return spawnSync(process.execPath,['--no-warnings',file],{encoding:'utf8',timeout:60_000,cwd});}
  finally {rmSync(file,{force:true});}
}

test('the README shows exactly the JavaScript examples that are run here',()=>{
  assert.equal(blocks.length,2,'JavaScript examples in README.md');
});
test('the JavaScript example of the README runs and prints the verified message',()=>{
  const r=run(blocks[0]);
  assert.equal(r.status,0,r.stderr);
  assert.equal(r.stdout.trim(),'move:station-3');
});
test('the storage example of the README creates its private folder and keeps the database on disk',t=>{
  const {dir}=privateTestDir(t);
  const r=run(blocks[1],dir);
  assert.equal(r.status,0,r.stderr);
  assert.equal(r.stdout.trim(),'stored in '+join(dir,'private-data'));
  assert.ok(existsSync(join(dir,'private-data','identities.sqlite')),'the database file was not written');
});

// The tampering example is what a newcomer runs to see the three answers: its four verdicts are part of what the
// package promises, so they are checked on the file that is shipped.
test('the shipped tampering example gives one verdict per attempt: refused, accepted, refused, not established',()=>{
  const run=spawnSync(process.execPath,['--no-warnings',fileURLToPath(new URL('../examples/tampering.mjs',import.meta.url))],{encoding:'utf8',timeout:60_000});
  assert.equal(run.status,0,run.stderr);
  const all=run.stdout.trimEnd().split(/\r?\n/);
  assert.equal(all.length,8,run.stdout);
  // No line is wider than an ordinary terminal once the explanation is on its own line.
  for(const l of all) assert.ok(l.length<=150,'line of '+l.length+' characters: '+l);
  const lines=all.filter(l=>!l.startsWith(' ')).map(l=>l.split(/\s+/).slice(0,3).join(' '));
  assert.deepEqual(lines,['altered refused invalid_signature','genuine accepted verified','replayed refused already_received','impostor not_established unknown_signer']);
});
