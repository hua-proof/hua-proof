// Three defects reported by a first reader on the day of publication. Each one was true, and none was seen by the
// suite: an example that printed "false" about a true fact, a Rust version announced below what a pinned dependency
// needs, and an installation note that promised a warning where npm stops with an error.
import {test} from 'node:test';
import assert from 'node:assert/strict';
import {readFileSync} from 'node:fs';
import {spawnSync} from 'node:child_process';
import {fileURLToPath} from 'node:url';

const read=p=>readFileSync(new URL(p,import.meta.url),'utf8').replace(/\r\n/g,'\n');
const numbers=v=>String(v).split('.').map(Number);
const older=(a,b)=>{const x=numbers(a),y=numbers(b); for(let i=0;i<3;i++) {if((x[i]||0)!==(y[i]||0)) return (x[i]||0)<(y[i]||0);} return false;};

test('the linked-systems example compares the command with its own journal line, and they are the same proof',()=>{
  const run=spawnSync(process.execPath,['--no-warnings',fileURLToPath(new URL('../examples/linked-systems.mjs',import.meta.url))],{encoding:'utf8',timeout:60_000});
  assert.equal(run.status,0,run.stderr);
  assert.match(run.stdout,/the command is the same proof on both sides: true/);
  // An example shows facts that hold: none of its lines may answer "false" or "undefined".
  for(const l of run.stdout.split(/\r?\n/)) assert.ok(!/: (false|undefined)$/.test(l),'the example prints: '+l);
});

test('the Rust version announced is the one written in Cargo.toml, in both languages',()=>{
  const declared=/^rust-version = "([\d.]+)"$/m.exec(read('../../ports/rust/Cargo.toml'))[1];
  for(const guide of ['../../ports/rust/README.md','../../ports/rust/README.fr.md'])
    assert.ok(read(guide).includes('Rust '+declared+' '),guide+' does not announce Rust '+declared);
});

// Three states: with no cargo on the machine the question is not evaluated, and the test says so.
test('no pinned Rust dependency needs a newer Rust than the one announced',t=>{
  const cwd=fileURLToPath(new URL('../../ports/rust/',import.meta.url));
  const meta=spawnSync('cargo',['metadata','--format-version','1','--locked','--offline'],{encoding:'utf8',cwd,timeout:120_000,maxBuffer:64*1024*1024});
  if(meta.error||meta.status!==0) return t.skip('cargo metadata is not available here: '+(meta.error?.code||meta.stderr.split('\n')[0]));
  const declared=/^rust-version = "([\d.]+)"$/m.exec(read('../../ports/rust/Cargo.toml'))[1];
  const needy=JSON.parse(meta.stdout).packages.filter(p=>p.rust_version&&older(declared,p.rust_version)).map(p=>p.name+' '+p.version+' needs '+p.rust_version);
  assert.deepEqual(needy,[],'announced: Rust '+declared);
});

// While every published version is a pre-release, npm refuses "npm install hua-proof" on an older Node.js with
// "No matching version found" (ETARGET) instead of warning: the note must say what the reader will really see, and
// the requirement must stand next to the command, in the guide of the package and in the home guide.
test('the installation note says what npm really answers on an older Node.js, next to the command',()=>{
  const need='Node.js '+JSON.parse(read('../package.json')).engines.node.replace('>=','').replace(/\.0$/,'');
  for(const [guide,error] of [['../README.md','No matching version found'],['../README.fr.md','No matching version found']]) {
    const text=read(guide), at=text.indexOf('npm install hua-proof');
    assert.ok(at>0,guide+': command not found');
    assert.ok(text.slice(Math.max(0,at-400),at+400).includes(need),guide+': '+need+' is not next to the command');
    assert.ok(text.includes(error)&&text.includes('ETARGET'),guide+' does not name the error npm gives');
    assert.ok(!/only warns|ne fait qu'avertir/.test(text),guide+' still promises a simple warning');
  }
  for(const guide of ['../../README.md','../../README.fr.md']) {
    const text=read(guide), at=text.indexOf('npm install hua-proof');
    if(at<0) continue;
    assert.ok(text.slice(Math.max(0,at-400),at+400).includes(need),guide+': '+need+' is not next to the command');
  }
});
