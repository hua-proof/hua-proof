// Mutation guard: neutralises each call to a guard function (check(...), rejectUnless(...)) of a source file, one at a
// time, and runs the given tests. A guard whose removal leaves every test green has never been seen failing: it is
// reported, and the command exits with an error. The original file is always restored.
// Usage: node tools/mutation-check.mjs <source> <guard name> <test file> [more test files...]
import {readFileSync,writeFileSync} from 'node:fs';
import {spawnSync} from 'node:child_process';

const [file,token,...tests]=process.argv.slice(2);
if(!file||!/^[A-Za-z_$][\w$]*$/.test(token??'')||!tests.length) {
  console.error('usage: node tools/mutation-check.mjs <source> <guard name> <test file>...');process.exit(2);
}
const original=readFileSync(file,'utf8');
// A run that was killed (not interrupted) cannot restore the file: never start from a source that is already mutated.
if(original.includes(token+'(true||')) {
  console.error(file+' already holds a neutralised guard, left by a killed run: restore it first');process.exit(2);
}
// "$" is legal in a JavaScript name and is an anchor in a pattern: the name is searched as written.
const literal=token.replace(/[\\^$.*+?()[\]{}|]/g,'\\$&');
const call=new RegExp('(?<![\\w$])'+literal+'\\(','g'), definition=new RegExp('(const|function)\\s+'+literal+'\\s*[=(]$');
const positions=[];
for(let m;(m=call.exec(original));) if(!definition.test(original.slice(Math.max(0,m.index-20),m.index+token.length+1))) positions.push(m.index);
// A run that finds no call has checked nothing: it is an error, never "0 never seen failing".
if(!positions.length) {console.error(file+': no call of '+token+' found, nothing was checked');process.exit(2);}
const survivors=[];
// Started from inside a test run, the child would report to that run and exit 0 even when its tests fail.
const {NODE_TEST_CONTEXT:_,...env}=process.env, runTests=()=>spawnSync(process.execPath,['--test',...tests],{encoding:'utf8',timeout:600_000,env});
const restore=()=>writeFileSync(file,original);
for(const signal of ['SIGINT','SIGTERM','SIGHUP','SIGBREAK']) process.on(signal,()=>{restore();process.exit(130);});
try {
  const baseline=runTests();
  if(baseline.status!==0){console.error('tests fail before any mutation');process.exit(1);}
  for(const p of positions) {
    writeFileSync(file,original.slice(0,p)+token+'(true||'+original.slice(p+token.length+1));
    const r=runTests();
    const line=original.slice(0,p).split('\n').length;
    if(r.status===0) survivors.push(line+': '+original.split('\n')[line-1].trim().slice(0,110));
  }
} finally {restore();}
console.log(file+' — '+positions.length+' guards, '+survivors.length+' never seen failing');
for(const s of survivors) console.log('  '+s);
process.exitCode=survivors.length?1:0;
