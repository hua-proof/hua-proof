// The workflow that publishes the packages is the most powerful file of the repository: whoever bends it publishes
// under the name of the project. These rules are read from the file itself, and each one is seen refusing a bent copy.
import {test} from 'node:test';
import assert from 'node:assert/strict';
import {readFileSync,readdirSync} from 'node:fs';

const folder=new URL('../../.github/workflows/',import.meta.url);
const read=name=>readFileSync(new URL(name,folder),'utf8').replace(/\r\n/g,'\n');
const release=read('release.yml');

// [name of the job, its text], from the two-space keys under "jobs:".
function jobsOf(text) {
  const body=text.slice(text.indexOf('\njobs:\n')+7);
  return body.split(/^(?=  [a-z][\w-]*:$)/m).filter(part=>/^  [a-z]/.test(part)).map(part=>[/^  ([\w-]+):/.exec(part)[1],part]);
}
function defects(text) {
  const found=[];
  for(const [,ref] of text.matchAll(/^\s*(?:- )?uses: (\S+)/gm)) if(!/@[0-9a-f]{40}$/.test(ref)) found.push('action not pinned to a commit: '+ref);
  if(/\bsecrets\./.test(text)) found.push('a stored key is read');
  if(/pull_request_target/.test(text)) found.push('foreign code would run with the rights of the project');
  for(const run of text.matchAll(/^\s*(?:- )?run: (?:\|\n((?:\s{10,}.*\n)+)|(.*))/gm)) if(/\$\{\{/.test(run[1]??run[2])) found.push('a value is pasted into a command');
  const top=text.slice(0,text.indexOf('\njobs:\n'));
  if(!/^permissions:\n  contents: read\n/m.test(top)||/write/.test(top.slice(top.indexOf('permissions:')))) found.push('rights wider than reading by default');
  for(const [name,job] of jobsOf(text)) {
    const publishes=/id-token: write|npm (?:stage )?publish|cargo publish|nuget push|pypi-publish/.test(job);
    if(!publishes) continue;
    if(!job.includes("if: github.event_name == 'workflow_dispatch' &&")) found.push(name+': publishes without being asked');
    if(!/^    environment: release$/m.test(job)) found.push(name+': publishes without approval');
    if(!/^    needs: build$/m.test(job)) found.push(name+': publishes without the tests');
  }
  const npm=jobsOf(text).find(([name])=>name==='npm')?.[1]??'';
  if(!/npm stage publish .*--provenance/.test(npm)) found.push('npm: published without its origin, or without the last approval');
  return found;
}

test('the release workflow holds its rules',()=>{
  assert.deepEqual(jobsOf(release).map(([name])=>name),['build','npm','pypi','crates','nuget']);
  assert.deepEqual(defects(release),[]);
});
test('each rule refuses a bent copy of the release workflow',()=>{
  const bend=(from,to)=>{const text=release.replace(from,to);assert.notEqual(text,release,'nothing replaced: '+from);return defects(text);};
  assert.match(bend(/checkout@[0-9a-f]{40}/,'checkout@v7').join(),/not pinned/);
  assert.match(bend('steps.login.outputs.NUGET_API_KEY','secrets.NUGET_KEY').join(),/stored key/);
  assert.match(bend('  pull_request:','  pull_request_target:').join(),/foreign code/);
  assert.match(bend('test "$ASKED" =','test "${{ inputs.version }}" =').join(),/pasted into a command/);
  assert.match(bend('permissions:\n  contents: read','permissions:\n  contents: write').join(),/wider than reading/);
  assert.match(bend("if: github.event_name == 'workflow_dispatch' && (",'if: (').join(),/without being asked/);
  assert.match(bend('    environment: release\n','').join(),/without approval/);
  assert.match(bend('    needs: build\n','').join(),/without the tests/);
  assert.match(bend(' --provenance','').join(),/without its origin/);
  assert.match(bend('npm stage publish','npm publish').join(),/last approval/);
});
test('every workflow pins its actions to a commit',()=>{
  for(const name of readdirSync(folder).filter(f=>/\.ya?ml$/.test(f)))
    for(const [,ref] of read(name).matchAll(/^\s*(?:- )?uses: (\S+)/gm)) assert.match(ref,/@[0-9a-f]{40}$/,name+': '+ref);
});
