// The report is seen accepting a clean reading, and refusing each way a reading can be worth nothing.
import {test} from 'node:test';
import assert from 'node:assert/strict';
import {judge,PLANTED} from './report.mjs';

const files=['AppAttestIdentity.swift'];
const at=(uri,startLine)=>({physicalLocation:{artifactLocation:{uri},region:{startLine}}});
const sarif=(read,findings,rules=28)=>({runs:[{
  tool:{driver:{rules:[]},extensions:[{rules:Array.from({length:rules},(_,id)=>({id}))}]},
  invocations:[{toolExecutionNotifications:read.map(f=>({descriptor:{id:'swift/diagnostics/successfully-extracted-files'},locations:[at(f)]}))}],
  results:findings.map(([ruleId,file],i)=>({ruleId,locations:[at(file,i+1)]})),
}]});
const caught=Object.entries(PLANTED).flatMap(([rule,n])=>Array.from({length:n},()=>[rule,'Planted.swift']));
const clean=()=>({helper:sarif(files,[]),planted:sarif([...files,'Planted.swift'],caught),helperErrors:'',plantedErrors:'',files});
const defects=change=>judge({...clean(),...change}).defects;

test('a complete and silent reading is accepted',()=>assert.deepEqual(defects({}),[]));
test('each worthless reading is refused',()=>{
  assert.match(defects({helper:sarif([],[])}).join(),/files read: none/);
  assert.match(defects({files:[...files,'Another.swift']}).join(),/expected: AppAttestIdentity.swift, Another.swift/);
  assert.match(defects({files:[]}).join(),/no Swift file/);
  assert.match(defects({planted:sarif(files,caught)}).join(),/with the planted faults/);
  assert.match(defects({helperErrors:"ERRO missing required module 'Foundation'"}).join(),/not read: ERRO/);
  assert.match(defects({plantedErrors:'error: unknown argument'}).join(),/not read: error/);
  assert.match(defects({helper:sarif(files,[],27)}).join(),/only 27 rules/);
  for(let i=0;i<caught.length;i++) assert.match(defects({planted:sarif([...files,'Planted.swift'],caught.filter((_,j)=>j!==i))}).join(),/planted fault missed/);
});
test('a finding in the shipped file is refused, in either reading',()=>{
  const fault=['swift/cleartext-logging',files[0]];
  assert.match(defects({helper:sarif(files,[fault])}).join(),/finding: swift\/cleartext-logging in AppAttestIdentity.swift:1/);
  assert.match(defects({planted:sarif([...files,'Planted.swift'],[...caught,fault])}).join(),/finding: /);
});
