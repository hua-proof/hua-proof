// The report is seen accepting a clean reading, and refusing each way a reading can be worth nothing.
import {test} from 'node:test';
import assert from 'node:assert/strict';
import {readFileSync} from 'node:fs';
import {judge} from './report.mjs';

const at=(uri,startLine)=>({physicalLocation:{artifactLocation:{uri},region:{startLine}}});
const sarif=(read,findings,rules)=>({runs:[{
  tool:{driver:{rules:[]},extensions:[{rules:Array.from({length:rules},(_,id)=>({id}))}]},
  invocations:[{toolExecutionNotifications:read.map(f=>({descriptor:{id:'x/diagnostics/successfully-extracted-files'},locations:[at('some/folder/'+f)]}))}],
  results:findings.map(([ruleId,file],i)=>({ruleId,locations:[at('some/folder/'+file,i+1)]})),
}]});

for(const [language,shipped] of [['swift','AppAttestIdentity.swift'],['kotlin','HardwareIdentity.kt']]) {
  const settings=JSON.parse(readFileSync(new URL('../'+language+'-reading/planted.json',import.meta.url),'utf8'));
  const files=[shipped],both=[shipped,settings.file],n=settings.leastRules;
  const caught=Object.entries(settings.caught).flatMap(([rule,count])=>Array.from({length:count},()=>[rule,settings.file]));
  const helper=change=>judge({settings,content:'helper',sarif:sarif(files,[],n),files,...change}).defects;
  const planted=change=>judge({settings,content:'planted',sarif:sarif(both,caught,n),files,...change}).defects;

  test(language+': a complete reading is accepted',()=>{
    assert.ok(caught.length>=4);
    assert.deepEqual(helper({}),[]);
    assert.deepEqual(planted({}),[]);
  });
  test(language+': each worthless reading is refused',()=>{
    for(const reading of [helper,planted]) {
      assert.match(reading({sarif:sarif([],[],n)}).join(),/files read: none/);
      assert.match(reading({files:[...files,'Another']}).join(),/expected: .*Another/);
      assert.match(reading({files:[]}).join(),/no file to read/);
      assert.match(reading({errors:"ERRO missing required module 'Foundation'\n"}).join(),/not read: ERRO/);
      assert.match(reading({sarif:sarif(files,[],n-1)}).join(),/only \d+ rules/);
    }
    assert.match(planted({sarif:sarif(files,caught,n)}).join(),/expected: .*Planted/);
    for(let i=0;i<caught.length;i++) assert.match(planted({sarif:sarif(both,caught.filter((_,j)=>j!==i),n)}).join(),/planted fault missed/);
    assert.throws(()=>judge({settings,content:'other',sarif:sarif(files,[],n),files}),/helper or planted/);
  });
  test(language+': a finding in the shipped file is refused, in either reading',()=>{
    const fault=[Object.keys(settings.caught)[0],shipped];
    assert.match(helper({sarif:sarif(files,[fault],n)}).join(),/finding: .* in /);
    assert.match(planted({sarif:sarif(both,[...caught,fault],n)}).join(),/finding: .* in /);
    assert.match(helper({sarif:sarif(both,caught,n)}).join(),/finding: /);
  });
}
