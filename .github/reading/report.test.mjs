// The report is seen accepting a clean reading, and refusing each way a reading can be worth nothing.
import {test} from 'node:test';
import assert from 'node:assert/strict';
import {readFileSync} from 'node:fs';
import {judge} from './report.mjs';

const at=(uri,startLine)=>({physicalLocation:{artifactLocation:{uri},region:{startLine}}});
const sarif=({tool,rules,read,findings=[]})=>({runs:[{
  tool:{driver:{semanticVersion:tool,rules:[]},extensions:[{rules:rules.map(id=>({id}))}]},
  invocations:[{toolExecutionNotifications:read.map(f=>({descriptor:{id:'x/diagnostics/successfully-extracted-files'},locations:[at('some/folder/'+f)]}))}],
  results:findings.map(([ruleId,file],i)=>({ruleId,locations:[at('some/folder/'+file,i+1)]})),
}]});

for(const [language,shipped] of [['swift','AppAttestIdentity.swift'],['kotlin','HardwareIdentity.kt']]) {
  const settings=JSON.parse(readFileSync(new URL('./'+language+'.json',import.meta.url),'utf8'));
  const files=[shipped];
  const rules=[...settings.rules,...Array.from({length:settings.leastRules-settings.rules.length},(_,i)=>'other/'+i)];
  const defects=({files:listed=files,errors,...change}={})=>judge({settings,sarif:sarif({tool:settings.tool,rules,read:files,...change}),errors,files:listed}).defects;

  test(language+': a complete reading is accepted',()=>{
    assert.ok(settings.rules.length>=3);
    assert.match(settings.tool,/^\d+\.\d+\.\d+$/);
    assert.deepEqual(defects(),[]);
  });
  test(language+': each worthless reading is refused',()=>{
    assert.match(defects({read:[]}).join(),/files read: none/);
    assert.match(defects({read:[...files,'Unexpected']}).join(),/files read: .*Unexpected/);
    assert.match(defects({files:[...files,'Another']}).join(),/expected: .*Another/);
    assert.match(defects({files:[]}).join(),/no file to read/);
    assert.match(defects({errors:"ERRO missing required module 'Foundation'\n"}).join(),/not read: ERRO/);
    assert.match(defects({rules:rules.slice(0,-1)}).join(),/only \d+ rules/);
  });
  test(language+': an unverified version of the tool, or a verified rule that no longer runs, is refused',()=>{
    for(const tool of ['99.0.0',undefined]) assert.match(defects({tool}).join(),/tool .*verified: /);
    for(const rule of settings.rules) {
      assert.deepEqual(defects({rules:rules.map(r=>r===rule?'other/replacement':r)}),['verified rule missing: '+rule]);
    }
  });
  test(language+': a finding is refused',()=>{
    assert.deepEqual(defects({findings:[[settings.rules[0],shipped]]}),['finding: '+settings.rules[0]+' in '+shipped+':1']);
  });
}
