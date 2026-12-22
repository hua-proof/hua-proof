// The TPM bench writes device answers into shell command lines: each value must be refused unless it is one plain word.
import {test} from 'node:test';
import assert from 'node:assert/strict';
import {readFileSync} from 'node:fs';
import {shellWord} from '../tools/shell-word.mjs';

test('a value placed in a bench shell command is refused unless it is one plain word of its alphabet',()=>{
  for(const bad of ['a b','x;id','$(id)','`id`',"a'b",'a"b','a|b','a&b','a\nb','a>b','',null,undefined,42,['ab']])
    assert.throws(()=>shellWord(bad,'base64url','v'),/v is not a plain base64url word/,String(bad));
  assert.throws(()=>shellWord('0g','hex','name'),/name is not a plain hex word/);
  assert.throws(()=>shellWord('ab','octal'),/unknown alphabet/);
  assert.equal(shellWord('AQAB_-09xyz','base64url'),'AQAB_-09xyz');
  assert.equal(shellWord('000b0123abCD','hex'),'000b0123abCD');
});
test('the TPM bench passes every value it writes into a shell command through that check',()=>{
  const bench=readFileSync(new URL('../tools/tpm-bench.mjs',import.meta.url),'utf8');
  // Every template value of the bench, wherever it is (a command can be built from several templates joined by +).
  const placed=[...bench.matchAll(/\$\{([^}]*)\}/g)].map(x=>x[1]);
  assert.ok(placed.length>=4,'values found in templates: '+placed.length);
  for(const v of placed) assert.match(v,/^shellWord\(/,'not checked before the shell: '+v);
});
