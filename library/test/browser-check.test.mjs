import {test} from 'node:test';
import assert from 'node:assert/strict';
import {spawn} from 'node:child_process';
import {fileURLToPath} from 'node:url';

// tools/browser-check.mjs prints what the page sends back. A page that answers with a line break or a control character
// in its browser name or in an error must not be able to print a forged "ok" line, and the tool must still fail.
test('the real-browser check prints what the page sends quoted, so a page cannot forge a passing line',async()=>{
  const tool=fileURLToPath(new URL('../tools/browser-check.mjs',import.meta.url));
  const child=spawn(process.execPath,[tool],{stdio:['ignore','pipe','pipe']});
  let out='',posted=false;
  const exit=new Promise(done=>child.on('exit',done));
  const timer=setTimeout(()=>child.kill(),30_000);
  child.stdout.on('data',async d=>{
    out+=d;
    const m=/http:\/\/127\.0\.0\.1:(\d+)\//.exec(out);
    if(!m||posted) return;
    posted=true;
    const page=await (await fetch(m[0])).text();
    const nonce=/\/result-([A-Za-z0-9_-]+)/.exec(page)[1];
    const forged=p=>'x\nok      profile '+p+': forged line\u001b[2K\u2028';
    await fetch(m[0]+'result-'+nonce,{method:'POST',
      body:JSON.stringify({browser:forged(0),secure:true,profiles:{'1':{error:forged(1)},'3':{error:forged(3)}}})});
  });
  const code=await exit;clearTimeout(timer);
  assert.equal(code,1);
  assert.deepEqual(out.split('\n').filter(l=>/^ok {6}profile \d: forged line/.test(l)),[]);
  assert.ok(!/[\u001b\u2028]/.test(out),'a control character from the page reached the terminal');
  assert.match(out,/^FAILED {2}profile 1: "x\\nok {6}profile 1: forged line\\u001b\[2K\\u2028"$/m);
});
