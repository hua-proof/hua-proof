// Real-browser check of the browser module, profile 1 and profile 3. It builds a page from src/browser.mjs (unchanged
// but for its "export" keywords), serves it once on 127.0.0.1, and waits for a browser to open it. The page makes an
// identity of each profile in a real IndexedDB vault, reopens it, checks that its private keys cannot be exported and
// signs; the library then verifies each proof here, and sees it refused once altered. Nothing leaves this machine.
// Usage: node tools/browser-check.mjs   then open the printed address in the browser to check (10 minutes at most).
import {createServer} from 'node:http';
import {readFileSync} from 'node:fs';
import {randomBytes} from 'node:crypto';
import {IdentityStore,importHybridPublicKey,toPublicKey,verifyPacket} from '../src/index.mjs';

const source=readFileSync(new URL('../src/browser.mjs',import.meta.url),'utf8');
if(/^\s*import\s/m.test(source)) {console.error('the browser module must import nothing');process.exit(2);}
const nonce=randomBytes(16).toString('base64url');
const page=`<!DOCTYPE html><meta charset="utf-8"><title>hua-proof browser check</title><pre id="out">running</pre>
<script type="module">
${source.replace(/^export /gm,'')}
const out=document.getElementById('out');
const results={secure:self.isSecureContext,browser:navigator.userAgent.replace(/\\(.*?\\)/,'()'),profiles:{}};
const vault=await openBrowserIdentityVault({name:'hua-proof-check-${nonce}'});
for(const profile of [1,3]) {
  const r=results.profiles[profile]={};
  try {
    const made=await vault.create({id:'check-'+profile,role:'agent',profile});
    const again=await vault.get('check-'+profile);
    const keys=profile===3?[again.privateKey.mldsa65,again.privateKey.ed25519]:[again.privateKey];
    r.extractable=keys.map(k=>k.extractable);
    r.publicKey=await browserPublicKey(again);
    r.sameKey=r.publicKey===await browserPublicKey(made);
    r.token=await signBrowserPacket(again,{purpose:'notice',audience:'app',body:new TextEncoder().encode('${nonce}')});
  } catch(e) { r.error=e.name+': '+e.message; }
}
vault.close(); indexedDB.deleteDatabase('hua-proof-check-${nonce}');
out.textContent=JSON.stringify(results,null,1);
const sent=await fetch('/result-${nonce}',{method:'POST',body:JSON.stringify(results)});
out.textContent+='\\n'+(sent.ok?'sent: see the terminal':'not received');
</script>
`;

// Text that comes from the page is printed quoted and bounded: a line break or a control character in it cannot forge an
// "ok" line in the terminal.
const shown=v=>JSON.stringify(String(v).slice(0,200)).replace(/[\u007f-\u009f\u2028\u2029]/g,c=>'\\u'+c.charCodeAt(0).toString(16).padStart(4,'0'));
function verify(results) {
  let failed=0;
  const say=(ok,text)=>{if(!ok) failed++;console.log((ok?'ok      ':'FAILED  ')+text);};
  console.log('browser: '+shown(results.browser));
  say(results.secure===true,'secure context');
  for(const profile of ['1','3']) {
    const r=results.profiles?.[profile]??{error:'missing'};
    if(r.error) {say(false,'profile '+profile+': '+shown(r.error));continue;}
    say(r.extractable.every(x=>x===false),'profile '+profile+': private keys cannot be exported ('+r.extractable.length+')');
    say(r.sameKey===true,'profile '+profile+': the same key after the vault is reopened');
    const s=new IdentityStore();
    try {
      const publicKey=profile==='3'?importHybridPublicKey(r.publicKey):toPublicKey(Buffer.from(r.publicKey,'base64url'));
      s.enroll({id:'check-'+profile,role:'agent',publicKey});
      const expected={subject:'check-'+profile,role:'agent',purpose:'notice',audience:'app'};
      const v=verifyPacket(s,r.token,expected);
      say(v.status==='accepted'&&Buffer.from(v.body).toString()===nonce,'profile '+profile+': proof signed in the browser accepted ('+v.reason+')');
      const [h,p,sig]=r.token.split('.'), bytes=Buffer.from(sig,'base64url');
      const places=profile==='3'?[['ML-DSA-65 signature',100],['Ed25519 signature',bytes.length-1]]:[['Ed25519 signature',bytes.length-1]];
      for(const [label,at] of places) {
        const b=Buffer.from(bytes);b[at]^=1;
        const w=verifyPacket(s,h+'.'+p+'.'+b.toString('base64url'),expected);
        say(w.status==='refused'&&w.reason==='invalid_signature','profile '+profile+': '+label+' altered, refused ('+w.reason+')');
      }
    } finally {s.close();}
  }
  return failed;
}

const server=createServer((req,res)=>{
  if(req.method==='GET'&&req.url==='/') {res.writeHead(200,{'content-type':'text/html; charset=utf-8','cache-control':'no-store'}).end(page);return;}
  if(req.method==='POST'&&req.url==='/result-'+nonce) {
    const chunks=[];let n=0;
    req.on('data',c=>{n+=c.length;if(n>100_000) req.destroy();else chunks.push(c);});
    req.on('end',()=>{
      res.writeHead(204).end();
      let failed;
      try {failed=verify(JSON.parse(Buffer.concat(chunks).toString('utf8')));} catch(e) {console.log('FAILED  unreadable result: '+shown(e.message));failed=1;}
      console.log(failed?failed+' check(s) failed':'every check passed');
      server.close();process.exit(failed?1:0);
    });
    return;
  }
  res.writeHead(404).end();
});
server.listen(0,'127.0.0.1',()=>console.log('open http://127.0.0.1:'+server.address().port+'/ in the browser to check (10 minutes at most)'));
setTimeout(()=>{console.log('FAILED  no browser opened the page in 10 minutes');process.exit(1);},600_000).unref();
