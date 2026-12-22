import {test} from 'node:test';
import assert from 'node:assert/strict';
import {createServer} from 'node:https';
import {execFile,execFileSync} from 'node:child_process';
import {readFileSync} from 'node:fs';
import {privateTestDir} from './helpers.mjs';
import {tmpdir} from 'node:os';
import {join} from 'node:path';
import {promisify} from 'node:util';
import {createIdentity,makeTrustSnapshot,signManagedPacket,rawPublicKey} from '../src/index.mjs';

test('two receiving processes synchronize a revocation over real loopback HTTPS',async t=>{
  const {dir}=privateTestDir(t,'trust-https-');
  const key=join(dir,'test.key'), cert=join(dir,'test.cert');
  try {
    execFileSync('openssl',['req','-x509','-newkey','rsa:2048','-nodes','-days','1','-subj','/CN=localhost',
      '-addext','subjectAltName=DNS:localhost,IP:127.0.0.1','-keyout',key,'-out',cert],{stdio:'ignore'});
  } catch(error) {
    if(error.code==='ENOENT') return t.skip('OpenSSL CLI unavailable for local TLS fixture');
    throw error;
  }
  const now=1_800_000_000_000, realm='local-tls-realm';
  const a=createIdentity({id:'ca-a',role:'service'}), b=createIdentity({id:'ca-b',role:'service'});
  const issuer=createIdentity({id:'atlas',role:'service'});
  let payload=makeTrustSnapshot([a,b],{realm,sequence:1,entries:[issuer],now});
  const server=createServer({key:readFileSync(key),cert:readFileSync(cert)},(_req,res)=>{
    res.writeHead(200,{'content-type':'application/json'});res.end(JSON.stringify(payload));
  });
  t.after(()=>new Promise(resolve=>server.close(()=>resolve())));
  await new Promise((resolve,reject)=>{
    server.once('error',reject);
    server.listen(0,'127.0.0.1',resolve);
  });
  const source='https://127.0.0.1:'+server.address().port+'/metadata';
  const program='import {IdentityStore,configureTrustRealm,refreshTrustFromSource,verifyManagedPacket,toPublicKey} from '+
    JSON.stringify(new URL('../src/index.mjs',import.meta.url).href)+';'+
    'const [file,source,metadata,packet,now]=process.argv.slice(1); const m=JSON.parse(metadata);'+
    'const s=new IdentityStore(file);configureTrustRealm(s,{realm:m.realm,authorities:m.authorities.map(([id,pub])=>({id,publicKey:toPublicKey(Buffer.from(pub,"base64url"))}))});'+
    'const u=await refreshTrustFromSource(s,{realm:m.realm,source,timeoutMs:15_000,now:()=>Number(now)});'+
    'const v=verifyManagedPacket(s,packet,{realm:m.realm,subject:"atlas",role:"service",purpose:"notice",audience:"client"},{now:Number(now)});'+
    's.close();console.log(JSON.stringify([u.reason,v.status]));';
  const conf=JSON.stringify({realm,authorities:[a,b].map(x=>[x.id,rawPublicKey(x.publicKey).toString('base64url')])});
  const send=at=>signManagedPacket(issuer,{realm,audience:'client',purpose:'notice',body:Buffer.from('test'),now:at});
  const call=async(name,packet,at)=>{
    // Generous patience for loaded machines; on failure the child's own error and exit cause are shown.
    try {
      const r=await promisify(execFile)(process.execPath,['--input-type=module','-e',program,
        join(dir,name+'.sqlite'),source,conf,packet,String(at)],{env:{...process.env,NODE_EXTRA_CA_CERTS:cert},timeout:60_000});
      return JSON.parse(r.stdout);
    } catch(error) {
      throw new Error('receiving process failed: killed='+error.killed+' signal='+error.signal+' code='+error.code+' stderr='+error.stderr);
    }
  };
  const first=await Promise.all(['one','two'].map(name=>call(name,send(now),now)));
  assert.deepEqual(first,[['trust_updated','accepted'],['trust_updated','accepted']]);
  payload=makeTrustSnapshot([a,b],{realm,sequence:2,entries:[],now:now+1});
  const second=await Promise.all(['one','two'].map(name=>call(name,send(now+1),now+1)));
  assert.deepEqual(second,[['trust_updated','not_established'],['trust_updated','not_established']]);
});
