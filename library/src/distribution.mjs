import {applyTrustSnapshot} from './trust.mjs';
import {applyNewProfileTrustDocument,parseNewProfileDocument} from './agility.mjs';
import {identifier,result} from './proof.mjs';

const MAX_DOWNLOAD=1_000_000, MAX_NEW_PROFILE_DOWNLOAD=2_000_000;
// One bounded HTTPS read shared by both profiles: no redirect, no cookies, no cache, JSON only, size capped while reading.
async function download(source,timeoutMs,fetcher,limit) {
  const url=new URL(source);
  if(url.protocol!=='https:'||url.username||url.password||url.hash) throw new TypeError('clean HTTPS trust source required');
  if(!Number.isSafeInteger(timeoutMs)||timeoutMs<100||timeoutMs>15_000) throw new TypeError('invalid trust fetch timeout');
  const signal=AbortSignal.timeout(timeoutMs);
  try {
    const response=await fetcher(url,{method:'GET',credentials:'omit',redirect:'error',cache:'no-store',
      signal,headers:{accept:'application/json'}});
    if(!response.ok||response.redirected||!/^application\/json(?:\s*;|\s*$)/i.test(response.headers.get('content-type')??'')||
      Number(response.headers.get('content-length'))>limit||!response.body) {
      await response.body?.cancel().catch(()=>{});
      return result('not_established','trust_source_unavailable_or_invalid');
    }
    const chunks=[];
    let size=0;
    const reader=response.body.getReader();
    try {
      for(;;) {
        const {done,value}=await reader.read();
        if(done) break;
        if((size+=value.byteLength)>limit) {
          await reader.cancel();
          return result('refused','trust_download_too_large');
        }
        chunks.push(Buffer.from(value));
      }
    } finally {reader.releaseLock();}
    return result('accepted','downloaded',{value:JSON.parse(Buffer.concat(chunks).toString('utf8'))});
  } catch {return result('not_established','trust_source_unavailable_or_invalid');}
}
// source is trusted application configuration, never a link obtained from a packet.
export async function refreshTrustFromSource(store,{realm,source,timeoutMs=6000,fetcher=globalThis.fetch,now=Date.now}){
  identifier(realm);
  const got=await download(source,timeoutMs,fetcher,MAX_DOWNLOAD);
  if(got.status!=='accepted') return got;
  const bundle=got.value;
  if(!Array.isArray(bundle)||bundle.length>7||bundle.some(t=>typeof t!=='string'))
    return result('refused','invalid_trust_bundle');
  return applyTrustSnapshot(store,{realm,tokens:bundle,now:now()});
}
// After the ML-DSA cutover: {document:{body,directory},approvals:[...]} signed by the pinned publication quorum.
export async function refreshNewProfileTrustFromSource(store,{realm,source,timeoutMs=6000,fetcher=globalThis.fetch,now=Date.now}){
  identifier(realm);
  const got=await download(source,timeoutMs,fetcher,MAX_NEW_PROFILE_DOWNLOAD);
  if(got.status!=='accepted') return got;
  const bundle=got.value;
  const keys=bundle&&typeof bundle==='object'&&!Array.isArray(bundle)?Object.keys(bundle).sort().join():'';
  const doc=bundle?.document;
  if(keys!=='approvals,document'||!doc||typeof doc!=='object'||Array.isArray(doc)||Object.keys(doc).sort().join()!=='body,directory'||
    typeof doc.body!=='string'||typeof doc.directory!=='string'||
    !Array.isArray(bundle.approvals)||bundle.approvals.length>7||bundle.approvals.some(t=>typeof t!=='string'))
    return result('refused','invalid_trust_bundle');
  const document={body:doc.body,directory:doc.directory};
  let parsed;
  try {parsed=parseNewProfileDocument(document);} catch {return result('refused','invalid_trust_bundle');}
  // A document for another realm is never applied through this source.
  if(parsed.realm!==realm) return result('refused','trust_realm_mismatch');
  return applyNewProfileTrustDocument(store,{document,approvals:bundle.approvals,now:now()});
}
