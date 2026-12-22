const endpoint='https://android.googleapis.com/attestation/status';
const MAX_BYTES=2*1024*1024;
export function createGoogleAndroidRevocationSource({fetcher=globalThis.fetch,now=Date.now}={}) {
  let cached, renewal;
  async function get() {
    const start=now();
    const response=await fetcher(endpoint,{redirect:'error',signal:AbortSignal.timeout(5000)});
    if(!response.ok || !response.body) throw new Error('Android attestation status unavailable');
    const cc=response.headers.get('cache-control')??'';
    const match=cc.match(/(?:^|,)\s*max-age=(\d+)(?=\s*(?:,|$))/i);
    const ageHeader=response.headers.get('age')??'0';
    const stamped=Date.parse(response.headers.get('date')??'');
    if(!match || !/^\d+$/.test(ageHeader) || !Number.isFinite(stamped) || stamped>start+30_000)
      throw new Error('Android attestation status has no verifiable freshness');
    const remaining=Math.min(86400,Number(match[1]))-Math.max(Number(ageHeader),0,(start-stamped)/1000);
    if(!Number.isFinite(remaining)||remaining<=0) throw new Error('Android attestation status expired');
    const expiry=Math.floor(start+remaining*1000);
    const reader=response.body.getReader(), parts=[];
    let bytes=0;
    try {
      for(;;) {
        const {value,done}=await reader.read();
        if(done) break;
        bytes+=value.byteLength;
        if(bytes>MAX_BYTES){await reader.cancel();throw new Error('Android attestation status too large');}
        parts.push(Buffer.from(value));
      }
    } finally {reader.releaseLock();}
    const entries=JSON.parse(Buffer.concat(parts).toString('utf8')).entries;
    if(!entries||typeof entries!=='object'||Array.isArray(entries)||now()>=expiry)
      throw new Error('Android attestation status invalid or expired');
    const blocked=Object.create(null);
    for(const [serial,status] of Object.entries(entries)) {
      if(!/^[a-fA-F0-9]{1,64}$/.test(serial)||!status||typeof status.status!=='string')
        throw new Error('Android attestation status invalid');
      blocked[serial.toLowerCase().replace(/^0+(?=.)/,'')]=status.status;
    }
    return Object.freeze({fetchedAt:start,expiresAt:expiry,entries:Object.freeze(blocked)});
  }
  return async ()=>{
    if(cached&&cached.fetchedAt<=now()&&now()<cached.expiresAt) return cached;
    if(!renewal) renewal=get().then(x=>cached=x).finally(()=>{renewal=undefined;});
    return renewal;
  };
}
