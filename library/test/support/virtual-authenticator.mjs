// Synthetic WebAuthn authenticator: it only exercises the real verifier. Shared by the presence tests and by the
// demonstrations, which label it as simulated. It proves nothing about a real device.
import {createHash,generateKeyPairSync,randomBytes,sign} from 'node:crypto';

const b64=b=>Buffer.from(b).toString('base64url');
const sha=x=>createHash('sha256').update(x).digest();

function cbor(value) {
  const pre=(major,size)=>{
    if(size<24) return Buffer.from([(major<<5)|size]);
    if(size<=255) return Buffer.from([(major<<5)|24,size]);
    const b=Buffer.alloc(3);b[0]=(major<<5)|25;b.writeUInt16BE(size,1);return b;
  };
  if(typeof value==='number') return value<0?pre(1,-1-value):pre(0,value);
  if(typeof value==='string') {const b=Buffer.from(value);return Buffer.concat([pre(3,b.length),b]);}
  if(Buffer.isBuffer(value)) return Buffer.concat([pre(2,value.length),value]);
  if(value instanceof Map) return Buffer.concat([pre(5,value.size),...[...value].flatMap(([k,v])=>[cbor(k),cbor(v)])]);
  throw new TypeError('fixture CBOR type');
}
export function virtualAuthenticator({origin,rpID}) {
  // Synthetic authenticator used only to exercise the real WebAuthn verifier.
  const cred=randomBytes(32);
  const key=generateKeyPairSync('ec',{namedCurve:'P-256'});
  const jwk=key.publicKey.export({format:'jwk'});
  const coseKey=cbor(new Map([[1,2],[3,-7],[-1,1],[-2,Buffer.from(jwk.x,'base64url')],[-3,Buffer.from(jwk.y,'base64url')]]));
  function auth(flags,counter,site) {
    const count=Buffer.alloc(4); count.writeUInt32BE(counter);
    return Buffer.concat([sha(site),Buffer.from([flags]),count]);
  }
  function client(type,challenge,from) {
    return Buffer.from(JSON.stringify({type,challenge,origin:from,crossOrigin:false}));
  }
  const common={id:b64(cred),rawId:b64(cred),type:'public-key',clientExtensionResults:{}};
  return {
    registration(options,{flags=0x45,from=origin,site=rpID}={}) {
      const data=Buffer.concat([auth(flags,0,site),Buffer.alloc(16),Buffer.from([0,cred.length]),cred,coseKey]);
      const object=cbor(new Map([['fmt','none'],['attStmt',new Map()],['authData',data]]));
      return {...common,response:{clientDataJSON:b64(client('webauthn.create',options.challenge,from)),
           attestationObject:b64(object),transports:['internal']}};
    },
    assertion(options,{counter=1,flags=0x05,from=origin,site=rpID}={}) {
      const data=auth(flags,counter,site), clientData=client('webauthn.get',options.challenge,from);
      const signature=sign('sha256',Buffer.concat([data,sha(clientData)]),key.privateKey);
      return {...common,response:{clientDataJSON:b64(clientData),authenticatorData:b64(data),signature:b64(signature)}};
    }
  };
}
