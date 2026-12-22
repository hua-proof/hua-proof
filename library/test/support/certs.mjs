// Synthetic X.509 certificates for attestation tests, built field by field so that a test can produce exactly the
// structure a real manufacturer issues (empty subject, TCG alternative name, vendor extensions) — or break one rule.
import {createHash,generateKeyPairSync,sign} from 'node:crypto';
import {AsnConvert,AsnSerializer,OctetString} from '@peculiar/asn1-schema';
import {
  Certificate,TBSCertificate,Validity,Time,Name,RelativeDistinguishedName,AttributeTypeAndValue,AttributeValue,
  SubjectPublicKeyInfo,AlgorithmIdentifier,Extensions,Extension,Version,BasicConstraints,KeyUsage,KeyUsageFlags,
  SubjectKeyIdentifier,AuthorityKeyIdentifier,KeyIdentifier,ExtendedKeyUsage,
  id_ce_basicConstraints,id_ce_keyUsage,id_ce_subjectKeyIdentifier,id_ce_authorityKeyIdentifier,id_ce_extKeyUsage
} from '@peculiar/asn1-x509';

const ser=v=>Buffer.from(AsnSerializer.serialize(v));
export const ec=()=>generateKeyPairSync('ec',{namedCurve:'P-256'});
export const rsa=()=>generateKeyPairSync('rsa',{modulusLength:2048});
export function name(pairs=[]) {
  return new Name(pairs.map(([type,value])=>new RelativeDistinguishedName([
    new AttributeTypeAndValue({type,value:new AttributeValue({utf8String:value})})])));
}
const keyId=pub=>createHash("sha1").update(Buffer.from(AsnConvert.parse(pub.export({type:'spki',format:'der'}),SubjectPublicKeyInfo).subjectPublicKey)).digest();
let serial=1000;
// opts: {subject:[[oid,value]...], issuer:{cert,key}|undefined (self-signed), publicKey, privateKey, ca, notBefore, notAfter,
//        eku:[oids], extensions:[{oid,critical,der}], omit:[oids], serialNumber}
export function makeCert(o) {
  const now=Date.now();
  const self=!o.issuer;
  const pub=o.publicKey, signer=self?o.privateKey:o.issuer.key;
  const issuerName=self?name(o.subject):AsnConvert.parse(o.issuer.cert,Certificate).tbsCertificate.subject;
  const rsaSigner=signer.asymmetricKeyType==='rsa';
  const alg=new AlgorithmIdentifier({algorithm:rsaSigner?'1.2.840.113549.1.1.11':'1.2.840.10045.4.3.2',
    ...(rsaSigner?{parameters:null}:{})});
  const ext=[];
  const add=(oid,critical,value)=>{if(!(o.omit??[]).includes(oid)) ext.push(new Extension({extnID:oid,critical,extnValue:new OctetString(ser(value))}));};
  add(id_ce_basicConstraints,true,new BasicConstraints({cA:!!o.ca}));
  add(id_ce_keyUsage,true,new KeyUsage(o.ca?KeyUsageFlags.keyCertSign|KeyUsageFlags.cRLSign:KeyUsageFlags.digitalSignature));
  add(id_ce_subjectKeyIdentifier,false,new SubjectKeyIdentifier(keyId(pub)));
  if(!self) add(id_ce_authorityKeyIdentifier,false,new AuthorityKeyIdentifier({keyIdentifier:new KeyIdentifier(keyId(o.issuer.publicKey))}));
  if(o.eku) add(id_ce_extKeyUsage,false,new ExtendedKeyUsage(o.eku));
  for(const e of o.extensions??[]) ext.push(new Extension({extnID:e.oid,critical:!!e.critical,extnValue:new OctetString(e.der)}));
  const tbs=new TBSCertificate({
    version:Version.v3,
    serialNumber:Buffer.from((o.serialNumber??++serial).toString(16).padStart(4,'0'),'hex'),
    signature:alg,issuer:issuerName,
    validity:new Validity({notBefore:new Time({utcTime:new Date(o.notBefore??now-60_000)}),
      notAfter:new Time({utcTime:new Date(o.notAfter??now+2*86_400_000)})}),
    subject:name(o.subject),
    subjectPublicKeyInfo:AsnConvert.parse(pub.export({type:'spki',format:'der'}),SubjectPublicKeyInfo),
    extensions:new Extensions(ext)
  });
  const body=ser(tbs);
  const signature=sign('sha256',body,signer);
  return ser(new Certificate({tbsCertificate:tbs,signatureAlgorithm:alg,signatureValue:signature}));
}
export function makeCA(subject,keys=ec(),extra={}) {
  const cert=makeCert({subject:[['2.5.4.3',subject]],publicKey:keys.publicKey,privateKey:keys.privateKey,ca:true,...extra});
  return {cert,key:keys.privateKey,publicKey:keys.publicKey,pem:'-----BEGIN CERTIFICATE-----\n'+cert.toString('base64').match(/.{1,64}/g).join('\n')+'\n-----END CERTIFICATE-----\n'};
}
export function issue(ca,subject,keys,extra={}) {
  return makeCert({subject,publicKey:keys.publicKey,issuer:ca,...extra});
}
