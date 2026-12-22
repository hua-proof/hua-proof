// Getting started: an approved service enrolls two installations (approval proof + possession proof),
// then signs a message that is verified against the expected context. Fictitious data, no network.
import {IdentityStore,createIdentity,approveEnrollment,proveEnrollment,enrollFromProofs,signPacket,verifyPacket} from 'hua-proof';

const store=new IdentityStore();            // in memory; pass a path inside a private directory to persist
try {
  const service=createIdentity({id:'service-atlas',role:'service'});
  const first=createIdentity({id:'installation-a',role:'installation'});
  const second=createIdentity({id:'installation-b',role:'installation'});
  store.enroll({...service,allowEnrollment:true});    // trust anchor set by the administrator
  for(const device of [first,second]) {
    const audience='enrollment-atlas';
    const endorsement=approveEnrollment(service,{...device,audience});
    const possession=proveEnrollment(device,endorsement,{audience});
    const r=enrollFromProofs(store,{issuer:service.id,audience,endorsement,possession});
    console.log(('Enrollment of '+device.id).padEnd(46),r.status,r.reason);
  }
  const message={audience:first.id,purpose:'notice',body:Buffer.from('Update available')};
  const expected={subject:service.id,role:service.role,purpose:message.purpose,audience:message.audience};
  const impostor=createIdentity({id:service.id,role:service.role});
  const token=signPacket(service,message);
  for(const [label,proof,context] of [
    ['unknown key copying the service name',signPacket(impostor,message),expected],
    ['message addressed to another installation',token,{...expected,audience:second.id}],
    ['message from the service',token,expected],
    ['the same message replayed',token,expected]
  ]) {
    const v=verifyPacket(store,proof,context);
    console.log(label.padEnd(46),v.status,v.reason);
  }
} finally {store.close();}
