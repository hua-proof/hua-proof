// Child process for journal.test.mjs: verifies proofs against a shared store as fast as it can.
// Usage: node journal-writer.mjs <store file> <writer name> <count>
import {IdentityStore,createIdentity,signPacket,verifyPacket} from '../../src/index.mjs';

const [file,name,count]=process.argv.slice(2);
const store=new IdentityStore(file);
const me=createIdentity({id:name,role:'service'});
store.enroll(me);
const expected={subject:me.id,role:'service',purpose:'notice',audience:'reader'};
console.log('started');
for(let i=0;i<Number(count);i++) {
  const verdict=verifyPacket(store,signPacket(me,{...expected,body:Buffer.from('line '+i)}),expected);
  if(verdict.status!=='accepted') {console.error(verdict.reason);process.exit(1);}
}
store.close();
console.log('done');
