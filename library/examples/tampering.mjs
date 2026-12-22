// Four attempts against one receiver: a damaged command, the genuine one, the same one replayed, and a stranger
// who signs under the name of the control centre. Each attempt shows the verdict, its reason and what the reason means.
import { IdentityStore, createIdentity, signPacket, verifyPacket, explainReason } from 'hua-proof';

const sender = createIdentity({ id: 'control-centre', role: 'service' });
const receiver = new IdentityStore();      // in memory
receiver.enroll({ id: sender.id, role: sender.role, publicKey: sender.publicKey });
const delivery = { purpose: 'command', audience: 'machine-17' };
const expected = { ...delivery, subject: sender.id, role: 'service' };
const token = signPacket(sender, { ...delivery, body: Buffer.from('move:station-3') });

// Two lines per attempt, so that the output fits an ordinary terminal: the verdict, then what its reason means.
const show = (label, verdict) => console.log(label.padEnd(9), verdict.status.padEnd(16), verdict.reason + '\n          ' + explainReason(verdict.reason).meaning);

// One character of the signature is changed on the way.
const at = token.lastIndexOf('.') + 5;
show('altered', verifyPacket(receiver, token.slice(0, at) + (token[at] === 'A' ? 'B' : 'A') + token.slice(at + 1), expected));
show('genuine', verifyPacket(receiver, token, expected));
show('replayed', verifyPacket(receiver, token, expected));
// A stranger creates a key of its own and copies the name: the receiver never approved that key.
const stranger = createIdentity({ id: 'control-centre', role: 'service' });
show('impostor', verifyPacket(receiver, signPacket(stranger, { ...delivery, body: Buffer.from('move:station-9') }), expected));
receiver.close();
