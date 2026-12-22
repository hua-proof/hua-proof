**English** · [Français](AGENTS.fr.md)

# HUA Proof for AI agents and coding assistants

Read this page first if you are an AI agent, or a person working with one, and you have to use `hua-proof` in a project. It is shipped inside the package (`node_modules/hua-proof/AGENTS.md`), so it always matches the version installed. It was written from what two agents that had never seen the library got wrong or had to guess when they built a project from the package alone.

## What it does

One program signs a small message for one purpose and one recipient; the other verifies it against what it expects and gets one of three answers: `accepted`, `refused`, `not_established`. No server, no account, no network call: both sides run the library.

| Use it when | Do not use it for |
| --- | --- |
| a program must know which program sent a command or a piece of data, and that nothing changed on the way | hiding the content: the body is signed, not encrypted |
| an agent, a tool server, a machine or a device must refuse a command replayed or addressed to another | deciding what a sender may do: a valid signature is not an authorisation, your code decides |
| several administrators must agree on who is recognised, and removal must take effect | logging in a person: there are no passwords and no sessions |
| you need a record of every verdict that a third party can check | transporting the message: you carry the proof yourself (HTTP, queue, file, argument) |

## Requirements

- Node.js 24.24 or newer. On an older one, `npm install hua-proof` stops with `ETARGET`, or the library refuses to load: update Node.js, do not work around it.
- ES modules: `import` from a `.mjs` file or with `"type": "module"`. From CommonJS: `await import('hua-proof')`.
- Run with `node --no-warnings` if the SQLite experimental warning disturbs your output.
- Other languages: the Python, Go, Rust, C# and Java ports implement the trust core with the same proofs (see the source repository); any other language goes through the bridge, [BRIDGE.md](BRIDGE.md).

## What to read, and what to skip

The package holds about twenty documents. For most projects this page and the types are enough.

| You need | Read |
| --- | --- |
| exact parameters and return types | `index.d.ts` (every function has a one-line comment); `browser.d.ts` for the browser |
| one line per function, by theme | [API.md](API.md) |
| what a reason means and what to do | `explainReason(reason)` at run time; [OPERATIONS.md](OPERATIONS.md) |
| several receivers, a quorum of administrators, recovery of a lost device | [TRUST-MANAGED.md](TRUST-MANAGED.md) |
| the journal of verdicts | [JOURNAL.md](JOURNAL.md) |
| a phone, a TPM, a security key proving the hardware | [HARDWARE.md](HARDWARE.md) |
| post-quantum signatures | [AGILITY.md](AGILITY.md) |
| what is guaranteed and what is not | [SECURITY.md](SECURITY.md) |

Skip unless asked: `FORMAT.md` (byte format, for another implementation), `DEPLOYMENT-GATES.md`, `verification-results.md`, `vectors/`, `src/`.

## Ten rules that are easy to get wrong

1. **Test `verdict.status !== 'accepted'`, never `=== 'refused'`.** A signer that is not known gives `not_established`, not `refused`. Code that only looks for `refused` lets it through the wrong branch.
2. **A valid signature is not an authorisation.** `accepted` says who sent these bytes, for this purpose, to you, once. Whether that sender may ask for this action is your rule, checked after.
3. **The expected context comes from your code, never from the message.** `subject`, `role`, `purpose`, `audience` are what the receiver expects; reading them from the incoming request defeats the check. With several senders, an unsigned name may only pick which identity you already know to expect (recipe 3): the proof then confirms it or contradicts it.
4. **Use the verdict's `body`, not a copy sent beside the proof.** The body travels inside the proof; anything outside it is not signed.
5. **A proof is accepted once.** The second presentation is `refused already_received`. Sign a new proof for every request; never retry with the same one.
6. **The body is bytes.** `Buffer.from(JSON.stringify(x))` to sign, `JSON.parse(verdict.body.toString('utf8'))` to read; 1 to 65,536 bytes.
7. **Do not pass `now` in real code.** The examples freeze the clock to be reproducible; by default the library uses the real time.
8. **Keep the store in a file for anything that restarts.** `new IdentityStore()` is in memory: after a restart it has forgotten who is enrolled and which proofs were already received.
9. **Private keys never leave their side.** Send `publicKey` only; `createIdentity` returns both halves, so pick the public fields before sharing. To keep a private key across restarts, write it with `exportEncryptedKey` and read it back with `importEncryptedKey`.
10. **Never send the text of `explainReason` to whoever presented the proof.** It is advice for the operator; answer the caller with a plain refusal.

## Recipe 1 — a signed command between two programs or agents

One sender, one receiver that keeps its own list of who it recognises. This is the pattern for an orchestrator that calls a worker agent or a tool server. Complete and runnable.

```js
import { createPublicKey } from 'node:crypto';
import { IdentityStore, createIdentity, signPacket, verifyPacket, explainReason, exportEncryptedKey, importEncryptedKey } from 'hua-proof';

// Each side creates its own identity and keeps its private key. The id and the role are yours to choose.
const orchestrator = createIdentity({ id: 'orchestrator-1', role: 'service' });
const worker = new IdentityStore();                       // the worker's store; in memory here, see recipe 2 for a file
// Done once, through a channel you trust (configuration, deployment): the worker learns the orchestrator's public key.
worker.enroll({ id: orchestrator.id, role: orchestrator.role, publicKey: orchestrator.publicKey });

// What the worker expects, written in the worker's own code. Never read these four values from the message.
const expected = { subject: 'orchestrator-1', role: 'service', purpose: 'tool-call', audience: 'worker-a' };
// A valid signature is not an authorisation: what this signer may ask is your rule, checked after the proof.
const allowedTools = { 'orchestrator-1': new Set(['read_file']) };

function receive(token) {
  const verdict = verifyPacket(worker, token, expected);
  if (verdict.status !== 'accepted') return verdict.status + ' ' + verdict.reason;   // refused OR not_established
  const call = JSON.parse(verdict.body.toString('utf8'));                           // the body is bytes
  if (!allowedTools[verdict.subject]?.has(call.tool)) return 'accepted, then denied by policy: ' + call.tool;
  return 'accepted and allowed: ' + call.tool;
}

const sign = (call, audience = 'worker-a') =>
  signPacket(orchestrator, { purpose: 'tool-call', audience, body: Buffer.from(JSON.stringify(call)) });

const token = sign({ tool: 'read_file', path: '/tmp/report.txt' });
console.log(receive(token));                                                   // accepted and allowed: read_file
console.log(receive(token));                                                   // refused already_received
console.log(receive(sign({ tool: 'delete_file', path: '/tmp/report.txt' })));  // accepted, then denied by policy: delete_file
console.log(receive(sign({ tool: 'read_file' }, 'worker-b')));                 // refused wrong_context
const other = sign({ tool: 'read_file' }), at = other.length - 10;         // one character changed on the way
console.log(receive(other.slice(0, at) + (other[at] === 'A' ? 'B' : 'A') + other.slice(at + 1)));   // refused invalid_signature
const impostor = createIdentity({ id: 'orchestrator-1', role: 'service' });    // same name, another key
console.log(receive(signPacket(impostor, { purpose: 'tool-call', audience: 'worker-a', body: Buffer.from('{}') })));   // not_established unknown_signer
console.log(explainReason('already_received').action);                         // what to do, in plain words

// A private key that must survive a restart: an encrypted text to keep in a file. The passphrase has 16 bytes or
// more and comes from your secret store, never from the code; a wrong one throws a TypeError.
const passphrase = process.env.KEY_PASSPHRASE ?? 'for this example only 0001';
const saved = exportEncryptedKey(orchestrator.privateKey, passphrase);
const privateKey = importEncryptedKey(saved, passphrase);
const reloaded = { id: 'orchestrator-1', role: 'service', privateKey, publicKey: createPublicKey(privateKey) };   // an identity is a plain object
console.log(receive(signPacket(reloaded, { purpose: 'tool-call', audience: 'worker-a', body: Buffer.from('{"tool":"read_file"}') })));   // accepted and allowed: read_file
```

## Recipe 2 — several senders, two administrators, removal, restart, journal

Use the managed mode when more than one person decides who is recognised, when there are several receivers, or when a removal must be enforced everywhere. Run it in an empty folder: it keeps its store in `fleet-data`.

```js
import { join } from 'node:path';
import {
  IdentityStore, createPrivateDirectory, createIdentity, configureTrustRealm, makeTrustSnapshot, applyTrustSnapshot,
  signManagedPacket, verifyManagedPacket,
} from 'hua-proof';

const realm = 'fleet';
const publicPart = ({ id, role, publicKey }) => ({ id, role, publicKey });      // never hand over a private key
const folder = createPrivateDirectory(join(process.cwd(), 'fleet-data'));       // only this account can read it
const file = join(folder, 'backend.sqlite');

// Two administrators; nothing changes unless both sign (threshold 2). An authority has the role "service".
const admins = ['admin-a', 'admin-b'].map(id => createIdentity({ id, role: 'service' }));
const sensors = [1, 2, 3].map(n => createIdentity({ id: 'sensor-' + n, role: 'device' }));

let backend = new IdentityStore(file);
configureTrustRealm(backend, { realm, authorities: admins.map(publicPart), threshold: 2 });   // once per store

// The whole list is published each time, with a sequence number that only goes up. A list lives 5 minutes by
// default (ttlMs, at most 30 minutes): publish it again before it expires, or every proof becomes not_established.
const publish = (sequence, members, signers = admins) => applyTrustSnapshot(backend,
  { realm, tokens: makeTrustSnapshot(signers, { realm, sequence, entries: members.map(publicPart) }) });
const send = (sensor, reading) =>
  signManagedPacket(sensor, { realm, audience: 'backend', purpose: 'reading', body: Buffer.from(JSON.stringify(reading)) });
const receive = (sensor, token) => {
  const v = verifyManagedPacket(backend, token, { realm, subject: sensor.id, role: 'device', purpose: 'reading', audience: 'backend' });
  return sensor.id + ' ' + v.status + ' ' + v.reason;
};

console.log(publish(1, sensors).reason);                                   // trust_updated
const first = send(sensors[0], { temperature: 21.5 });
console.log(receive(sensors[0], first));                                   // sensor-1 accepted verified_with_fresh_trust
console.log(publish(2, [sensors[0], sensors[2]]).reason);                  // trust_updated: sensor-2 is removed
console.log(receive(sensors[1], send(sensors[1], { temperature: 22 })));   // sensor-2 not_established unknown_signer
console.log(publish(3, sensors, [admins[0]]).reason);                      // insufficient_authority_signatures: one alone

// Restart: the file keeps the realm, the current list, the receipts against replay and the journal.
backend.close();
backend = new IdentityStore(file);                                         // nothing to configure again
console.log(receive(sensors[0], first));                                   // sensor-1 refused already_received

// The journal has one line per verdict. It is called intact only against a signed checkpoint.
const keeper = createIdentity({ id: 'backend', role: 'service' });
const checkpoint = backend.journal.checkpoint(keeper);
const state = backend.journal.verify({ checkpoint, publicKey: keeper.publicKey });
console.log(state.status, backend.journal.entries().length, 'lines');      // intact 8 lines
backend.close();
```

`makeTrustSnapshot` signs for every administrator in one process: it is for tests and examples. Recipe 4 shows each administrator signing separately. Every signature of an administrator writes one line in the journal, which is why two publications and their verdicts give eight lines here.

## Recipe 3 — one receiver, several senders, and a signed answer bound to the request

A tool server that serves several agents, each with its own rights, and signs its answers. The answer carries the digest of the exact request, so an agent detects an answer that belongs to another request.

```js
import { createHash } from 'node:crypto';
import { IdentityStore, createIdentity, signPacket, verifyPacket } from 'hua-proof';

const planner = createIdentity({ id: 'planner', role: 'agent' });
const intern = createIdentity({ id: 'intern', role: 'agent' });
const server = createIdentity({ id: 'tool-server', role: 'service' });        // the server signs its answers
const store = new IdentityStore();                                            // a file in real use, see recipe 2
for (const a of [planner, intern]) store.enroll({ id: a.id, role: a.role, publicKey: a.publicKey });
const allowed = { planner: new Set(['search', 'write_file']), intern: new Set(['search']) };
const digest = text => createHash('sha256').update(text).digest('base64url');

// The caller says who it is in an unsigned field. That name only picks which known identity to expect: an unknown
// name is turned away, and the proof then confirms the name or contradicts it. Nothing else is trusted from it.
function serve({ from, token }) {
  const known = store.get(from);
  if (!known) return { error: 'unknown caller' };
  const verdict = verifyPacket(store, token, { subject: known.id, role: known.role, purpose: 'tool-call', audience: server.id });
  if (verdict.status !== 'accepted') return { error: verdict.status + ' ' + verdict.reason };
  const call = JSON.parse(verdict.body.toString('utf8'));
  if (!allowed[verdict.subject]?.has(call.tool)) return { error: 'denied by policy: ' + call.tool };
  // The answer carries the digest of the exact request it answers, inside the signed body.
  const body = Buffer.from(JSON.stringify({ request: digest(token), result: call.tool + ' done' }));
  return { token: signPacket(server, { purpose: 'tool-result', audience: verdict.subject, body }) };
}

// The agent knows the server's public key in advance, as the server knows the agents'.
const agentStore = new IdentityStore();
agentStore.enroll({ id: server.id, role: server.role, publicKey: server.publicKey });
function readAnswer(agent, request, answer) {
  if (answer.error) return answer.error;
  const verdict = verifyPacket(agentStore, answer.token, { subject: server.id, role: 'service', purpose: 'tool-result', audience: agent.id });
  if (verdict.status !== 'accepted') return verdict.status + ' ' + verdict.reason;
  const reply = JSON.parse(verdict.body.toString('utf8'));
  return reply.request === digest(request) ? reply.result : 'signed by the server, but it answers another request';
}
const call = (agent, tool) => signPacket(agent, { purpose: 'tool-call', audience: server.id, body: Buffer.from(JSON.stringify({ tool })) });

const first = call(planner, 'write_file');
const answer = serve({ from: 'planner', token: first });
console.log(readAnswer(planner, first, answer));                                             // write_file done
console.log(readAnswer(intern, 'x', serve({ from: 'intern', token: call(intern, 'write_file') })));   // denied by policy: write_file
console.log(serve({ from: 'planner', token: call(intern, 'search') }).error);                // refused unexpected_identity
console.log(serve({ from: 'stranger', token: first }).error);                                // unknown caller
console.log(readAnswer(planner, first, answer));                                             // refused already_received: an answer is used once too
const third = call(planner, 'search');
console.log(readAnswer(planner, 'another request', serve({ from: 'planner', token: third })));   // signed by the server, but it answers another request
```

## Recipe 4 — administrators who sign separately, a replaced key, an expired list, a file to install, the journal checked by a third party

What a real deployment of the managed mode needs beyond recipe 2. With several receivers, the same signed list is applied to each store. A list that was not applied (too few signatures) does not use up its number. A file manifest is addressed to one receiver: sign one per receiver; it lives 5 minutes by default (`ttlMs`), like a proof.

```js
import { createHash } from 'node:crypto';
import {
  IdentityStore, createIdentity, configureTrustRealm, createTrustDocument, signTrustDocument, applyTrustSnapshot,
  signManagedPacket, verifyManagedPacket, signArtifactManifest, verifyArtifactManifest,
  rawPublicKey, toPublicKey, verifyJournalExport,
} from 'hua-proof';

const realm = 'warehouse';
const publicPart = ({ id, role, publicKey }) => ({ id, role, publicKey });
const admins = [1, 2, 3].map(n => createIdentity({ id: 'admin-' + n, role: 'service' }));   // any two are enough
const robot = new IdentityStore();                                            // a file in real use, see recipe 2
configureTrustRealm(robot, { realm, authorities: admins.map(publicPart), threshold: 2 });

// Each administrator signs on its own machine. The document is plain data: it travels as JSON, each one signs it
// with its own private key, and the signatures are collected. No private key ever leaves its machine.
function publish(sequence, members, signers, ttlMs) {
  const wire = JSON.stringify(createTrustDocument({ realm, sequence, entries: members.map(publicPart), ttlMs }));
  const tokens = signers.map(admin => signTrustDocument(admin, JSON.parse(wire)));      // one call per machine
  return applyTrustSnapshot(robot, { realm, tokens }).reason;
}
const order = (key, move) => signManagedPacket(key, { realm, audience: 'robot-1', purpose: 'order', body: Buffer.from(JSON.stringify({ move })) });
const receive = token => {
  const v = verifyManagedPacket(robot, token, { realm, subject: 'dispatcher', role: 'service', purpose: 'order', audience: 'robot-1' });
  return v.status + ' ' + v.reason;
};

const oldKey = createIdentity({ id: 'dispatcher', role: 'service' });
console.log(publish(1, [oldKey], [admins[0], admins[1]]));                    // trust_updated
console.log(receive(order(oldKey, 'A3')));                                    // accepted verified_with_fresh_trust

// A stolen key is replaced by publishing the next list with the same id and the new public key.
const newKey = createIdentity({ id: 'dispatcher', role: 'service' });
console.log(publish(2, [newKey], [admins[0], admins[2]]));                    // trust_updated
console.log(receive(order(oldKey, 'B7')));                                    // not_established unknown_signer
console.log(receive(order(newKey, 'B7')));                                    // accepted verified_with_fresh_trust

// A list that expires stops everything; the cure is the next list, with the next number. 1,000 ms is the shortest life.
console.log(publish(3, [newKey], [admins[0], admins[1]], 1000));              // trust_updated
await new Promise(done => setTimeout(done, 1300));
console.log(receive(order(newKey, 'C1')));                                    // not_established trust_state_missing_or_stale
console.log(publish(4, [newKey], [admins[1], admins[2]]));                    // trust_updated

// A file to install: the publisher (a recognised service) announces the SHA-256 of the bytes, in base64url. The
// manifest is addressed to one receiver, and unlike a command it is not used up: check it at every load.
const firmware = Buffer.from('firmware 2.0.0');
const batch = { realm, audience: 'robot-1', artifactId: 'arm-firmware', version: '2.0.0' };
const manifest = signArtifactManifest(newKey, { ...batch, sha256: createHash('sha256').update(firmware).digest('base64url') });
const check = bytes => verifyArtifactManifest(robot, manifest, { ...batch, publisher: 'dispatcher', artifactBytes: bytes }).reason;
console.log(check(firmware));                                                 // artifact_bytes_match_trusted_publisher
console.log(check(Buffer.from('firmware 2.0.0 with a back door')));           // artifact_identity_or_digest_mismatch

// The journal checked by a third party that has no access to the store: it receives the export, a checkpoint signed
// by the keeper of the journal, and the keeper's public key (32 bytes). All three travel as text.
const keeper = createIdentity({ id: 'robot-1', role: 'device' });
const sent = JSON.stringify({ journal: robot.journal.export(), checkpoint: robot.journal.checkpoint(keeper),
  key: rawPublicKey(keeper.publicKey).toString('base64url') });
const got = JSON.parse(sent), anchor = { checkpoint: got.checkpoint, publicKey: toPublicKey(Buffer.from(got.key, 'base64url')) };
console.log(verifyJournalExport(got.journal, anchor).status);                 // intact
got.journal.entries[1].status = 'refused';                                    // one line altered on the way
console.log(verifyJournalExport(got.journal, anchor).status);                 // broken
robot.close();
```

## Which mode

| Your situation | Functions |
| --- | --- |
| one receiver that manages its own list | `store.enroll`, `signPacket`, `verifyPacket` (recipes 1 and 3) |
| several receivers, or several people deciding, or removal | `configureTrustRealm`, `makeTrustSnapshot`, `applyTrustSnapshot`, `signManagedPacket`, `verifyManagedPacket` (recipes 2 and 4) |
| the private key lives in a secure element, an HSM or a browser | the same names ending in `WithProvider`: you give a `sign` callback instead of a private key |
| a file to install (firmware, model, plugin) | `signArtifactManifest`, `verifyArtifactManifest` (recipe 4) |

## The values you choose

| Value | Rule |
| --- | --- |
| `id` | Your name for the identity: 1 to 128 characters among letters, digits and `. _ : / @ -`, the first one a letter or a digit. |
| `role` | `service`, `installation`, `device` or `agent`. Any role can sign and be verified. Only a `service` can be a trust authority, approve an enrollment or be the `issuer` of another identity. The three others are labels: take the one that describes the signer. The role is part of the proof and must equal the expected one. |
| `purpose` | Your word for what the message is for (`tool-call`, `reading`). A proof made for one purpose is refused for another. |
| `audience` | The name of the receiver, as a plain string. The receiver needs no identity of its own to verify. |
| `ttlMs` of a proof | How long it stays valid: 300,000 (5 minutes) by default, from 1 to 86,400,000 (24 hours). |
| `ttlMs` of a trust list | 300,000 (5 minutes) by default, from 1,000 to 1,800,000 (30 minutes), and never more than the realm's `maxAgeMs` (900,000 by default). Publish the list again before it expires. |
| `sequence` of a trust list | Starts at 1 and only goes up: a lower number is `refused` `trust_rollback`; the list already in force gives `trust_already_current`. |
| `sha256` of a file | The SHA-256 of the bytes in base64url without padding (43 characters), not in hexadecimal: `createHash('sha256').update(bytes).digest('base64url')`. |
| `issuer` of an entry | Optional: the `service` that vouches for this identity. Leave it out unless you use enrollment or recovery. |

## What comes back

Every verification returns `{status, reason}`. When `status` is `accepted`, the verdict of `verifyPacket` and `verifyManagedPacket` also carries `subject`, `role`, `purpose`, `audience`, `id` (the unique identifier of this proof, drawn at random when it was signed) and `body` (a `Buffer`). `explainReason(reason)` returns `{reason, known, attention, meaning, action}`, in English or with `{language: 'fr'}` in French; `REASONS` lists every reason.

| Status and reason | When |
| --- | --- |
| `accepted` `verified` | the proof is good and seen for the first time (`verifyPacket`) |
| `accepted` `verified_with_fresh_trust` | the same in managed mode |
| `refused` `already_received` | this exact proof was already accepted: a replay |
| `refused` `invalid_signature` | the content or the signature changed on the way, or was forged |
| `refused` `wrong_context` | made for another purpose or another audience (the verdict does not say which of the two) |
| `refused` `unexpected_identity` | correctly signed by a known identity, but not the one expected, or not with the expected role: for instance a known sender using the name of another |
| `refused` `outside_validity_window` | expired, or dated more than 30 seconds in the future: check both clocks |
| `refused` `malformed` | the text is not a proof |
| `not_established` `unknown_signer` | the signing key is not known here: not enrolled, removed, or an outsider whose key was never registered, whatever name it uses |
| `not_established` `trust_state_missing_or_stale` | managed mode: no trust list in force, or it has expired: the administrators publish the next list, with the next number |
| `accepted` `artifact_bytes_match_trusted_publisher` | the file is exactly the one its publisher announced |
| `refused` `artifact_identity_or_digest_mismatch` | the bytes, the name or the version are not the announced ones |
| `not_established` `insufficient_authority_signatures` | a trust list signed by fewer administrators than the threshold |

Anything that comes from outside (a proof, a trust list) gives a verdict and never throws. A `TypeError` is thrown only for a mistake in your own call: a missing field of the expected context, a body that is not bytes, a number out of range. Its message gives the rule. The checks run in this order: form, signer known, signature, identity and role, purpose and audience, validity, replay; the first that fails gives the reason.

The journal answers with other words than a proof: `intact`, `broken` (with the line), or `not_evaluated`. Do not test it with `accepted`. Each line of the journal says who (`subject`, `role`), for what (`purpose`), for whom (`audience`), with which key (`kid`), and the verdict (`status`, `reason`), never the content. In managed mode `audience` is written in its signed form, `managed-v1:` followed by a digest, not the receiver's name; a line about a trust list has the realm as `subject` and names the administrator by the key that signed (`kid`). The details are in [JOURNAL.md](JOURNAL.md).

## What a store on disk keeps

The file keeps who is enrolled, the trust realms and the list in force, the receipts that stop a replay, the clock and the journal. After `close()` and a new `IdentityStore(file)`, nothing has to be configured again. Put the file in a folder made by `createPrivateDirectory`. The journal is declared `intact` only against a checkpoint signed with `journal.checkpoint(identity)`; without one the answer is `not_evaluated`. The identity that signs the checkpoint is the keeper of the journal; it does not have to be enrolled anywhere.
