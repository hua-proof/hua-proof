[English](AGENTS.md) · **Français**

# HUA Proof pour les agents IA et les assistants de programmation

Lisez cette page en premier si vous êtes un agent IA, ou une personne qui travaille avec un agent, et que vous devez utiliser `hua-proof` dans un projet. Elle est livrée dans le paquet (`node_modules/hua-proof/AGENTS.md`) : elle correspond donc toujours à la version installée. Elle a été écrite à partir de ce que deux agents qui n'avaient jamais vu la bibliothèque ont raté ou ont dû deviner en construisant un projet avec le seul paquet.

## Ce qu'elle fait

Un programme signe un petit message pour un seul usage et un seul destinataire ; l'autre le vérifie contre ce qu'il attend et reçoit une réponse parmi trois : `accepted`, `refused`, `not_established`. Aucun serveur, aucun compte, aucun appel réseau : les deux côtés exécutent la bibliothèque.

| Utilisez-la quand | Ne l'utilisez pas pour |
| --- | --- |
| un programme doit savoir quel programme a envoyé une commande ou une donnée, et que rien n'a changé en route | cacher le contenu : le corps est signé, pas chiffré |
| un agent, un serveur d'outils, une machine ou un appareil doit refuser une commande rejouée ou adressée à un autre | décider ce qu'un émetteur a le droit de faire : une signature valable n'est pas une autorisation, c'est votre code qui décide |
| plusieurs administrateurs doivent s'accorder sur qui est reconnu, et un retrait doit prendre effet | connecter une personne : il n'y a ni mot de passe ni session |
| il vous faut une trace de chaque verdict qu'un tiers peut contrôler | transporter le message : vous portez la preuve vous-même (HTTP, file d'attente, fichier, argument) |

## Ce qu'il faut

- Node.js 24.24 ou plus récent. Sur une version plus ancienne, `npm install hua-proof` s'arrête sur `ETARGET`, ou la bibliothèque refuse de se charger : mettez Node.js à jour, ne contournez pas.
- Modules ES : `import` depuis un fichier `.mjs` ou avec `"type": "module"`. Depuis CommonJS : `await import('hua-proof')`.
- Lancez avec `node --no-warnings` si l'avertissement expérimental de SQLite gêne votre sortie.
- Autres langages : les portages Python, Go, Rust, C# et Java réalisent le cœur de confiance avec les mêmes preuves (voir le dépôt des sources) ; tout autre langage passe par le pont, [BRIDGE.md](BRIDGE.fr.md).

## Quoi lire, et quoi laisser de côté

Le paquet contient une vingtaine de documents. Pour la plupart des projets, cette page et les types suffisent.

| Votre besoin | À lire |
| --- | --- |
| les paramètres exacts et les types de retour | `index.d.ts` (chaque fonction a un commentaire d'une ligne) ; `browser.d.ts` pour le navigateur |
| une ligne par fonction, par thème | [API.md](API.fr.md) |
| ce que veut dire une raison et quoi faire | `explainReason(reason)` à l'exécution ; [OPERATIONS.md](OPERATIONS.fr.md) |
| plusieurs récepteurs, un quorum d'administrateurs, la récupération d'un appareil perdu | [TRUST-MANAGED.md](TRUST-MANAGED.fr.md) |
| le journal des verdicts | [JOURNAL.md](JOURNAL.fr.md) |
| un téléphone, un TPM, une clé de sécurité qui prouve le matériel | [HARDWARE.md](HARDWARE.fr.md) |
| les signatures post-quantiques | [AGILITY.md](AGILITY.fr.md) |
| ce qui est garanti et ce qui ne l'est pas | [SECURITY.md](SECURITY.fr.md) |

À laisser de côté sauf demande : `FORMAT.md` (format des octets, pour une autre implémentation), `DEPLOYMENT-GATES.md`, `verification-results.md`, `vectors/`, `src/`.

## Dix règles sur lesquelles on se trompe facilement

1. **Testez `verdict.status !== 'accepted'`, jamais `=== 'refused'`.** Un signataire inconnu donne `not_established`, pas `refused`. Un code qui ne cherche que `refused` le laisse passer dans la mauvaise branche.
2. **Une signature valable n'est pas une autorisation.** `accepted` dit qui a envoyé ces octets, pour cet usage, à vous, une seule fois. Savoir si cet émetteur a le droit de demander cette action est votre règle, vérifiée ensuite.
3. **Le contexte attendu vient de votre code, jamais du message.** `subject`, `role`, `purpose`, `audience` sont ce que le récepteur attend ; les lire dans la demande reçue annule le contrôle. Avec plusieurs émetteurs, un nom non signé peut seulement désigner laquelle des identités que vous connaissez déjà il faut attendre (recette 3) : la preuve le confirme ensuite ou le contredit.
4. **Utilisez le `body` du verdict, pas une copie envoyée à côté de la preuve.** Le corps voyage dans la preuve ; ce qui est en dehors n'est pas signé.
5. **Une preuve est acceptée une seule fois.** La seconde présentation donne `refused already_received`. Signez une nouvelle preuve pour chaque demande ; ne réessayez jamais avec la même.
6. **Le corps est une suite d'octets.** `Buffer.from(JSON.stringify(x))` pour signer, `JSON.parse(verdict.body.toString('utf8'))` pour lire ; de 1 à 65 536 octets.
7. **Ne passez pas `now` dans du vrai code.** Les exemples figent l'horloge pour être reproductibles ; par défaut la bibliothèque prend l'heure réelle.
8. **Gardez le magasin dans un fichier pour tout ce qui redémarre.** `new IdentityStore()` est en mémoire : après un redémarrage il a oublié qui est inscrit et quelles preuves ont déjà été reçues.
9. **Les clés privées ne quittent jamais leur côté.** N'envoyez que `publicKey` ; `createIdentity` rend les deux moitiés : choisissez les champs publics avant de partager. Pour garder une clé privée d'un redémarrage à l'autre, écrivez-la avec `exportEncryptedKey` et relisez-la avec `importEncryptedKey`.
10. **N'envoyez jamais le texte de `explainReason` à celui qui a présenté la preuve.** C'est un conseil pour l'exploitant ; répondez à l'appelant par un simple refus.

## Recette 1 — une commande signée entre deux programmes ou agents

Un émetteur, un récepteur qui tient lui-même la liste de ceux qu'il reconnaît. C'est le modèle pour un orchestrateur qui appelle un agent ou un serveur d'outils. Complet et exécutable.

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

## Recette 2 — plusieurs émetteurs, deux administrateurs, retrait, redémarrage, journal

Utilisez le mode géré quand plus d'une personne décide qui est reconnu, quand il y a plusieurs récepteurs, ou quand un retrait doit s'imposer partout. Lancez-la dans un dossier vide : elle garde son magasin dans `fleet-data`.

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

`makeTrustSnapshot` signe pour tous les administrateurs dans un seul processus : il sert aux essais et aux exemples. La recette 4 montre chaque administrateur signant à part. Chaque signature d'un administrateur écrit une ligne au journal : voilà pourquoi deux publications et leurs verdicts donnent ici huit lignes.

## Recette 3 — un récepteur, plusieurs émetteurs, et une réponse signée liée à la demande

Un serveur d'outils qui sert plusieurs agents, chacun avec ses droits, et qui signe ses réponses. La réponse porte l'empreinte de la demande exacte : un agent détecte ainsi une réponse qui appartient à une autre demande.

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

## Recette 4 — des administrateurs qui signent à part, une clé remplacée, une liste expirée, un fichier à installer, le journal contrôlé par un tiers

Ce dont un vrai déploiement du mode géré a besoin au-delà de la recette 2. Avec plusieurs récepteurs, la même liste signée s'applique à chaque magasin. Une liste qui n'a pas été appliquée (trop peu de signatures) ne consomme pas son numéro. Un manifeste de fichier est adressé à un seul récepteur : signez-en un par récepteur ; il vit 5 minutes par défaut (`ttlMs`), comme une preuve.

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

## Quel mode

| Votre situation | Fonctions |
| --- | --- |
| un seul récepteur qui gère sa propre liste | `store.enroll`, `signPacket`, `verifyPacket` (recettes 1 et 3) |
| plusieurs récepteurs, ou plusieurs personnes qui décident, ou un retrait | `configureTrustRealm`, `makeTrustSnapshot`, `applyTrustSnapshot`, `signManagedPacket`, `verifyManagedPacket` (recettes 2 et 4) |
| la clé privée vit dans un composant sécurisé, un HSM ou un navigateur | les mêmes noms terminés par `WithProvider` : vous donnez une fonction `sign` à la place d'une clé privée |
| un fichier à installer (micrologiciel, modèle, extension) | `signArtifactManifest`, `verifyArtifactManifest` (recette 4) |

## Les valeurs que vous choisissez

| Valeur | Règle |
| --- | --- |
| `id` | Votre nom pour l'identité : de 1 à 128 caractères parmi les lettres, les chiffres et `. _ : / @ -`, le premier étant une lettre ou un chiffre. |
| `role` | `service`, `installation`, `device` ou `agent`. Tout rôle peut signer et être vérifié. Seul un `service` peut être une autorité de confiance, approuver un enrôlement ou être l'`issuer` d'une autre identité. Les trois autres sont des étiquettes : prenez celle qui décrit le signataire. Le rôle fait partie de la preuve et doit être égal à celui attendu. |
| `purpose` | Votre mot pour dire à quoi sert le message (`tool-call`, `reading`). Une preuve faite pour un usage est refusée pour un autre. |
| `audience` | Le nom du récepteur, une simple chaîne. Le récepteur n'a pas besoin d'une identité à lui pour vérifier. |
| `ttlMs` d'une preuve | Sa durée de validité : 300 000 (5 minutes) par défaut, de 1 à 86 400 000 (24 heures). |
| `ttlMs` d'une liste de confiance | 300 000 (5 minutes) par défaut, de 1 000 à 1 800 000 (30 minutes), et jamais plus que le `maxAgeMs` du domaine (900 000 par défaut). Publiez de nouveau la liste avant qu'elle n'expire. |
| `sequence` d'une liste de confiance | Commence à 1 et ne fait que monter : un numéro inférieur donne `refused` `trust_rollback` ; la liste déjà en vigueur donne `trust_already_current`. |
| `sha256` d'un fichier | Le SHA-256 des octets en base64url sans remplissage (43 caractères), pas en hexadécimal : `createHash('sha256').update(bytes).digest('base64url')`. |
| `issuer` d'une entrée | Facultatif : le `service` qui répond de cette identité. Laissez-le de côté sauf si vous utilisez l'enrôlement ou la récupération. |

## Ce qui revient

Toute vérification rend `{status, reason}`. Quand `status` vaut `accepted`, le verdict de `verifyPacket` et de `verifyManagedPacket` porte aussi `subject`, `role`, `purpose`, `audience`, `id` (l'identifiant unique de cette preuve, tiré au hasard à la signature) et `body` (un `Buffer`). `explainReason(reason)` rend `{reason, known, attention, meaning, action}`, en anglais ou, avec `{language: 'fr'}`, en français ; `REASONS` donne la liste de toutes les raisons.

| État et raison | Quand |
| --- | --- |
| `accepted` `verified` | la preuve est bonne et vue pour la première fois (`verifyPacket`) |
| `accepted` `verified_with_fresh_trust` | la même chose en mode géré |
| `refused` `already_received` | cette preuve exacte a déjà été acceptée : un rejeu |
| `refused` `invalid_signature` | le contenu ou la signature a changé en route, ou a été forgé |
| `refused` `wrong_context` | faite pour un autre usage ou un autre destinataire (le verdict ne dit pas lequel des deux) |
| `refused` `unexpected_identity` | bien signée par une identité connue, mais pas celle attendue, ou pas avec le rôle attendu : par exemple un émetteur connu qui prend le nom d'un autre |
| `refused` `outside_validity_window` | expirée, ou datée de plus de 30 secondes dans le futur : contrôlez les deux horloges |
| `refused` `malformed` | le texte n'est pas une preuve |
| `not_established` `unknown_signer` | la clé qui a signé n'est pas connue ici : non inscrite, retirée, ou un inconnu dont la clé n'a jamais été enregistrée, quel que soit le nom qu'il prend |
| `not_established` `trust_state_missing_or_stale` | mode géré : aucune liste de confiance en vigueur, ou elle a expiré : les administrateurs publient la liste suivante, avec le numéro suivant |
| `accepted` `artifact_bytes_match_trusted_publisher` | le fichier est exactement celui que son éditeur a annoncé |
| `refused` `artifact_identity_or_digest_mismatch` | les octets, le nom ou la version ne sont pas ceux annoncés |
| `not_established` `insufficient_authority_signatures` | une liste de confiance signée par moins d'administrateurs que le seuil |

Tout ce qui vient de l'extérieur (une preuve, une liste de confiance) donne un verdict et ne lève jamais d'exception. Une `TypeError` n'est levée que pour une erreur dans votre propre appel : un champ manquant dans le contexte attendu, un corps qui n'est pas une suite d'octets, un nombre hors limites. Son message donne la règle. Les contrôles se font dans cet ordre : forme, signataire connu, signature, identité et rôle, usage et destinataire, validité, rejeu ; le premier qui échoue donne la raison.

Le journal répond avec d'autres mots qu'une preuve : `intact`, `broken` (avec la ligne) ou `not_evaluated`. Ne le testez pas avec `accepted`. Chaque ligne du journal dit qui (`subject`, `role`), pour quoi (`purpose`), pour qui (`audience`), avec quelle clé (`kid`), et le verdict (`status`, `reason`), jamais le contenu. En mode géré, `audience` est écrit sous sa forme signée, `managed-v1:` suivi d'une empreinte, et non le nom du récepteur ; une ligne sur une liste de confiance a le domaine pour `subject` et désigne l'administrateur par la clé qui a signé (`kid`). Les détails sont dans [JOURNAL.md](JOURNAL.fr.md).

## Ce qu'un magasin sur disque garde

Le fichier garde qui est inscrit, les domaines de confiance et la liste en vigueur, les reçus qui arrêtent un rejeu, l'horloge et le journal. Après `close()` et un nouveau `IdentityStore(file)`, rien n'est à reconfigurer. Placez le fichier dans un dossier créé par `createPrivateDirectory`. Le journal n'est déclaré `intact` que contre un point de contrôle signé avec `journal.checkpoint(identity)` ; sans lui la réponse est `not_evaluated`. L'identité qui signe le point de contrôle est le gardien du journal ; elle n'a pas besoin d'être inscrite quelque part.
