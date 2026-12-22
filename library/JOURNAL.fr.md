[English](JOURNAL.md) · **Français**

# Journal de traçabilité

Le journal répond plus tard à une question, preuve à l'appui : **qui a parlé à qui, pour quoi, à quel moment, et avec quel verdict.** C'est une fonction de la bibliothèque pour les systèmes qui l'utilisent ; il enregistre les preuves que ces systèmes échangent, rien d'autre.

## Ce que contient une ligne

Chaque vérification d'une preuve signée écrit une ligne, dans la même transaction de base de données que le verdict. Un verdict qui ne peut pas être inscrit n'est pas rendu ; une opération qui lève une erreur n'écrit rien.

| Champ | Sens |
| --- | --- |
| `seq` | Numéro d'ordre, à partir de 1, sans trou. |
| `at` | Moment de la décision en millisecondes, d'après l'horloge du magasin, qui ne recule jamais. |
| `direction` | `received` (une preuve a été vérifiée) ou `issued` (une preuve a été signée ici). |
| `kind` | Quelle vérification : `packet`, `managed`, `agile`, `media`, `artifact`, `enrollment-endorsement`, `enrollment-possession`, `device-binding` ; `quorum-document` pour une signature posée sur un document signé par un quorum ; `proof` pour une ligne émise. |
| `subject`, `role` | Qui était attendu comme signataire. |
| `purpose`, `audience` | Pour quoi, et pour qui, exactement comme signé (une audience gérée garde sa forme `managed-v1:`). |
| `profile` | 1 (Ed25519), 2 (ML-DSA-65) ou 3 (ML-DSA-65 et Ed25519 ensemble), tel que la preuve le nomme. |
| `kid` | Empreinte de la clé signataire : la clé vérifiée en cas d'acceptation, la clé nommée par la preuve sinon. |
| `status`, `reason` | `accepted`, `refused` ou `not_established` avec le code du motif ; `issued` / `signed` pour une ligne émise. |
| `proof` | SHA-256 de la preuve signée, en base64url. |
| `prev`, `hash` | Empreinte de la ligne précédente, et empreinte de cette ligne. |

**Le contenu de l'échange n'est jamais gardé.** Qui détient la preuve d'origine peut montrer qu'elle correspond à une ligne ; qui ne détient que le journal ne peut pas lire ce qui a été dit.

Pour un verdict autre que `accepted`, `subject`, `role`, `purpose` et `audience` disent ce que le vérificateur attendait et `kid` ce que la preuve prétendait : ils décrivent une tentative, pas un fait prouvé.

Un document signé par un quorum (état de confiance, bascule vers le profil post-quantique, arrêt d'urgence, récupération) écrit **une ligne par signature présentée**, de type `quorum-document`. Chaque ligne nomme la clé qui a signé (`kid`) et porte le verdict du document entier : un document refusé montre donc toutes les clés qui ont essayé, y compris celles qui ne sont pas approuvées. `subject` et `audience` sont le domaine de confiance, `role` vaut `service`, `purpose` est l'étiquette que les autorités ont signée. Au plus 16 signatures sont inscrites par document ; un document que la bibliothèque ne peut même pas lire lève une exception et n'écrit rien, comme toute opération qui lève une exception.

Une entrée qui n'est pas une preuve complète, strictement formée pour son profil (pas une chaîne, pas trois segments base64url canoniques, en-tête inconnu ou non canonique, charge mal formée, signature de mauvaise longueur), ne porte rien à tracer. Elle est comptée par heure dans `unreadable` et ne devient jamais une ligne, pour que des données sans valeur ne puissent pas remplir le journal. Ces compteurs sont hors de la chaîne.

Une preuve bien formée dont la signature ne vérifie rien peut être fabriquée par n'importe qui, sans aucune clé. Les lignes dont le verdict n'est pas `accepted` ont donc un **budget par heure** (1000 par défaut, option `journalRefusalsPerHour`) : au-delà, la tentative est ajoutée au même compteur `unreadable` au lieu d'être écrite. Les preuves acceptées sont toujours écrites. Un compteur qui monte est lui-même le signe d'une inondation.

## S'en servir

```js
import {IdentityStore, verifyJournalExport} from 'hua-proof';

const store = new IdentityStore('/private/folder/identities.db');   // the journal is on by default
// new IdentityStore(path, {journal: false}) switches it off
// new IdentityStore(path, {journalRefusalsPerHour: 5000}) changes the hourly budget of refused lines (1000 by default)

store.journal.recordIssued(token);                 // sender side: one "issued" line per signed proof
store.journal.entries({subject: 'control-centre', from: start, to: end});

const checkpoint = store.journal.checkpoint(holder);              // sign the current end of the journal
const anchor = {checkpoint, publicKey: holder.publicKey};         // hand both to someone else

store.journal.verify(anchor);                      // {status: 'intact' | 'broken' | 'not_evaluated', ...}
verifyJournalExport(store.journal.export(), anchor);              // the same check, anywhere, without the store

// A large journal is exported in slices; the slices are verified together, in order
const slices = [];
for (let after;;) {
  const slice = store.journal.export({afterSeq: after, limit: 100_000});
  slices.push(slice);
  if (slice.complete) break;
  after = slice.head.seq;
}
verifyJournalExport(slices, anchor);
store.journal.prune(anchor);                       // delete the lines up to the checkpoint
```

Par le pont (tout autre langage), `journalOf(store)` rend le même journal sous forme de référence dont les méthodes s'appellent comme celles d'un magasin ; `verifyJournalExport` et `readCheckpoint` s'appellent directement.

Signer ne demande pas de magasin : une ligne émise s'écrit donc par un appel explicite à `recordIssued`. Un échange est tracé des deux côtés quand l'émetteur détient la ligne `issued` et le récepteur la ligne `received` avec la même valeur `proof`.

## Trois états

| État | Sens |
| --- | --- |
| `intact` | La chaîne est cohérente et correspond au point de contrôle signé jusqu'à `sealedThrough`. Les lignes suivantes sont cohérentes mais pas encore scellées. |
| `broken` | Une altération est prouvée. `reason` la nomme et `seq` donne la ligne. |
| `not_evaluated` | Rien à quoi comparer : pas de point de contrôle (`no_checkpoint`), un point de contrôle dont la signature ne se vérifie pas avec la clé donnée (`checkpoint_signature_invalid`), ou un point de contrôle plus ancien que les lignes gardées (`checkpoint_before_retained_history`). |

Motifs d'un journal rompu : `line_altered`, `sequence_gap`, `chain_link_mismatch`, `time_reversed`, `line_malformed`, `head_mismatch`, `genesis_mismatch`, `checkpoint_mismatch`, `truncated_after_checkpoint`, `checkpoint_for_another_journal`, `slice_link_mismatch` (une tranche qui ne commence pas là où la précédente finit).

Une chaîne cohérente sans point de contrôle n'est **pas** déclarée intacte : voir les limites ci-dessous.

## Ce que le journal ne prouve pas

- **Il ne protège pas contre son propre détenteur tant que rien n'est sorti.** Celui qui tient la base peut tout réécrire, chaîne comprise. La protection vient des points de contrôle remis à quelqu'un d'autre : une fois un point de contrôle sorti, toute réécriture des lignes qu'il couvre est détectée.
- **Les dernières lignes peuvent être coupées** sans que la chaîne le montre ; seul un point de contrôle plus récent le révèle.
- **« Qui a parlé à qui » se prouve vraiment à deux** : la ligne `issued` de l'émetteur et la ligne `received` du récepteur portent la même empreinte de preuve. C'est le recoupement des deux journaux qui compte.
- Le journal dit quelle **clé** a signé, pas quelle personne se tenait derrière.
- Les compteurs `unreadable` ne sont pas chaînés. Ils comptent aussi les refus au-delà du budget horaire : pendant une inondation, une tentative refusée peut être comptée sans avoir sa propre ligne.
- Un point de contrôle est signé avec Ed25519, pas avec ML-DSA-65.

## Vie privée et conservation

Les identifiants peuvent désigner des personnes. La durée de conservation est une décision de l'intégrateur, jamais un réglage caché : rien n'est effacé tant que `prune` n'est pas appelé. Les lignes ne sont effacées **que jusqu'à un point de contrôle signé**, qui devient le nouveau départ de la chaîne ; la chaîne restante se vérifie toujours, et ce point de contrôle lui correspond toujours.

Chaque ligne a une taille bornée (identifiants de 128 caractères au plus). Chaque preuve acceptée ajoute une ligne ; les refus en ajoutent au plus le budget horaire, soit environ 0,3 Mo par heure avec le réglage par défaut. Un point d'entrée exposé à des appelants non fiables devrait quand même être limité en débit.

Lire le journal (`entries`, `verify`, `export`, et la vérification qui précède `prune`) ne prend jamais le verrou d'écriture du magasin : les autres processus continuent de vérifier pendant ce temps. Un export unique contient au plus 1 000 000 de lignes ; au-delà, `export()` lève une erreur et le journal s'exporte par tranches.

## Format exact, pour une implémentation indépendante

L'empreinte d'une ligne est le SHA-256, en base64url sans remplissage, des octets UTF-8 d'un tableau JSON écrit sans espaces, dans cet ordre :

```text
["hua-proof-journal-v1",seq,at,direction,kind,subject,role,purpose,audience,profile,kid,status,reason,proof,prev]
```

`seq`, `at` et `profile` sont des nombres JSON ; toute autre valeur est une chaîne JSON faite de caractères que JSON n'échappe jamais. Le `prev` de la première ligne d'un journal est la valeur de genèse, où `id` est l'identifiant du journal (24 octets aléatoires en base64url) :

```text
SHA-256( ["hua-proof-journal-v1","genesis",id] )
```

Un export est un objet JSON :

```text
{"format":"hua-proof-journal-v1","id":…,"base":{"seq":…,"hash":…},"head":{"seq":…,"hash":…},"entries":[…],"unreadable":[{"period":…,"count":…}]}
```

`base` est le point d'où partent les lignes gardées (numéro 0 et valeur de genèse tant qu'aucune ligne n'a été effacée) ; `head` est la dernière ligne. La bibliothèque écrit aussi `"complete":true|false`, qu'un vérificateur ignore. Une **tranche** est un export de même forme dont `base` est la ligne après laquelle elle commence et dont `head` est sa propre dernière ligne : un vérificateur contrôle chaque tranche comme n'importe quel export et contrôle que le `base` de chaque tranche vaut le `head` de la précédente ; le point de contrôle se compare à la tranche qui contient sa ligne. Un vérificateur parcourt les lignes depuis `base` : chaque `seq` vaut le précédent plus un, chaque `prev` vaut le `hash` précédent, `at` ne diminue jamais, chaque champ a la forme attendue, chaque empreinte recalculée vaut `hash`, et la dernière ligne vaut `head`.

Un point de contrôle est une signature compacte de trois segments base64url, `header.payload.signature`, avec les règles d'encodage canonique de [FORMAT.md](FORMAT.fr.md) :

```text
header   {"alg":"Ed25519","typ":"hua-proof-checkpoint-v1","kid":<fingerprint of the signer's public key>}
payload  [1,id,seq,hash,at,signer]
```

La signature est Ed25519 sur les octets ASCII de `header.payload`. Un vérificateur reçoit la clé publique du signataire par un canal indépendant, vérifie que son empreinte vaut `kid`, vérifie la signature, vérifie que `id` est celui du journal, et que la ligne numérotée `seq` (ou `base`, quand `seq` vaut `base.seq`) a l'empreinte `hash`.
