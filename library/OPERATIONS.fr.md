[English](OPERATIONS.md) · **Français**

# Exploiter la bibliothèque : bilan de santé, alertes, veille, contrôle de mise en route et raisons expliquées

La bibliothèque répond quand on l'interroge. Ces fonctions la font parler avant la panne : si l'installation est saine, ce qui va bientôt cesser de marcher, si le journal montre une attaque en cours, si les réglages conviennent à la production, et ce que signifie un verdict et quoi faire. Aucune n'utilise le réseau, aucune ne change un verdict.

## Bilan de santé

```js
import {IdentityStore, checkHealth} from 'hua-proof';

const store = new IdentityStore('/var/lib/my-service/identity/state.sqlite');
const health = checkHealth(store, {checkpoint: {checkpoint, publicKey}, hardware: true});
if (health.status !== 'healthy')
  for (const point of health.points.filter(p => p.status !== 'healthy'))
    console.error(point.name, point.status, point.reason, '-', point.meaning, point.action);
```

Lancez-le au démarrage du service, puis chaque jour. Il lit seulement : il n'écrit aucune ligne au journal, ne répare rien et ne prend aucun verrou d'écriture.

**Trois états, jamais deux.** Chaque point est `healthy` (sain), `to_correct` (à corriger) ou `not_evaluated` (non évalué). L'ensemble est `to_correct` dès qu'un point l'est, et `healthy` seulement quand chaque point est prouvé sain. Un point qui n'a pas pu être jugé ne compte jamais comme sain.

| Point | Sain quand | `to_correct` | `not_evaluated` |
| --- | --- | --- | --- |
| `clock` | l'horloge de la machine n'est pas en retard sur la dernière heure notée par le magasin, au-delà de la tolérance de 30 secondes | `clock_behind_recorded_time` : toute vérification lève une erreur tant que l'horloge n'est pas corrigée | jamais |
| `storage` | le dossier et les fichiers du magasin sont toujours réservés à l'application | `storage_not_private` | `memory_store` |
| `journal` | la chaîne est intacte jusqu'au point de contrôle donné (`matches_checkpoint`) | toute raison d'un journal rompu (`line_altered`, `sequence_gap`…), avec la ligne | `no_checkpoint`, `checkpoint_signature_invalid`, `checkpoint_before_retained_history`, `journal_disabled`, `journal_too_long_for_health_check` |
| `journal_budget` | les refus écrits cette heure-ci restent dans le budget | `refusal_budget_exhausted` : quelqu'un envoie beaucoup de preuves invalides | jamais (absent quand le journal est coupé) |
| `trust` (un par domaine de confiance) | l'état de confiance en vigueur est présent et dans sa période de validité (`trust_fresh`) | `trust_state_missing_or_stale`, `migration_emergency_suspension` | jamais (absent quand aucun domaine n'est configuré) |
| `openssl` (sur demande) | OpenSSL 3 ou plus récent est trouvé par son chemin complet et répond | `openssl_not_found`, `openssl_not_working`, `openssl_unsupported_version` | jamais (absent sauf si `hardware: true` ou `opensslPath` est donné) |

Options :

- `now` : heure de décision, par défaut l'horloge de la machine.
- `checkpoint` : `{checkpoint, publicKey}`, un point de contrôle du journal gardé **hors de cette machine**. Sans lui le journal est `not_evaluated` : rien ne prouve qu'il n'a pas été réécrit (voir [JOURNAL.fr.md](JOURNAL.fr.md)).
- `hardware`, `opensslPath` : contrôler aussi OpenSSL, dont les profils matériels ont besoin (voir [HARDWARE.fr.md](HARDWARE.fr.md)).
- `maxJournalLines` : au-delà de cette taille (200 000 lignes au plus, valeur par défaut) le journal n'est pas vérifié ici ; vérifiez-le à part avec `store.journal.verify`.
- `language` : `'en'` (par défaut) ou `'fr'`, pour les deux phrases de chaque point.

Chaque point porte des faits pour l'opérateur : `lastRecordedTime` et `proofsRefusedBefore` (horloge) ; `lines`, `lastLine`, `line`, `sealedThrough`, `checkpointAt` (journal ; la date du point de contrôle, une fois vérifié) ; `refusalsThisHour`, `refusalsPerHour`, `notWrittenThisHour` (budget) ; `realm`, `profile`, `sequence`, `expiresAt`, `switchOver`, `stopsWaitingForAPlan` (confiance) ; `version` (OpenSSL).

**Limites.** Le résultat nomme des domaines de confiance et des heures, jamais une clé, un secret ou un dossier ; il reste destiné à l'opérateur, pas à une page publique. Un état de confiance vit quelques minutes par conception : un point `trust` périmé signifie que le rafraîchissement depuis la source s'est arrêté. Le point `storage` refait le contrôle effectué à l'ouverture du magasin ; sous Windows il prend environ une seconde. Le bilan dit ce qui ne va pas, il ne répare jamais : `repairClock` et l'élagage du journal restent des actions délibérées d'un administrateur.

## Raisons expliquées

```js
import {explainReason, verifyPacket} from 'hua-proof';

const verdict = verifyPacket(store, token, expected);
if (verdict.status !== 'accepted') {
  const told = explainReason(verdict, {language: 'en'});
  log.warn(told.reason, told.attention, told.meaning, told.action);
}
```

Un verdict porte une raison courte faite pour les programmes. `explainReason(reason)` — ou `explainReason(verdict)` — la transforme en deux phrases : ce qui s'est passé, et quoi faire. Chaque raison que la bibliothèque peut donner est expliquée, en anglais et en français ; `REASONS` les énumère toutes. Un essai compare la table au code dans les deux sens : aucune raison sans explication, aucune explication d'une raison que la bibliothèque ne donne plus.

`attention` dit à quel point l'opérateur doit s'en soucier :

| `attention` | Signification |
| --- | --- |
| `none` | l'opération a réussi |
| `action` | quelque chose manque ou doit être corrigé, sans signe d'attaque |
| `refusal` | une entrée a été rejetée comme prévu ; à regarder si cela se répète |
| `alarm` | quelque chose a été modifié, ou deux états signés se contredisent : à examiner tout de suite |

Une raison inconnue reçoit une réponse, sans erreur et sans être recopiée : `{reason: null, known: false, attention: 'unknown', …}`.

**Pour l'opérateur seulement.** N'envoyez jamais ces phrases à celui qui a présenté la preuve : il y apprendrait pourquoi sa tentative a échoué. Vers l'extérieur, répondez la même chose pour chaque refus.

## Alertes avant la panne

```js
import {upcomingExpirations} from 'hua-proof';

const ending = upcomingExpirations(store, {within: 30 * 86_400_000, roots: pinnedRoots});
for (const item of ending.items)
  console.warn(item.kind, new Date(item.at).toISOString(), item.reason, '-', item.meaning, item.action);
```

Lancez-la chaque jour. Elle dit ce qui prend fin dans le délai (30 jours par défaut) et ce qui a déjà pris fin, du plus proche au plus lointain. Elle lit seulement.

| `kind` | Ce qui prend fin | À partir de cette date | Faits |
| --- | --- | --- | --- |
| `pinned_root` | un certificat racine donné dans `roots` | toute preuve matérielle qui y mène est refusée | `subject`, `fingerprint` |
| `attested_key` | les certificats qui attestent la clé d'un appareil | cet appareil est refusé jusqu'à un nouvel enrôlement | `account`, `device`, `level` |
| `switch_over` | le premier profil, lors d'une bascule planifiée | le premier profil et ses autorités sont refusés dans ce domaine de confiance | `realm` |

Chaque ligne porte `at` (la date à partir de laquelle cela ne marche plus), `remainingMs`, `expired`, une `reason` et ses deux phrases. `status` vaut `to_correct` quand la liste n'est pas vide, `healthy` quand ce qui a été examiné tient au-delà du délai, `not_evaluated` quand il n'y avait rien à examiner. `examined` dit ce qui a été regardé : `pinnedRoots` vaut `null` quand aucune racine n'a été donnée.

Options : `now`, `within` (millisecondes, dix ans au plus), `roots` (les racines épinglées au format PEM), `limit` (au plus ce nombre de clés attestées, 1 000 par défaut ; `truncated` dit quand il en existe davantage), `language`.

**Limites.** Le magasin ne garde pas les racines épinglées : elles ne sont examinées que si vous les donnez, les mêmes que celles données au profil matériel. Un état de confiance n'est pas listé : il vit quelques minutes par conception et le bilan de santé le surveille. Une bascule arrêtée n'est pas annoncée comme à venir : le bilan de santé dit qu'elle est arrêtée.

## Contrôle de mise en route

```js
import {assertConfiguration} from 'hua-proof';

// Throws before the service opens if a setting is dangerous.
assertConfiguration(store, {hardware: true, roots: pinnedRoots});
```

`checkConfiguration(store, options)` rend un rapport avec les trois mêmes états que le bilan de santé ; `assertConfiguration` est le même contrôle sous forme de barrière : elle rend le rapport, ou lève une erreur qui nomme les raisons et porte le rapport (`error.report`).

| Point | Sain quand | `to_correct` | `not_evaluated` |
| --- | --- | --- | --- |
| `store` | le magasin est gardé dans un fichier | `memory_store_in_production` : un redémarrage oublie chaque enrôlement et chaque preuve déjà reçue | quand il est autorisé par son nom |
| `journal` | le journal de traçabilité est en marche | `journal_off_in_production` | quand il est autorisé par son nom |
| `identities` | le magasin connaît une identité ou un domaine de confiance | jamais | `nothing_enrolled_yet` |
| `pinned_roots` (quand `roots` ou `hardware` est donné) | chaque racine est une autorité auto-signée, valide maintenant | `pinned_roots_invalid`, `pinned_root_expired`, `pinned_root_not_yet_valid` | `pinned_roots_not_given` |
| `openssl` (quand `hardware` ou `opensslPath` est donné) | OpenSSL 3 ou plus récent répond | `openssl_not_found`, `openssl_not_working`, `openssl_unsupported_version` | jamais |

**Un danger ne s'ouvre que par son nom.** `allow: ['memory_store_in_production']` ou `allow: ['journal_off_in_production']` laisse la barrière s'ouvrir, pour les essais. Le point dit alors `allowed: true` et vaut `not_evaluated`, jamais `healthy` : l'ensemble ne peut pas être déclaré sain. Aucune autre raison ne peut être autorisée.

**Limites.** Ce que les constructeurs refusent déjà n'est pas répété ici : un public visé vide, une origine qui n'est pas en HTTPS, un profil matériel sans source de révocation n'arrivent jamais jusque-là. `roots` est la liste d'un seul profil matériel (une à huit racines) ; appelez le contrôle une fois par profil. Ce contrôle juge les réglages, pas l'état de l'installation : lancez le bilan de santé après lui.

## Veille du journal

```js
import {watchJournal} from 'hua-proof';

const watch = watchJournal(store, {window: 10 * 60_000});
for (const sign of watch.findings)
  console.warn(sign.kind, sign.reason, sign.subject ?? '', sign.count ?? '', '-', sign.meaning, sign.action);
```

Lancez-la toutes les quelques minutes. Elle lit le journal, qui existe déjà, et dit les signes d'une attaque en cours dans la fenêtre. Elle signale, elle ne bloque jamais : bloquer reste votre décision.

| `kind` | Signe | Dit quand | Faits |
| --- | --- | --- | --- |
| `alarm` | une raison qui veut dire que quelque chose a été modifié ou contredit (`trust_rollback`, `conflicting_trust_sequence`…) | dès sa première ligne | `count`, `firstAt`, `lastAt` |
| `identity` | des preuves non acceptées au nom d'une même identité | `refusalsPerIdentity` lignes (20 par défaut) | `subject`, `count`, `mainReason`, `firstAt`, `lastAt` |
| `replay` | une même preuve présentée de nouveau après avoir été reçue | `replaysPerProof` rejeux refusés (3 par défaut) | `proof` (son empreinte), `subject`, `count`, `firstAt`, `lastAt` |
| `budget` | le budget horaire de refus presque épuisé, ou épuisé | `budgetShare` du budget (0,8 par défaut) | `refusalsThisHour`, `refusalsPerHour` |
| `not_written` | des tentatives comptées sans être écrites (entrées illisibles, refus au-delà du budget) | dès la première | `count` |

`status` vaut `to_correct` quand un signe est vu, `not_evaluated` quand le journal est coupé ou quand des tentatives n'ont pas été écrites (la veille n'a pas pu voir qui elles visaient), `healthy` sinon. `examined` donne les lignes de la fenêtre et combien n'ont pas été acceptées.

Options : `now`, `window` (millisecondes, d'une seconde à 24 heures, 10 minutes par défaut), les trois seuils, `limit` (au plus ce nombre d'identités et ce nombre de preuves, 100 par défaut ; `truncated` dit quand il en existe davantage), `language`.

**Les seuils sont les vôtres.** Les valeurs par défaut sont des valeurs de départ choisies par raisonnement, pas mesurées sur le trafic d'un vrai service : un émetteur qui répète deux fois une demande après un délai dépassé reste sous le seuil de rejeu ; un appareil dont l'horloge est fausse et qui essaie toutes les trente secondes atteint le seuil d'identité en dix minutes, et il est alors signalé avec sa raison principale. Réglez-les sur votre propre trafic : un seuil trop bas crie au loup.

**Coût, mesuré.** Sur un journal de 204 000 lignes, un appel prend moins de 2 millisecondes pour une fenêtre de 10 minutes (environ 1 500 lignes) et environ 180 millisecondes pour 24 heures (le journal entier).

**Limites.** Une identité nommée dans une preuve non acceptée est seulement prétendue : n'importe qui peut écrire un nom. Un attaquant qui change de nom à chaque tentative n'est pas signalé comme une identité ; il se voit dans le budget. Les lignes retirées par un élagage ou par une réparation d'horloge ne sont plus vues : veillez avant d'élaguer. Le compte des tentatives non écrites est tenu par heure, il couvre donc les heures que touche la fenêtre. La veille dit ce que montre le journal ; une signature ne se devine pas, ces signes parlent donc de pression et d'erreurs, pas d'une effraction.

## Depuis un autre langage

Toutes ces fonctions sont accessibles par le pont (voir [BRIDGE.fr.md](BRIDGE.fr.md)) : `checkHealth`, `upcomingExpirations`, `watchJournal`, `checkConfiguration` et `assertConfiguration` avec une référence de magasin, `explainReason` avec une raison ou un verdict.
