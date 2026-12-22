[English](README.md) · **Français**

# Noyau de confiance — implémentation native Python

Ce dossier contient le portage en Python du **noyau de confiance** de la bibliothèque. La référence reste la
version JavaScript du dossier `library/`. Ce portage rend exactement les mêmes verdicts, avec les mêmes
motifs et dans le même ordre de contrôle. Ce n'est pas une promesse écrite : c'est un essai que vous pouvez
relancer vous-même (voir plus bas).

## Ce que couvre ce portage

1. **Preuve d'origine, profil 1 (Ed25519)** : créer une identité (à partir d'une graine de 32 octets, ou au
   hasard), signer une preuve, la vérifier contre des clés épinglées. À graine, heure, durée et identifiant
   égaux, le jeton produit est identique, octet pour octet, à celui de la référence.
2. **Preuve d'origine, profil 2 (ML-DSA-65)** : créer une identité post-quantique, signer et vérifier.
   La clé publique est le DER SPKI de 1 974 octets, l'empreinte `kid` est le SHA-256 de ce DER, la signature
   fait 3 309 octets (mode pur, contexte vide). Cette vérification est **sans état**, comme `verifyPQ` dans la
   référence : elle ne consomme pas de reçu.
   **Profil 3 (ML-DSA-65 et Ed25519 ensemble, signature composite de la RFC 10073)** : `CompositeIdentity.generate`
   ou `from_private_key`, `sign_packet`, `CompositePin`, `verify_composite`. Une preuve, deux signatures sur les mêmes
   octets, acceptée seulement si les deux sont valides. Clé publique : 1 984 octets (ML-DSA-65 puis Ed25519),
   `kid` = SHA-256 de ces octets ; signature : 3 373 octets ; clé privée : les deux graines de 32 octets. Vérifié
   contre le vecteur d'essai officiel de la RFC 10073. Sans état, comme `verifyHybridPinned` dans la référence.
3. **Rejeu et horloge** (`Verifier`, `ReplayStore`) : une preuve acceptée n'est acceptée qu'une fois ; au
   second passage vous obtenez `refused` / `already_received`. L'heure de décision ne recule jamais : un recul
   de 30 secondes au plus est évalué à la dernière heure vue ; au-delà, une exception `ClockRewindError` est
   levée (c'est une anomalie, pas un verdict).
4. **Confiance distribuée** (`TrustRealm`) : appliquer des états signés par un quorum d'autorités, avec toutes
   les règles d'historique de la référence (identités fermées pour toujours, clés retirées qui ne reviennent
   pas, clé d'autorité interdite comme clé de travail, rôle et émetteur figés, retour en arrière, conflit à
   numéro égal, réapplication sans effet), puis vérifier les paquets « gérés ». Le royaume garde ses propres
   reçus et sa propre horloge, partagés entre l'application des états et la vérification des paquets.
5. **Audience gérée** : `managed_audience(realm, audience)`.
6. **Refus des clés Ed25519 faibles** : toute clé Ed25519 doit être encodée de façon canonique, être un point
   de la courbe et être d'ordre premier. Sans ce contrôle, la clé « point identité » permet à n'importe qui de
   fabriquer une signature valide sur n'importe quel message. Une clé faible lève `InputError` à l'épinglage ou
   dans la liste des autorités ; dans un état de confiance signé, elle donne `refused` / `invalid_trust_metadata`.
   Une clé faible héritée d'un ancien export n'est jamais reconnue comme valable.
7. **Sauvegarde de l'état** : `export_state()` et `import_state()` en JSON (reçus, horloge, clés épinglées,
   historique de confiance).

Trois états, qui ne se confondent jamais : `accepted`, `refused` (prouvé faux), `not_established` (inconnu).
Une preuve reçue, même hostile, ne lève jamais d'exception : elle donne un verdict. En revanche, une erreur
d'intégration (identifiant attendu invalide, heure invalide) lève `InputError`.

## Journal de traçabilité

L'implémentation de référence tient un journal de chaque verdict : une ligne par décision, chaque ligne chaînée à la
précédente par SHA-256, avec des points de contrôle signés par le détenteur du journal (voir `library/JOURNAL.fr.md`).
Ce port n'écrit pas de journal. Il vérifie un journal exporté par l'implémentation de référence :

- `verify_journal_export(exported, checkpoint, public_key)` vérifie un journal exporté, seul ou face à un point de contrôle signé et à la
  clé publique Ed25519 de son détenteur, que vous devez obtenir par un canal indépendant ;
- `read_checkpoint(token)` lit strictement un point de contrôle, sans vérifier sa signature.

La réponse prend l'un de trois états qui ne se confondent jamais : `intact` (le journal correspond au point de contrôle
signé), `broken` (une altération est prouvée, et le numéro de la première ligne fautive est donné) et `not_evaluated`
(rien de fiable à quoi comparer : pas de point de contrôle, ou un point de contrôle dont la signature n'est pas valide).
Une entrée qui n'est pas du tout un export de journal lève `InputError`. Les 31 cas de `library/vectors/journal-v1.json`
sont rejoués par les essais de ce port et donnent les mêmes réponses que l'implémentation de référence.

## Installation

Il faut Python 3.11 ou plus récent. La seule dépendance est `cryptography==51.0.1` (avec `cffi` et
`pycparser`), épinglée avec les empreintes SHA-256 de tous ses fichiers publiés :

```
python -m venv .venv
.venv\Scripts\python -m pip install --require-hashes -r requirements.txt
```

(Sous Linux ou macOS : `.venv/bin/python` au lieu de `.venv\Scripts\python`, ici et dans toutes les commandes plus bas.)

Ce portage n'est pas encore publié sur PyPI. Pour l'utiliser depuis votre propre projet, installer la même dépendance dans
l'environnement de votre projet, puis rendre le dossier `ports/python` visible de Python : soit donner son chemin complet dans la
variable d'environnement `PYTHONPATH`, soit copier le dossier `hua_proof` à côté de votre code. Ensuite, `import hua_proof` fonctionne.

## Exemple d'utilisation

```python
from hua_proof import Ed25519Identity, Verifier

# Sender side: the seed is a secret, to keep in a private location.
sender = Ed25519Identity.generate("atlas", "service")
token = sender.sign_packet(purpose="door-command", audience="lock-17", body=b"open:gate-2")

# Verifier side: pin the public key (32 bytes) once and for all.
verifier = Verifier()
verifier.add_pin("atlas", "service", sender.public_key)

expected = {"subject": "atlas", "role": "service", "purpose": "door-command", "audience": "lock-17"}
verdict = verifier.verify(token, expected)
print(verdict.status, verdict.reason)        # accepted verified
print(verifier.verify(token, expected).reason)  # already_received
```

Confiance distribuée :

```python
from hua_proof import TrustRealm

realm = TrustRealm("my-realm", [("authority-a", key_a), ("authority-b", key_b)], threshold=2)
realm.apply_snapshot([authority_a_token, authority_b_token])        # accepted / trust_updated
realm.verify_managed(packet, {"subject": "control-service", "role": "service",
                              "purpose": "command", "audience": "machine-17"})
```

Sauvegarde : `state = verifier.export_state()` donne un dictionnaire JSON ; `Verifier.import_state(state)`
le restaure (même chose pour `TrustRealm`). Rangez cet export dans un emplacement privé, et écrivez-le de façon
atomique (fichier temporaire puis renommage). **Restaurer un ancien export rouvre la fenêtre de rejeu** : c'est
la même exigence que pour la base SQLite de la référence (voir `library/SECURITY.fr.md`).

## Lancer les essais de conformité

Depuis ce dossier `ports/python` :

```
.venv\Scripts\python -m unittest discover -s tests -v
```

Les essais rejouent les 91 cas de `library/vectors/conformance-v1.json` (produits par la référence elle-même) :
3 signatures qui doivent être identiques octet pour octet, 20 vérifications avec un seul vérificateur partagé,
3 audiences gérées, 21 étapes de confiance avec un seul royaume, 6 cas ML-DSA-65, 17 vérifications de profil 3, 7 clés composites dont la moitié Ed25519 est faible, et 14 cas de clés faibles
(7 clés, chacune refusée à l'épinglage et dans un état de confiance). Ils vérifient aussi qu'une
sauvegarde puis une restauration conservent le refus du rejeu, qu'un recul d'horloge de 30 001 ms lève une
exception, que des jetons hostiles ne lèvent jamais d'exception, et ils comparent le traitement du JSON avec
Node (cet essai-là est sauté si Node n'est pas installé ; quand Node est installé, il demande Node.js 24.24 ou plus récent et les dépendances de la référence : lancer une fois `npm ci --ignore-scripts` dans le dossier `library`). Un essai témoin altère volontairement trois attentes
et vérifie que les trois écarts sont bien détectés.

Puis le contrôle croisé par la référence, qui demande Node.js 24.24 ou plus récent et les dépendances de la référence : lancer une fois `npm ci --ignore-scripts` dans le dossier `library` :

```
.venv\Scripts\python tools/make_port_output.py
cd ../../library
node --no-warnings tools/verify-port-output.mjs ../ports/python/out/port-output.json
```

La dernière ligne doit être « Tous les contrôles croisés réussis. ».

## Ce qui n'est pas couvert

Les parcours à état riche restent dans la référence. Depuis Python, utilisez le pont (`library/bin/bridge.mjs`)
pour :

- l'inscription en deux preuves et la délégation d'inscription par un service émetteur ;
- la présence WebAuthn ;
- l'attestation matérielle Android ;
- la récupération ;
- la bascule post-quantique d'un royaume (migration de la confiance distribuée vers ML-DSA-65) ;
- les artefacts et les médias ;
- le stockage SQLite protégé de la référence (ici, l'état vit en mémoire et c'est à vous de sauvegarder
  l'export).

## Écarts connus avec la référence

- `verify_pq` vérifie l'attendu et l'heure, et lève `InputError` s'ils sont invalides ; `verifyPQ` dans la
  référence ne les vérifie pas. Pour des entrées valides, les verdicts sont identiques.
- `Verifier.revoke(id)` rend inactives les clés de cette identité seulement : ce portage n'a pas la notion
  d'identités émises par une autre (la révocation en cascade de la référence reste dans le pont).
