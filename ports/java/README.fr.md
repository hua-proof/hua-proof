[English](README.md) · **Français**

# Implémentation Java du noyau de confiance

Ce dossier contient l'implémentation Java native du noyau de confiance de la bibliothèque (paquet
`org.huaproof`). Vous pouvez l'utiliser depuis Java, depuis Kotlin et sur Android. Elle rend
**exactement** les mêmes verdicts, avec les mêmes motifs et dans le même ordre de contrôle, que la référence
JavaScript du dossier `library/`. Ce n'est pas une promesse écrite : à chaque construction, elle rejoue les 91 cas de
`library/vectors/conformance-v1.json`, produits par la référence elle-même. La référence vérifie ensuite ce que le port
a signé.

## Ce qui est couvert

| Fonction | Classe | Équivalent dans la référence |
|---|---|---|
| Identité Ed25519 (depuis une graine de 32 octets, ou générée) | `Ed25519Identity` | `createIdentity`, clé PKCS#8 |
| Signature d'une preuve de profil 1, déterministe (mêmes graine, `id`, `now`, `ttlMs` : jeton identique à l'octet près) | `Ed25519Identity.sign` | `signPacket` |
| Vérification d'une preuve de profil 1 contre des clés épinglées, avec reçus anti-rejeu et horloge monotone | `Verifier.verify` | `verifyPacket` |
| Identité ML-DSA-65 (générée, ou reconstruite depuis sa graine) | `MlDsa65Identity` | `createMigrationIdentity` |
| Signature et vérification d'une preuve de profil 2 (ML-DSA-65 pur, contexte vide, SPKI de 1 974 octets, signature de 3 309 octets) | `MlDsa65Identity.sign`, `MlDsa65.verify` | `signPQ`, `verifyPQ` |
| Profil 3 : une preuve signée par ML-DSA-65 et Ed25519 ensemble (signature composite de la RFC 10073), acceptée seulement si les deux sont valides ; clé publique de 1 984 octets, signature de 3 373 octets, clé privée = les deux graines de 32 octets ; vérifié contre le vecteur d'essai officiel de la RFC 10073 | `Composite.Identity` (`generate`, `fromPrivateKey`, `sign`), `Composite.Pin`, `Composite.verify` | `createHybridIdentity`, `signHybridPacket`, `verifyHybridPinned` |
| Domaine de confiance : états signés par un quorum d'autorités, avec toutes les règles d'historique | `TrustRealm.applySnapshot` | `configureTrustRealm`, `applyTrustSnapshot`, `commitSnapshot` |
| Paquets « gérés » vérifiés contre l'état courant | `TrustRealm.verifyManaged`, `Ed25519Identity.signManaged` | `verifyManagedPacket`, `signManagedPacket` |
| Audience gérée | `TrustRealm.managedAudience` | `managedAudience` |
| Export et import de tout l'état en JSON | `exportState` / `importState` | base SQLite de la référence |

Les règles d'historique appliquées sont celles de la référence : identités fermées pour toujours, clés retirées qui
ne reviennent jamais, clés et identités d'autorité jamais utilisées comme charge de travail, rôle et émetteur
immuables, refus du retour en arrière, refus d'un état différent au même numéro (fourche), et réapplication
idempotente du même état.

Les trois états ne se confondent jamais : `accepted` (accepté), `refused` (prouvé faux) et `not_established`
(inconnu). Une preuve reçue, même hostile, ne lève jamais d'exception : elle donne toujours un verdict. En revanche,
une erreur d'usage de votre part (identifiant attendu invalide, heure négative, corps vide à la signature) lève une
`IllegalArgumentException`. Un recul de l'horloge de plus de 30 secondes lève une `IllegalStateException` : c'est une
erreur, pas un verdict. Un recul de 30 secondes au plus est évalué à la dernière heure déjà observée.

`Verifier` et `TrustRealm` sont sûrs entre plusieurs fils d'exécution : toutes leurs méthodes publiques sont
synchronisées. Une même preuve présentée en même temps par plusieurs fils n'est acceptée qu'une fois (c'est vérifié par
un essai).

## Clés publiques Ed25519 faibles

OpenSSL accepte de vérifier une signature avec n'importe quels 32 octets. Avec une clé « faible », par exemple le point
identité (`01 00…00`), n'importe qui peut fabriquer une signature valable sur n'importe quel message, sans clé privée.
Comme la référence (`library/src/ed25519-key.mjs`), le port n'admet une clé que si :

- son encodage est canonique (y < p, et pas de x = 0 avec le bit de signe) ;
- elle désigne un point de la courbe ;
- ce point est d'ordre premier ([L]·A = identité) et n'est pas l'identité. Les points d'ordre mixte, c'est-à-dire une
  vraie clé plus un point de torsion, sont donc refusés eux aussi.

Ce contrôle s'appuie sur `Ed25519.validatePublicKeyFull` de Bouncy Castle. Il s'applique partout où une clé Ed25519
entre :

- l'épinglage et la rotation d'un `Verifier` lèvent `IllegalArgumentException` ;
- les autorités d'un `TrustRealm` lèvent `IllegalArgumentException` ;
- une ligne d'un état de confiance signé donne le verdict `refused`/`invalid_trust_metadata`, jamais une exception ;
- un ancien export qui contiendrait une clé faible est refusé à l'import : elle n'est jamais reconnue.

Les 7 clés faibles de la section `weakKeys` des vecteurs sont refusées, et les clés authentiques des vecteurs sont
toutes admises.

## Journal de traçabilité

L'implémentation de référence tient un journal de chaque verdict : une ligne par décision, chaque ligne chaînée à la
précédente par SHA-256, avec des points de contrôle signés par le détenteur du journal (voir `library/JOURNAL.fr.md`).
Ce port n'écrit pas de journal. Il vérifie un journal exporté par l'implémentation de référence :

- `Journal.verifyExport(exportedJson, checkpoint, publicKey)` vérifie un journal exporté, seul ou face à un point de contrôle signé et à la
  clé publique Ed25519 de son détenteur, que vous devez obtenir par un canal indépendant ;
- `Journal.readCheckpoint(token)` lit strictement un point de contrôle, sans vérifier sa signature.

La réponse prend l'un de trois états qui ne se confondent jamais : `intact` (le journal correspond au point de contrôle
signé), `broken` (une altération est prouvée, et le numéro de la première ligne fautive est donné) et `not_evaluated`
(rien de fiable à quoi comparer : pas de point de contrôle, ou un point de contrôle dont la signature n'est pas valide).
Une entrée qui n'est pas du tout un export de journal lève une `IllegalArgumentException`. Les 31 cas de `library/vectors/journal-v1.json`
sont rejoués par les essais de ce port et donnent les mêmes réponses que l'implémentation de référence.

## Installation

Prérequis : un JDK 11 ou plus récent. La construction a été vérifiée avec le JDK 17 (Temurin 17.0.20.1). Le code compilé
vise le bytecode Java 11 (`--release 11`).

La seule dépendance est le fournisseur Bouncy Castle `bcprov-jdk18on`, en **version 1.87**. Il sert pour Ed25519 et pour
ML-DSA-65 (le JDK 17 ne connaît pas ML-DSA). Il est déjà placé dans `lib/`. Pour le télécharger vous-même depuis Maven
Central :

```
https://repo1.maven.org/maven2/org/bouncycastle/bcprov-jdk18on/1.87/bcprov-jdk18on-1.87.jar
https://repo1.maven.org/maven2/org/bouncycastle/bcprov-jdk18on/1.87/bcprov-jdk18on-1.87.jar.sha1
```

Empreintes vérifiées le 6 décembre 2026 contre les fichiers publiés à côté du jar :

- SHA-1 : `3cf2bbc1280a743fd3d4d7d556883c13e5d28be5` (identique au fichier `.sha1` publié)
- SHA-256 : `12d2d3dd82a9ec15e92ec7c7943ee64f6097c6dc12c07e984f1693b77565b9aa` (identique au fichier `.sha256` publié)
- Signature du jar : `jarsigner -verify` répond « jar verified ». Le certificat est celui de « Legion of the Bouncy
  Castle Inc. », émis par l'autorité de signature JCE d'Oracle.

Les scripts de construction refusent de compiler si l'empreinte SHA-256 du jar présent dans `lib/` diffère.

Le port utilise l'API légère de Bouncy Castle (`org.bouncycastle.crypto.*`). Il n'enregistre aucun fournisseur JCA
global, ce qui évite tout conflit sur Android. Il utilise `java.util.Base64` : sur Android, il faut donc l'API 26 ou plus.

## Construction et essai de conformité

Sous Windows (PowerShell) :

```
powershell -ExecutionPolicy Bypass -File build.ps1
```

Sous Linux, macOS ou Git Bash :

```
sh build.sh
```

Les fichiers compilés vont dans le dossier `hua-proof/java-out` du dossier temporaire (`%TEMP%` sous Windows, `/tmp` ailleurs). Vous pouvez donner un
autre dossier en paramètre. Les étapes qui utilisent Node.js demandent la version 24.24 ou plus récente et les dépendances de la référence : lancer une fois `npm ci --ignore-scripts` dans le dossier `library`. Le script fait, dans l'ordre :

1. Il vérifie l'empreinte SHA-256 du jar Bouncy Castle.
2. Il compile la bibliothèque (avertissements traités comme des erreurs) et produit `huaproof.jar` dans le dossier de sortie. Le portage n'est pas encore publié sur Maven Central : pour l'utiliser depuis votre propre projet, mettre ce jar et `lib/bcprov-jdk18on-1.87.jar` dans le chemin des classes (`javac -cp` et `java -cp`).
3. Si Node.js est présent, il génère des cas « différentiels » avec `tools/differential.mjs`. Ce sont environ
   860 jetons hostiles ou limites (en-têtes avec clés en double, UTF-8 invalide, JSON non canonique, nombres
   fractionnaires, mutations aléatoires, états de confiance déformés…). Leurs verdicts sont calculés par la référence
   elle-même.
4. Il lance `TestRunner`. Ce banc rejoue les 91 cas de conformité (dont les 14 cas de clés faibles et les 24 cas du profil 3), dans l'ordre et avec un seul vérificateur et un seul
   domaine partagés. Il fait ensuite les essais propres au port : export puis import, horloge, concurrence, usages
   fautifs, ML-DSA-65. Enfin, il compare les cas différentiels à la référence. Il s'arrête avec le code 1 au premier
   écart.
5. Il lance `PortOutput`, qui écrit `out/port-output.json` au format de `ports/CONTRACT.fr.md`.
6. Si Node.js est présent, il fait vérifier cette sortie par la référence :
   `node --no-warnings tools/verify-port-output.mjs ../ports/java/out/port-output.json`, lancé depuis `library/`.

Ces contrôles ont été vus en échec avant d'être crus. Avec le contrôle des clés faibles neutralisé dans une copie du port, le banc rend 70/91 et le code 1 (mesuré le 22 décembre 2026 : les 14 cas de clés faibles et les 7 clés composites à moitié Ed25519 faible échouent). Avec un vecteur falsifié, le banc rend le code 1. Avec un jeton
de sortie altéré, le contrôle croisé de la référence rend le code 1. Avec un verdict différentiel falsifié, le banc
rend aussi le code 1.

## Utilisation depuis Java

```java
import org.huaproof.*;

// Sign (device side)
Ed25519Identity device = Ed25519Identity.fromSeed("device-a", "installation", seed32); // or Ed25519Identity.generate(...)
String token = device.sign("telemetry", "control-room", body);                           // now, 300 000 ms, random nonce

// Verify (service side), with anti-replay receipts and a monotonic clock
Verifier verifier = new Verifier();
verifier.pin("device-a", "installation", device.publicKey(), true);
Verdict v = verifier.verify(token, new Expected("device-a", "installation", "telemetry", "control-room"),
    System.currentTimeMillis());
if (v.isAccepted()) { byte[] data = v.proof.body(); }  // otherwise v.status and v.reason give the exact reason
verifier.revoke("device-a");                            // its later proofs: refused/inactive_signer

// Persist the state (receipts, clock, pinned keys): atomic write into a private location
String saved = verifier.exportState();
Verifier restored = Verifier.importState(saved);

// Trust realm managed by a quorum of authorities
TrustRealm realm = new TrustRealm("conformance-realm",
    java.util.Arrays.asList(new TrustRealm.Authority("authority-a", rawA), new TrustRealm.Authority("authority-b", rawB)),
    2, 900_000, 1);
Verdict applied = realm.applySnapshot(snapshotTokens, now);     // trust_updated, trust_already_current, or a refusal
String cmd = controlService.signManaged("conformance-realm", "machine-17", "command", body, now, 300_000, null);
Verdict managed = realm.verifyManaged(cmd, new Expected("control-service", "service", "command", "machine-17"), now);

// Profile 2: ML-DSA-65
MlDsa65Identity pq = MlDsa65Identity.generate("pq-service", "service");
String pqToken = pq.sign("door-command", "lock-17", body);
MlDsa65.Pin pin = new MlDsa65.Pin("pq-service", "service", pq.publicKeySpki());
Verdict pv = MlDsa65.verify(pqToken, kid -> kid.equals(pin.kid) ? pin : null,
    new Expected("pq-service", "service", "door-command", "lock-17"), now);      // stateless, like verifyPQ
// with receipts and clock: verifier.pinMlDsa65(...), then verifier.verifyMlDsa65(...)
```

## Utilisation depuis Kotlin

L'API publique est en Java simple : pas d'exception vérifiée, et des interfaces à une seule méthode pour les recherches
de clé. Elle s'utilise donc directement depuis Kotlin :

```kotlin
import org.huaproof.*

val verifier = Verifier()
verifier.pin("device-a", "installation", devicePublicKey, true)
val v = verifier.verify(token, Expected("device-a", "installation", "telemetry", "control-room"), System.currentTimeMillis())
when (v.status) {
    Verdict.ACCEPTED -> handle(v.proof.body())
    Verdict.REFUSED -> log("refused: ${v.reason}")
    else -> log("not established: ${v.reason}")
}
val pin = MlDsa65.Pin("pq-service", "service", spki)
val pv = MlDsa65.verify(pqToken, { kid -> if (kid == pin.kid) pin else null }, expected, now)
```

Sur Android, ajoutez `bcprov-jdk18on-1.87.jar` et `huaproof.jar` aux dépendances du module
(`implementation(files("libs/..."))`). Stockez les exports d'état dans le stockage privé de l'application, par
remplacement atomique d'un fichier. Ne stockez jamais une graine privée en clair : gardez-la dans un coffre matériel,
ou chiffrez-la avec une clé de l'Android Keystore.

**Limite de vérification, dite franchement** : l'exemple Kotlin et l'intégration Android n'ont pas été compilés ni
exécutés ici. Aucun compilateur Kotlin ni aucun appareil Android n'était disponible sur la machine de construction.
Seule la partie Java a été prouvée : compilation en bytecode Java 11 et exécution sur le JDK 17.

## Persistance : ce qu'il faut savoir

- `exportState()` ne contient aucun secret : clés publiques, reçus, horloge et historique de confiance. Les graines
  privées ne sortent que par `exportSeed()`, à appeler seulement pour les ranger dans un coffre.
- Restaurer un ancien export **rouvre la fenêtre de rejeu** : une preuve déjà consommée redevient acceptable tant
  qu'elle n'a pas expiré. C'est la même exigence que pour la base SQLite de la référence (voir
  `library/SECURITY.fr.md`). Écrivez toujours le dernier état, de façon atomique, dans un emplacement privé.
- L'import refuse tout état incohérent (champ inconnu, nombre non entier, clé en double, état d'un autre domaine) avec
  une `IllegalArgumentException`.

## Ce qui n'est pas couvert (utilisez le pont)

Les parcours à état riche restent dans la référence. Vous y accédez depuis Java ou Kotlin par le pont
`library/bin/bridge.mjs` :

- l'inscription en deux preuves ;
- la présence WebAuthn ;
- l'attestation matérielle Android ;
- la récupération et les autorités de récupération (`recoveryAuthorities`) ;
- le remplacement des autorités d'un domaine (`replaceTrustAuthorities`) ;
- la bascule post-quantique d'un domaine (migration, plan, coupure, suspension d'urgence) ;
- les artefacts et les médias ;
- la signature par un fournisseur externe (`signPacketWithProvider`, `signPQWithProvider`) ;
- les fichiers de clés privées chiffrés.

Différence de forme sans effet sur les verdicts : la référence garde l'état dans SQLite. Ce port le garde en mémoire,
avec export et import JSON, comme le prévoit `ports/CONTRACT.fr.md`. Un objet `TrustRealm` porte un seul domaine. Une
vérification gérée vise donc toujours ce domaine, et le motif `unknown_trust_realm` ne peut pas se produire.

Ajout propre au port, sans équivalent direct dans la référence : `Verifier.verifyMlDsa65` applique au profil 2 les
contrôles de `verifyPQ`, puis les reçus et l'horloge, avec le motif `verified`. Une clé ML-DSA-65 révoquée y est traitée
comme absente (`not_established`/`unknown_signer`), comme le fait la référence quand une clé quitte son annuaire.

## Fichiers

- `src/main/java/org/huaproof/` : la bibliothèque (`Json`, `Codec`, `ProofV1`, `MlDsa65`, `Composite`, `Ed25519Identity`,
  `MlDsa65Identity`, `Verifier`, `TrustRealm`, `ReplayState`, `Expected`, `Proof`, `Verdict`).
- `src/test/java/org/huaproof/` : `TestRunner` (banc d'essai), `ConformanceSuite` (les 91 cas),
  `Differential` (cas calculés par la référence), `PortOutput` (sortie pour le contrôle croisé).
- `tools/differential.mjs` : générateur des cas différentiels. Il lit la référence sans la modifier.
- `lib/bcprov-jdk18on-1.87.jar` : Bouncy Castle, empreintes ci-dessus.
- `out/port-output.json` : dernière sortie vérifiée par la référence.
