[English](README.md) · **Français**

# HuaProof pour C# (.NET)

Ce dossier contient l'implémentation native en C# du **noyau de confiance** de la bibliothèque. Elle rend
exactement les mêmes verdicts et les mêmes motifs que l'implémentation de référence en JavaScript
(`library/`), dans le même ordre de contrôle. Ce n'est pas une simple promesse : vous pouvez le vérifier
vous-même avec les commandes ci-dessous. Elle rejoue les 91 cas communs de `library/vectors/conformance-v1.json`,
puis la référence vérifie ce que le portage a signé.

## Ce que couvre ce portage

1. **Preuve d'origine Ed25519 (profil 1)**. Vous pouvez créer une identité à partir d'une graine de
   32 octets ou en générer une, signer des paquets `hua-proof-v1` et les vérifier contre des clés
   épinglées. La signature est déterministe : une même graine avec les mêmes entrées (identifiant `Id`,
   heure `Now`, durée `TtlMs`) donne un jeton identique à l'octet près à celui de la référence.
2. **Preuve d'origine ML-DSA-65 (profil 2)**. Vous pouvez générer une identité, ou la recréer à partir de sa
   graine, puis signer et vérifier des paquets `hua-proof-v2`. La clé publique est le DER SPKI de
   1 974 octets, l'empreinte `kid` est le SHA-256 de ce DER, et la signature fait 3 309 octets, en mode pur
   avec un contexte vide.
   **Profil 3 (ML-DSA-65 et Ed25519 ensemble, signature composite de la RFC 10073)** : `CompositeIdentity.Generate` ou
   `FromPrivateKey`, `SignPacket`, `CompositePin`, `Composite.Verify`. Une preuve, deux signatures sur les mêmes octets,
   acceptée seulement si les deux sont valides. Clé publique : 1 984 octets (ML-DSA-65 puis Ed25519), `kid` = SHA-256
   de ces octets ; signature : 3 373 octets ; clé privée : les deux graines de 32 octets. Vérifié contre le vecteur
   d'essai officiel de la RFC 10073. Sans état, comme `verifyHybridPinned` dans la référence.
3. **Vérificateur avec état (`Verifier`)**. Il garde les clés épinglées, les reçus contre le rejeu et une
   horloge qui ne recule jamais. Une preuve acceptée est consommée : un second passage donne
   `refused`/`already_received`. Un recul d'horloge de 30 secondes au plus est évalué à la dernière heure
   observée. Au-delà, l'appel lève une exception. Le vérificateur peut être utilisé depuis plusieurs fils
   d'exécution à la fois.
4. **Confiance distribuée (`TrustRealm`)**. Il applique des états signés par un quorum d'autorités, avec
   toutes les règles d'historique de la référence : sujets fermés pour toujours, clés retirées, clés
   d'autorité jamais acceptées comme clés de travail, rôle et émetteur immuables, retour en arrière, fourche
   et idempotence. Il vérifie aussi les paquets « gérés ». L'application des états et la vérification des
   paquets partagent la même horloge et les mêmes reçus, comme dans la référence.
5. **Audience gérée** : `ManagedAudience.Of(realm, audience)`.
6. **Persistance** : `ExportState()` et `ImportState(json)` sauvegardent et restaurent tout l'état en JSON.

Le contrôle JSON canonique reproduit `JSON.stringify` octet par octet. Les nombres doivent être des
entiers sûrs, de 0 à 2^53-1, sans fraction ni exposant. L'en-tête doit être exactement
`{"alg","typ","kid"}`, dans cet ordre. Un jeton hostile ne lève jamais d'exception : il reçoit un verdict.
Une erreur d'usage de votre part (identifiant attendu invalide, heure invalide, clé mal formée) lève une
`ArgumentException`.

Chaque verdict est un `Verdict(Status, Reason, Proof?, Sequence?, ExpiresAt?)`. Il prend l'un de trois
états qui ne se confondent jamais :
- `accepted` : prouvé vrai ;
- `refused` : prouvé faux ;
- `not_established` : inconnu.

## Journal de traçabilité

L'implémentation de référence tient un journal de chaque verdict : une ligne par décision, chaque ligne chaînée à la
précédente par SHA-256, avec des points de contrôle signés par le détenteur du journal (voir `library/JOURNAL.fr.md`).
Ce port n'écrit pas de journal. Il vérifie un journal exporté par l'implémentation de référence :

- `Journal.VerifyExport(exportedJson, checkpoint, publicKey)` vérifie un journal exporté, seul ou face à un point de contrôle signé et à la
  clé publique Ed25519 de son détenteur, que vous devez obtenir par un canal indépendant ;
- `Journal.TryReadCheckpoint(token)` lit strictement un point de contrôle, sans vérifier sa signature.

La réponse prend l'un de trois états qui ne se confondent jamais : `intact` (le journal correspond au point de contrôle
signé), `broken` (une altération est prouvée, et le numéro de la première ligne fautive est donné) et `not_evaluated`
(rien de fiable à quoi comparer : pas de point de contrôle, ou un point de contrôle dont la signature n'est pas valide).
Une entrée qui n'est pas du tout un export de journal lève une `ArgumentException`. Les 31 cas de `library/vectors/journal-v1.json`
sont rejoués par les essais de ce port et donnent les mêmes réponses que l'implémentation de référence.

## Installation

- Cible : `net10.0` (.NET 10, pris en charge par Microsoft jusqu'au 14 novembre 2028). .NET 8 et .NET 9 ne sont pas
  visés : leur support a pris fin le 10 novembre 2026. Un essai de la bibliothèque échoue si une cible n'est plus prise en charge.
- Une seule dépendance, à version fixe : `BouncyCastle.Cryptography` **2.7.0**. Elle fournit Ed25519 et
  ML-DSA-65.
- Les versions exactes sont figées dans les fichiers `packages.lock.json` (`RestorePackagesWithLockFile`).

Le portage n'est pas encore publié sur NuGet. Dans le fichier de votre projet, le référencer depuis le dépôt source :

```xml
<ProjectReference Include="/path/to/ports/csharp/src/HuaProof/HuaProof.csproj" />
```

Par défaut, les sorties de compilation vont dans `ports/csharp/artifacts`. Sous Windows, choisissez un
chemin court pour éviter les limites de longueur de chemin, par exemple
`--artifacts-path C:\hua-proof\dotnet-csharp`. Vous pouvez aussi définir la variable d'environnement `HUA_PROOF_ARTIFACTS`.

## Utilisation

```csharp
using HuaProof;

// Sign (profile 1). Keep the seed in private storage, never in a log.
var service = Ed25519Identity.FromSeed("control-service", "service", seed32Bytes);
string token = service.SignPacket(new SignOptions("door-command", "lock-17", body) { TtlMs = 60_000 });

// Verify, with pinning, replay and clock
var verifier = new Verifier();
verifier.Pin("control-service", "service", service.PublicKey);       // raw 32-byte key
Verdict v = verifier.VerifyPacket(token, new Expected("control-service", "service", "door-command", "lock-17"),
                                  DateTimeOffset.UtcNow.ToUnixTimeMilliseconds());
if (v.IsAccepted) { /* v.Proof.Body ... */ }
verifier.Revoke("control-service");                                   // later proofs: inactive_signer

// Distributed trust
var realm = new TrustRealm("my-realm", new[] { new TrustAuthority("authority-a", keyA), new TrustAuthority("authority-b", keyB) },
                           threshold: 2, maxAgeMs: 900_000, minSequence: 1);
Verdict update = realm.ApplySnapshot(authorityTokens, now);           // trust_updated, trust_rollback, ...
string managed = service.SignManagedPacket("my-realm", new SignOptions("command", "machine-17", body));
Verdict r = realm.VerifyManagedPacket(managed, new Expected("control-service", "service", "command", "machine-17"), now);

// Profile 2 (ML-DSA-65), stateless verification like verifyPQ in the reference
var pq = MlDsa65Identity.Generate("port-pq", "service");
string pqToken = pq.SignPacket(new SignOptions("door-command", "lock-17", body));
Verdict vpq = MlDsa65.Verify(pqToken, new[] { pq.Pin }, new Expected("port-pq", "service", "door-command", "lock-17"), now);

// Persistence: write the export atomically (temporary file, then rename) into a private folder.
string state = verifier.ExportState();
var restored = Verifier.ImportState(state);
```

**Attention : la restauration d'un ancien export rouvre la fenêtre de rejeu.** C'est la même exigence que
pour la base SQLite de la référence (`library/SECURITY.fr.md`). Gardez toujours le dernier état, stockez-le de
façon privée et atomique, et ne revenez jamais à un état plus ancien.

## Lancer l'essai de conformité

Depuis `ports/csharp` (l'étape 3 demande Node.js 24.24 ou plus récent et les dépendances de la référence : lancer une fois `npm ci --ignore-scripts` dans le dossier `library`) :

```bash
# 1. Tests (91 shared cases, the RFC 10073 vector, 110 differential cases, 12 edge keys, persistence, clock, concurrency, robustness)
dotnet test tests/HuaProof.Tests.csproj -f net10.0

# 2. Port output: writes out/port-output.json
dotnet run --project port-output/PortOutput.csproj
# 3. Cross-check by the reference (from the library folder)
cd ../../library
node --no-warnings tools/verify-port-output.mjs ../ports/csharp/out/port-output.json
```

Les tests trouvent les vecteurs dans `library/vectors/conformance-v1.json` en remontant les dossiers. Vous
pouvez aussi indiquer le chemin avec la variable `HUA_PROOF_CONFORMANCE_VECTORS`.

Le fichier `tests/differential-vectors.json` contient des cas hostiles supplémentaires : en-têtes et corps
JSON non canoniques, base64url avec bits de fin, ordre des contrôles, règles du corps des états, recul
d'horloge. Leurs verdicts sont **produits par la référence elle-même**. Pour les régénérer :
`node --no-warnings tools/make-differential-vectors.mjs`, depuis `ports/csharp`.

## Ce qui n'est pas couvert (utilisez le pont)

Les parcours à état riche restent dans la référence. Vous y accédez depuis C# par le pont
`library/bin/bridge.mjs` : un processus enfant local, avec un objet JSON par ligne. Ce portage ne couvre pas :

- l'inscription en deux preuves (`approveEnrollment`, `enrollFromProofs`) et les émetteurs d'entités ;
  `Verifier.Revoke` ne révoque donc pas en cascade les entités émises par l'identité révoquée ;
- la présence WebAuthn et l'attestation matérielle Android ;
- la récupération (autorités de récupération, `recoveryThreshold`) et le remplacement d'autorités
  (`replaceTrustAuthorities`) ;
- la bascule post-quantique des domaines (migration, suspension d'urgence) et la vérification avec état
  (rejeu) des preuves de profil 2 ; comme `verifyPQ`, `MlDsa65.Verify` est sans état ;
- les manifestes d'artefacts, les engagements de médias et la distribution des états ;
- l'export de fichiers de clés privées chiffrés.

## Différences assumées avec la référence (des renforcements)

- **Clés Ed25519 faibles (règle commune, pas un écart).** Le portage applique la règle de la référence
  (`library/src/ed25519-key.mjs`) : une clé doit être l'encodage canonique d'un point de la courbe, d'ordre
  premier, et différent du point identité. Une clé faible est traitée ainsi :
  - à l'épinglage (`Verifier.Pin`) et dans les autorités d'un `TrustRealm`, elle lève une `ArgumentException` ;
  - dans une ligne d'un état signé par le quorum, elle donne `refused`/`invalid_trust_metadata`, jamais une
    exception ;
  - dans un ancien état exporté, elle est restaurée mais jamais reconnue : épinglée, elle donne
    `refused`/`invalid_signature` ; dans un état de confiance, elle n'est pas une épingle
    (`not_established`/`unknown_signer`).

  Le contrôle repose sur `Ed25519.ValidatePublicKeyFull` de Bouncy Castle. Il donne le même résultat que la
  référence sur les 7 cas `weakKeys` et sur 12 clés limites supplémentaires.
- **Expectation contrôlée au profil 2.** `MlDsa65.Verify` contrôle l'expectation et l'heure, et lève une
  exception si elles sont invalides. C'est la règle du contrat pour les erreurs d'usage.
- **Un identifiant, une clé.** `Verifier.Pin` refuse un identifiant ou une clé déjà épinglés. C'est la même
  règle que la contrainte d'unicité de la base de la référence.
