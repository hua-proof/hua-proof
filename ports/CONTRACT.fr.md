[English](CONTRACT.md) · **Français**

# Contrat commun des implémentations natives

La bibliothèque de référence (JavaScript, dossier `library/`) est complète. Les implémentations natives (Python, Java, C#, Go, Rust) portent son **noyau de confiance**. Elles doivent rendre exactement les mêmes verdicts et les mêmes motifs que la référence. Ce n'est pas une promesse écrite : c'est un essai exécuté. Chaque implémentation rejoue les 91 cas de `library/vectors/conformance-v1.json`, produits par la référence elle-même, puis la référence vérifie ce que l'implémentation a signé (`node library/tools/verify-port-output.mjs`).

## Ce que porte le noyau

1. **Preuve d'origine, profil 1 (Ed25519)** : signer et vérifier `hua-proof-v1`, au format décrit dans `library/FORMAT.fr.md`.
2. **Preuve d'origine, profil 2 (ML-DSA-65)** : signer et vérifier `hua-proof-v2`, au format décrit dans `library/AGILITY.fr.md`. La clé publique est le DER SPKI de 1 974 octets ; l'empreinte `kid` est le SHA-256 de ce DER ; la signature fait 3 309 octets, en mode pur, avec un contexte vide.
3. **Preuve d'origine, profil 3 (ML-DSA-65 et Ed25519 ensemble)** : signer et vérifier `hua-proof-v3`, au format décrit dans `library/AGILITY.fr.md` : la signature composite de la RFC 10073 (id-MLDSA65-Ed25519-SHA512) sur le représentant RFC 10073 du paquet, avec le contexte d'application `hua-proof-v3`. La clé publique fait 1 984 octets (la clé ML-DSA-65 de 1 952 octets, puis la clé Ed25519 de 32 octets) ; l'empreinte `kid` est le SHA-256 de ces 1 984 octets ; la signature fait 3 373 octets (3 309 puis 64). Une preuve n'est acceptée que si les deux signatures sont valides ; tout jeton qui n'est pas une preuve de profil 3 rend `refused`/`malformed`. La vérification est sans état, comme `verifyHybridPinned` : l'hôte garde le contrôle du rejeu.
4. **Rejeu et horloge** : une preuve acceptée est consommée une seule fois par (sujet, audience, identifiant) jusqu'à son expiration. L'heure de décision ne recule jamais. Un recul de 30 secondes au plus est évalué à la dernière heure observée. Au-delà, c'est une erreur, et non un verdict.
5. **Confiance distribuée (profil 1)** : appliquer des états signés par un quorum d'autorités épinglées (`library/TRUST-MANAGED.fr.md`), avec toutes les règles d'historique, et vérifier les paquets « gérés » contre l'état courant.
6. **Audience gérée** : `managed-v1:` suivi du SHA-256 en base64url sans remplissage du JSON `[realm,audience]`.
7. **Clés faibles refusées** : une clé publique Ed25519 n'est admise que si elle est l'encodage canonique d'un point d'ordre premier (y < p, pas de bit de signe avec x = 0, point de la courbe, différent de l'identité, [L]·A = identité). Épingler une clé faible, ou la donner comme autorité, lève une erreur ; un état de confiance signé qui en contient une rend `refused`/`invalid_trust_metadata` ; une clé faible héritée d'un ancien export n'est jamais reconnue. Section `weakKeys` des vecteurs : deux cas par clé. Une clé composite dont la moitié Ed25519 est faible n'est jamais épinglée non plus (section `composite.weakKeys` : un cas par clé).

Les parcours à état riche restent dans la référence, accessibles depuis n'importe quel langage par le pont (`library/bin/bridge.mjs`) : inscription en deux preuves, présence WebAuthn, attestation matérielle Android, récupération, bascule post-quantique, magasin de clés du profil 3 (inscription, rotation, fichier de clé chiffré), artefacts et médias.

## Règles exactes (identiques à la référence)

- **Identifiants** (sujet, but, audience, espace) : 1 à 128 caractères ASCII, le premier alphanumérique, puis des alphanumériques ou `. _ : / @ -`. Les rôles possibles sont `service`, `installation`, `device` et `agent`.
- **base64url canonique** : alphabet `A-Z a-z 0-9 - _`, sans remplissage, longueur décodée dans les bornes, et le réencodage doit redonner exactement le texte reçu.
- **JSON canonique** : les octets reçus doivent être exactement la sérialisation compacte du JavaScript (`JSON.stringify`) de la valeur décodée. L'en-tête est l'objet `{"alg":…,"typ":…,"kid":…}` dans cet ordre. Les nombres sont des entiers sûrs (0 à 2^53-1), sans fraction ni exposant.
- **Vérification d'une preuve, dans cet ordre** : lecture stricte (sinon `refused`/`malformed`, ou `unsupported_profile_or_malformed` au profil 2), puis clé inconnue (`not_established`/`unknown_signer`), signataire inactif (`refused`/`inactive_signer`), signature fausse (`refused`/`invalid_signature`), identité ou rôle différents de la clé épinglée ou de l'attendu (`refused`/`unexpected_identity`), but ou audience (`refused`/`wrong_context`), puis fenêtre de validité (`refused`/`outside_validity_window`) : refus si `now >= expiresAt` ou si `issuedAt > now + 30000`. Une preuve acceptée (`accepted`/`verified`) est ensuite consommée ; un second passage donne `refused`/`already_received`.
- **Confiance distribuée** : l'ordre des contrôles et les motifs sont ceux de `commitSnapshot` et `signedByRoster` dans `library/src/trust.mjs`, et de `trustState` et `assessManaged` pour les paquets gérés.
- **Trois états** : `accepted`, `refused` (prouvé faux) et `not_established` (inconnu). Ils ne se confondent jamais.
- Une erreur d'usage de l'intégrateur (identifiant attendu invalide, heure invalide) lève une exception. Une preuve reçue, même hostile, ne lève jamais d'exception : elle donne un verdict.

## État et persistance

Chaque implémentation garde son état (reçus, horloge, historique de confiance) en mémoire et peut l'exporter ou le réimporter en JSON. L'hôte doit stocker cet export dans un emplacement privé, de façon atomique. Restaurer un ancien export rouvre la fenêtre de rejeu : c'est la même exigence que pour la base SQLite de la référence (voir `library/SECURITY.fr.md`).

## Sortie attendue de chaque essai

Chaque implémentation écrit `ports/<langage>/out/port-output.json` :

```json
{"language":"…","conformance":{"passed":91,"failed":0},
 "ed25519":{"signing":["<token of case 1>","<case 2>","<case 3>"]},
 "mldsa65":{"id":"…","role":"service","publicKey":"<SPKI base64url>","token":"…","expected":{…},"now":…},
 "composite":{"id":"…","role":"service","publicKey":"<1,984 bytes base64url>","token":"…","expected":{…},"now":…},
 "managed":{"token":"…","expected":{"subject":"control-service","role":"service","purpose":"command","audience":"machine-17"},"now":1800000000100}}
```

## État vérifié

Les cinq implémentations (`python`, `java`, `csharp`, `go`, `rust`) rejouent les 91 cas et passent les 50 contrôles croisés de la référence (10 par port, dont la preuve de profil 3 signée par le port, puis chacune de ses moitiés altérée) : `npm run conformance` depuis `library/`. Après toute régénération des vecteurs (`npm run vectors`), relancer chaque port : les jetons non déterministes changent, les verdicts restent identiques.
