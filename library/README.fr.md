[English](README.md) · **Français**

<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="assets/logo/hua-proof-logo-dark.svg">
    <img src="assets/logo/hua-proof-logo.svg" alt="HUA Proof" width="340">
  </picture>
</p>

# HUA Proof — bibliothèque d'identité vérifiable — version candidate 0.5.0-rc.2

Une bibliothèque pour **n'importe quel système qui doit savoir à qui il parle**. Deux systèmes liés se vérifient l'un l'autre : un centre de contrôle et une machine, un serveur et un téléphone, une application et un capteur, un service et un agent. Chacun garde sa propre clé, de préférence dans un objet physique : la puce sécurisée d'un téléphone Android, le TPM d'un ordinateur, le Secure Enclave d'un appareil Apple, une clé de sécurité FIDO2, un module matériel de sécurité (HSM). Aucun des deux ne croit un message sur parole. Chacun vérifie qui l'a signé, pour qui, dans quel but et à quel moment, avec la configuration qu'il tient lui-même.

C'est une bibliothèque, pas un service : rien à démarrer, aucun compte, aucun serveur central. Elle ne dépend d'aucun autre produit. Elle a été créée par Richard Kaboré et elle est sous licence Apache 2.0 (voir [LICENSE](LICENSE) et [NOTICE](NOTICE)) : chacun peut l'utiliser, y compris dans un projet commercial.

## Ce que la bibliothèque garantit

Chaque vérification rend l'un de **trois états**, qui ne se confondent jamais :

- `accepted` : prouvé. La bonne clé, approuvée, a signé exactement ces octets pour ce contexte, dans la fenêtre permise, une seule fois.
- `refused` : prouvé faux. Signature fausse, mauvais destinataire, rejeu, état ancien, etc.
- `not_established` : inconnu. Signataire jamais approuvé, état de confiance périmé, etc. L'inconnu n'est jamais présenté comme un succès ni comme un faux.

Les briques, toutes testées :

| Brique | Ce qu'elle apporte |
| --- | --- |
| Preuve d'origine | Paquet signé Ed25519 (profil 1), ML-DSA-65 post-quantique (profil 2), ou les deux à la fois (profil 3, signature composite de la RFC 10073 : acceptée seulement si les deux signatures sont valides), lié au sujet, au rôle, au but, au destinataire et au temps ; accepté une seule fois. |
| Inscription | Un nouvel appareil n'entre qu'avec deux preuves : l'approbation d'un service déjà reconnu et la preuve qu'il possède sa clé. |
| Confiance distribuée | Les autorités publient l'état « qui est reconnu » par quorum (au moins deux signatures indépendantes) ; révocation, clôture définitive, refus des retours en arrière. |
| Systèmes liés | Commandes, accusés et micrologiciels signés et vérifiés dans les deux sens, contre l'état de confiance courant. |
| Objets physiques | Attestation matérielle avec quatre profils : Android Keystore, TPM 2.0, Apple App Attest, FIDO2 (clés de sécurité, Windows Hello). Signature par un composant externe (HSM, élément sécurisé) au moyen d'un rappel, sans que la clé privée entre jamais dans la bibliothèque. |
| Présence | Confirmation locale WebAuthn liée à l'action exacte et à l'appareil inscrit. |
| Récupération | Remplacement d'un appareil perdu par un quorum de récupération distinct, avec preuve de possession de la nouvelle clé ; l'ancienne clé ne participe jamais. Disponible avant et après la bascule post-quantique. |
| Bascule post-quantique | Passage planifié d'Ed25519 à ML-DSA-65 sans changer les identités, sans retour possible à l'ancien profil, avec arrêt d'urgence. |
| Provenance | Manifestes signés d'artefacts (micrologiciel, application) et chaînes d'octets signées de médias issus d'un appareil. |
| Traçabilité | Un journal chaîné par empreintes de chaque verdict : qui a parlé à qui, pour quoi, quand, avec quel résultat, sans jamais garder le contenu. Des points de contrôle signés permettent à un tiers de le vérifier, avec trois états : intact, rompu, non évalué. |

## Installer dans votre projet

Ce qu'il faut : Node.js 24.24 ou plus récent. Rien d'autre : la base de données (SQLite) est celle que Node.js contient déjà.

L'installer depuis le registre npm :

```bash
npm install hua-proof
```

Cinq choses à savoir avant le premier lancement :

- **Modules ES uniquement.** Vos fichiers utilisent `import` (mettre `"type": "module"` dans votre `package.json`, ou les nommer `.mjs`). Depuis un fichier CommonJS, `require('hua-proof')` échoue ; écrire `await import('hua-proof')` à la place.
- **Un avertissement au démarrage peut apparaître.** Node.js 24.24.0 n'en affiche aucun. Une autre version peut afficher `ExperimentalWarning: SQLite is an experimental feature` : elle donne encore cette étiquette à la base SQLite intégrée. Rien n'est cassé ; `node --no-warnings` le masque.
- **Un Node.js plus ancien est refusé.** Avec un Node.js plus ancien que 24.24, `npm install hua-proof` s'arrête sur `No matching version found for hua-proof@*` (`ETARGET`) : tant que chaque version publiée est une version candidate, npm n'en trouve aucune qu'il puisse installer sur ce Node.js. Demandé par sa version exacte, le paquet s'installe avec un avertissement (`EBADENGINE`) ; la bibliothèque refuse ensuite de se charger et dit quelle version il lui faut, au lieu de marcher à moitié. Mettez d'abord Node.js à jour.
- **TypeScript.** Les types sont livrés avec le paquet (`index.d.ts`, `browser.d.ts`). Votre projet a aussi besoin des types de Node.js : `npm install --save-dev @types/node`, et `"types": ["node"]` dans les `compilerOptions` de votre `tsconfig.json` (les versions récentes de TypeScript ne les chargent plus d'elles-mêmes).
- **Navigateur.** Avec un outil d'assemblage, importer `hua-proof/browser`. Sans, servir tel quel le fichier `node_modules/hua-proof/src/browser.mjs` : il n'importe rien.

Pour contrôler l'installation, copier l'exemple de la section 1 ci-dessous dans un fichier et le lancer : il affiche `move:station-3`. Quatre exemples complets sont livrés avec le paquet :

```bash
node node_modules/hua-proof/examples/getting-started.mjs    # enrollment and a verified message
node node_modules/hua-proof/examples/tampering.mjs          # a damaged, a replayed and a forged command, each with its verdict
node node_modules/hua-proof/examples/linked-systems.mjs     # control centre and machine: command, ack, firmware, revocation
node node_modules/hua-proof/examples/migration.mjs          # switch-over from Ed25519 to ML-DSA-65
```

Le premier montre l'enrôlement et un message vérifié ; le deuxième, un centre de contrôle et une machine (commande, accusé de réception, micrologiciel, révocation) ; le troisième, la bascule d'Ed25519 vers ML-DSA-65.

## Travailler depuis le dépôt source

Pour lancer les essais ou modifier la bibliothèque, dans le dossier `library` du dépôt source :

```bash
npm ci --ignore-scripts
npm test                          # every test, including document parity and the Python bridge client
npm run check:types
npm run check:advisories          # asks the public OSV database about every pinned dependency, ports included
npm run check:updates             # every pinned dependency, the oldest Node.js accepted and the Go version must be the newest published
npm run check:mutation            # every hardware, journal and composite-key check is disabled in turn and must make a test fail
npm run check:browser             # the browser module in a real browser, profiles 1 and 3: open the address it prints
npm run bench:tpm                 # the TPM 2.0 profile against a real software TPM (needs Docker)
npm run example                   # getting started: enrollment and a verified message
npm run example:linked-systems    # control centre and machine: command, ack, firmware, revocation
npm run example:migration         # switch-over from Ed25519 to ML-DSA-65
```

Dans l'ordre, ces commandes installent les dépendances, lancent tous les essais (dont la parité des documents et le client Python du pont), puis vérifient les types. Le contrôle des avis de sécurité demande à la base publique OSV si une dépendance fixée, ports compris, porte une faille connue. La vérification par mutation désactive chaque contrôle matériel, du journal et des clés composites à tour de rôle et exige qu'un essai échoue. Le banc TPM fait passer le profil TPM 2.0 sur un vrai TPM logiciel (Docker est nécessaire). L’essai en vrai navigateur sert une page sur 127.0.0.1 : l’ouvrir dans le navigateur à vérifier ; il y crée une identité de profil 1 et une de profil 3, puis la bibliothèque vérifie leurs preuves. Viennent enfin les trois exemples : les premiers pas, les deux systèmes liés et la bascule post-quantique.

Les résultats exacts de cette version, avec le nombre d'essais, sont dans [verification-results.fr.md](verification-results.fr.md). Pour refaire ce rapport, lancer `node tools/make-verification-results.mjs`. Il lance aussi trois lecteurs indépendants écrits en Python (`tools/verify-*.py`), qui demandent Python 3.11 ou plus récent avec le paquet `cryptography` 51.0.1 (les versions fixées dans `../ports/python/requirements.txt`) : donner à la variable d'environnement `HUA_PROOF_PYTHON` le chemin de cet interpréteur quand le `python` par défaut ne l'a pas. Le banc TPM demande Docker.

## Six langages, et tous les autres par le pont

La bibliothèque doit pouvoir servir à n'importe quel système. Elle existe donc sous trois formes, chacune prouvée par un essai qui s'exécute, pas par une promesse :

1. **Référence complète en JavaScript/TypeScript** (ce dossier) : toutes les briques ci-dessus, typées (`index.d.ts`).
2. **Noyau natif en Python, Java, C#, Go et Rust** (dossier `ports` du dépôt source, chacun avec son guide d'installation) : preuves Ed25519, ML-DSA-65 et à deux signatures (profil 3), rejeu, horloge, confiance distribuée par quorum, refus des clés faibles. Chaque port rejoue les 91 cas de `vectors/conformance-v1.json`, dont les verdicts ont été produits par la référence. La référence vérifie ensuite ce que le port a signé (`npm run conformance`). Le contrat commun est dans [ports/CONTRACT.fr.md](https://github.com/hua-proof/hua-proof/blob/main/ports/CONTRACT.fr.md), dans le dépôt source.
3. **Pont universel** (`bin/bridge.mjs`, commande `hua-proof-bridge`) : n'importe quel langage capable de lancer un processus et d'échanger des lignes JSON accède à **toute** la bibliothèque, y compris l'attestation matérielle, la présence, la récupération et la bascule. Les clés privées ne quittent jamais le processus du pont. Voir [BRIDGE.fr.md](BRIDGE.fr.md) ; un client Python prêt à l'emploi est dans le dossier `ports/bridge/python` du dépôt source.

## 1. Vérifier l'origine d'un message

Le système émetteur crée sa paire de clés et garde la moitié privée. Le système récepteur enregistre la clé publique **par un canal indépendant** du message, puis vérifie le sujet, le rôle, le but et le destinataire qu'il attend lui-même :

```js
import { IdentityStore, createIdentity, signPacket, verifyPacket } from 'hua-proof';
const sender = createIdentity({ id: 'control-centre', role: 'service' });
const receiver = new IdentityStore();      // in memory; see "Storage" to persist
receiver.enroll({ id: sender.id, role: sender.role, publicKey: sender.publicKey });
const delivery = { purpose: 'command', audience: 'machine-17' };
const token = signPacket(sender, { ...delivery, body: Buffer.from('move:station-3') });
const verdict = verifyPacket(receiver, token, { ...delivery, subject: sender.id, role: 'service' });
if (verdict.status === 'accepted') console.log(verdict.body.toString('utf8'));
receiver.close();
```

Aucun défi préalable n'est nécessaire : le reçu est conservé jusqu'à l'expiration et une preuve n'est acceptée qu'une fois. Une signature valable n'est **pas** une autorisation : le système décide lui-même s'il agit. La preuve ne chiffre pas le message.

## 2. Inscrire une identité distincte

Chaque service, installation, appareil ou agent crée sa propre clé : `createIdentity` sous Node ; `openBrowserIdentityVault().create()` dans un navigateur (une clé Ed25519 non exportable dans IndexedDB, ou avec `{profile:3}` deux clés non exportables, ML-DSA-65 et Ed25519, là où le WebCrypto du navigateur implémente ML-DSA-65 ; non exportable ne veut pas dire matérielle). L'inscription passe soit par un administrateur de confiance, soit par deux preuves :

1. un service déjà approuvé (provisionné avec `allowEnrollment: true`) signe l'identifiant, le rôle et la clé publique du candidat avec `approveEnrollment` ;
2. le candidat prouve qu'il possède sa clé en signant l'empreinte de cette approbation exacte (`proveEnrollment` ou `proveBrowserEnrollment`) ;
3. `enrollFromProofs` vérifie les deux et les consomme dans la même transaction que l'inscription.

Chaque rôle est cloisonné : une clé d'application ne signe jamais comme service. `store.rotate` et `store.revoke` sont des opérations **administratives**, jamais des points d'entrée publics ; révoquer un émetteur révoque aussi les identités qu'il a inscrites.

## 3. Lier deux systèmes par une confiance distribuée

Pour plusieurs récepteurs, utiliser le **mode géré** ([TRUST-MANAGED.fr.md](TRUST-MANAGED.fr.md)) : au moins deux autorités indépendantes signent l'état « qui est reconnu » ; chaque système l'applique avec `applyTrustSnapshot` (ou le récupère en HTTPS avec `refreshTrustFromSource`), puis vérifie avec `verifyManagedPacket`. Retirer une machine de l'état la fait refuser partout dès réception de l'état suivant. L'exemple `examples/linked-systems.mjs` montre le parcours complet : une commande du centre vérifiée par la machine, un accusé lié à l'empreinte de la commande et signé dans le composant de la machine, un micrologiciel vérifié, une révocation par quorum.

## 4. Confirmer une personne pour une action précise

`createPresence(store,{rpID,origin,audience})` côté serveur, et les fonctions du module navigateur côté appareil. L'hôte authentifie le compte, autorise l'appareil et construit lui-même les octets de l'action.

- **Inscription** : `beginRegistration({account,device})` ; le navigateur appelle `startBrowserRegistration(req.options)` et `signBrowserDeviceBinding(identity,req)` ; l'hôte termine avec `finishRegistration`. Un credential déclaré synchronisable est refusé par ce profil lié à l'appareil.
- **Confirmation** : `beginVerification({account,device,action})`, puis `startBrowserVerification` et une nouvelle preuve d'appareil ; l'hôte termine avec `finishVerification` en repassant les octets d'action d'origine. N'exécuter l'action qu'après `accepted`, de façon idempotente.

Sans confirmation, l'interface dit **« présence non vérifiée »**, jamais « deepfake ». WebAuthn peut utiliser un visage, une empreinte ou un code : ce profil ne prétend pas savoir lequel. La bibliothèque ne capture ni ne compare aucun visage ni aucune voix.

## 5. Ancrer l'identité dans un objet physique

Quatre profils d'attestation prouvent qu'une clé vit dans un composant sécurisé qui ne peut pas l'exporter. Chacun est un chemin strict et séparé, sans repli. Voir [HARDWARE.fr.md](HARDWARE.fr.md).

- **Android** : `createAndroidPresence`, une clé dans le TEE ou le StrongBox, une biométrie forte à chaque opération, un démarrage vérifié, l'application attendue. Voir [HARDWARE-ANDROID.fr.md](HARDWARE-ANDROID.fr.md).
- **TPM 2.0** (PC, serveurs) : `createTpmPresence`, une clé créée dans le TPM, utilisable seulement par la politique de l'opérateur (par exemple un code PIN vérifié par le TPM, avec blocage).
- **Apple App Attest** (iPhone, iPad, Mac) : `createAppleAttestPresence`, une clé dans le Secure Enclave, un exemplaire authentique de l'application attendue, un compteur strictement croissant.
- **FIDO2** (clés de sécurité, Windows Hello) : `createPresence` avec l'option `attestation`, un modèle d'authentificateur certifié par une racine de fabricant épinglée.
- **Composant externe** (HSM, élément sécurisé, carte) : les variantes `…WithProvider` reçoivent les octets à signer et ne gardent que la signature vérifiée ; la clé privée reste dans l'objet.

## Stockage et horloge

`new IdentityStore()` travaille en mémoire. Pour persister, passer un fichier dans un **dossier privé**. La bibliothèque refuse un dossier que d'autres comptes peuvent atteindre : sous Unix, propriétaire courant et aucun droit pour le groupe ni les autres ; sous Windows, liste de droits limitée à l'utilisateur, au système et aux administrateurs. Elle refuse de persister sur une plateforme où elle ne peut pas le vérifier. `createPrivateDirectory(chemin)` crée un tel dossier sur toutes les plateformes :

```js
import { IdentityStore, createPrivateDirectory } from 'hua-proof';
import { join } from 'node:path';
const folder = createPrivateDirectory(join(process.cwd(), 'private-data'));
const store = new IdentityStore(join(folder, 'identities.sqlite'));   // kept on disk from now on
console.log('stored in', folder);
store.close();
```

Dans cet exemple, la base est désormais gardée sur le disque, dans le dossier privé créé. L'heure de décision ne recule jamais : un recul de 30 secondes au plus est évalué à la dernière heure vue ; un recul plus grand est une erreur.

## Documents

- [AGENTS.fr.md](AGENTS.fr.md) : la page à lire en premier pour un agent IA ou un assistant de programmation : quand utiliser la bibliothèque, les règles sur lesquelles on se trompe facilement, quatre recettes complètes.
- [API.fr.md](API.fr.md) : chaque fonction exportée en une ligne, avec le guide qui l'explique.
- [SECURITY.fr.md](SECURITY.fr.md) : garanties, frontières de confiance, liste d'exploitation.
- [FORMAT.fr.md](FORMAT.fr.md) : format exact des preuves, pour une implémentation indépendante.
- [TRUST-MANAGED.fr.md](TRUST-MANAGED.fr.md) : confiance distribuée, récupération, artefacts et médias.
- [AGILITY.fr.md](AGILITY.fr.md) : bascule post-quantique, récupération et distribution après la bascule.
- [HARDWARE.fr.md](HARDWARE.fr.md) : les quatre profils d'attestation matérielle et leurs recettes physiques.
- [HARDWARE-ANDROID.fr.md](HARDWARE-ANDROID.fr.md) : le profil Android en détail et sa recette sur téléphones.
- [BRIDGE.fr.md](BRIDGE.fr.md) : pont universel pour tout langage.
- [DEPLOYMENT-GATES.fr.md](DEPLOYMENT-GATES.fr.md) : conditions avant une mise en production.
- [JOURNAL.fr.md](JOURNAL.fr.md) : journal de traçabilité, ses trois états, ses limites et son format exact.
- [OPERATIONS.fr.md](OPERATIONS.fr.md) : bilan de santé d'une installation, alertes avant la panne, veille du journal, contrôle de mise en route, et chaque raison de verdict expliquée avec ce qu'il faut faire.
- [verification-results.fr.md](verification-results.fr.md) : résultats des vérifications de cette version.
- [ports/CONTRACT.fr.md](https://github.com/hua-proof/hua-proof/blob/main/ports/CONTRACT.fr.md), dans le dépôt source : contrat commun des implémentations natives.

## Ce qui n'est pas encore prouvé

Les essais exécutent la vraie cryptographie. Les profils matériels sont aussi vérifiés sur des données authentiques : un vrai TPM 2.0 logiciel (`npm run bench:tpm`), une véritable attestation Apple App Attest et une véritable chaîne Android Keystore d'un téléphone Pixel. Il reste à faire ce qui exige un matériel absent de cette machine :

- la recette sur deux téléphones Android (dont un avec StrongBox, avec le certificat de signature de l'application), le module Kotlin étant dans une vraie application : ici, il est seulement compilé avec la plateforme Android 35, par un flux public du dépôt ;
- la compilation du module Swift et son essai sur un iPhone ;
- un TPM matériel, une clé de sécurité FIDO2 et un PC Windows Hello.

Le module navigateur a été vérifié dans deux vrais navigateurs (`npm run check:browser`). Chromium 156 : profils 1 et 3. Firefox 162 : profil 1 ; le profil 3 y est refusé avec « this WebCrypto does not implement ML-DSA-65 », car Firefox 162 n'a pas ML-DSA-65 dans son WebCrypto, et le module ne se rabat jamais sur une clé qui pourrait être exportée. Safari exige un appareil Apple et n'a pas été essayé. Le profil 3 exige un WebCrypto qui implémente ML-DSA-65.

Une relecture de sécurité indépendante et toute certification (NIST, FIDO, bancaire, réglementaire) restent à faire. Voir [HARDWARE.fr.md](HARDWARE.fr.md) et [DEPLOYMENT-GATES.fr.md](DEPLOYMENT-GATES.fr.md).
