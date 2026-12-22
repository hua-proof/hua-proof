[English](HARDWARE.md) · **Français**

# Identité liée au matériel — version candidate 0.5.0-rc.1

Le cœur de la bibliothèque est universel. Les preuves Ed25519 et ML-DSA-65, la confiance par quorum, la récupération et la bascule post-quantique fonctionnent sur tout système, en JavaScript et nativement en Python, Java, C#, Go et Rust. Ce document décrit la couche facultative qui prouve **où vit une clé** : dans un composant sécurisé qui ne peut pas l'exporter. Il existe quatre profils d'attestation, un par famille de matériel. Chacun est un chemin strict et séparé ; aucun ne se replie jamais sur un autre, ni sur WebAuthn ordinaire.

| Profil | Appareils | Point d'entrée | Étiquette du résultat | Ce qu'il prouve à chaque usage |
| --- | --- | --- | --- | --- |
| Android Keystore | téléphones et tablettes Android (TEE ou StrongBox) | `createAndroidPresence` | `android-hardware-auth-per-use` | clé dans le TEE ou le StrongBox, biométrie forte pour cette opération précise, démarrage vérifié, application attendue |
| TPM 2.0 | PC, serveurs, machines Linux ou Windows | `createTpmPresence` | `tpm-policy-per-use` | clé créée dans le TPM, non exportable, utilisable seulement par la politique de l'opérateur (par exemple un code PIN vérifié par le TPM, avec blocage) |
| Apple App Attest | iPhone, iPad, Mac avec Secure Enclave | `createAppleAttestPresence` | `apple-app-attest-per-use` | clé dans le Secure Enclave, exemplaire authentique de l'application attendue, compteur strictement croissant |
| Attestation FIDO2 | clés de sécurité (USB, NFC, BLE), Windows Hello | `createPresence` avec `attestation` | `webauthn-attested-user-verification` | credential issu d'un modèle d'authentificateur certifié par une racine de fabricant épinglée, vérification de l'utilisateur |

## Règles communes à tous les profils

- **Chaîne jusqu'à une racine épinglée.** Les certificats d'attestation doivent remonter à une racine fournie par l'opérateur (huit au plus, des autorités auto-signées). La chaîne est vérifiée deux fois. Node contrôle l'émetteur, la signature et la validité de chaque certificat à l'heure de décision ; seule la feuille peut ne pas être une autorité. OpenSSL refait le contrôle de façon indépendante, en mode strict. Certains fabricants délivrent des certificats d'appareil sans identifiant d'autorité (Authority Key Identifier) : c'est le cas d'Android Keystore et d'Apple App Attest. Les clés de sécurité YubiKey font de même. Ce cas est toléré **pour la feuille seulement** : les autorités au-dessus restent vérifiées seules, en mode strict, et la bibliothèque exige elle-même de chacune d'elles, racine épinglée comprise, ce que le mode strict exige d'une autorité (marque d'autorité, identifiant de clé du sujet, usage de clé permettant de signer des certificats). Pour l'attestation FIDO2 `packed` seulement, une telle feuille peut être délivrée par la racine épinglée elle-même, sans autorité intermédiaire, comme le sont les vraies clés de sécurité. Chaque tolérance est prouvée sur un échantillon réel du fabricant (`test/vectors-real`).
- **OpenSSL par son chemin absolu.** OpenSSL n'est jamais lancé par son nom seul, auquel un exécutable déposé dans le dossier courant pourrait répondre. Chaque politique accepte `opensslPath`, le chemin absolu de l'exécutable ; sans lui, le premier `openssl` trouvé dans les dossiers absolus de `PATH` est utilisé, dossier courant exclu, et la politique refuse de se construire s'il n'y en a aucun. En production, fixer `opensslPath`. Au plus huit processus OpenSSL tournent à la fois ; les contrôles suivants attendent, et au-delà de 256 contrôles en attente une attestation est refusée.
- **Défi neuf.** Chaque inscription est liée à un défi neuf du serveur, tiré de la charge de session (compte, appareil, clé de l'appareil, ticket). L'inscription signe aussi cette charge avec la clé attestée.
- **État de révocation frais.** `getRevocationStatus()` doit rendre un état qui date d'un jour au plus, encore valable à l'heure de décision, et qui ne cite aucun numéro de série de la chaîne. `entries` est un objet simple dont les clés sont les numéros de série révoqués en **hexadécimal minuscule sans zéro de tête** (`"3ea"`, pas `"03EA"` comme OpenSSL l'imprime). Une liste sous une autre forme (majuscules, zéro de tête, `Map`) ne révoquerait rien sans le dire : l'état entier est refusé. Un état absent ou périmé ne donne jamais de résultat positif. L'état est revérifié avant chaque action.
- **Approbation indépendante.** Pour les profils matériels, `authorizeRegistration` doit confirmer le compte, l'appareil, l'empreinte de la clé et le ticket, à partir de la propre décision d'inscription de l'intégration. Jamais `() => true` en production.
- **Lié à l'appareil inscrit.** Chaque résultat exige aussi la preuve de l'identité de l'appareil déjà inscrit (`deviceProof`). Les octets de l'action sont liés au ticket, et un ticket ne sert qu'une fois. La preuve d'appareil est jugée en premier : un envoi sans preuve valide est refusé avant tout examen de la réponse ou de la chaîne de certificats, si bien que seul un appareil inscrit peut faire dépenser ce travail au serveur. Un compte sur un appareil garde au plus quatre tickets en attente (un cinquième remplace le plus ancien) : un seul appareil ne peut donc pas épuiser la capacité commune à tous.
- **Durée de confiance d'une clé.** Toute la chaîne est valide à l'inscription. Ensuite, la durée dépend du profil :
  - **Android** : jusqu'à l'expiration de la racine épinglée ou du certificat de la clé elle-même. Les intermédiaires fournis à distance ne vivent que quelques semaines, par conception.
  - **Apple** : jusqu'à l'expiration des autorités d'Apple. Le certificat d'appareil ne vit que trois jours, par conception.
  - **TPM et FIDO2** : jusqu'au premier certificat de la chaîne qui expire.

  Dans tous les cas, l'état de révocation frais est exigé.

## TPM 2.0

**Serveur.** `createTpmPresence(store, {rpID, origin, audience, tpm: {roots, authPolicy, manufacturers?, getRevocationStatus, authorizeRegistration}})`.

- `roots` : les racines des autorités d'attestation qui certifient les AIK. Il peut s'agir de l'autorité propre de l'opérateur, ou de celle d'un fabricant ou d'un fournisseur infonuagique.
- `authPolicy` : l'empreinte SHA-256, en hexadécimal, de la politique que la clé doit porter. La politique de référence est `PolicyAuthValue + PolicyCommandCode(TPM2_Sign)`. La clé ne signe alors qu'avec son code PIN, vérifié par le TPM, dont le blocage contre les attaques par dictionnaire limite les essais. `native/tpm/hua_proof_tpm.py policy` la calcule sur le TPM lui-même.
- `manufacturers` : facultatif, la liste des fabricants de TPM autorisés, tels qu'ils figurent dans le certificat AIK (par exemple `id:414D4400`).

**Ce qui est vérifié.**
- **Certificat AIK** : version 3, sujet vide, nom alternatif TCG critique (fabricant, modèle et version), usage étendu AIK, et ce n'est pas une autorité.
- **Signature de l'AIK sur `TPMS_ATTEST`** : RSASSA-SHA256 sur au moins 2048 bits, ou ECDSA P-256.
- **Structure d'attestation** : valeur magique `TPM_GENERATED`, type `TPM_ST_ATTEST_CERTIFY`, `extraData` égal au défi.
- **Nom certifié** : égal à `SHA-256(pubArea)`.
- **Clé** : P-256, avec `fixedTPM`, `fixedParent`, `sensitiveDataOrigin` et `sign`, sans `userWithAuth`, `noDA`, `restricted` ni `decrypt`. Son `authPolicy` est égal à l'empreinte épinglée.

`adminWithPolicy` n'est ni exigé ni interdit : la certification demande le rôle ADMIN, et sur un vrai TPM, exiger cet attribut rendait la certification impossible.

**Appareil.** `native/tpm/provision-aik.sh` crée l'EK et l'AIK, puis répond au défi d'activation de l'autorité d'attestation : seul le TPM qui détient les deux clés retrouve le secret. `native/tpm/hua_proof_tpm.py` (tpm2-pytss) crée la clé, la fait certifier par `TPM2_Certify` sur le défi, puis signe chaque action à travers la session de politique. L'outil en ligne de commande `tpm2_certify` de tpm2-tools 5.7 ne permet pas de fournir un défi, d'où le client Python.

**Banc réel.** `npm run bench:tpm` fait passer tout le profil sur un TPM 2.0 logiciel complet (swtpm/libtpms) dans Docker. Le banc vérifie l'activation de credential, le certificat AIK et l'inscription. Une action signée avec le bon code PIN est acceptée ; un mauvais code PIN est refusé par le TPM ; un rejeu est refusé. Une clé du même TPM, utilisable sans la politique, est refusée.

**Ce qu'un TPM ne prouve pas.** Qui a tapé le code PIN, ni aucune biométrie. L'attestation TPM propre à Windows Hello passe par le profil FIDO2 (format `tpm`).

## Apple App Attest

**Serveur.** `createAppleAttestPresence(store, {rpID, origin, audience, apple: {roots, teamId, bundleId, environment?, getRevocationStatus, authorizeRegistration}})`.

- `roots` : l'autorité racine Apple App Attestation Root CA, obtenue auprès d'Apple. Son empreinte SHA-256 est `1C:B9:82:3B:A2:8B:A6:AD:2D:33:A0:06:94:1D:E2:AE:4F:51:3E:F1:D4:E8:31:B9:F7:E0:FA:7B:62:42:C9:32`.
- `environment` : `production` par défaut. Les clés de développement (`development`) ne sont acceptées que par une politique de développement.

**Ce qui est vérifié.**
- **Format** : `apple-appattest`, avec un décodage CBOR strict (un seul élément, encodage canonique, rien après).
- **Chaîne** : jusqu'à la racine épinglée.
- **Extension nonce** : égale à `SHA-256(authData ‖ SHA-256(charge))`.
- **Identifiants** : `keyId` égal au `SHA-256` du point de la clé publique ; empreinte de l'identifiant d'application (`teamId.bundleId`) ; AAGUID de l'environnement ; identifiant du credential égal à `keyId`.
- **Clé** : la clé COSE est égale à celle du certificat, et le compteur vaut zéro.
- **Possession** : une assertion sur la charge.

Chaque action est ensuite une assertion dont le compteur augmente strictement.

**Appareil.** `native/apple/AppAttestIdentity.swift` (DeviceCheck, CryptoKit) rend exactement la réponse attendue. Il n'est **pas compilé dans ce dépôt** : il faut pour cela un Mac avec Xcode, et App Attest exige un appareil réel, car le simulateur n'est pas pris en charge.

**Preuve sur des données authentiques.** `test/real-attestation.test.mjs`, dans le dépôt source, vérifie une véritable attestation Apple, un échantillon public. Elle n'est acceptée que pour son application, son défi et son environnement, et seulement tant que sa chaîne était valide.

**Ce qu'App Attest ne prouve pas.** La présence d'une personne, ni aucune biométrie. Il prouve qu'un exemplaire authentique de l'application attendue, sur du matériel Apple authentique, détient une clé non exportable.

## Attestation FIDO2 (clés de sécurité, Windows Hello)

**Serveur.** `createPresence(store, {rpID, origin, audience, attestation: {roots, formats?, aaguids?, authenticatorAttachment?, getRevocationStatus}})`. Les options d'inscription demandent alors une attestation `direct`.

- `formats` : `packed` par défaut ; `tpm` (Windows Hello) sur demande. Ce profil refuse `none`, l'auto-attestation, `fido-u2f`, `android-key`, `apple` et `android-safetynet`.
- `aaguids` : facultatif, la liste des modèles d'authentificateur autorisés.
- `authenticatorAttachment` : `platform` par défaut, `cross-platform` pour les clés de sécurité qu'on emporte avec soi.

**Ce qui est vérifié.** La bibliothèque WebAuthn vérifie la cérémonie et la signature d'attestation. Cette bibliothèque vérifie ensuite :
- que le format est autorisé ;
- qu'une chaîne de certificats est présente (pas d'auto-attestation) et aboutit à une racine épinglée, contrôlée par Node et par OpenSSL ;
- que l'AAGUID est autorisé ;
- que l'état de révocation est frais, à l'inscription et avant chaque action ;
- que le credential est lié à un seul appareil et non sauvegardé, et que l'utilisateur a été vérifié.

Un credential inscrit sans attestation ne satisfait jamais un vérificateur qui l'exige.

## Recettes physiques avant publication

Ces essais ne sont pas marqués comme réussis. Ils exigent les appareils nommés ci-dessous.

| Profil | Matériel | Essai | Attendu |
| --- | --- | --- | --- |
| Android | deux téléphones, dont un avec StrongBox, application signée avec un certificat autorisé | le tableau de HARDWARE-ANDROID.fr.md | comme décrit là-bas |
| TPM 2.0 | une machine Linux avec un TPM matériel (`/dev/tpmrm0`) et une autorité d'attestation | `provision-aik.sh`, puis `hua_proof_tpm.py register` et `sign` avec `HUA_PROOF_TPM_TCTI=device:/dev/tpmrm0` | mêmes verdicts que le banc sur TPM logiciel ; blocage après des codes PIN faux répétés |
| Apple | un Mac avec Xcode, un iPhone, l'identifiant d'équipe et le bundle ID de l'application | `AppAttestIdentity.register` puis `sign` | accepté sous la politique de production ; refusé sous un autre bundle ID ; le compteur augmente |
| FIDO2 | une clé de sécurité avec attestation complète et la racine de son fabricant | inscription avec `authenticatorAttachment: 'cross-platform'` | acceptée avec son AAGUID ; refusée si sa racine n'est pas épinglée |
| Windows Hello | un PC Windows avec TPM et les racines d'attestation TPM de Microsoft | inscription avec `formats: ['tpm']`, attachement plateforme | acceptée ; refusée sous `formats: ['packed']` |
