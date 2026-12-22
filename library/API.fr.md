[English](API.md) · **Français**

# Référence — chaque fonction que la bibliothèque exporte

Une ligne pour chaque nom exporté par `hua-proof` (serveur, Node.js) et par `hua-proof/browser` (navigateur), avec le guide qui l'explique. Les paramètres exacts et les types rendus sont dans `index.d.ts` et `browser.d.ts`, que votre éditeur affiche pendant la saisie. Un essai contrôle qu'aucun nom exporté ne manque à cette page.

Chaque vérification rend un verdict avec l'un de trois états : `accepted`, `refused`, `not_established`. Un nom qui finit par `WithProvider` fait le même travail que le nom sans cette fin, mais la signature est faite par un composant externe (HSM, élément sécurisé) à travers une fonction que vous donnez : la clé privée n'entre jamais dans la bibliothèque.

## Identités, clés et stockage

| Nom | Ce qu'il fait |
| --- | --- |
| `createIdentity` | Crée une paire de clés Ed25519 pour un identifiant et un rôle. |
| `roles` | Les quatre rôles : `service`, `installation`, `device`, `agent`. |
| `IdentityStore` | Le magasin qui garde qui est reconnu, les reçus contre le rejeu, l'horloge et le journal. En mémoire sans chemin ; sur disque avec un fichier dans un dossier privé. Voir le README, « Stockage et horloge ». |
| `createPrivateDirectory` | Crée un dossier que seul le compte courant peut atteindre, sur toutes les plateformes. |
| `rawPublicKey` | Les 32 octets bruts d'une clé publique Ed25519, pour l'envoyer à l'autre côté. Refuse une clé faible. |
| `toPublicKey` | L'inverse : un objet clé publique à partir de ses 32 octets bruts. Refuse une clé faible. |
| `keyFingerprint` | L'empreinte (`kid`) qui désigne une clé publique dans les preuves. |
| `exportEncryptedKey` | Une clé privée (Ed25519, ou les deux clés d'une identité de profil 3) sous forme de fichier texte chiffré, protégé par une phrase secrète d'au moins 16 octets. |
| `importEncryptedKey` | Lit un fichier de clé Ed25519 écrit par `exportEncryptedKey`. |
| `createHybridIdentity` | Crée une identité de profil 3 pour un identifiant et un rôle : une paire de clés ML-DSA-65 et une paire de clés Ed25519, utilisées ensemble. Voir AGILITY.fr.md, « Profil 3 ». |
| `exportHybridPublicKey` | La clé publique composite de 1 984 octets (ML-DSA-65, puis Ed25519) en base64url, pour l'envoyer à l'autre côté. |
| `importHybridPublicKey` | L'inverse : une clé publique composite à partir de son texte base64url. Refuse une longueur fausse ou une moitié Ed25519 faible. |
| `hybridFingerprint` | L'empreinte (`kid`) d'une clé publique composite : le SHA-256 de ses 1 984 octets. |
| `importEncryptedHybridKey` | Lit un fichier de clé de profil 3 écrit par `exportEncryptedKey`. |

## Preuve d'origine

| Nom | Ce qu'il fait |
| --- | --- |
| `signPacket` | Signe un message pour un seul usage et un seul destinataire. Voir le README, section 1. |
| `signPacketWithProvider` | La même chose, signée par un composant externe. |
| `signHybridPacket` | Signe un message avec les deux clés d'une identité de profil 3 (signature composite de la RFC 10073). Une preuve n'est acceptée que si les deux signatures sont valides. |
| `signHybridPacketWithProvider` | La même chose, chaque clé gardée dans un composant externe (l'un signe en ML-DSA-65, l'autre en Ed25519) ; les deux résultats sont vérifiés avant usage. |
| `verifyPacket` | Vérifie une preuve d'après le magasin et le contexte que vous attendez ; ne l'accepte qu'une fois. Accepté : le verdict porte aussi `subject`, `role`, `purpose`, `audience`, `id`, `body`. |

## Enrôlement

| Nom | Ce qu'il fait |
| --- | --- |
| `approveEnrollment` | Un service déjà reconnu approuve l'identifiant, le rôle et la clé publique d'un candidat. Voir le README, section 2. |
| `proveEnrollment` | Le candidat prouve qu'il détient sa clé en signant cette approbation exacte. |
| `enrollFromProofs` | Contrôle les deux preuves et enrôle le candidat dans une seule transaction. Accepté : le verdict porte aussi `identity`. |

## Confiance distribuée

Expliquée dans [TRUST-MANAGED.fr.md](TRUST-MANAGED.fr.md).

| Nom | Ce qu'il fait |
| --- | --- |
| `configureTrustRealm` | Déclare un domaine de confiance chez un récepteur : ses autorités et combien doivent signer. |
| `replaceTrustAuthorities` | Remplace les autorités d'un domaine ; opération d'administration. |
| `createTrustDocument` | Prépare l'état « qui est reconnu » à faire signer. |
| `signTrustDocument` | Une autorité signe cet état. |
| `signTrustDocumentWithProvider` | La même chose, signée par un composant externe. |
| `makeTrustSnapshot` | Raccourci : prépare l'état et le fait signer par chaque autorité donnée. |
| `applyTrustSnapshot` | Un récepteur applique un état signé par assez d'autorités. Accepté : le verdict porte aussi `sequence`, `expiresAt`. |
| `refreshTrustFromSource` | Va chercher l'état signé en HTTPS, puis l'applique. Accepté : le verdict porte aussi `sequence`, `expiresAt`. |
| `signManagedPacket` | Signe un message à l'intérieur d'un domaine de confiance. |
| `signManagedPacketWithProvider` | La même chose, signée par un composant externe. |
| `verifyManagedPacket` | Vérifie un message d'après l'état courant du domaine. Accepté : le verdict porte aussi `subject`, `role`, `purpose`, `audience`, `id`, `body`. |

## Récupération d'un appareil perdu

Expliquée dans [TRUST-MANAGED.fr.md](TRUST-MANAGED.fr.md).

| Nom | Ce qu'il fait |
| --- | --- |
| `createRecoveryProposal` | Propose de remplacer la clé d'un appareil perdu par une nouvelle. Accepté : le verdict porte aussi `proposal`. |
| `approveManagedRecovery` | Une autorité de récupération approuve la proposition. |
| `managedRecoveryChallenge` | Ce que le nouvel appareil doit signer pour prouver qu'il détient la nouvelle clé. |
| `proveManagedRecovery` | Le nouvel appareil signe ce défi. |
| `prepareManagedRecoveryTransition` | Contrôle tout et prépare le nouvel état à faire signer. Accepté : le verdict porte aussi `document`, `recoveryEvidenceDigest`. |
| `completeManagedRecovery` | Contrôle tout à nouveau et applique le remplacement dans une seule transaction. Accepté : le verdict porte aussi `sequence`, `tokens`, `recoveryEvidenceDigest`. |

## Artefacts et médias

Expliqués dans [TRUST-MANAGED.fr.md](TRUST-MANAGED.fr.md).

| Nom | Ce qu'il fait |
| --- | --- |
| `signArtifactManifest` | Signe l'empreinte d'un micrologiciel ou d'une application, avec son nom et sa version. |
| `verifyArtifactManifest` | Vérifie que les octets reçus sont bien ceux que l'éditeur a signés. Accepté : le verdict porte aussi `artifactId`, `version`, `sha256`. |
| `signMediaCommitment` | Un appareil signe un morceau d'un flux de média, chaîné au précédent. |
| `verifyMediaCommitment` | Vérifie un morceau et sa place dans la chaîne. Accepté : le verdict porte aussi `session`, `sequence`, `digest`. |

## Présence d'une personne

Expliquée dans le README, section 4, et dans [HARDWARE.fr.md](HARDWARE.fr.md).

| Nom | Ce qu'il fait |
| --- | --- |
| `createPresence` | Confirmation WebAuthn d'une personne pour une action exacte ; avec l'option `attestation`, le profil matériel FIDO2. |
| `signDeviceBinding` | La preuve d'appareil qui accompagne une confirmation, signée avec la clé propre à l'appareil. |
| `createAndroidPresence` | La même confirmation avec une clé gardée par la puce sécurisée d'Android. Voir [HARDWARE-ANDROID.fr.md](HARDWARE-ANDROID.fr.md). |
| `createGoogleAndroidRevocationSource` | La source qui va chercher la liste Google des certificats d'attestation Android révoqués, à donner à la politique Android. |
| `createTpmPresence` | La même confirmation avec une clé gardée par un TPM 2.0. |
| `createAppleAttestPresence` | La même confirmation avec une clé gardée par une Secure Enclave d'Apple (App Attest). |
| `androidPolicy` | Met une politique Android sous la forme commune acceptée par `createHardwarePresence`. |
| `tpmPolicy` | La même chose pour une politique TPM 2.0. |
| `appleAttestPolicy` | La même chose pour une politique Apple App Attest. |
| `createHardwarePresence` | La confirmation construite à partir d'une de ces trois formes communes ; `createAndroidPresence`, `createTpmPresence` et `createAppleAttestPresence` font la même chose en un seul appel. |

## Bascule post-quantique

Expliquée dans [AGILITY.fr.md](AGILITY.fr.md). Ici, « migration » désigne le passage planifié d'un domaine de confiance d'Ed25519 à ML-DSA-65.

| Nom | Ce qu'il fait |
| --- | --- |
| `createMigrationIdentity` | Crée une paire de clés ML-DSA-65 pour un identifiant et un rôle. |
| `exportMigrationPublicKey` | Une clé publique ML-DSA-65 sous forme de texte, pour l'envoyer à l'autre côté. |
| `importMigrationPublicKey` | L'inverse ; refuse tout encodage non canonique. |
| `preprovisionMigrationAuthorities` | Épingle les futures autorités ML-DSA-65 chez un récepteur, avant tout plan. |
| `createProfileMigration` | Prépare le plan de bascule : chaque identité avec sa nouvelle clé, et la date. Accepté : le verdict porte aussi `document`, `cutover`. |
| `approveLegacyProfileMigration` | Une autorité actuelle (Ed25519) approuve le plan. |
| `approveLegacyProfileMigrationWithProvider` | La même chose, signée par un composant externe. |
| `approveNewProfileMigration` | Une future autorité (ML-DSA-65) approuve le plan. |
| `approveNewProfileMigrationWithProvider` | La même chose, signée par un composant externe. |
| `proveProfileMigration` | Une identité prouve qu'elle détient sa nouvelle clé. |
| `proveProfileMigrationWithProvider` | La même chose, signée par un composant externe. |
| `commitProfileMigration` | Un récepteur contrôle toutes les approbations et preuves, puis engage le plan. Accepté : le verdict porte aussi `cutover`, `sequence`. |
| `replaceMigratedAuthorities` | Remplace les autorités ML-DSA-65 après la bascule ; opération d'administration. |
| `createNewProfileTrustDocument` | Prépare l'état « qui est reconnu » d'après la bascule. |
| `signNewProfileTrustDocument` | Une nouvelle autorité (ML-DSA-65 ou composite) signe cet état. |
| `signNewProfileTrustDocumentWithProvider` | La même chose, signée par un composant externe. |
| `applyNewProfileTrustDocument` | Un récepteur applique cet état signé. Accepté : le verdict porte aussi `sequence`. |
| `refreshNewProfileTrustFromSource` | Va chercher cet état signé en HTTPS, puis l'applique. Accepté : le verdict porte aussi `sequence`. |
| `signMigratedPacket` | Signe un message avec la nouvelle clé dans le domaine : ML-DSA-65 (profil 2) ou composite (profil 3), selon la clé. |
| `signMigratedPacketWithProvider` | La même chose, signée par un composant externe. |
| `verifyAgilePacket` | Vérifie un message avec le profil que le plan et l'heure exigent, jamais celui que l'émetteur annonce. Accepté : le verdict porte aussi `subject`, `role`, `purpose`, `audience`, `id`, `body`. |
| `signMigratedDeviceBinding` | La preuve d'appareil d'une confirmation, signée avec la nouvelle clé. |
| `signMigratedDeviceBindingWithProvider` | La même chose, signée par un composant externe. |
| `createMigrationSuspension` | Prépare l'arrêt d'urgence d'une bascule engagée. Accepté : le verdict porte aussi `document`. |
| `approveMigrationSuspension` | Une autorité approuve l'arrêt d'urgence. |
| `applyMigrationSuspension` | Un récepteur applique l'arrêt d'urgence. |
| `createMigratedRecoveryProposal` | Après la bascule : propose de remplacer la clé d'un appareil perdu. Accepté : le verdict porte aussi `proposal`. |
| `approveMigratedRecovery` | Une autorité de récupération approuve la proposition. |
| `approveMigratedRecoveryWithProvider` | La même chose, signée par un composant externe. |
| `proveMigratedRecovery` | Le nouvel appareil prouve qu'il détient la nouvelle clé. |
| `proveMigratedRecoveryWithProvider` | La même chose, signée par un composant externe. |
| `prepareMigratedRecoveryTransition` | Contrôle tout et prépare le nouvel état à faire signer. Accepté : le verdict porte aussi `document`, `recoveryEvidenceDigest`. |
| `completeMigratedRecovery` | Contrôle tout à nouveau et applique le remplacement dans une seule transaction. Accepté : le verdict porte aussi `sequence`, `recoveryEvidenceDigest`. |

## Journal de traçabilité

Expliqué dans [JOURNAL.fr.md](JOURNAL.fr.md).

| Nom | Ce qu'il fait |
| --- | --- |
| `journalOf` | Le journal d'un magasin, pour un appelant qui ne peut pas lire une propriété (le pont). Depuis JavaScript, `store.journal` est le même objet. |
| `verifyJournalExport` | Vérifie un journal exporté, seul ou face à un point de contrôle signé : intact, rompu ou non évalué. |
| `readCheckpoint` | Lit un point de contrôle signé, sans vérifier sa signature. |

## Pour l'exploitant

Expliqué dans [OPERATIONS.fr.md](OPERATIONS.fr.md).

| Nom | Ce qu'il fait |
| --- | --- |
| `checkHealth` | Dit si une installation est saine. Il ne fait que lire. |
| `HEALTH_REASONS` | Les motifs que seul le contrôle de santé donne. |
| `upcomingExpirations` | Ce qui cessera de marcher dans un délai (30 jours par défaut), le plus proche d'abord. |
| `EXPIRATION_REASONS` | Les motifs que seules les alertes d'expiration donnent. |
| `watchJournal` | Lit le journal et dit les signes d'une attaque. Il signale, il ne bloque jamais. |
| `WATCH_REASONS` | Les motifs que seule la veille donne. |
| `checkConfiguration` | Dit si les réglages conviennent à la production. Il ne fait que lire. |
| `assertConfiguration` | Le même contrôle comme barrière au démarrage : il lève une erreur quand un réglage est à corriger. |
| `CONFIGURATION_REASONS` | Les motifs que seul le contrôle des réglages donne. |
| `ALLOWABLE_REASONS` | Les constats du contrôle des réglages qu'un exploitant peut accepter exprès. |
| `explainReason` | Ce que veut dire un motif de verdict et quoi faire, en anglais ou en français. |
| `REASONS` | Tous les motifs qu'un verdict de la bibliothèque peut porter. |

## Module navigateur

Importé depuis `hua-proof/browser`. Expliqué dans le README, sections 2 et 4.

| Nom | Ce qu'il fait |
| --- | --- |
| `openBrowserIdentityVault` | Ouvre le coffre qui garde les clés du navigateur (IndexedDB) ; `create` fabrique une identité dont les clés privées ne peuvent pas être exportées (avec `profile:3`, deux clés : ML-DSA-65 et Ed25519), `get` la retrouve. |
| `createBrowserIdentity` | Crée une telle identité sans la garder : elle est perdue quand la page se ferme. |
| `browserPublicKey` | La clé publique d'une identité du navigateur sous forme de texte, pour l'envoyer au serveur. |
| `signBrowserPacket` | Signe un message dans le navigateur. |
| `signBrowserManagedPacket` | Signe un message à l'intérieur d'un domaine de confiance, dans le navigateur. |
| `proveBrowserEnrollment` | La preuve d'enrôlement du candidat, dans le navigateur. |
| `startBrowserRegistration` | Demande à l'appareil de créer un identifiant WebAuthn. |
| `startBrowserVerification` | Demande à l'appareil de confirmer une action avec WebAuthn. |
| `signBrowserDeviceBinding` | La preuve d'appareil qui accompagne une confirmation, dans le navigateur. |
| `proveBrowserManagedRecovery` | La preuve du nouvel appareil pendant une récupération, dans le navigateur. |
