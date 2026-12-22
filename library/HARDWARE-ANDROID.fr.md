[English](HARDWARE-ANDROID.md) · **Français**

# Preuve liée au matériel (Android) — version candidate 0.5.0-rc.0

La présence WebAuthn lie un compte, une clé logique d'installation et une vérification locale ; elle ne prouve pas que la clé est stockée dans le matériel. `createAndroidPresence` est un chemin strict et distinct, qui l'établit. Les méthodes WebAuthn existantes n'affichent pas le niveau matériel Android. Il n'y a aucun repli automatique. Ce document détaille le profil Android ; les profils TPM 2.0, Apple App Attest et FIDO2, ainsi que les règles communes aux quatre, sont dans HARDWARE.fr.md.

## Garanties vérifiées côté serveur

- Une clé P-256 de signature créée par Android Keystore (TEE ou StrongBox selon la politique), avec une biométrie forte à chaque opération et sans fenêtre d'authentification réutilisable. L'extension d'attestation doit aussi indiquer un démarrage vérifié, un chargeur de démarrage verrouillé, un niveau de correctif Android minimal, et le nom et l'empreinte de certificat attendus de l'application.
- La chaîne X.509 doit aboutir à une racine d'attestation provisionnée par l'opérateur. Le serveur vérifie chaque signature, puis le chemin avec OpenSSL en mode strict. Android Keystore délivre le certificat de la clé sans identifiant d'autorité (Authority Key Identifier) : ce cas est toléré pour ce certificat seulement, et les autorités au-dessus restent vérifiées seules en mode strict. Le serveur refuse une chaîne injectée, non épinglée, expirée ou révoquée. Une liste de révocation expirée ou indisponible ne permet jamais une preuve positive. Le cache n'est utilisé que dans sa fenêtre de fraîcheur.
- Durée de confiance de la clé : toute la chaîne est valide à l'inscription ; ensuite, la clé reste valide jusqu'à l'expiration de la racine épinglée ou de son propre certificat. Les intermédiaires fournis à distance ne vivent que quelques semaines, par conception : faire expirer la clé avec eux ferait perdre chaque téléphone en quelques semaines. L'état de révocation frais reste exigé avant chaque action.
- L'attestation est liée à un défi neuf ; il faut également signer la demande avec la clé attestée et prouver la possession de l'identité d'installation déjà inscrite. Une approbation indépendante, fournie par l'intégration, est obligatoire à l'inscription. Une inscription ne doit pas être autorisée à partir d'un simple mot de passe, ni de la seule clé de l'appareil à remplacer.
- Une opération est liée à l'identité, à l'installation, à l'action exacte, au défi, à l'audience et à la politique matérielle. Le serveur consomme la demande une seule fois et revérifie l'état de l'installation dans la transaction SQLite. Avec un espace de confiance géré, une révocation fait effet après réception de la mise à jour signée, pas instantanément pour tous les vérificateurs.
- Le résultat établit une opération faite avec une clé sur l'appareil inscrit et une authentification locale. Il ne prouve ni la vérité d'un média, ni l'identité civile, ni que la personne a vu et confirmé le texte exact sur un écran protégé. L'API n'empêche pas une prise de contrôle du système. Aucun gabarit biométrique ne transite.

## Intégration

Prérequis côté serveur : Node 24.24+, OpenSSL 3 avec un chemin d'exécution maîtrisé (option `opensslPath` de la politique, voir HARDWARE.fr.md), SQLite persistant protégé, X.509 et une horloge de confiance. Sur Android : SDK 30+, permission `android.permission.USE_BIOMETRIC`, authentification biométrique forte configurée. Le profil exige une clé par installation, créée localement, non importée. Le module Kotlin `native/android/HardwareIdentity.kt` couvre la génération de la clé et la signature ; ce n'est pas une application. Il n'a pas encore été compilé : la compilation exige d'accepter la licence du SDK Android, ce que seul le propriétaire peut faire. `native/android/build-kotlin.ps1` enchaîne cette acceptation (interactive), l'installation de la plateforme Android 35 et la compilation. Ce profil n'accepte comme preuve ni des clés FIDO externes, ni des fournisseurs iOS, ni des émulateurs ; iOS a son propre profil (Apple App Attest, voir HARDWARE.fr.md).

1. Provisionner hors bande les certificats racines autorisés (racines Android officielles, jamais extraites sans validation de la chaîne reçue), l'identité de l'application et les politiques. Ce candidat rejette partout les certificats expirés : aucun régime d'exception pour les anciennes racines. Tester la rotation et le renouvellement des attestations avant toute production.
2. Appeler `createAndroidPresence` avec une audience et une politique propres à l'intégration. Pour Google, `getRevocationStatus: createGoogleAndroidRevocationSource()` consulte le point officiel par HTTPS. Le point tiers est consulté côté serveur ; aucun numéro de série ni aucune donnée d'utilisateur n'est envoyé au point de révocation.
3. Protéger les méthodes d'inscription et de vérification par des routes applicatives authentifiées et limitées en débit. `authorizeRegistration` doit valider une approbation indépendante et de courte durée pour le compte, l'appareil, sa clé et le défi exact, jamais `true` par défaut. Le serveur choisit le compte et l'action ; le client ne les choisit pas au nom d'un tiers. Toute récupération doit faire appel à une autorité indépendante ou à un appareil déjà reconnu.
4. `beginRegistration` rend d'une part `attestationChallenge`, à passer tel quel (décodé du base64url) au Keystore, d'autre part `hardwarePayload`, à signer. Le client rend `response: {certificates, signature}` plus le `deviceProof` habituel. Gérer l'échec d'inscription avant de créer un nouvel alias. Le serveur rend `credentialId` ; ne conserver que les identifiants nécessaires, pas la chaîne entière dans les journaux.
5. `beginVerification` prend un tableau d'octets d'intention canonique (destinataire, type d'action, identifiant de session et liaison au canal dans le cas d'un appel). Le client affiche l'intention, sollicite une biométrie locale avec `BiometricPrompt.CryptoObject`, signe le `hardwarePayload`, puis soumet `{credentialId, signature}` et la nouvelle preuve d'installation. N'afficher le badge matériel que pour `verification === 'android-hardware-auth-per-use'`. Aucun badge à partir d'une clé logicielle ou d'une réponse `createPresence` ordinaire.

## Recette physique bloquante avant publication

Ces essais ne sont pas marqués comme réussis. Dans un banc d'essai privé, sur deux appareils Android compatibles, dont au moins un avec StrongBox, avec l'application signée par un certificat autorisé :

| Essai | Attendu |
| --- | --- |
| Installation propre, puis une action sur A | Attestation cohérente, et premier succès uniquement après authentification locale |
| Session commencée sur A, requête soumise par B | Pas de badge matériel sur B avant une inscription indépendante |
| Requête sur A sans biométrie réussie, même avec l'écran déverrouillé | Aucune signature valide, et un refus côté serveur |
| Annulation, ou enrôlement d'une nouvelle biométrie | Pas de succès avec l'opération en cours ; vérifier l'invalidation et l'enrôlement de remplacement |
| Restauration d'une sauvegarde sur B | L'ancienne clé matérielle ne suit pas ; le serveur ne valide pas B comme A |
| Appareil remplacé et révoqué après synchronisation | A perd le badge ; B ne l'obtient qu'après une approbation indépendante |
| Liste de révocation indisponible après expiration | Aucun badge matériel |
| Appareil TEE, puis politique StrongBox stricte | Accepté sous une politique TEE si le reste est valide ; refusé sous une politique StrongBox |
| Serveur sans mise à jour de confiance | Pas de succès une fois l'état expiré ; mesurer le délai de convergence |

Les essais logiciels exécutent la vraie cryptographie avec des certificats d'essai **synthétiques**, ainsi qu'une horloge et une configuration d'essai ; une véritable chaîne Android Keystore d'un téléphone Pixel est aussi vérifiée (`test/real-attestation.test.mjs`, dans le dépôt source). Ils n'attestent pas le comportement d'un téléphone, de sa sauvegarde ou d'une biométrie. Le seuil Android, la compatibilité entre modèles et le code Kotlin nécessitent encore compilation et recette. La protection d'une clé d'émetteur d'entreprise par un HSM et la confirmation matérielle du texte exact restent des profils distincts à construire et à valider.

Sources : [Android Key Attestation](https://developer.android.com/privacy-and-security/security-key-attestation), [schéma AOSP](https://source.android.com/docs/security/features/keystore/attestation), [Android Keystore](https://developer.android.com/privacy-and-security/keystore).
