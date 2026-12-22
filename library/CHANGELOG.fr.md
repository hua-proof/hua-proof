[English](CHANGELOG.md) · **Français**

# Journal des versions

Chaque version sortie est inscrite ici, la plus récente en premier, avec ce qui change pour ceux qui utilisent la bibliothèque. Les numéros suivent le versionnage sémantique : avant la version 1.0.0, une nouvelle version mineure peut changer l'interface.

## 0.5.0-rc.0

Première version candidate. Elle n'est pas encore publiée sur le registre npm.

- Preuve d'origine signée avec Ed25519 (profil 1), avec ML-DSA-65 post-quantique (profil 2), ou avec les deux à la fois (profil 3 : la signature composite de la RFC 10073, acceptée seulement si les deux signatures sont valides ; dans la référence, domaines gérés, présence, récupération, artefacts, médias et module navigateur compris, et dans les cinq ports natifs), avec trois états de verdict : `accepted`, `refused`, `not_established`.
- Enrôlement à deux preuves, confiance distribuée par quorum, récupération d'un appareil perdu, bascule planifiée d'Ed25519 vers ML-DSA-65 ou vers des clés composites : aucune moitié d'une clé composite ne sert deux fois dans un domaine, et aucune identité ne revient vers un profil plus faible.
- Le magasin local passe en version 7 quand cette version l'ouvre pour la première fois (une nouvelle table retient les moitiés des clés composites) ; les versions plus anciennes de la bibliothèque refusent ensuite de l'ouvrir.
- Attestation matérielle avec quatre profils : Android Keystore, TPM 2.0, Apple App Attest, FIDO2. Signature par un composant externe à travers une fonction de rappel.
- Présence : confirmation WebAuthn locale liée à l'action exacte et à l'appareil enrôlé.
- Manifestes signés d'artefacts et chaînes d'octets signées de médias.
- Journal de traçabilité chaîné par empreintes, avec points de contrôle signés.
- Fonctions pour l'exploitant : contrôle de santé, alertes avant expiration, veille du journal, chaque motif de verdict expliqué.
- Pont universel pour tout langage, et noyau de confiance natif en Python, Java, C#, Go et Rust.

Ce qui n'est pas encore prouvé est listé à la fin de [README.fr.md](README.fr.md).
