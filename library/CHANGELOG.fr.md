[English](CHANGELOG.md) · **Français**

# Journal des versions

Chaque version sortie est inscrite ici, la plus récente en premier, avec ce qui change pour ceux qui utilisent la bibliothèque. Les numéros suivent le versionnage sémantique : avant la version 1.0.0, une nouvelle version mineure peut changer l'interface.

## 0.5.0-rc.2

Troisième version candidate. Le code qui signe et qui vérifie est celui de la 0.5.0-rc.1 : ce qui change est la fabrication des paquets et ce que disent les documents.

- Le paquet npm est fabriqué et envoyé par le flux public `release.yml` du dépôt, et porte une déclaration signée de l'enregistrement dont il est issu (provenance). `npm audit signatures` la contrôle.
- La bibliothèque C# ne porte plus le chemin du dossier où elle a été construite.
- Le README annonce les quatre recettes du guide pour les agents, et aucun de ses liens ne sort du paquet.

## 0.5.0-rc.1

Deuxième version candidate. Rien ne change dans le format des preuves, du magasin ni du journal : les deux versions candidates se lisent l'une l'autre.

- Un guide pour les agents IA et les assistants de programmation, [AGENTS.fr.md](AGENTS.fr.md), livré dans le paquet : quand utiliser la bibliothèque et quand ne pas l'utiliser, dix règles sur lesquelles on se trompe facilement, quatre recettes complètes que la suite d'essais exécute, les valeurs par défaut et leurs bornes.
- Chaque fonction exportée est décrite dans les déclarations de types (`index.d.ts`, `browser.d.ts`).
- Une valeur refusée avant toute vérification dit désormais la règle : le corps (des octets, de 1 à 65 536), un identifiant, une durée de validité (avec la valeur reçue et les bornes), le SHA-256 d'un fichier (base64url, 43 caractères, pas de l'hexadécimal).
- La ligne de journal d'un verdict accepté porte la raison que l'appelant reçoit (`verified_with_fresh_trust`, `artifact_bytes_match_trusted_publisher`, `device_signed_media_bytes`, et les raisons de la bascule planifiée) au lieu de `verified`. Un programme qui filtrait les lignes acceptées du journal sur la raison `verified` en mode géré doit employer les nouveaux mots ; `status` ne change pas.
- L'exemple `linked-systems` lit la bonne ligne du journal et affiche `true`.
- Le portage Rust déclare la version dont il a réellement besoin, Rust 1.88.
- La note d'installation dit ce que npm répond sur un Node.js plus ancien que 24.24, à côté de la commande.

## 0.5.0-rc.0

Première version candidate.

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
