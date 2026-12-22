[English](README.md) · **Français**

<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="library/assets/logo/hua-proof-logo-dark.svg">
    <img src="library/assets/logo/hua-proof-logo.svg" alt="HUA Proof" width="340">
  </picture>
</p>

# HUA Proof — bibliothèque d'identité vérifiable

Une bibliothèque pour **tout système qui doit savoir à qui il parle** : un centre de contrôle et une machine, un serveur et un téléphone, une application et un capteur. Chaque côté garde sa propre clé, de préférence dans un objet physique, et contrôle chaque message d'après la configuration qu'il détient lui-même. C'est une bibliothèque, pas un service : rien à démarrer, aucun compte, aucun serveur central.

**La voir à l'œuvre, en une minute.** L'installation, un ordre vérifié, puis quatre tentatives de tricherie ; chaque réponse à l'écran est celle de la bibliothèque. Le film est en anglais.

https://github.com/user-attachments/assets/c786e4da-63ad-4682-becd-4bb2ee5fbf8e

Créée par Richard Kaboré, sous licence Apache 2.0 (voir [LICENSE](LICENSE) et [NOTICE](NOTICE)).

## Par où commencer

| Vous voulez | Allez à |
| --- | --- |
| Installer la bibliothèque dans un projet JavaScript ou TypeScript | [library/README.fr.md](library/README.fr.md), section « Installer dans votre projet » |
| L'utiliser depuis Python, Java, C#, Go ou Rust | Le guide de votre langage : [Python](ports/python/README.fr.md), [Java](ports/java/README.fr.md), [C#](ports/csharp/README.fr.md), [Go](ports/go/README.fr.md), [Rust](ports/rust/README.fr.md) |
| L'utiliser depuis n'importe quel autre langage | [library/BRIDGE.fr.md](library/BRIDGE.fr.md) |
| Utiliser la bibliothèque avec un agent IA ou un assistant de programmation | [library/AGENTS.fr.md](library/AGENTS.fr.md) |
| Trouver ce que fait une fonction | [library/API.fr.md](library/API.fr.md) |
| Savoir ce qui est garanti et ce qui ne l'est pas | [library/SECURITY.fr.md](library/SECURITY.fr.md) |
| Signaler un problème de sécurité | [SECURITY.fr.md](SECURITY.fr.md) |
| Proposer un changement | [CONTRIBUTING.fr.md](CONTRIBUTING.fr.md), et le [code de conduite](CODE_OF_CONDUCT.fr.md) |
| Voir ce qui a changé d'une version à l'autre | [library/CHANGELOG.fr.md](library/CHANGELOG.fr.md) |

## Ce que contient ce dépôt

| Dossier | Contenu |
| --- | --- |
| `library` | La référence complète en JavaScript et TypeScript, ses documents, ses exemples, ses essais et le pont universel. C'est ce dossier qui devient le paquet `hua-proof`. |
| `ports` | Le noyau de confiance natif en Python, Java, C#, Go et Rust, le contrat qu'ils partagent ([ports/CONTRACT.fr.md](ports/CONTRACT.fr.md)) et un client Python pour le pont. |

Les mentions des fichiers de tiers sont dans [THIRD-PARTY-NOTICES.txt](THIRD-PARTY-NOTICES.txt).

## État de cette version

C'est une version candidate. Les résultats exacts de sa vérification sont dans [library/verification-results.fr.md](library/verification-results.fr.md), et ce qui n'est pas encore prouvé est listé à la fin de [library/README.fr.md](library/README.fr.md).
