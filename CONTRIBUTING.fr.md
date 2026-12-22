[English](CONTRIBUTING.md) · **Français**

# Contribuer à HUA Proof

Merci d'y consacrer du temps. HUA Proof est une bibliothèque de sécurité : un petit changement peut affaiblir un contrôle sans aucun effet visible. Les règles ci-dessous existent pour cette raison.

## Avant d'écrire du code

- **Un défaut de sécurité ne se signale jamais dans un ticket public.** Écrivez à contact@huaproof.org ; voir [SECURITY.fr.md](SECURITY.fr.md).
- Pour tout le reste, ouvrez d'abord un ticket et décrivez ce que vous voulez changer et pourquoi. Un changement discuté est relu plus vite.

## Ce que chaque changement doit avoir

1. **Un essai qui échoue avant le changement et réussit après.** Un refus qu'aucun essai n'a jamais vu échouer n'est pas accepté.
2. **Toute la suite au vert**, depuis le dossier `library` : `npm ci --ignore-scripts`, puis `npm test` et `npm run check:types`.
3. **Les deux langues.** Chaque guide existe en anglais (`NOM.md`, la référence) et en français (`NOM.fr.md`). Un changement dans l'un se fait dans l'autre.
4. **Aucun contrôle affaibli.** Un changement ne retire jamais un refus, n'assouplit jamais un essai et ne baisse jamais ce qu'un guide promet pour passer.
5. **Les cinq ports natifs restent alignés.** Un changement des vecteurs communs (`library/vectors`) est rejoué par chaque port, puis `npm run conformance`.

## Ce qui n'est pas accepté

- Une nouvelle primitive cryptographique ou une variante maison. La bibliothèque assemble seulement des primitives normalisées (Ed25519, ML-DSA-65, la signature composite de la RFC 10073).
- Une nouvelle dépendance sans raison écrite dans la demande de fusion ; chaque dépendance est épinglée à une version exacte.
- Des données privées, des clés, de vrais identifiants d'appareil ou des chemins absolus d'une machine, dans quelque fichier que ce soit.

## Licence des contributions

Le projet est sous licence Apache 2.0. En proposant une contribution, vous acceptez qu'elle soit distribuée sous cette licence (section 5 du fichier [LICENSE](LICENSE)).
