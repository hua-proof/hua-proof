[English](README.md) · **Français**

# Implémentation native Rust — `hua_proof`

Ce dossier contient le portage en Rust du **noyau de confiance** de la bibliothèque. La référence reste la bibliothèque JavaScript du dossier `library/`. Ce crate rend **les mêmes verdicts, avec les mêmes motifs, dans le même ordre de contrôle**. Ce n'est pas une promesse écrite : vous pouvez le vérifier vous-même avec les essais décrits plus bas.

## Ce que le crate couvre

| Fonction | Ce que vous obtenez |
|---|---|
| Preuve d'origine, profil 1 (Ed25519) | `Ed25519Identity` : créer une identité (depuis une graine de 32 octets ou au hasard) et signer des paquets `hua-proof-v1`. Avec la même graine et les mêmes données (y compris l'identifiant `id`, l'heure `now` et la durée `ttl_ms`), le jeton est identique à l'octet près à celui de la référence. |
| Vérification, profil 1 | `Verifier` : garde les clés épinglées (identifiant, rôle, clé brute de 32 octets, actif ou non), les reçus anti-rejeu et l'horloge de décision. |
| Preuve d'origine, profil 2 (ML-DSA-65) | `MlDsaIdentity` et `verify_pq` : signer et vérifier des paquets `hua-proof-v2`. Clé publique au format SPKI DER de 1 974 octets, empreinte `kid` = SHA-256 de ce DER, signature de 3 309 octets, mode pur avec un contexte vide. |
| Preuve d'origine, profil 3 (ML-DSA-65 et Ed25519 ensemble) | La signature composite de la RFC 10073 : une preuve, deux signatures sur les mêmes octets, acceptée seulement si les deux sont valides. `CompositeIdentity` (`generate`, `from_private_key`, `sign`), `CompositePin` et `verify_composite`. Clé publique de 1 984 octets (ML-DSA-65 puis Ed25519), `kid` = SHA-256 de ces octets, signature de 3 373 octets, clé privée = les deux graines de 32 octets. Vérifié contre le vecteur d'essai officiel de la RFC 10073. Sans état, comme `verifyHybridPinned`. |
| Rejeu et horloge | Une preuve acceptée est consommée une seule fois par (sujet, audience, identifiant) jusqu'à son expiration ; un second passage donne `refused`/`already_received`. L'heure de décision ne recule jamais : un recul de 30 secondes au plus est évalué à la dernière heure observée ; au-delà, vous recevez une erreur (`Error::ClockMovedBackwards`), pas un verdict. |
| Confiance distribuée | `TrustRealm` : applique des états signés par un quorum d'autorités épinglées, avec toutes les règles d'historique de la référence (sujets fermés pour toujours, clés retirées, clé d'autorité jamais utilisée comme charge de travail, rôle et émetteur immuables, retour en arrière, fourche, idempotence), puis vérifie les paquets « gérés » contre l'état courant. Le domaine partage ses propres reçus et sa propre horloge entre l'application des états et la vérification des paquets, comme la base de la référence. |
| Clés Ed25519 faibles | Toute clé Ed25519 qui entre est contrôlée : encodage canonique (y < p, pas de x = 0 avec le bit de signe), point de la courbe, ordre premier et différent du point identité. Avec une clé faible (par exemple le point identité), n'importe qui pourrait fabriquer une signature valable sur n'importe quel message. Une clé faible est refusée à l'épinglage et comme autorité (`Error`), et une ligne d'état de confiance qui en contient une donne `refused`/`invalid_trust_metadata`. Une clé faible venant d'un ancien export reste chargée pour ne pas bloquer le reste de l'état, mais elle n'est jamais reconnue : épingle → `invalid_signature`, autorité ou ligne → ignorée. Vous pouvez tester une clé vous-même avec `is_strong_ed25519`. |
| Audience gérée | `managed_audience(realm, audience)` : `managed-v1:` suivi du SHA-256 en base64url sans remplissage du JSON `[realm,audience]`. |
| Persistance | `export_state()` et `import_state()` sur `Verifier` et `TrustRealm` : tout l'état (clés, reçus, horloge, historique de confiance) en JSON. |

Les trois états d'un verdict (`Status::Accepted`, `Status::Refused`, `Status::NotEstablished`) ne se confondent jamais. Le motif (`reason`) est exactement la chaîne de la référence.

Un jeton reçu, même hostile, donne toujours un verdict et ne fait jamais planter le programme. Seule une erreur d'usage de votre part (identifiant attendu invalide, heure invalide, horloge reculée de plus de 30 secondes, état importé invalide) renvoie une `Error`.

## Journal de traçabilité

L'implémentation de référence tient un journal de chaque verdict : une ligne par décision, chaque ligne chaînée à la
précédente par SHA-256, avec des points de contrôle signés par le détenteur du journal (voir `library/JOURNAL.fr.md`).
Ce port n'écrit pas de journal. Il vérifie un journal exporté par l'implémentation de référence :

- `verify_journal_export(exported, checkpoint, public_key)` vérifie un journal exporté, seul ou face à un point de contrôle signé et à la
  clé publique Ed25519 de son détenteur, que vous devez obtenir par un canal indépendant ;
- `read_checkpoint(token)` lit strictement un point de contrôle, sans vérifier sa signature.

La réponse prend l'un de trois états qui ne se confondent jamais : `intact` (le journal correspond au point de contrôle
signé), `broken` (une altération est prouvée, et le numéro de la première ligne fautive est donné) et `not_evaluated`
(rien de fiable à quoi comparer : pas de point de contrôle, ou un point de contrôle dont la signature n'est pas valide).
Une entrée qui n'est pas du tout un export de journal rend un `Err`. Les 31 cas de `library/vectors/journal-v1.json`
sont rejoués par les essais de ce port et donnent les mêmes réponses que l'implémentation de référence.

## Installation

Il vous faut Rust 1.85 ou plus récent. Les dépendances sont épinglées à une version exacte, et le fichier `Cargo.lock` est fourni :

| Crate | Version | Rôle |
|---|---|---|
| `ed25519-dalek` | 3.0.0 | Ed25519 (vérification sans cofacteur et `s` canonique, comme OpenSSL) |
| `curve25519-dalek` | 5.1.0 | contrôle des clés faibles (décodage, ordre du point) |
| `fips204` | 0.5.2 | ML-DSA-65 (FIPS 204), en Rust pur |
| `sha2` | 0.11.3 | SHA-256 |
| `getrandom` | 0.4.4 | hasard du système (graines, identifiants) |
| `serde`, `serde_json` | 1.0.230, 1.0.157 | export et import de l'état |

Dans votre `Cargo.toml` :

```toml
[dependencies]
hua_proof = { path = "/path/to/ports/rust" }
```

La bibliothèque n'est pas encore publiée sur crates.io. Sous Windows, si la compilation échoue à cause de chemins trop longs, indiquez un dossier de compilation court, par exemple `set CARGO_TARGET_DIR=C:\hua-proof\target-rust`.

## Utilisation

```rust
use hua_proof::*;

// A device signs.
let door = Ed25519Identity::from_seed("door-17", "device", &seed)?;
let token = door.sign(&SignInput::new("open", "lock-17", b"open"))?;

// The verifier pins the key, then judges.
let mut verifier = Verifier::new();
verifier.add_pin("door-17", "device", door.public_key(), true)?;
let expected = Expected::new("door-17", "device", "open", "lock-17");
let verdict = verifier.verify(&token, &expected, now_ms())?;
if let Some(proof) = verdict.proof.filter(|_| verdict.status == Status::Accepted) {
    // proof.subject, proof.role, proof.purpose, proof.audience, proof.id, proof.body
}

// Save the state (in a private location, atomically).
let state = verifier.export_state()?;
let verifier = Verifier::import_state(&state)?;

// Distributed trust.
let policy = TrustPolicy::new(vec![Authority::new("authority-a", key_a), Authority::new("authority-b", key_b)], 2);
let mut realm = TrustRealm::new("my-realm", &policy)?;
let v = realm.apply_snapshot(&authority_tokens, now_ms())?;
let v = realm.verify_managed(&managed_token, &Expected::new("command-service", "service", "command", "machine-17"), None, now_ms())?;
```

`use hua_proof::*` apporte aussi le `Result<T>` propre à la bibliothèque (son type d'erreur est `hua_proof::Error`), qui prend la place du `Result` standard dans ce fichier. Pour un `Result` avec un autre type d'erreur, écrire `std::result::Result<T, E>`, ou importer un à un les noms utiles.

Un point d'attention : restaurer un **ancien** export rouvre la fenêtre de rejeu et efface l'historique postérieur. C'est la même exigence que pour la base SQLite de la référence (voir `library/SECURITY.fr.md`) : conservez toujours le dernier état.

## Lancer l'essai de conformité

Depuis ce dossier (sous Windows, régler d'abord le dossier de compilation court, comme dit plus haut ; la dernière commande demande Node.js 24.24 ou plus récent et les dépendances de la référence : lancer une fois `npm ci --ignore-scripts` dans le dossier `library`) :

```
cargo test
cargo run --example port_output
cd ../../library
node --no-warnings tools/verify-port-output.mjs ../ports/rust/out/port-output.json
```

- `cargo test` rejoue les **91 cas** de `library/vectors/conformance-v1.json`, produits par la référence elle-même : 3 signatures identiques à l'octet près, 20 vérifications Ed25519 avec un seul vérificateur partagé, 3 audiences gérées, 21 étapes de confiance avec un seul domaine, 6 vérifications ML-DSA-65, 17 vérifications de profil 3, 7 clés composites dont la moitié Ed25519 est faible, et pour chacune des 7 clés faibles, 2 cas (l'épinglage échoue ; un état de confiance qui la contient reçoit le verdict de la référence). Chaque statut et chaque motif doivent correspondre.
- Il rejoue aussi **761 cas hostiles** (`tests/data/differential-v1.json`) jugés par la référence : jetons mutés au hasard, en-têtes échappés ou dupliqués, JSON non canonique signé valablement, corps de confiance invalides signés par tout le quorum (dont des clés faibles), paquets gérés altérés. Le générateur est `tools/make-differential-vectors.mjs` (lancez-le depuis ce dossier avec Node.js pour le refaire).
- Il vérifie enfin que l'export puis l'import gardent le refus du rejeu, et qu'un recul d'horloge de 30 001 ms donne une erreur.
- `cargo run --example port_output` écrit `out/port-output.json` ; l'outil de la référence vérifie ensuite ce que le port a signé.

## Ce qui n'est pas couvert

Les parcours à état riche restent dans la référence. Vous y accédez depuis Rust par le **pont** (`library/bin/bridge.mjs`) :

- inscription en deux preuves, présence WebAuthn, attestation matérielle Android, récupération ;
- bascule post-quantique d'un domaine de confiance (plan de migration, gel des anciennes autorités) : le `TrustRealm` de ce crate ne gère pas de migration ;
- artefacts et médias ;
- stockage SQLite : ce crate garde son état en mémoire et vous le confie en JSON.

Autres différences à connaître :

- Un `TrustRealm` correspond à un seul domaine. Pour plusieurs domaines, créez plusieurs objets.
- Les clés épinglées du `Verifier` n'ont pas de hiérarchie d'émetteur : `revoke(id)` désactive les clés de cet identifiant seulement. Révoquez aussi, vous-même, les identités qu'il avait émises.
- `verify_pq` renvoie une erreur si l'attendu ou l'heure sont invalides, alors que la référence ne les contrôle pas à cet endroit. C'est un renforcement : les verdicts sur des entrées valides sont identiques.
- La signature ML-DSA-65 accepte un `id` fixé par vous (la référence en tire toujours un au hasard). Sans `id`, le comportement est le même.

## Pour C, C++ et Swift

Le crate n'utilise aucun code `unsafe` et n'expose aujourd'hui qu'une interface Rust. Il pourra plus tard exposer une **interface C (C ABI)**, par exemple avec `cbindgen`, pour être appelé depuis C, C++ ou Swift sans passer par Node.js.
