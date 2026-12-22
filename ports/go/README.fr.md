[English](README.md) · **Français**

# Implémentation native Go du noyau de confiance

Ce dossier contient le portage en Go du **noyau de confiance** de la bibliothèque de référence
(`library/`, en JavaScript). Il rend exactement les mêmes verdicts et les mêmes motifs que la
référence, dans le même ordre de contrôle. Ce n'est pas une promesse : c'est vérifié par
l'exécution des 91 cas de `library/vectors/conformance-v1.json`, puis par la référence elle-même,
qui contrôle ce que ce portage a signé (voir plus bas).

Le contrat commun à toutes les implémentations natives est décrit dans `ports/CONTRACT.fr.md`.

## Ce que couvre ce portage

| Fonction | Ce que vous obtenez |
|---|---|
| Preuve d'origine, profil 1 (Ed25519) | Identité à partir d'une graine de 32 octets ou générée ; signature `hua-proof-v1` déterministe (mêmes graine et entrées, y compris `ID`, `Now` et `TTLMs` : jeton identique octet pour octet à celui de la référence) ; vérification contre des clés épinglées. |
| Preuve d'origine, profil 2 (ML-DSA-65) | Identité générée (ou reconstruite à partir de sa graine FIPS 204) ; signature et vérification `hua-proof-v2`. Clé publique : DER SPKI de 1 974 octets ; empreinte `kid` : SHA-256 de ce DER ; signature de 3 309 octets, en mode pur, contexte vide. |
| Preuve d'origine, profil 3 (ML-DSA-65 et Ed25519 ensemble) | La signature composite de la RFC 10073 : une preuve, deux signatures sur les mêmes octets, acceptée seulement si les deux sont valides. `NewCompositeIdentity` ou `NewCompositeIdentityFromKey`, `SignComposite`, `NewCompositePin`, `VerifyComposite`. Clé publique : 1 984 octets (ML-DSA-65 puis Ed25519) ; `kid` : SHA-256 de ces octets ; signature de 3 373 octets ; clé privée : les deux graines de 32 octets. Vérifié contre le vecteur d'essai officiel de la RFC 10073. Sans état, comme `verifyHybridPinned`. |
| Rejeu et horloge | Le `Verifier` consomme chaque preuve acceptée une seule fois par (sujet, audience, identifiant) jusqu'à son expiration. L'heure de décision ne recule jamais : un recul de 30 secondes au plus est évalué à la dernière heure vue ; au-delà, vous recevez l'erreur `ErrClockRewind`. |
| Confiance distribuée (profil 1) | Le `TrustRealm` applique des états signés par un quorum d'autorités épinglées, avec toutes les règles d'historique de la référence (identités fermées, clés retirées, clés d'autorité jamais utilisées comme charge de travail, rôle et émetteur immuables, retour en arrière, fourche, idempotence), puis vérifie les paquets « gérés ». Ses reçus et son horloge sont partagés entre l'application des états et la vérification des paquets, comme dans la base de la référence. |
| Audience gérée | `ManagedAudience(realm, audience)` : `managed-v1:` suivi du SHA-256, en base64url sans remplissage, du JSON `[realm,audience]`. |
| Persistance | `Export()` / `ImportVerifier()` et `Export()` / `ImportTrustRealm()` : tout l'état (épingles, reçus, horloge, politique, état de confiance, historique) en JSON. L'import revérifie chaque champ et relit l'état de confiance à partir de son corps signé. |

**Clés Ed25519 faibles refusées.** Toute clé publique Ed25519 doit être un encodage canonique
(y < p, pas de x = 0 avec le bit de signe), un point de la courbe et d'ordre premier ([L]·A =
identité, A ≠ identité). Sans ce contrôle, la clé « point identité » permettrait à n'importe qui
de fabriquer une signature valide sur n'importe quel message. Épingler une telle clé ou la déclarer
comme autorité renvoie une erreur. Un état de confiance signé qui en contient une est refusé
(`refused` / `invalid_trust_metadata`). Une clé faible héritée d'un ancien export reste chargée
mais n'est jamais reconnue : une épingle ancienne donne `invalid_signature`, une ligne ou une
autorité ancienne est ignorée (signataire inconnu).

Les trois états ne se confondent jamais : `accepted`, `refused` (prouvé faux) et
`not_established` (inconnu). Une erreur d'usage de votre part (identifiant attendu invalide, heure
négative ou au-delà de 2^53-1, clé de mauvaise taille, recul d'horloge de plus de 30 secondes)
renvoie une `error`. Un jeton reçu, même hostile, ne provoque jamais de panique : il donne toujours
un verdict. Toutes les méthodes du `Verifier` et du `TrustRealm` sont protégées par un verrou et
peuvent être appelées depuis plusieurs goroutines.

## Journal de traçabilité

L'implémentation de référence tient un journal de chaque verdict : une ligne par décision, chaque ligne chaînée à la
précédente par SHA-256, avec des points de contrôle signés par le détenteur du journal (voir `library/JOURNAL.fr.md`).
Ce port n'écrit pas de journal. Il vérifie un journal exporté par l'implémentation de référence :

- `VerifyJournalExport(exported, checkpoint, publicKey)` vérifie un journal exporté, seul ou face à un point de contrôle signé et à la
  clé publique Ed25519 de son détenteur, que vous devez obtenir par un canal indépendant ;
- `ReadCheckpoint(token)` lit strictement un point de contrôle, sans vérifier sa signature.

La réponse prend l'un de trois états qui ne se confondent jamais : `intact` (le journal correspond au point de contrôle
signé), `broken` (une altération est prouvée, et le numéro de la première ligne fautive est donné) et `not_evaluated`
(rien de fiable à quoi comparer : pas de point de contrôle, ou un point de contrôle dont la signature n'est pas valide).
Une entrée qui n'est pas du tout un export de journal rend une `error`. Les 31 cas de `library/vectors/journal-v1.json`
sont rejoués par les essais de ce port et donnent les mêmes réponses que l'implémentation de référence.

## Installation

Il vous faut Go 1.26.12 ou plus récent (go.mod l'exige : les versions 1.26 antérieures n'ont pas des corrections de sécurité de la bibliothèque standard). Les dépendances sont
`github.com/cloudflare/circl` **v1.6.5** (la bibliothèque standard de Go ne fournit pas ML-DSA),
qui amène `golang.org/x/sys` **v0.51.0**, et `filippo.io/edwards25519` **v1.2.0** (contrôle
d'ordre premier des clés Ed25519). Les deux versions sont figées dans `go.mod` et leurs
empreintes dans `go.sum`.

```sh
cd ports/go
go mod download
go test ./...
```

Le module s'appelle `github.com/hua-proof/hua-proof/ports/go` et le paquet `huaproof`. Il n'est pas encore publié : aucune version n'en est étiquetée dans le dépôt public. Depuis un autre
module, l'utiliser avec une directive `replace` qui pointe vers ce dossier : ajouter ces deux lignes à votre `go.mod`, puis lancer `go mod tidy`.

```
require github.com/hua-proof/hua-proof/ports/go v0.0.0

replace github.com/hua-proof/hua-proof/ports/go => /path/to/ports/go
```

## Exemple d'utilisation

```go
import huaproof "github.com/hua-proof/hua-proof/ports/go"

// Sender side: an identity from a 32-byte seed that you keep in a private place.
door, err := huaproof.NewIdentityFromSeed("atlas-synthetic", "service", seed)
token, err := huaproof.SignPacket(door, huaproof.SignOptions{
	Purpose: "door-command", Audience: "lock-17", Body: []byte("open:gate-2"),
})

// Verifier side: pin the public key, then verify.
v := huaproof.NewVerifier()
err = v.Pin("atlas-synthetic", "service", door.PublicKey(), true)
verdict, err := v.Verify(token, huaproof.Expected{
	Subject: "atlas-synthetic", Role: "service", Purpose: "door-command", Audience: "lock-17",
}, huaproof.NowMs())
if err != nil {
	// usage error, or clock moved back by more than 30 seconds: treat it as an outage
}
switch verdict.Status {
case "accepted": // verdict.Body holds the message; a second presentation gives already_received
case "refused": // verdict.Reason says why (malformed, invalid_signature, wrong_context…)
case "not_established": // unknown key: neither true nor false
}

// Backup: write this export atomically into a private location.
state, err := v.Export()
v2, err := huaproof.ImportVerifier(state)
```

Confiance distribuée :

```go
realm, err := huaproof.NewTrustRealm(huaproof.TrustPolicy{
	Realm: "conformance-realm", Threshold: 2,
	Authorities: []huaproof.Authority{{ID: "authority-a", PublicKey: keyA}, {ID: "authority-b", PublicKey: keyB}},
})
r, err := realm.ApplySnapshot(authorityTokens, huaproof.NowMs()) // trust_updated, trust_rollback…
r, err = realm.VerifyManaged(packet, huaproof.Expected{
	Subject: "control-service", Role: "service", Purpose: "command", Audience: "machine-17",
}, huaproof.NowMs()) // verified_with_fresh_trust, trust_state_missing_or_stale…
```

Pour signer un paquet géré : `huaproof.SignManagedPacket(identity, realm, audience, options)`.

Pour le profil 2 : `huaproof.NewPQIdentity`, `huaproof.SignPQ`, `huaproof.NewPQPin(id, role, spkiBase64url)` et
`huaproof.VerifyPQ(token, pins, expected, now)`. Comme dans la référence, cette vérification
est sans état : elle ne consomme pas de reçu.

Dans `TrustPolicy`, une valeur laissée à zéro prend la valeur par défaut de la référence : seuil 2,
séquence minimale 1, âge maximal 900 000 ms. Dans `SignOptions`, `Now` et `TTLMs` absents valent
l'heure courante et 300 000 ms ; un `ID` vide donne un identifiant aléatoire de 24 octets.

## Lancer l'essai de conformité

Depuis `ports/go` :

```sh
go test ./...                 # replays the 91 cases, plus the tests below
go run ./cmd/port-output      # writes out/port-output.json
```

Puis, depuis `library` (cette étape demande Node.js 24.24 ou plus récent et les dépendances de la référence : lancer une fois `npm ci --ignore-scripts` dans le dossier `library`) :

```sh
node --no-warnings tools/verify-port-output.mjs ../ports/go/out/port-output.json
```

La référence vérifie alors que les trois signatures Ed25519 sont identiques aux siennes, qu'elle
accepte la preuve ML-DSA-65 signée par une clé neuve du portage (et refuse la même preuve altérée),
et qu'elle accepte le paquet géré signé par le portage.

Les essais Go comprennent aussi :

- 96 cas limites (`testdata/differential.json`) dont les verdicts attendus sont **calculés par la
  référence** : JSON non canonique (espaces, `1.0`, exposants, échappements, caractères non ASCII,
  UTF-8 invalide, entiers non sûrs), en-têtes d'autorité lus par `JSON.parse` (null, clés
  dupliquées, clé échappée, marque d'ordre d'octets…) et corps d'état de confiance malformés. Pour
  les régénérer : `node --no-warnings tools/make-differential.mjs` ;
- la conservation du refus de rejeu et de l'horloge après export puis import ;
- l'erreur sur un recul d'horloge de 30 001 ms, et le verdict pour un recul de 30 000 ms ;
- 4 000 jetons hostiles obtenus par mutation, qui doivent tous donner un verdict sans panique ;
- 64 goroutines qui présentent la même preuve : une seule acceptation.

## Ce qui n'est pas couvert (utilisez le pont)

Les parcours à état riche restent dans la référence. Depuis Go, appelez-les par le pont
`library/bin/bridge.mjs` :

- inscription en deux preuves, révocation en cascade des identités émises, rotation de clé avec
  historique (le `Verifier` Go ne connaît que des épingles actives ou inactives) ;
- création et signature des états de confiance par les autorités (`createTrustDocument`,
  `makeTrustSnapshot`), remplacement des autorités (`replaceTrustAuthorities`), autorités de
  secours ;
- bascule post-quantique des domaines de confiance (plans de migration, suspension d'urgence) :
  un `TrustRealm` Go n'a jamais de plan de migration ;
- présence WebAuthn, attestation matérielle Android, récupération, artefacts et médias ;
- chiffrement des clés privées au repos : le portage vous rend la graine (`Seed()`), à vous de la
  stocker dans un coffre adapté. Ne l'écrivez jamais dans un journal.

## Sécurité de l'état exporté

L'export ne contient aucune clé privée, mais il porte la mémoire anti-rejeu et l'historique de
confiance. Stockez-le dans un emplacement privé, de façon atomique. Restaurer un ancien export
rouvre la fenêtre de rejeu et peut faire oublier des clés retirées : c'est la même exigence que
pour la base SQLite de la référence (voir `library/SECURITY.fr.md`).
