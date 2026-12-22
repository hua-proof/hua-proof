[English](BRIDGE.md) · **Français**

# Pont universel — toute la bibliothèque depuis n'importe quel langage

Le pont (`bin/bridge.mjs`, commande `hua-proof-bridge` une fois le paquet installé) est un processus enfant que votre programme lance lui-même. Il échange **une ligne JSON par message** sur l'entrée et la sortie standard. Tout langage capable de lancer un processus et de lire des lignes l'utilise : C, C++, Swift, Kotlin, PHP, Ruby, Lua, Dart, et les autres. Il donne accès à **toutes** les fonctions exportées de la bibliothèque, y compris celles que les ports natifs ne portent pas : inscription, présence WebAuthn, attestation Android, récupération, bascule post-quantique, artefacts et médias.

Exigence : Node.js 24.24 ou plus récent sur la machine. Aucun réseau, aucun fichier propre au pont.

Pour le lancer depuis un projet où le paquet est installé : `node --no-warnings node_modules/hua-proof/bin/bridge.mjs` (ou la commande `hua-proof-bridge`). Sans `--no-warnings`, Node.js écrit sur la sortie d'erreur son avertissement attendu à propos de la base SQLite intégrée.

## Protocole `hua-proof-bridge-v1`

Au démarrage, le pont écrit :

```json
{"ready":"hua-proof-bridge-v1","functions":["applyTrustSnapshot","createIdentity",…],"classes":["IdentityStore"]}
```

Chaque demande porte un `id` choisi par l'hôte ; la réponse reprend cet `id` et contient `result` ou `error` (`{"message":"…"}` seulement : une ligne d'au plus 300 caractères, sans pile, tout nom de dossier ou de fichier remplacé par `<path>`). L'`id` est un nombre entier ou un texte d'au plus 128 caractères ; tout autre reçoit `{"id":null,"error":{"message":"invalid request id"}}`. `args`, s'il est présent, est une liste. Les réponses peuvent arriver dans un autre ordre que les demandes.

| Demande | Effet |
| --- | --- |
| `{"id":1,"call":"createIdentity","args":[{"id":"machine-17","role":"service"}]}` | Appelle une fonction exportée. |
| `{"id":2,"new":"IdentityStore","args":[]}` | Crée un magasin (seule classe permise) ; rend une référence. |
| `{"id":3,"invoke":{"$ref":"r1"},"method":"enroll","args":[…]}` | Appelle une méthode d'un magasin ou d'un vérificateur reçu du pont. |
| `{"id":4,"release":["r1","r2"]}` | Libère des références. |

**Valeurs spéciales** :

- `{"$bytes":"<base64url>"}` : octets, dans les deux sens.
- `{"$ref":"r12"}` : objet resté dans le pont (clé, magasin, vérificateur). Une **clé** n'est jamais sérialisée, privée ou publique, et n'offre aucune méthode ; seule `exportEncryptedKey` (fichier de clé chiffré par phrase de passe : scrypt, puis AES-256-GCM) peut en sortir une.
- `{"$callback":"name"}` : fonction fournie par l'hôte. Quand la bibliothèque l'appelle, le pont écrit `{"callback":7,"name":"name","args":[…]}` et attend `{"callbackResult":7,"result":…}` ou `{"callbackResult":7,"error":"…"}`. C'est ainsi qu'une clé gardée par un HSM, un élément sécurisé ou le Keystore Android signe sans entrer dans la bibliothèque (`signPacketWithProvider`, `signManagedPacketWithProvider`, etc.).

Fermer l'entrée standard arrête le pont proprement : il répond d'abord à toutes les demandes déjà reçues, puis ferme les magasins. Une demande qui attendait un rappel auquel l'hôte n'a jamais répondu se termine par l'erreur `bridge input closed before the callback was answered` : le pont ne reste jamais derrière, à attendre un hôte disparu.

## Exemple complet (Python)

Le client `hua_proof_bridge.py` est un seul fichier sans dépendance, dans le dossier `ports/bridge/python` du dépôt source. Il gère les identifiants, les références et les rappels. Copié à côté de votre propre code, il faut lui dire où est le pont : `Bridge(script="node_modules/hua-proof/bin/bridge.mjs")`.

```python
from hua_proof_bridge import Bridge, decode_bytes, encode_bytes

with Bridge() as bridge:
    store = bridge.create("IdentityStore")
    centre = bridge.call("createIdentity", {"id": "control-centre", "role": "service"})
    bridge.invoke(store, "enroll", {"id": centre["id"], "role": "service", "publicKey": centre["publicKey"]})
    token = bridge.call("signPacket", centre, {"purpose": "command", "audience": "door-4", "body": encode_bytes(b"open")})
    expected = {"subject": "control-centre", "role": "service", "purpose": "command", "audience": "door-4"}
    verdict = bridge.call("verifyPacket", store, token, expected)
    assert verdict["status"] == "accepted" and decode_bytes(verdict["body"]) == b"open"
```

Essais, dans le dépôt source : `npm test` (fichier `test/bridge.test.mjs` : parcours complet, refus de tout ce qui sort de la bibliothèque, signature par rappel comme un HSM) et `python -m unittest test_bridge` dans le dossier `ports/bridge/python` (lancé aussi par `npm test`, avertissements traités comme des erreurs).

## Sécurité

- Celui qui écrit sur l'entrée du pont commande la bibliothèque avec les droits du processus. Le pont fait partie de votre programme : lancez-le vous-même et ne reliez **jamais** son entrée à un réseau, à un fichier partagé ou à une saisie d'utilisateur.
- Seules les fonctions exportées et `IdentityStore` sont appelables ; une méthode ne s'appelle que sur une référence de magasin ou de vérificateur, écrite exactement `{"$ref":"…"}` sans autre clé, et seulement une méthode que l'objet définit lui-même (rien d'hérité) ; les noms `constructor`, `__proto__`, `prototype` et `then` sont refusés, de même que les clés d'objet portant ces noms.
- Le nombre de références vivantes est borné (100 000) ; libérez celles dont vous n'avez plus besoin. Une ligne est bornée à 96 Mio, comptés pendant la lecture : une ligne plus longue est abandonnée à mesure qu'elle arrive, reçoit `message too large`, et la ligne suivante est servie.
- Aucune demande n'arrête le pont : ce qui tourne mal dans l'une d'elles revient comme une erreur, et les magasins qu'il tient restent ouverts pour les autres.
- Le client Python lance Node.js par son chemin complet, cherché dans les dossiers absolus de `PATH` et jamais dans le dossier courant (sous Windows, un programme lancé par son seul nom est d'abord pris dans le dossier courant). Faites de même dans votre propre client, ou donnez le chemin complet.
- Le stockage persistant suit les règles de la bibliothèque : un `IdentityStore` sur fichier exige un dossier privé (`createPrivateDirectory`).

## Choisir entre port natif et pont

- **Port natif** (Python, Java, C#, Go, Rust) : vérifier et signer des preuves, appliquer la confiance distribuée, sans dépendre de Node.js. Verdicts identiques à la référence, prouvés par 91 cas.
- **Pont** : tout le reste, ou tout langage sans port natif.
