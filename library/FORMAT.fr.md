[English](FORMAT.md) · **Français**

# Preuve d'identité locale v1 — profil privé d'interopérabilité

Ce document permet d'écrire une implémentation indépendante. Le profil est versionné, pas encore un protocole public stable ; ses chaînes d'identification ne sont ni des marques ni des identifiants enregistrés. L'enveloppe est un **JWS compact**, simple à produire en navigateur comme en Node. L'ancien essai CBOR/COSE est un artefact historique distinct, incompatible.

Le profil 2 (ML-DSA-65, post-quantique) et le profil 3 (ML-DSA-65 et Ed25519 ensemble, signature composite de la RFC 10073) gardent la même structure ; leurs différences sont décrites dans [AGILITY.fr.md](AGILITY.fr.md).

## Structure

- La chaîne ASCII sérialisée est `h.p.s` : trois segments base64url non vides, sans remplissage. Aucun retour à la ligne, espace ou suffixe. 120 000 caractères au plus.
- `h` est le JSON compact UTF-8 de exactement `{"alg":"Ed25519","typ":"hua-proof-v1","kid":"…"}`, champs dans cet ordre, sans espace. `kid` est le SHA-256, en base64url sans remplissage, des 32 octets bruts de la clé publique Ed25519.
- `p` contient le JSON compact UTF-8 d'un tableau de exactement neuf champs : `[1,subject,role,purpose,audience,nonce,issuedAt,expiresAt,body]`.
  - `subject`, `purpose` et `audience` : 1 à 128 caractères ASCII, le premier alphanumérique, puis des alphanumériques ou `. _ : / @ -`.
  - `role` : `service`, `installation`, `device` ou `agent`.
  - `nonce` : base64url sans remplissage de 24 octets aléatoires.
  - Temps : entiers JSON sûrs et positifs, en millisecondes Unix, en décimal, sans fraction ni écriture redondante.
  - `body` : base64url sans remplissage de 1 à 65 536 octets opaques. Le segment de charge décodé fait 88 500 octets au plus.
- `s` est le base64url sans remplissage d'une signature Ed25519 de 64 octets sur la chaîne ASCII `h.p`. Aucun autre algorithme, aucune rétrogradation implicite.
- **JSON canonique** : les octets reçus doivent être exactement la sérialisation compacte JavaScript (`JSON.stringify`) de la valeur décodée. Le vérificateur refuse d'abord tout encodage non canonique, puis vérifie la signature sur les octets encodés d'origine, jamais sur un message reconstruit.

## Admission des clés publiques

Une clé publique Ed25519 n'est admise (inscription, autorité, ligne d'un état de confiance, récupération) que si elle est l'encodage **canonique** d'un point de la courbe **d'ordre premier** : coordonnée `y < 2^255 − 19`, pas de bit de signe avec `x = 0`, point sur la courbe, point différent de l'identité et `[L]·A = identité`. Les points d'ordre faible ou mixte sont refusés : avec une clé d'ordre faible, une signature peut être forgée sans clé privée.

## Sémantique

- Durée de vie maximale d'une preuve : 24 heures. Elle est acceptée avant son expiration (`now < expiresAt`), avec au plus 30 secondes d'avance (`issuedAt ≤ now + 30 000`), **une seule fois** par (sujet, destinataire, nonce) dans un magasin partagé. Le manifeste d'artefact (but `release-artifact-v1`) est la seule exception : il n'est pas consommé.
- Ordre des contrôles et motifs : lecture stricte (`refused`/`malformed`), clé inconnue (`not_established`/`unknown_signer`), signataire inactif (`refused`/`inactive_signer`), signature fausse (`refused`/`invalid_signature`), identité ou rôle différent de la clé épinglée ou de l'attendu (`refused`/`unexpected_identity`), but ou destinataire (`refused`/`wrong_context`), fenêtre de temps (`refused`/`outside_validity_window`), puis consommation (`accepted`/`verified`, ou `refused`/`already_received` au second passage).
- Le rôle est épinglé indépendamment ; seule la configuration de l'hôte fixe le contexte attendu. Pour les messages ordinaires, aucun défi préalable n'est nécessaire ; la confirmation de session ajoute des tickets WebAuthn à usage unique. Seule une preuve valable consomme un reçu, dans la même transaction que la décision. Signer un avis n'autorise pas son contenu et ne chiffre pas le canal.
- **Inscription** : buts `identity-enrollment-v1` et `identity-possession-v1`. Le service approuvé signe le tableau JSON `[id,role,clé publique en base64url]` ; la preuve de possession signe l'empreinte SHA-256 en base64url du premier jeton exact. Les deux utilisent le même destinataire attendu. L'inscription et la consommation des deux preuves sont atomiques. Une ancre de service n'est jamais créée par ce chemin.
- **Preuve d'appareil pour la présence** : but `identity-local-verification-v1`. Le corps opaque est un tableau UTF-8 de type, identifiant de ticket, défi WebAuthn, compte, appareil, empreinte de clé d'appareil attendue et empreinte de l'action (`null` à l'inscription). Le serveur épingle le RP ID et l'origine HTTPS, vérifie le credential et la fraîcheur du défi, la preuve d'installation, et met à jour le compteur dans la transaction qui consomme le ticket. La confirmation couvre les octets d'action explicites, pas la conversation ni un flux de capteur.

## Vérifier indépendamment

```bash
node tools/make-vectors.mjs
python tools/verify-vectors.py
node tools/make-conformance-vectors.mjs
```

- `verify-vectors.py` (Python et `cryptography`, version notée dans verification-results.md) vérifie hors ligne les exemples d'origine ; ce n'est pas le vérificateur JavaScript.
- `vectors/conformance-v1.json` est le contrat entre langages : 91 cas dont chaque verdict est produit par la référence (signatures Ed25519 identiques à l'octet, vérifications, audiences gérées, confiance distribuée, ML-DSA-65, profil 3 et ses deux signatures, clés faibles). Les implémentations de `../ports` le rejouent toutes.

Les clés des exemples sont du matériel d'essai public.

Références : [RFC 7515](https://www.rfc-editor.org/rfc/rfc7515.html), [RFC 8032](https://www.rfc-editor.org/rfc/rfc8032.html), [RFC 9864](https://www.rfc-editor.org/rfc/rfc9864.html), [W3C WebAuthn](https://www.w3.org/TR/webauthn-3/), [NIST SP 800-63B](https://pages.nist.gov/800-63-4/sp800-63b.html).
