[English](DEPLOYMENT-GATES.md) · **Français**

# Portes de validation avant production

**État actuel : version candidate 0.5.0-rc.1, utilisable pour des essais isolés ; aucune validation en production ni certification.**

1. **Environnement réel choisi.** Exécuter depuis une application réelle sur un ordinateur et un téléphone autorisés. Vérifier les versions du système et du navigateur, l'inscription WebAuthn, le comportement hors réseau et après réinstallation. Vérifier que la clé du service vient d'un canal authentifié indépendant du message. Les essais actuels ne fournissent aucune preuve sur Face ID, un vrai téléphone Android ou une clé matérielle.
2. **Révocation en exploitation.** Mesurer le délai réel de distribution ; tester la perte du serveur, les horloges décalées, l'état ancien et la restauration des sauvegardes. La bibliothèque ne peut pas détecter seule le retour en arrière de toute sa base et de son ancre d'amorçage à la fois. Pour les opérations à risque, fournir un point de confiance séparé avec la version minimale approuvée, et refuser l'action quand ce point ne peut pas être vérifié. Les récepteurs peuvent mettre des délais différents à observer la même révocation.
3. **Autorités et reprise.** Mettre les signataires et approbateurs sous contrôle distinct (et indépendant de l'application), faire un exercice de perte, de rotation et de révocation, protéger le magasin local et décider où se situe la responsabilité des mises à jour. Un quorum de publication compromis peut signer un état erroné ; la bibliothèque n'institue pas à elle seule un registre de transparence entre organisations.
4. **Interface et autorisation.** Présenter explicitement l'élément que l'utilisateur confirme ; une empreinte d'action correcte ne prouve pas que l'interface a montré cet élément. Appliquer la décision dans le vrai système d'autorisation. Distinguer preuve de service, preuve de l'appareil, présence non vérifiée et contenu signé. Une preuve de présence ou de provenance ne doit pas être nommée « anti-deepfake certifié ».
5. **Distribution.** Vérifier une application au moyen d'un manifeste publié par l'éditeur attendu, établir le canal de confiance et faire relire la sécurité et les conditions de signalement par un tiers indépendant. Vérifier la maintenance des dépendances, les signatures et la reproductibilité sur les plateformes cibles avant une publication générale. Un manifeste SHA-256 livré dans une archive détecte seulement une corruption de fichiers ; il n'authentifie pas seul l'auteur de l'archive.
6. **Implémentations natives et pont.** Les ports Python, Java, C#, Go et Rust rejouent les 91 cas de conformité et sont vérifiés par la référence (`npm run conformance`) ; chaque port doit être relancé après toute régénération des vecteurs. Le pont ne doit jamais être exposé au réseau (voir BRIDGE.fr.md).
7. **Profils matériels sur de vrais appareils.** Chaque profil matériel utilisé doit passer sa recette physique, décrite dans HARDWARE.fr.md : deux téléphones Android, dont un avec StrongBox ; un TPM matériel ; un iPhone avec le module Swift compilé ; une clé de sécurité FIDO2 ; un PC Windows Hello. N'épingler que des racines obtenues auprès du fabricant, et lancer `npm run check:mutation` et `npm run bench:tpm` sur le code exact à déployer.

Les essais déjà réalisés couvrent :

- la liaison de session simulée ;
- la révocation distribuée entre deux processus HTTPS locaux, avant et après la bascule post-quantique ;
- la rotation et la récupération (profils 1, 2 et 3) ;
- le module navigateur dans de vrais navigateurs (`npm run check:browser`) : Chromium 156, profils 1 et 3 ; Firefox 162, profil 1, et le profil 3 refusé car son WebCrypto n'a pas ML-DSA-65 ;
- le refus d'un état ancien et des clés faibles ;
- l'intégrité d'un artefact et la provenance d'octets ;
- les quatre profils matériels avec des certificats synthétiques, chaque contrôle vu en échec par mutation ;
- le profil TPM 2.0 sur un vrai TPM logiciel ;
- une véritable attestation Apple et une véritable chaîne Android Keystore.

Ils ne valident pas : une installation native, un vrai téléphone Android ou un iPhone, un TPM matériel, une clé FIDO2, la compilation des modules Kotlin et Swift, un dispositif biométrique non simulé, un mécanisme contre le clonage de voix, ni des environnements réglementés.
