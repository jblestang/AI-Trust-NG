# Portée formelle EVD1

Les fonctions ci-dessous sont celles appelées par le binaire evidence.
Le fichier n'est ni un modèle TLA+/Coq du Rust ni une spécification
indépendante. Les annotations spec/proof de Verus sont effacées à la
compilation; les fonctions exec sont vérifiées puis compilées.

| Fonction | Contrat réellement vérifié |
|---|---|
| pdu_codec::serialize/deserialize, canonical_injective | représentation canonique et injectivité de l'encodage des tokens bornés |
| identity | si succès, image canonique des dix premiers tokens (date et 4 champs d'identité) |
| fingerprints | empreintes séparées par domaines exacts incluant les octets fournis |
| occurrence | un compteur égal à un pour le destinataire choisi, zéro ailleurs |
| merge | somme exacte des huit compteurs, même clé, rejet si overflow ou mauvaise clé |
| aggregate | pour toute clé k et tout destinataire d, la somme mathématique des poids des lignes sorties est la somme des poids des lignes entrées, si succès |
| verdict | biconditionnelles de chaque classification, en fonction des deux compteurs et des deux déclarations de couverture |
| authenticate | conjonction de la validité Ed25519 de l'en-tête et de l'égalité de l'empreinte SHA256 du corps à celle attendue |
| next | équivalence séquence bloc = précédente +1 et empreinte précédente égale |
| eligible/purge | seuil 86400 s sans débordement; token de succès ancre durable avant suppression |
| commit | appel à la publication de tête seulement après obtention du token de persistance segment |

L'invariant d'aggregate est réellement quantifié sur toutes les clés et
tous les huit destinataires, avec total mathématique récursif; l'ordre
des entrées est sans effet sur ces totaux. La primitive de tri Rust
standard a un contrat externe de conservation des totaux. Les octets
de clés sont comparés exactement dans le code vérifié.
Les preuves de fusion portent sur u64; les blocs sérialisent u32 avec
conversion vérifiée à l'exécution par try_from.

Base de confiance / limites :
- Evidence_io.rs : analyse de l'en-tête signé et association de son
  champ empreinte au paramètre authenticate, framing, contrôle du mapping,
  association du bon lot et de la bonne tête, sélection d'intervalle de
  blocs, BTreeMap utilisé pour sommer les clés sur plusieurs blocs
  (chaque addition appelle merge), couverture et choix de destinataire,
  entrées et sorties. Ce code Rust n'est pas couvert par un théorème
  end-to-end Verus. En particulier, la bijection index BTreeMap/clé et
  l'exhaustivité du parcours du disque sont des hypothèses d'adaptateur,
  testées mais pas prouvées. Le regroupement de lot aggregate est prouvé.
- Les external_body pour crypto, tri et persistance lient les appels
  Rust à leurs spécifications déclarées. Les tokens garantissent l'ordre
  d'appel et le test de succès, pas une preuve du matériel/FAT/FS; le
  lien entre le segment, la tête, les chemins et l'ancre est une
  responsabilité de l'adaptateur contrôlée à l'exécution et testée.
- Aucune hypothèse logique « SHA256 injectif ». Un attaquant
  computationnel doit réussir une collision/seconde préimage ou une
  falsification Ed25519 pour usurper un contenu à signature existante;
  propriétés cryptographiques et sûreté de la FFI hors preuve.
- Appartenance au journal des observations, pas vérité des valeurs
  métier, réception destinataire, exhaustivité de capture, authenticité
  de l'heure A, fraîcheur absolue de la première observation B.
- La signature couvre le mapping, le stream ID, la session, le numéro,
  l'heure, l'empreinte précédente et l'empreinte du corps. Le fichier
  d'identité de destinataire et la clé publique doivent être provisionnés
  de confiance. Aucun HSM, PKI/horodatage tiers ni audit juridique.
- Les tests de crash sont des arrêts de processus artificiels, sur le
  stockage d'exécution; aucune qualification d'extinction électrique,
  de défaut matériel, de NIC/TAP, de vraie diode, ou d'endurance 24 h.

Références : RFC 8032 pour Ed25519; OpenSSL EVP_SIGNATURE-ED25519 et
EVP_DigestSign/Verify (one-shot avec md=NULL); FIPS 186-5 signatures.
