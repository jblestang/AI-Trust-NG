# Version 3 — mode WINDOW (diode physique, entrée tardive, rétention glissante)

**Lire d'abord [README-window.md](README-window.md)** pour le nouveau mode
de diffusion UDP strictement monodirectionnel, les lots, la rétention à 24 h
et les limites de fraîcheur. Les commandes historiques RFL2 décrites
ci-dessous restent disponibles pour le mode monolithe (test et TCP avant
ou après une passerelle), pas pour TCP directement à travers la diode.
Les deux modes utilisent les mêmes enregistrements applicatifs RFL2, mais
le journal WINDOW a un nouveau format de stockage et de contrôle.
Les résultats de preuve et tests incluent les deux modes.

---

# RFL2 — intégrité sélective des PDU, TCP / UDP / PCAP
Prototype Linux x86_64, Rust et Verus. Version 2 remplaçant RFL1.
Le code Rust exécuté est soumis à Verus directement (contrats, spécifications
et invariants dans le même code), et non un programme de simulation séparé.

## 1. Périmètre

A reçoit les champs sélectionnés par l'application source pour chaque PDU.
La date est un champ original, représenté par ses octets exacts, sans
normalisation ni conversion d'horloge. Les autres champs de la PDU
originale ne sont pas acquis et ne sont pas protégés.

Une PDU logique = un enregistrement authentifié. La séquence s'incrémente
une fois par PDU, indépendamment du mode TCP, UDP ou stockage. Les identifiants
de champs (u32), le type de PDU (u32), la date, les valeurs, leur longueur,
leur ordre et leur nombre sont tous intégrés au message authentifié.
Les identifiants de champ en double sont autorisés et leur position est
authentifiée; une convention de schéma externe peut les interdire si besoin.
Deux PDU identiques consécutives peuvent être légitimes et portent des
séquences distinctes. Les dates peuvent être égales ou décroissantes.

Le regroupement de plusieurs PDU dans un UDP ou un segment TCP relève du
transport RFL2; le regroupement des PDU dans le paquet réseau *original*
n'est pas authentifié. Ce choix évite de lier le noyau aux frontières TCP/UDP.
Si la provenance d'un paquet original doit être attestée elle doit être
fournie comme un champ protégé supplémentaire.

L'authentification commence à la réception des champs par A. Ce code
n'atteste pas l'exactitude de la date, de la sélection ou de l'extraction
initiales. Une altération antérieure à cette frontière est hors périmètre.

Attaquant : réseau et PCAP non fiables, clés, stockage A/B et sélection
de la référence indépendante de confiance. Pas de confidentialité ni
garantie de disponibilité ou de non-répudiation (clé HMAC partagée).
La sécurité cryptographique est conditionnelle à HMAC-SHA-256.

## 2. Compilation et preuve

Prérequis: Rustup, Verus **0.2026.12.13.c2ee748**, Rust **1.100.1**,
libcrypto OpenSSL (bibliothèque et fichier de liaison de développement),
Python 3 pour les tests. Voir
https://github.com/verus-lang/verus/releases/tag/release%2F0.2026.12.13.c2ee748
et https://verus-lang.github.io/verus/guide/.

```sh
rustup toolchain install 1.100.1 --profile minimal
export VERUS=/chemin/vers/verus
./build.sh                     # vérifie ET compile, ne pas ajouter --no-verify
ulimit -c 0
python3 test.py ./flux
```

Les résultats obtenus lors de la livraison figurent dans preuve.txt et
tests.txt. Le script de test crée uniquement un répertoire temporaire.

## 3. Utilisation locale

Le format RFL2 n'est pas compatible avec RFL1. Créer un nouveau journal et
une référence RFL2; conserver l'ancien journal pour audit. Aucune migration
automatique de données RFL1 vers RFL2 (les valeurs d'origine n'étaient pas
nécessairement structurées).

```sh
./flux keygen secret.key
./flux init journal-A-v2 secret.key

# Exemple : les dates doivent être les octets reçus de la PDU source.
printf '2026-12-19T13:42:00.123Z' > date.bin
printf 'champ A' > valeur-A.bin
printf 'champ C' > valeur-C.bin
# Type PDU 7, ID du champ 100, ID du champ 102.
./flux append journal-A-v2 secret.key 7 date.bin 100 valeur-A.bin 102 valeur-C.bin

# Autre PDU, avec date originale différente.
printf '2026-12-19T13:42:00.124Z' > date.bin
printf 'nouveau champ A' > valeur-A.bin
./flux append journal-A-v2 secret.key 7 date.bin 100 valeur-A.bin 102 valeur-C.bin

# Référence sélectionnée indépendamment du trafic/capture contrôlé :
./flux checkpoint journal-A-v2 secret.key attendu.cp
./flux export journal-A-v2 secret.key flux.pcap
./flux verify secret.key attendu.cp flux.pcap
```

La commande append prend des paires FIELD_ID FIELD_FILE après TYPE DATEFILE.
Elle lit les octets des fichiers sans conversion. Les champs sélectionnés
sont déterminés en amont. L'interface interne est commit_pdu sur la liste
de tokens [id_type, date, id_champ, valeur, ...].
Les opérations checkpoint et export doivent viser la même version engagée
(ne pas ajouter de PDU entre ces commandes). Les opérations sur A prennent
un verrou exclusif individuel. Si un append intervient entre elles, la
vérification rejette la version incohérente. Les destinations sont créées
exclusivement (pas d'écrasement).

## 4. Transmission A → B

Pré-provisionner chez B la même clé et **le checkpoint attendu actuel**
indépendamment du trafic capturé, dans un répertoire de confiance.
Cette distribution n'est pas automatisée. Un simple HMAC valide ne prouve
pas que le checkpoint est récent. Vérifier la fraîcheur auprès d'A ou d'une
autorité indépendante. Un ancien préfixe et son ancien checkpoint valide
restent compatibles : une référence authentifiée mais mal sélectionnée ne
détecte pas un rollback. Ne pas accepter les checkpoints fournis uniquement
par la source non fiable du PCAP.

### TCP (flux d'octets; lecture des longueurs avec délai)
B :
```sh
./flux receive secret.key attendu.cp tcp 0.0.0.0:49000 recu-tcp.pcap 30
```
A, après démarrage effectif du récepteur :
```sh
./flux send journal-A-v2 secret.key tcp ADRESSE_IPV4_DE_B:49000
```

### UDP (un ou plusieurs enregistrements complets par datagramme)
B :
```sh
./flux receive secret.key attendu.cp udp 0.0.0.0:49000 recu-udp.pcap 10
```
A :
```sh
./flux send journal-A-v2 secret.key udp ADRESSE_IPV4_DE_B:49000
```

En TCP, le verdict est calculé à la fin propre de la connexion (EOF à une
frontière d'enregistrement) ; en UDP, à la fin de la fenêtre de réception.
Les deux modes réutilisent la même structure d'enregistrement et le même
vérificateur. Le format USER0 de capture interne du récepteur est vérifiable
après redémarrage, sans état mémoire :

```sh
./flux verify secret.key attendu.cp recu-tcp.pcap
./flux verify secret.key attendu.cp recu-udp.pcap
```

TCP normalise la segmentation et les retransmissions; UDP n'assure pas la
livraison. En cas d'interruption ou de rejet, ouvrir un nouveau fichier de
capture et recommencer le transfert du préfixe engagé complet. Aucune remise
à zéro de la séquence A lors d'une reconnexion. La reprise n'est ni
incrémentale ni exactement-une-fois au niveau applicatif; pas d'ACK
applicatif, ni de retransmission UDP automatique. Une coupure côté B
peut laisser un fichier incomplet; celui-ci ne peut être reconnu
complet que si toutes les PDU attendues y figurent et sont authentiques.

## 5. Vérification hors ligne PCAP

Les captures produites par flux (journal A, capture B) utilisent
LINKTYPE_USER0=147 et contiennent les enregistrements RFL2.
Une capture Ethernet II IPv4 réelle du trafic RFL2 est également prise
en charge, avec le port et le protocole explicitement indiqués.

UDP:
```sh
sudo tcpdump -i eth0 -s 0 -w capture-udp.pcap 'udp dst port 49000'
./flux verify secret.key attendu.cp capture-udp.pcap udp 49000
```
TCP (démarrer avant SYN, arrêter après FIN du sens A → B):
```sh
sudo tcpdump -i eth0 -s 0 -w capture-tcp.pcap 'tcp dst port 49000'
./flux verify secret.key attendu.cp capture-tcp.pcap tcp 49000
```
Le port doit être dédié ; la capture TCP ne contient qu'une connexion et
le sens A→B, y compris SYN et FIN. L'adaptateur extrait les segments,
normalise leurs séquences modulo 2^32 en décalages depuis SYN+1 puis appelle
le réassembleur vérifié. Réordonnancement des segments de données,
retransmission et recouvrement identique sont acceptés; trou, segment
contradictoire, SYN/FIN manquant, flux mélangés, RST ou données au-delà
de FIN sont rejetés. Capture préfiltrée, SYN initial avant les données,
pas de TCP Fast Open, plusieurs connexions ou flux de plus de 116,4 Mo.

Le PCAP doit contenir le trafic RFL2 ou une capture USER0 équivalente.
**Un PCAP du trafic applicatif original sans RFL2 n'est pas vérifiable
directement** : il faudrait le même extracteur de champs métier, une
correspondance authentifiée avec les PDU et une référence indépendante.
Le format applicatif original et l'extracteur ne sont pas fournis.
Les timestamps du PCAP et les en-têtes IP/TCP/UDP ne sont pas authentifiés
par RFL2; la date PDU originale, elle, est authentifiée.

Support PCAP classique (micro/nanosecondes, deux endianness), pas PCAPNG,
Linux cooked capture, IPv6, VLAN ou fragments IP. En-têtes et parsing
PCAP ne sont pas formellement vérifiés dans cette version.

## 6. Format binaire RFL2

Tous les entiers d'enveloppe sont en big endian.
Enregistrement commun TCP/UDP/USER0 :
- longueur du corps après les 4 octets de longueur (u32, 60..1160);
- magic ASCII RFL2 (4 octets);
- ID du flux (16 octets, aléatoire lors de init);
- séquence (8 octets BE, commence à 1);
- données canoniques des champs sélectionnés (jusqu'à 1100 octets);
- HMAC-SHA-256 (32 octets).

Données canoniques PDU :
- nombre de tokens (u8, pair, entre 2 et 254);
- pour chaque token: longueur sur 1 octet puis octets exacts du token;
- token 0 = type PDU (4 octets BE);
- token 1 = date originale (1..255 octets, aucun format imposé);
- ensuite paires (ID champ de 4 octets BE, valeur de 0..255 octets).
  Au plus 126 champs supplémentaires, sous la contrainte de 1100 octets
  pour la sérialisation totale. Le code refuse plutôt que tronque.

La sérialisation provient de pdu_codec::serialize (exécutée par commit_pdu).
pdu_codec::deserialize vérifie au récepteur que les octets forment une
représentation canonique, sans octet résiduel. Aucune ambiguïté de
concaténation : canonical_injective est une preuve mathématique Verus
de l'injectivité pour les listes de tokens bien formées sur ce domaine.
Les formats sémantiques de dates et champs ne sont pas interprétés.

T[0] = 32 octets zéro.
T[i] = HMAC-SHA256(K, ASCII("RFL2:record") || 0x00 ||
                    ID_BE || seq_BE || T[i-1] || canonical_pdu).

Le checkpoint fait 92 octets:
magic RFC2 (4), ID (16), n (8), head = T[n] (32), MAC_CP (32).
MAC_CP = HMAC-SHA256(K, ASCII("RFL2:checkpoint") || 0x00 ||
                         ID_BE || n_BE || T[n]).
La clé K contient exactement 32 octets aléatoires. Le nombre, l'ordre,
l'identité et la longueur des tokens, et la longueur des PDU, sont liés
cryptographiquement par les données canoniques et le cadrage strict.
Les références de version RFL1 et RFL2 sont distinctes.

## 7. Persistance / reprise

A maintient un journal PCAP append-only utilisé comme WAL et un checkpoint.
Le commit réellement exécuté par A est orchestré par Verus:
1. Sérialiser et créer l'enregistrement suivant (ID, séquence, HMAC).
2. Append dans le journal; synchroniser via sync_all.
3. Seulement après le succès de 2, l'exécution vérifiée obtient un jeton
   WalSynced associé au nouveau State.
4. Écrire le checkpoint dans le même répertoire en fichier temporaire, fsync,
   rename atomique vers checkpoint, puis fsync du répertoire.
5. Retourner ENGAGÉ; les commandes d'export et d'émission passent
   par la récupération et ne sortent que les PDU engagées.

En reprise, authentifier le checkpoint durable, lire N enregistrements,
et utiliser verify_all pour contrôler le préfixe. Si le préfixe est
invalide, échec fermé sans tronquer. Sinon, supprimer le suffixe au-delà
de N (même partiellement écrit) et synchroniser le journal.
Si crash avant publication durable, l'ancien checkpoint peut survivre:
la donnée non engagée est ignorée. Si le nouveau checkpoint survit, le
record correspondant avait déjà été synchronisé. Une panne après
engagement mais avant retour à l'appelant rend le résultat ambigu
pour l'application: le protocole n'offre pas l'idempotence des requêtes.

B synchronise les entrées des captures produites. Les chemins, fichiers
de confiance, clés et références sont sous contrôle de l'opérateur;
protection contre remplacement, rollback ou suppression du stockage
de confiance explicitement hors modèle.

Hypothèses stockage : un seul écrivain (verrou fichier), système de fichiers
Linux local qui honore fsync, atomicité du rename au sein d'un répertoire
et support de fsync du répertoire, matériel respectant les commandes de
flush même après coupure de courant. Pas de garantie si support défaillant,
cache volatile ne respectant pas fsync, NFS ou rollback hostile.
Source: https://man7.org/linux/man-pages/man2/fsync.2.html
Le test abort() reproduit un arrêt du processus, pas une coupure électrique
réelle ou un crash noyau. Injection de suffixe déchiré simulée séparément.

## 8. Portée exacte des preuves Verus

Les instructions exécutables suivantes font partie du code Rust soumis
à Verus; les spécifications sont aux côtés des fonctions réelles.

- pdu_codec.rs: forme des tokens; sérialisation exacte; lemme
  d'injectivité canonique (pas d'axiome cryptographique); la désérialisation
  réussie implique une représentation exacte et bien formée.
- wire_codec.rs: validation de longueur BE, découpage exact d'une trame,
  découpage de tout le flux en trames contiguës, sans trou ni octet
  résiduel (en cas de succès).
- tcp_reassembly.rs: réassemblage des segments *normalisés*; lorsqu'il
  réussit, chaque octet de sortie est couvert et chaque octet des segments
  d'entrée est égal à l'octet correspondant de sortie. Chevauchement
  divergent et trou rejetés dans l'implémentation.
- main.rs: création/avance, compteur sans débordement, correspondance
  du HMAC, checkpoint; verify_all biconditionnelle (le vérificateur
  doit accepter ssi le MAC du checkpoint, le nombre des records, la
  séquence, le chaînage et le tag final concordent). Le commit_pdu
  relie l'entrée canonique réelle au record engagé.
- commit : validation, WAL sync puis publication. Le contrat de publication
  exige un jeton WalSynced dont l'état est celui du checkpoint.
  Le code prouve la composition logique des primitives et leur ordre.

Les contrats non prouvés (base de confiance):
1. record_mac, checkpoint_mac et tag_eq, qui appellent OpenSSL via FFI.
   HMAC est une fonction abstraite sans axiome de non-collision/injectivité
   (une telle propriété globale serait fausse). La preuve de sécurité
   cryptographique est conditionnelle à l'inforgeabilité/collision
   négligeable de HMAC-SHA-256 et au secret de la clé. Pas de réduction
   cryptographique formalisée.
2. persist_wal / publish_checkpoint : la réussite signifie durabilité du
   préfixe et de la référence selon les hypothèses indiquées. Verus
   vérifie la composition, ne prouve pas les garanties Linux ni
   le comportement d'un système de fichiers en cas de panne.
3. io_adapter.rs : acquisition des champs et IDs depuis les fichiers,
   parsing des en-têtes PCAP/IP/UDP/TCP et normalisation des offsets,
   sérialisation/décodage de l'enveloppe et checkpoint, E/S, sockets,
   aléas, clé, récupération et sélection de la référence. Intégration
   testée, non vérifiée formellement. Seuls le cadrage et le réassemblage
   normalisé sont prouvés dans la couche transport. La preuve complète
   du système PCAP→verdict physique n'est donc pas encore réalisée.
4. Toolchain Rust/Verus/Z3, bibliothèque native et OS/stockage.

Le test indépendant recalcule chaque HMAC depuis les octets binaires,
et compare les tokens à la date et aux champs sources. Il vérifie
notamment modification date/champs, ajout ou retrait de champs, insertion
ou retrait de PDU, TCP réel, UDP réel multi-PDU, PCAP TCP/UDP synthétiques,
trous, retransmissions, chevauchements, et reprises après abort.

Limites : 100 000 PDU par journal/capture, 1100 octets canoniques par PDU,
500 000 paquets TCP et limite de retransmissions, capture chargée en
mémoire, relecture intégrale du journal à chaque commande, aucun pipeline
haut débit. Init doit être terminé avant usage (échec d'init : ne pas
réutiliser le dossier partiel). Ni confidentialité, ni disponibilité, ni
preuve de capture des événements avant leur engagement durable.
