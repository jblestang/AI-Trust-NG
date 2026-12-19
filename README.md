# EVD1 — journal signé d'émission par destinataire (Rust + Verus)

> **Évolution EVD2** : voir [guide EVD2](README-EVD2.md) et [lecture de la preuve](EVD2-PREUVE.md). Format de preuve distinct ; TPM et qualification cible à finaliser.

Cette version remplace le modèle RFL2/HMAC comme solution recommandée.
Les fichiers et scripts historiques sont conservés pour compatibilité et
non-régression, pas pour établir une non-répudiation. Le binaire à utiliser
pour le nouveau protocole est **evidence**.

## Périmètre et hypothèses

- A reçoit, d'un point d'observation de confiance, les champs sélectionnés
  **d'une occurrence réellement observée en émission** et le destinataire
  correspondant. A ne reçoit pas nécessairement la PDU complète.
- Huit destinataires stables, 1 000 PDU/s chacun, éventuellement les mêmes
  PDU. Une PDU est identifiée par les octets originaux de date, X, Y, Z et
  label. Leur unicité métier est une hypothèse fournie. L'ordre des PDU
  n'est pas une propriété de sécurité. Les occurrences le sont.
- La date métier est incorporée sans conversion. Elle n'est ni l'heure
  d'observation ni une horloge fiable. La rétention utilise l'heure A
  d'engagement durable des blocs (résolution seconde, fenêtre de lot ~1 s).
- PCAP des **données originales** = témoin non fiable. Le flux de preuves
  EVD1 est indépendant. A signe les références, B ne reçoit que la clé
  publique préalablement authentifiée. Ed25519 (libcrypto) et SHA-256 sont
  des primitives de confiance; aucune collision n'est axiomatiquement
  impossible.
- A -> B est physiquement monodirectionnel : transport EVD1 UDP fragmenté,
  aucun ACK, aucun besoin de TCP sur la diode. Les données originales
  peuvent être UDP, TCP ou autre, grâce à l'extracteur. Un véritable TCP
  nécessite un retour ACK et ne traverse pas cette diode tel quel.
- La preuve atteste des observations de la source de confiance A, **pas
  la réception par le destinataire**. Un send() réussi ne suffit pas pour
  attester l'émission physique. Pour cela installer un TAP/observateur
  fiable sur les sorties, ou une instrumentation appropriée, avec
  attribution fiable du destinataire; ce composant n'est pas fourni.
- B peut rejoindre à n'importe quel bloc complet signé. Sans horloge
  indépendante, il ne peut pas démontrer sa fraîcheur absolue à la première
  observation. La tête durable protège contre les anciens blocs déjà
  dépassés tant que l'état persistant n'est pas restauré ou supprimé.
- Le PCAP ne prouve pas sa propre exhaustivité ni l'instant réel de capture.
  Le vérificateur doit choisir de manière indépendante le périmètre de
  référence. Les PDU non protégées, les champs exclus et les copies
  indistinguables ne peuvent être authentifiés.

## Compilation / reproduction

Linux, Rust 1.100.1, Verus release 0.2026.12.13.c2ee748, OpenSSL libcrypto,
Python 3 pour les tests. Exemple:

    VERUS=/chemin/verus ./build.sh
    python3 test_evidence.py
    python3 test_production.py
    python3 test.py           # ancien format
    python3 test_window.py    # ancien format

Pas de clé ou de binaire précompilé distribué. Les scripts compilent le
même code Rust qui est soumis à Verus, et non une simulation séparée.
Les résultats de la session sont joints dans preuve.txt et tests-*.txt.
Les tests expérimentalement injectés utilisent EVD_TEST_NOW et
EVD_TEST_CRASH (également EVD_TEST_CRASH_SEQ). Le script construit
evidence (production : aucun hook) puis evidence-test (configuration
evd_test, réservé aux tests d’horloge et de crash). Ne jamais déployer
evidence-test.
Les répertoires Unix du journal/clé sont privés, mais cela ne remplace pas
un HSM, une politique d'accès, ni une sauvegarde anti-rollback.

## Mise en route

Créer une table destinataires texte, 8 identifiants stables, un par ligne,
dans l'ordre des indices 1..8. Ils doivent représenter les sorties ou
destinataires réellement attribuables par l'observateur. Les octets de ce
fichier sont signés indirectement par leur empreinte de domaine EVD1.

    printf '%s\n' B1 B2 B3 B4 B5 B6 B7 B8 > destinations.txt
    ./evidence keygen a.secret a.public
    ./evidence init-a journal-a a.secret destinations.txt
    ./evidence init-b journal-b

Provisionner hors bande a.public et destinations.txt côté B. Ne jamais
transférer a.secret à B. Les 32 octets de clé privée brute générés ici
sont des clés de démonstration/logiciel; protéger les clés en déploiement.

Observation d'une PDU: date.bin, x.bin, y.bin, z.bin, label.bin et les
autres champs protégés sous forme binaire. Les identifiants numériques
de champs 1..4 sont réservés et l'extra commence à 5. Les extras sont
classés par identifiants strictement croissants, définis par le schéma.
La commande suivante écrit une observation binaire vers stdout.

    ./evidence encode 1 date.bin x.bin y.bin z.bin label.bin 5 extra.bin > obs.bin
    ./evidence encode 2 date.bin x.bin y.bin z.bin label.bin 5 extra.bin >> obs.bin

Pour 8 000 occurrences/s, ne pas lancer un processus par PDU : l'adaptateur
d'acquisition doit écrire directement le format d'entrée décrit ci-dessous,
sur un pipe ou un fichier. Le code regroupe jusqu'à 8 000 observations ou
environ une seconde. L'ingestion signe les marqueurs START et END d'une
session pour rendre visibles les interruptions ou réouvertures.

    ./evidence ingest journal-a a.secret destinations.txt obs.bin

Pour diffusion UDP en même temps que le stockage, démarrer B (0 = sans
durée limite) puis A, sur les interfaces appropriées de la diode :

    ./evidence receive journal-b a.public destinations.txt 0.0.0.0:9000 0
    ./evidence ingest journal-a a.secret destinations.txt - 192.0.2.2:9000

L'adresse d'exemple doit être remplacée par l'adresse réseau réelle. Il
n'y a pas de retour applicatif. La pile réseau/diode doit être configurée
par l'exploitant (routes, voisins statiques nécessaires si applicable).
Une perte UDP ne peut être réparée automatiquement sans rediffusion.
Les lacunes entre blocs signés sont détectées; B peut poursuivre et
vérifier les nouvelles plages contiguës.

## Soumission du PCAP

Le schéma de la PDU originale n'a pas été fourni. Il est donc impossible
d'implémenter son véritable extracteur UDP/TCP. **Ce code n'invente aucune
position de champ ni aucun identifiant protocolaire**. Implémenter un
extracteur de confiance qui prend le chemin du PCAP comme unique argument
et écrit le format d'observations ci-dessous sur stdout, avec code de
sortie non nul en cas d'erreur, fragmentation inexploitable ou ambiguïté.
Pour TCP, reconstruire le flux applicatif par connexion (dédupliquer
retransmissions TCP, vérifier trous/chevauchements contradictoires, puis
délimiter les PDU), sans compter les retransmissions de segments comme
occurrences PDU. Pour UDP, délimiter toutes les PDU contenues dans chaque
datagramme, après réassemblage IP si nécessaire. Déduire l'identité de
destination du point d'observation et du mapping, indépendamment des
champs PDU; un PCAP hostile peut mentir sur son contexte.
Le demo_extractor.py traite uniquement le PCAP Ethernet/IPv4/UDP d'un
protocole fictif de test. **Ce n'est pas l'extracteur de production.**

    ./evidence status-live journal-b a.public destinations.txt
    ./evidence verify-pcap journal-b a.public destinations.txt 1 3 capture.pcap ./extracteur-de-confiance partial source-unknown 2

Ou si les champs sont déjà extraits dans witness.bin :

    ./evidence verify journal-a a.public destinations.txt 1 3 witness.bin partial source-complete 2

Les numéros 1 et 3 sont un exemple de bornes de blocs inclusives.
Choisir les bornes d'après une référence indépendante et la portée de la
capture, pas en recherchant arbitrairement un intervalle qui valide le PCAP.
Le dernier argument est le destinataire 1..8, ou all. Une capture hors
périmètre destinataire est rejetée. Il est possible de vérifier pour un
seul destinataire sans déclarer les absences des sept autres.

- partial: vérifier les PDU présentées et leur multiplicité, sans attendre
  toutes les PDU émises dans le périmètre.
- full: capture supposée exhaustive pour le ou les destinataires choisis;
  une occurrence attendue absente est signalée.
- source-complete: l'opérateur atteste que l'observation A était complète
  dans le périmètre choisi. **Ce n'est pas un fait prouvé par la signature**.
  Le code exige en outre une chaîne continue dans une session pour traiter
  les absences/excédents comme établis relativement au journal.
- source-unknown: option prudente. Les occurrences retrouvées constituent
  des témoins positifs; les absences et excédents restent indéterminés.
  Une preuve positive sur une plage lacunaire ne permet pas de déclarer
  la plage valide (retour non nul).
- Exact compare les compteurs d'une clé dans la plage signée, pas la
  fraîcheur de la capture. Subset indique que les occurrences présentées
  sont couvertes par les observations signées connues. Excess/Missing/
  Absent supposent la couverture définie plus haut. Unknown ne doit pas
  être traité comme une validation.
- Un ID retrouvé mais un contenu différent est signalé; une modification
  du label, date ou position modifie l'ID même. Une PDU identique rejouée
  à la place d'une occurrence originale ne peut pas être distinguée de
  cette dernière. Un excédent peut venir d'un rejeu ou d'un défaut
  d'acquisition; le diagnostic ne prouve pas l'intention de l'attaquant.

Le rapport imprime des compteurs par destinataire. En partial, les
compteurs émis sont ceux des clés comparées, pas le total du flux.

## Preuves exportables, purge et reprise

    ./evidence export journal-a a.public destinations.txt 1 3 preuve.evx
    ./evidence init-b verif-tiers
    ./evidence import verif-tiers a.public destinations.txt preuve.evx
    ./evidence verify verif-tiers a.public destinations.txt 1 3 witness.bin full source-complete all

Le paquet EVX1 contient les blocs signés intégraux. Il est vérifiable
par un tiers sans la clé privée. L'export est possible avant la purge;
hors rétention, une preuve non archivée est perdue. Pas encore de preuve
Merkle individuelle ni d'horodatage tiers. L'archive EVX1 n'est pas
elle-même une référence de fraîcheur ou de fin : vérifier des bornes
attendues. Un import interrompu peut avoir engagé un préfixe; consulter
status. Une preuve archivée volontairement ne relève pas de la purge
du journal actif.

    ./evidence purge journal-a a.public destinations.txt
    ./evidence purge journal-b a.public destinations.txt

A purge automatiquement les blocs dont l'heure d'engagement est âgée
d'au moins 86400 s, pendant l'ingestion, et à l'ouverture des commandes
status/purge. Les vues verify/export/status-live excluent logiquement les
blocs expirés, sans modifier le disque. Si le service est arrêté, lancer une tâche
de purge périodique dès que le système fonctionne, ou au redémarrage
(aucun programme ne peut purger quand la machine est hors tension).
B, sans horloge fiable, purge selon la dernière heure signée qu'il a
reçue d'A, uniquement quand cette référence progresse ou à la demande;
durant une interruption prolongée, on ne peut garantir une rétention
chronologique réelle de 24 h côté B. Un recul d'horloge A bloque
l'engagement/la purge, plutôt que réutiliser une référence temporelle.

Engagement : écriture du segment temporaire, fsync, rename, fsync
du répertoire; puis publication de la tête signée par le même protocole;
puis seulement diffusion. Purge : publication durable de l'ancre signée
puis suppression du segment. Récupération : verrou, validation des
segments engagés, suppression des temporaires et suffixes non engagés;
A refuse les ruptures dans la partie engagée. B conserve son plus haut
bloc signé, indique les lacunes et n'accepte plus de bloc plus ancien.
Le stockage durable et la fiabilité des flushes de disque sont des
hypothèses matérielles. Les tests injectent un abort de processus, pas
une coupure électrique matérielle.

Important : une PDU réellement passée sur le réseau mais non engagée
avant la panne peut manquer dans le journal; aucune atomicité entre
le câble réseau et le disque n'est fournie. Le marqueur de nouvelle
session rend l'interruption visible. Un acquéreur qui retransmet des
observations après une panne doit fournir sa propre sémantique fiable
d'occurrence (une réémission réelle compte, une retransmission de message
vers le journal ne compte pas). Sans identifiant d'événement d'acquisition
ou protocole d'engagement partagé, cette ambiguïté n'est pas résoluble
par le seul identifiant métier PDU. Aucune supposition de couverture
ne doit englober une période de perte d'observation.

## Format binaire EVD1 (big endian)

Entrée d'observation :
- u8 slot destinataire 0..7
- u32 longueur de PDU canonique (1..4096)
- PDU : u8 nombre de tokens, puis pour chaque token u8 longueur + octets.
- tokens : type constant ASCII EVD1, date originale non vide, ID u32=1
  et X, ID=2 et Y, ID=3 et Z, ID=4 et label (non vides), puis couples
  ID>4 et données. Tous les ID sont ordonnés et uniques. Les octets des
  champs proviennent exactement du même schéma à A et dans l'extracteur.
- id_hash = SHA256("EVD1:id\0" || sérialisation des 10 premiers tokens,
  avec compte de tokens recalculé).
- data_hash = SHA256("EVD1:data\0" || PDU canonique complète).

Corps du bloc : lignes triées par les deux empreintes et agrégées dans
le bloc : 32 octets id_hash, 32 octets data_hash, 8 compteurs u32
(96 octets par ligne). Un compteur est le nombre d'événements observés,
pas un booléen. La multiplicité au-delà d'un bloc est la somme des
compteurs (u64, overflow rejeté). Le regroupement est local aux blocs.

En-tête signé de 153 octets : "EVD1" (4), flags (1: 0=data, 1=start,
2=end, 3=genesis), stream ID aléatoire (16), empreinte mapping (32),
séquence bloc u64 (8), engagement A u64 secondes (8), session ID (16),
SHA256 en-tête signé précédent (32), SHA256 corps (32), nb lignes u32
(4). Signature Ed25519 64 octets sur l'en-tête (et donc l'empreinte
du corps). Bloc = en-tête || signature || corps. Les marqueurs ont
un corps vide. Le numéro de bloc sert à la continuité du journal, pas
à l'ordre des PDU. Genèse = seq 0 conservée en tête/ancre, non diffusée.

Datagramme de preuve EVF1 : magic (4), SHA-256 bloc (32), taille bloc
u32 (4), indice u16 (2), nombre fragments u16 (2), jusqu'à 1150 octets
du bloc. Paquets jusqu'à 1194 octets de payload UDP; MTU réel à vérifier.
B borne les réassemblages (16 en cours, 3 s), vérifie signature et
empreinte du corps avant engagement. Les fragments sont non fiables.
La perte, le retard, le brouillage et le déni de service ne sont pas
évités par la cryptographie. EVX1 = magic + [u32 longueur, bloc]*.

## Dimensionnement / limites de performance

86,4 M PDU distinctes par jour si mêmes PDU groupées dans les mêmes
blocs ; 691,2 M occurrences. 96 octets par ligne, soit 8,2944 Go de
corps de preuves (768 kbit/s), sans métadonnées/FS. Les PDU apparaissant
dans des blocs différents ne sont pas mutualisées entre eux ; si chaque
occurrence a sa propre clé/groupe, borne théorique du corps 66,3552 Go/j.
Au moins prévoir marge disque, 86 400 blocs/j environ pour des lots
d'une seconde, journaux de fichiers et capacité de récupération.
Le mode partial conserve les clés du témoin et ne stocke en mémoire que
les compteurs correspondant à ces ID. Les dictionnaires témoin et réponse
sont bornés à 1 million de clés chacun : pour un fichier de 24 h, il faut
partitionner le périmètre et le PCAP de façon fiable ou développer un
moteur de comparaison sur disque. Un dépassement est rejeté, jamais
accepté comme vérifié. Pas d'index persistant optimisé; la récupération
valide les blocs retenus et la recherche parcourt les blocs demandés.

Les vérifications et exports utilisent un verrou partagé du catalogue
(les pointeurs d’engagement et de purge ne peuvent pas changer durant la
comparaison). La source PCAP est décodée avant la prise de ce verrou.
status-live lit les en-têtes signés sans récupérer le journal. Le writer
attend pendant la lecture partagée : une longue requête peut provoquer
de la contre-pression et requiert une file d’acquisition fiable.
Utiliser des plages courtes ou archiver sur un support séparé pour le
traitement lourd. status conserve le contrôle de récupération exhaustif
et attend la fin du writer. L'endurance 24 h, le temps de
reprise d'un disque plein, la vraie diode, les pertes réseau opérationnelles
et les performances sur le matériel cible restent à qualifier.

## Portée exacte de la preuve Verus

Voir PROOF-SCOPE.md. Le code exécutable de evidence_core.rs et pdu_codec.rs
est vérifié et compilé par Verus; evidence_io.rs, l'ABI extracteur, le
matériel, le système de fichiers, OpenSSL et les hypothèses cryptographiques
restent dans le périmètre de confiance. La preuve ne prétend pas démontrer
la cryptographie elle-même, l'absence de perte d'observation, ni une
non-répudiation juridique complète.
