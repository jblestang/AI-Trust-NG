# EVD2 — Journal d'observations signé, Rust + Verus

EVD2 est une évolution incompatible du format de preuve EVD1 ;
les fichiers EVD1 restent disponibles. Commencer par le
[guide de la preuve formelle pour débutants](PREUVE-FORMELLE-DEBUTANT.md),
puis consulter [les contrats et le périmètre de preuve](EVD2-PREUVE.md).

## Architecture et périmètre

A reçoit les champs protégés et le destinataire, dans un format
canonique. Date métier originale + X + Y + Z + label identifient la PDU.
Les autres champs désignés sont incorporés à l'empreinte de contenu.
Les huit destinations, stables et ordonnées dans un fichier de
configuration, ont chacune leur compteur. Une PDU identique peut donc
être attestée une fois sur chacun des huit flux ou plusieurs fois sur
l'un d'eux. L'ordre des événements n'est pas comparé.

    acquisition des champs → agrégation vérifiée → WAL durable
                                             ↓
                                   signature ECDSA P-256 (TPM)
                                             ↓
                                     journal sur A
                                             ↓ UDP ×2, sans ACK
                                     journal signé sur B

    PCAP original → extracteur → témoin → comparaison avec journal A/B

Le flux de preuve UDP est indépendant du protocole des données originales
(UDP ou TCP). La liaison physique n'émet aucun paquet de retour.
Les trames TCP du PCAP original nécessitent un extracteur qui reconstruit
les PDU sans compter comme événements les retransmissions de segments.
Le format applicatif réel n'étant pas fourni, `demo_extractor.py` est
uniquement un exemple UDP fictif, pas un extracteur opérationnel.

## Compiler / reproduire

Linux, Verus et son Rust compatible, OpenSSL 3/libcrypto de développement.
Le script utilise `VERUS` ou l'exécutable `verus` du PATH.

```sh
VERUS=/chemin/verus ./build-evd2.sh
python3 test_evd2.py
```

`evd2` est le binaire de production, sans injection de panne ni
substitution d'horloge de test. `evd2-test` sert uniquement aux essais.
Voir [preuve-evd2.txt](preuve-evd2.txt) et [tests-evd2.txt](tests-evd2.txt).

## Clé TPM via tpm2-pkcs11

Provisionner dans le TPM une clé ECDSA P-256 non exportable, destinée
à la signature. Avec l'administrateur du TPM, vérifier ses attributs
conformément à la politique du site et exporter **seulement** la partie
publique au format PEM (`a.pub.pem`). Distribuer cette clé publique
authentifiée et la liste des huit destinataires à A et B autrement que
par le flux non fiable.

Installer tpm2-pkcs11 et un provider OpenSSL 3 PKCS#11 compatible.
Le provider dépend de la distribution. Adapter
[openssl-evd2.cnf.example](openssl-evd2.cnf.example) aux chemins réellement
installés, au token et à la méthode d'authentification locale. La
configuration du PIN appartient à l'exploitation locale, jamais au
dépôt, à un argument de ligne de commande ou à l'URI EVD2.

```sh
export OPENSSL_CONF=/etc/ai-trust/openssl.cnf
export TPM_URI='pkcs11:token=AI-Trust;object=evd2-sign;type=private'
openssl list -providers -provider default -provider pkcs11
# Vérifier le provisionnement avant mise en production :
./evd2 init-a journal-a "$TPM_URI" a.pub.pem destinataires.txt
```

EVD2 envoie l'en-tête au processus OpenSSL, qui signe via le provider
(`openssl dgst -sha256 -provider default -provider pkcs11 -sign URI`).
La clé privée n'est pas lue par EVD2. EVD2 convertit la signature DER
vers 64 octets r||s puis vérifie la signature avec la clé publique
provisionnée. Tout échec de signature arrête l'engagement, sans repli
vers une clé logicielle. La liaison entre blocs hache le message signé
(et non les octets de la signature ECDSA), afin de rester stable pour
deux représentations valides d'une même signature.

Les modes explicites `dev-ed:` et `dev-pem:` sont pour les tests,
non pour la production. Le TPM réel et les performances de son provider
restent à qualifier sur la machine cible. Le test logiciel ECDSA ne valide
pas le matériel. Lancer sous une identité de service dédiée, restreindre
les droits d'accès au token, au journal, aux configurations et au PATH.
Protéger l'horloge A, l'intégrité de l'exécutable et la chaîne de démarrage.

Sources de configuration : [OpenSSL PKCS#11 provider](https://github.com/latchset/pkcs11-provider),
[tpm2-pkcs11](https://github.com/tpm2-software/tpm2-pkcs11).

## Exploiter A et B

Le fichier `destinataires.txt` contient exactement huit identifiants
distincts, un par ligne. Son empreinte est signée ; les indices 1..8
correspondent à l'ordre exact des lignes.

L'entrée binaire est le format d'observations EVD1 décrit dans
[README.md](README.md) (champs binaires d'origine, sans conversion).
Chaque observation commence par l'indice de destinataire sur un octet
(0..7), suivi de la longueur big-endian sur quatre octets et du contenu
canonique. Exemple de création de deux observations :

```sh
./evd2 encode 1 date.bin x.bin y.bin z.bin label.bin 5 extra.bin > obs.bin
./evd2 encode 2 date.bin x.bin y.bin z.bin label.bin 5 extra.bin >> obs.bin

# Enregistre dans le journal ; optionnellement envoie aussi vers B.
./evd2 ingest journal-a "$TPM_URI" a.pub.pem destinataires.txt obs.bin
./evd2 ingest journal-a "$TPM_URI" a.pub.pem destinataires.txt - 192.0.2.2:9000

# B (la clé privée n'y est jamais présente).
./evd2 init-b journal-b
./evd2 receive journal-b a.pub.pem destinataires.txt 0.0.0.0:9000 86400
```

Pour reprise après arrêt, relancer `ingest` avec la même clé, le même
journal et les nouvelles observations. EVD2 traite d'abord le WAL
durable éventuel. Le journal n'envoie pas de demande de retransmission.
Ne pas soumettre de nouveau un fichier déjà consommé : sans ID
d'événement persistant, les observations resoumises sont comptées comme
nouvelles occurrences.

```sh
./evd2 status-live journal-b a.pub.pem destinataires.txt
# FIRST et LAST : numéros de blocs inclusifs (voir status-live).
./evd2 verify journal-b a.pub.pem destinataires.txt FIRST LAST obs.bin /var/tmp/evd2 full all
./evd2 verify-pcap journal-a a.pub.pem destinataires.txt FIRST LAST trace.pcap /opt/extract-pdu /var/tmp/evd2 partial 3
```

L'extracteur reçoit le chemin du PCAP et écrit les observations sur
stdout ; il doit terminer avec un code de sortie nul, sinon aucun
verdict. Il faut configurer le périmètre exact du PCAP (destinations,
intervalle de blocs, protocole, capture sans pertes si comparaison
exhaustive). Le programme ne peut pas inférer ce périmètre à partir
de la seule date métier. `full` compare l'égalité des compteurs sur
le périmètre. `partial` vérifie que les occurrences proposées ne
dépassent pas celles attestées, sans prétendre détecter les omissions
hors du témoin. Une lacune de journal dans le périmètre interdit un
verdict de conformité.

Les rapports donnent les écarts par destinataire et par identité/contenu.
`Excess` = occurrence en trop ; `Missing` = occurrence manquante
en mode complet ; `Absent` = contenu/identité non attestés dans le journal ;
`Unknown` = périmètre de preuve incomplet. Même en cas de conformité,
la couverture physique demeure inconnue.

```sh
# Une PDU précise : preuve de son compteur dans un bloc donné.
./evd2 prove journal-a a.pub.pem destinataires.txt BLOCK single.bin p.evr
./evd2 verify-proof a.pub.pem destinataires.txt p.evr single.bin

# Transfert de preuves par archive (l'archive ne contient pas le PCAP).
./evd2 export journal-a a.pub.pem destinataires.txt FIRST LAST proof.evx
./evd2 import journal-b a.pub.pem destinataires.txt proof.evx
./evd2 purge journal-a a.pub.pem destinataires.txt
```

Une preuve EVR2 doit être conservée si elle doit rester vérifiable après
purge du journal. Les archives/proofs explicitement exportés sont en
dehors de la purge automatique : ils relèvent de la politique de
conservation de leur détenteur. La preuve individuelle ne démontre
pas l'exhaustivité d'une journée.

## Engagement, coupures, couverture

Les lots sont limités à 8 000 observations (flush environ chaque seconde).
A prépare le WAL avec synchronisation durable, signe les compteurs et
les empreintes, publie le segment puis la tête avec synchronisation,
efface le WAL, puis publie sur UDP. La reprise reconnaît le WAL déjà
engagé ; un WAL incompatible ou corrompu est rejeté. Les observations
non encore persistées (jusqu'au lot et à la file d'acquisition, et
éventuellement en amont) peuvent être perdues lors d'un arrêt brutal.

START, END, HEARTBEAT et ABORT sont signés, ainsi que l'identifiant
de session et les compteurs cumulatifs. Le heartbeat indique la vie
du journal local, pas celle des huit sources. L'acquisition ne sait
pas signaler les pertes ni fournir un ID d'événement persistant ;
la couverture physique est toujours UNKNOWN. Une signature n'est
pas une preuve que le paquet est effectivement sorti de la carte
réseau, ni qu'il a été reçu. Un attaquant peut couper le flux de preuves.

Le transport envoie deux copies de chaque bloc avec fragmentation
et rythme d'envoi bornés. B conserve un tampon de réassemblage borné ;
il accepte un réordonnancement de blocs limité (16 blocs / 750 ms)
et écarte les blocs déjà engagés. Si une lacune subsiste, elle est
visible. Une arrivée tardive permet de vérifier un suffixe contigu ;
aucune preuve des blocs non reçus. B n'a pas d'horloge de confiance :
un ancien historique authentique rejoué au premier contact peut être
indistinguable d'un historique actuel. Conserver la tête B localement.

## Rétention glissante : 86 400 secondes

La règle se fonde sur l'heure d'engagement enregistrée par A, pas la
date de la PDU. A purge les blocs âgés d'au moins 24 h au rythme des
engagements et à l'appel `purge` (planifier cette commande si A n'ingère
plus). Le dernier en-tête d'ancrage et la tête restent conservés :
pas de conservation indéfinie du corps. B purge sur la dernière heure
signée reçue d'A ; pendant un silence, sans horloge indépendante, il
ne peut garantir une échéance murale de 24 h. Une horloge A protégée,
correcte après redémarrage, est une hypothèse. Il s'agit de suppression
logique, non d'une garantie d'effacement physique des SSD.

Dimensionnement théorique du corps des blocs uniquement :

| Scénario | Lignes/jour | Corps/jour |
|---|---:|---:|
| 1 000 PDU distinctes/s, mêmes PDU aux 8 destinataires dans les mêmes lots | 86 400 000 | 8,2944 Go |
| Aucune mutualisation dans les lots, 8 000 observations distinctes/s | 691 200 000 | 66,3552 Go |

Ajouter les en-têtes, fichiers, WAL, système de fichiers et réserve.
Le vérificateur n'a plus de table de toutes les PDU du jour en RAM :
il crée des runs privés sur disque (128 octets/ligne) et les fusionne
par groupes d'au plus 16 ; agrégation, addition et choix des clés
appellent le noyau vérifié. Réserver un volume temporaire distinct
avec marge pour les runs et leur fusion. Créer et sécuriser
`/var/tmp/evd2` avant utilisation, nettoyer les runs résiduels au
redémarrage, ne pas faire de sauvegarde de ce volume. Les fichiers
temporaires peuvent prolonger la conservation lors d'une requête.

Il n'y a pas d'index global persistant ; chaque vérification de
périmètre relit les blocs et fait une fusion externe. Une purge
concurrente qui supprime un bloc requis fait échouer la vérification
plutôt que de fournir un résultat erroné. Les performances mesurées
sur 160 000 clés et un essai à 8 000 observations/s ne sont pas un
test d'endurance 24 h. Qualifier le débit avec le TPM, la diode,
le stockage réel, la durée de conservation et les requêtes simultanées.

## Formats EVD2

Bloc : en-tête de 347 octets, signature de 64 octets, corps canonique.
Toutes les valeurs entières sont big-endian.

| Offset | Taille | Champ signé |
|---:|---:|---|
| 0 | 4 | EVD2 |
| 4 | 1 | Type (0 DATA, 1 START, 2 END, 3 GEN, 4 HEARTBEAT, 5 ABORT) |
| 5 | 16 | ID journal |
| 21 | 32 | Empreinte de la configuration destinations |
| 53 | 8 | Numéro |
| 61 | 8 | Heure d'engagement |
| 69 | 16 | ID session |
| 85 | 32 | Empreinte SHA-256 du message d'en-tête précédent |
| 117 | 32 | SHA-256 du corps |
| 149 | 4 | Nombre de lignes |
| 153 | 32 | Racine Merkle du corps |
| 185 | 32 | Empreinte de transaction WAL |
| 217 | 64 | 8 compteurs avant |
| 281 | 64 | 8 compteurs après |
| 345 | 1 | Algorithme (1 Ed25519 dev, 2 ECDSA P-256/SHA-256) |
| 346 | 1 | Couverture physique (0 UNKNOWN) |

Ligne : 32 octets empreinte identité, 32 octets empreinte contenu,
8 × 4 octets compteurs. Les lignes sont strictement triées et uniques.
EVF2 = fragmentation UDP, EVX2 = archive de blocs, EVR2 = preuve Merkle.
La chaîne de blocs n'impose aucun ordre aux PDU.

## Validation avant déploiement

- [x] Contrats vérifiés dans le code effectivement compilé ; test logiciel ECDSA.
- [x] Reprise simulée des écritures et corruption du WAL ; purge glissante.
- [x] Fusion multi-niveaux et essais UDP avec perte, lacune et réordonnancement.
- [ ] Intégration matérielle tpm2-pkcs11 et politique de clés.
- [ ] Extracteur du vrai protocole UDP/TCP, y compris réassemblage et déduplication TCP.
- [ ] Coupure électrique avec le support réel, horloge A, tests longue durée et charge.
- [ ] Qualification de la base de confiance et audit final avant utilisation probatoire.

La non-répudiation des observations repose sur la gestion de la clé,
l'identification de A et la politique d'exploitation. L'emploi d'un TPM
ne fournit pas à lui seul un horodatage opposable, ni la preuve d'une
émission physique que l'acquisition ne sait pas observer exhaustivement.
