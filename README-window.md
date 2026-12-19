# RFL2-WINDOW — diode, rétention glissante de 24 h, 1000 PDU/s

## Spécifications

- A reçoit les champs sélectionnés et la **date originale** de chaque PDU.
  Le format canonique RFL2 et ses preuves d'injectivité restent inchangés.
- Débit cible : **1 000 PDU/s**, taille moyenne canonique fournie **64 octets**.
- A stocke en local pendant **24 heures glissantes**, et peut diffuser
  **uniquement dans le sens A → B** (UDP) sans demande ni acquittement de B.
- B peut rejoindre la diffusion en cours. Les preuves couvrent une
  fenêtre entre deux checkpoints authentifiés, sans obligation de recevoir
  le début historique. La continuité du compteur survit à la purge.

La liaison est une véritable diode physique : TCP natif ne fonctionne pas
entre A et B, son mécanisme exige des ACK retour (RFC 9293 §3.4).
Le mode TCP historique reste compilé/testé pour les trafics locaux côté A
ou B, **pas pour traverser la diode**. Les proxys TCP/UDP éventuels sont
hors périmètre et non implémentés. Configurer les interfaces, la
résolution statique d'adresse L2 ou les passerelles de la diode pour
éviter tout besoin de réponse sur la liaison. UDP peut diffuser en
unicast, broadcast ou multicast IPv4; le récepteur multicast rejoint
localement son groupe. L'échange de clés est réalisé hors bande.

## Limite de sécurité fondamentale — absence d'horloge de confiance chez B

Un B neuf qui ne dispose que du flux authentifié ne peut pas distinguer
une diffusion actuelle d'une ancienne diffusion intégralement rejouée.
Il ne peut pas non plus détecter la suppression de tous les messages à partir
d'un instant si aucune référence attendue n'est connue. Une absence de données
peut résulter d'une panne, d'un blocage ou d'un flux légitimement interrompu.
Un heartbeat qui répète un ancien checkpoint valide ne démontre pas à lui
seul qu'A est actuellement en vie. La date métier d'origine n'est pas
une horloge de confiance pour décider de la fraîcheur.

Le mode passif affiche donc **FRAÎCHEUR INCONNUE**, et ne déclare authentique
que l'intervalle borné par les checkpoints effectivement reçus.
L'option window-verify-range permet une décision complète sur un intervalle
si et seulement si l'opérateur dispose des deux références attendues,
sélectionnées indépendamment du PCAP non fiable (par exemple dans le
stockage de confiance A, après export et transfert séparé).
Une capture seule ne fournit pas ces références indépendantes.
Les champs HMAC restent conditionnés par le secret partagé A/B.

Si B avait précédemment persisté un checkpoint, le code refuse un
checkpoint de départ antérieur (rejeu), différent à même séquence ou
ultérieur (discontinuité). Le cas ultérieur doit être signalé et ne
peut pas être masqué par un changement automatique d'ancre. Pour
reprendre après une absence reconnue et acceptée par l'opérateur, conserver
l'ancien état pour audit et créer explicitement un nouveau fichier d'état
B : cette nouvelle session indique à nouveau la fraîcheur inconnue.
Même avec le dernier état B connu, un adversaire peut retarder un suffixe
encore inconnu de B; la protection n'est pas une preuve de fraîcheur absolue.

## Dimensionnement à 64 octets canoniques

86 400 000 PDU/jour, 64 octets de données + 64 octets d'enveloppe RFL2
= 128 octets/PDU. 11,0592 Go/jour d'enregistrements bruts, auxquels
s'ajoutent environ 16,59 Mo/jour de checkpoints pour un groupe de 1000
PDU chaque seconde: **environ 11,08 Go/jour** de segments compacts, hors
métadonnées et overhead filesystem. En mode PCAP USER0, l'export ajoute
16 octets par PDU (et de légers en-têtes de checkpoints): environ
**12,45 Go/jour**. Le débit enveloppe sans en-têtes réseau est 1,024 Mbit/s.
Plus de 24 Go peuvent être nécessaires si on exporte la journée entière
sur la même partition, prévoir une marge (p.ex. 32 Go pour ces hypothèses,
davantage si la taille moyenne varie). Ces chiffres ne sont pas une
garantie de plafond sous un trafic non borné.
Les segments valides sont lus individuellement (max 1000 PDU chacun),
mais au redémarrage tous les segments conservés sont relus et contrôlés.
Le délai de reprise réel avec 86,4 millions de PDU doit être évalué.

## Construction et tests

Même toolchain Verus/Rust que README.md. Construire, puis exécuter :

```sh
./build.sh
ulimit -c 0
python3 test.py ./flux           # régressions RFL2, TCP local et UDP
python3 test_window.py ./flux    # nouveau mode WINDOW
```

Le test WINDOW utilise 64 octets canoniques par PDU, y compris un lot
local de 100 000 PDU et une diffusion réelle UDP loopback de 3 lots de
1000 PDU à cadence d'un lot/seconde. Ce n'est pas une qualification
sur la diode réelle, ni un essai d'endurance 24 h. Le débit local
mesuré et les résultats figurent dans tests-window.txt. L'environnement
de test ne représente pas nécessairement le matériel final.

## Utilisation

### Création d'un journal à rétention glissante

```sh
./flux keygen secret.key
./flux window-init journal-A secret.key
```

Ne pas utiliser un ancien dossier monolithe RFL2 comme journal WINDOW.
Ne pas effacer l'ancre ni le head pour libérer du disque. Sauvegarder ces
métadonnées de confiance et protéger leur persistance contre le rollback
(modèle attaquant : pas d'écriture sur stockage de confiance).

### Entrée directe des champs

```sh
printf '2026-12-19T13:42:00.123Z' > date.bin
printf 'champ A' > valeur-A.bin
printf 'champ C' > valeur-C.bin
./flux window-encode 7 date.bin 100 valeur-A.bin 102 valeur-C.bin > entree.bin
./flux window-encode 7 date.bin 100 valeur-A.bin 102 valeur-C.bin >> entree.bin
```

Le format d'entrée de window-ingest est une suite de PDU canoniques
précédées chacune d'une longueur u32 BE (1..1100). Le programme producteur
doit sélectionner les champs et fournir ces messages ou appeler
pdu_codec::serialize. Le binaire reparcourt et resérialise chaque PDU
pour vérifier la forme exacte avant engagement. Aucun parseur spécifique
aux PDU originales n'est inclus.

Stockage local uniquement (entrée finie) :

```sh
./flux window-ingest journal-A secret.key entree.bin
```

Diffusion continue depuis le producteur local (exemple d'adresse B UDP) :

```sh
producteur_local | ./flux window-ingest journal-A secret.key - udp 192.0.2.20:49000
```

producteur_local représente le processus d'acquisition à intégrer, pas
un programme inclus. L'exemple d'IP est une adresse de documentation à
remplacer. La chaîne peut être exécutée avant que B soit connecté :
aucune sollicitation de B n'est émise par le protocole. Une entrée fichier
finie diffuse plusieurs groupes puis quitte ; pour un flux permanent
garder stdin ouvert. Le thread d'entrée est borné (4000 entrées en attente).
Au plus 1000 PDU par engagement, ou délai de lot d'environ une seconde.
Les PDU ne partent sur le réseau qu'après fsync durable du segment puis
publication durable de head. Pas de garantie pour les PDU non engagées
restées dans le lot ou la file en cas d'interruption.

### B arrive en cours de diffusion

```sh
./flux window-receive secret.key etat-B 0.0.0.0:49000 reception.pcap 3600
```

Le dernier paramètre est la durée de capture (entre 1 et 86400 s, pas une
horloge de confiance). Pour recevoir en multicast, ajouter le groupe IPv4:
```sh
./flux window-receive secret.key etat-B 0.0.0.0:49000 reception.pcap 3600 239.10.10.10
```
A publie le checkpoint courant à l'ouverture, un checkpoint après chaque
groupe engagé, et le dernier checkpoint périodiquement pendant l'inactivité.
B ignore explicitement les PDU précédant le premier checkpoint reçu, puis
vérifie chaque intervalle. Si une PDU manque entre deux ancres, le code
signale la discontinuité; il ne choisit pas silencieusement une ancre
ultérieure. B synchronise son fichier de capture avant de persister un
nouveau checkpoint validé. Le fichier état-B est de confiance et indépendant
du PCAP. Une reconnexion après une longue absence peut donc être rejetée
pour perte de continuité. Le verdict sans références indépendantes indique
seulement l'intervalle observé, pas l'intégralité historique ou la
fraîcheur. Les retransmissions UDP et le réordonnancement au niveau des PDU
sont traités comme anomalies, pas réparés. Pas d'ACK/applicatif ou ARQ.

### Purge glissante 24 h à A

Segments nommés par séquence de fin et timestamp d'engagement (A).
Chaque segment est autonome pour l'intégrité de sa plage et contient
checkpoint initial, enregistrements RFL2, checkpoint final. Le stockage
local est compact et garde l'ancre de purge, suffisamment pour réancrer
la prochaine fenêtre. Le compteur ne revient jamais à zéro après purge.

Le moteur teste les segments les plus anciens toutes les secondes environ
et après un lot, même sans nouvelles PDU tant que le démon est actif.
Règle: maintenant_A - timestamp_engagement >= 86400 (âge individuel des
segments, **pas une purge globale quotidienne à minuit**).
La date portée par la PDU n'intervient jamais. L'horloge locale de A est
supposée fiable pour la durée réelle ; un recul avant la dernière heure
d'engagement fait échouer le programme, afin d'éviter une décision de
purge non justifiée. Le timestamp d'engagement est échantillonné au début
du commit de groupe. La précision est limitée à la durée du groupe plus
le temps d'ordonnancement et de disque. Le système est incapable d'effacer
physiquement pendant un arrêt ou une panne; à la reprise, la purge rattrape
les segments expirés après validation. Si le démon n'est pas actif,
planifier une tâche de purge séparée.

```sh
./flux window-purge journal-A secret.key
./flux window-status journal-A secret.key
```

Ordre d'engagement: créer segment temporaire, fsync, rename, fsync du
répertoire, puis publier head via la même séquence atomique, puis diffuser.
Ordre de purge: contrôler l'âge et les limites, publier et fsync l'ancre
avant unlink(segment) puis fsync du répertoire. En cas d'arrêt entre
publication d'ancre et unlink, la reprise nettoie l'ancien segment.
En cas de crash avant head, suffixe orphelin ignoré/nettoyé.
Après head, les PDU engagées sont récupérées. Vérifier entièrement le
préfixe retenu avant d'effacer les fichiers orphelins. Un segment engagé
corrompu déclenche échec fermé. Un seul écrivain, système de fichiers
Linux local durable, fsync et rename respectés physiquement, stockage
de confiance, comme les hypothèses détaillées dans README.md.
La purge est une suppression logique de fichiers, pas un effacement
sécurisé des blocs SSD, snapshots ou sauvegardes.
Les PCAP exportés et fichiers de capture B sont à gérer séparément
selon la politique locale de rétention. Exporter une capture crée une
copie ; elle n'est pas automatiquement supprimée par la purge A.

### Export et contrôle PCAP

Snapshot cohérent sous verrou, export local compact vers PCAP USER0
incluant les checkpoints intermédiaires et deux références sélectionnées
depuis le stockage de confiance:

```sh
./flux window-export journal-A secret.key flux.pcap debut.cp fin.cp
./flux window-verify-range secret.key debut.cp fin.cp flux.pcap
```

Une capture réseau Ethernet II/IPv4/UDP filtrée dédiée peut être contrôlée
avec udp PORT en argument supplémentaire. Si uniquement le fichier
capturé est disponible:
```sh
./flux window-verify secret.key reception.pcap
./flux window-verify secret.key capture-reseau.pcap udp 49000
```
Le code valide les groupes trouvés dans la capture et indique la fraîcheur
inconnue. Une fin non encadrée, une PDU perdue ou modifiée au sein d'un groupe
déclenche un rejet. Si l'adversaire supprime une fin entière jusqu'à un
checkpoint authentique, window-verify ne peut pas distinguer ce préfixe
d'une capture volontairement plus courte. Le test le démontre. Seul
window-verify-range avec les références de début et fin attendues
détecte cette troncature du dernier groupe complet; ne pas récupérer
les deux références auprès du même PCAP non fiable.

## Preuves supplémentaires — code Rust réel

Dans window_core.rs, vérifié par Verus et utilisé par window.rs :
- Verify_window : résultat biconditionnel, deux checkpoints authentiques,
  même ID, séquence de départ quelconque, nombre exactement attendu,
  chaque enregistrement MAC-valide, tag final conforme. Les dates et
  champs restent liés au HMAC via le codec RFL2.
- Build_group et commit_group : sur succès, nombre et octets de chaque
  PDU en sortie identiques à leur entrée canonique ; plage entièrement
  valide ; engagement durable avant publication de head via jeton
  DurableGroup.
- Classify_start : distinction premier checkpoint (authenticité
  seulement), continuité avec l'état B connu, rejeu antérieur, écart.
- Purge : contrôle de la durée (86400 s), d'un segment en tête de fenêtre
  et de ses limites; une capacité PurgeToken liée au segment est obtenue
  uniquement après persistance de la nouvelle ancre, puis consommée
  par la suppression. Aucun reset de la chaîne.

La preuve de purge est une preuve d'orchestration et d'éligibilité
sur les métadonnées authentifiées/trusted de segments ; elle n'est pas
une preuve du comportement physique du SSD, du temps réel ni du système
de fichiers. window.rs est l'adaptateur réel (répertoire, horloge A,
sockets UDP, lecture PCAP, reprise et état B) testé, non formellement
prouvé. Les contrats OpenSSL, opérations d'E/S et le modèle d'attaquant
restent ceux du README.md. Les tests simulent des coupures de processus
par abort aux trois frontières de persistance, une purge à la seconde
exacte avec horloge de test, une jonction tardive réelle via UDP, des
rejeux de checkpoint et un débit cible court. Ils ne simulent pas la
perte de puissance ou une corruption noyau/contrôleur.
Variables RFL_TEST_* exclusivement pour les tests ; ne pas les définir
en service réel. La politique de non-fraîcheur absolue résulte d'une
impossibilité informationnelle, et n'est pas corrigée par plus de HMAC.
