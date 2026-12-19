# Comprendre la preuve formelle d'AI-Trust-NG

**Niveau débutant — aucune connaissance de Verus ou de logique formelle
nécessaire.** Temps de lecture indicatif : 20 minutes.

Ce document concerne EVD2. Les extraits de code sont tirés du Rust
qui est réellement compilé. Les exemples numériques et schémas sont
des illustrations pédagogiques, pas un deuxième modèle de preuve.

## 1. Le problème, avant la technique

A reçoit les champs à protéger de chaque PDU, et son destinataire.
Une trame UDP peut porter plusieurs PDU ; le journal porte sur les
PDU extraites, pas sur les trames. La date d'origine, X, Y, Z et le
label constituent l'identité métier. L'unicité de cette combinaison
est une hypothèse fournie. Les autres champs sélectionnés participent
à l'empreinte du contenu.

Voici quatre observations (deux destinations sur les huit) :

| Observation | PDU | Destinataire |
|---:|---|---|
| 1 | P | D1 |
| 2 | P | D2 |
| 3 | Q | D1 |
| 4 | P | D1 |

On peut les regrouper sans perdre d'information sur leur nombre :

| PDU | D1 | D2 | D3 à D8 |
|---|---:|---:|---:|
| P | 2 | 1 | 0 |
| Q | 1 | 0 | 0 |
| Total | 3 | 1 | 0 |

Ce tableau est un **multiensemble** : l'ordre ne compte pas, mais
les répétitions comptent. Si un PCAP montre P trois fois chez D1,
il y a une occurrence en trop par rapport au journal. S'il n'en
montre qu'une, il peut s'agir d'une omission ou simplement d'un
témoin partiel.

Le PCAP est un témoin non fiable. Le journal signé est la référence.

```mermaid
flowchart TD
    OBS["A reçoit les champs et le destinataire"] --> AGG["Regrouper les observations"]
    AGG --> WAL["Préparer la transaction sur disque"]
    WAL --> SIGN["Signer le bloc (clé TPM)"]
    SIGN --> J["Journal signé sur A"]
    J -->|"UDP sans retour"| B["Journal reçu par B"]
    PCAP["PCAP à vérifier"] --> EXT["Extraire les mêmes champs"]
    EXT --> COMP["Comparer les occurrences"]
    J --> COMP
    B --> COMP
    COMP --> R["Verdict relatif au journal"]
```

## 2. Qu'est-ce qu'une preuve formelle ?

Un test essaie des entrées choisies. Une preuve démontre une
propriété précisément écrite pour toutes les entrées admissibles
par son contrat.

| Méthode | Exemple d'addition de compteurs |
|---|---|
| Test | 2 + 3 donne 5 ; 100 + 50 donne 150 ; quelques cas limites choisis. |
| Preuve | Pour toute entrée admissible, si l'addition réussit, le résultat est exactement la somme mathématique. |

Un entier Rust de type `u64` peut représenter de 0 à 2^64 − 1.
Le programme doit refuser une addition qui dépasserait cette limite.
La preuve ne consiste pas seulement à tester le plus grand entier :
elle établit ce qui se passe pour toutes les valeurs concernées.

La question de départ est donc : **quelle propriété serait
dangereuse à violer ?** Dans notre journal, deux occurrences ne
doivent pas devenir une seule ; des compteurs signés ne doivent pas
contredire le contenu du bloc ; une transaction déjà engagée ne doit
pas être comptée deux fois à la reprise.

Les tests restent nécessaires. Une preuve de code ne teste pas
l'alimentation du serveur, la durabilité du SSD ou le matériel TPM.

## 3. Comment Verus s'intègre à Rust

Verus permet d'ajouter des contrats mathématiques au Rust exécuté.

- `requires` : les préconditions que l'appelant doit respecter.
- Le corps de la fonction : les instructions Rust exécutées.
- `ensures` : les postconditions que la fonction doit satisfaire.

```mermaid
flowchart LR
    CODE["Code Rust + annotations"] --> V["Verus : obligations de preuve"]
    V --> D{"Vérifications réussies ?"}
    D -->|Oui| B["Binaire Rust"]
    D -->|Non| E["Échec de vérification"]
```

Le solveur logique établit les obligations de preuve. Les annotations
de spécification, les preuves et les données fantômes (ghost) ne
constituent pas un programme séparé qui simulerait l'acquisition.
Les informations purement logiques sont effacées à la compilation.

### Petit dictionnaire pour lire les sources

| Dans le code | Lire comme |
|---|---|
| `a@` | Vue mathématique de la valeur Rust a ; pour un vecteur, c'est une séquence. |
| `requires` | Ce qui doit être vrai avant l'appel. |
| `ensures` | Ce qui doit être vrai au retour, conformément au contrat. |
| `==>` | Si la partie gauche est vraie, la partie droite doit l'être. |
| `forall\|i:int\|` | Pour tout indice entier i. |
| `0 <= i < 8` | i est l'un des huit indices de destination, de 0 à 7. |
| `Some(x)` | La fonction renvoie un résultat x. |
| `None` | La fonction refuse de produire un résultat, par exemple si un compteur déborde. |
| `as int` | Interprétation en entier mathématique pour raisonner sans débordement machine. |
| `invariant` | Propriété conservée à chaque tour d'une boucle vérifiée. |
| `decreases` | Mesure qui diminue et justifie la terminaison d'une boucle. |
| `#[trigger]` | Indication technique au solveur ; pas une règle métier. |
| `external_body` | Frontière de confiance : Verus utilise le contrat sans vérifier l'implémentation. |

### Premier contact avec le code réel : l'addition

Ouvrir [add_counts](evd2_core.rs#L30-L51). Voici deux lignes de
son corps Rust :

```rust
if b[i]>u64::MAX-a[i]{return None}
r.push(a[i]+b[i]); i+=1;
```

Si la somme des deux compteurs dépasse le maximum représentable,
la fonction retourne None. Sinon, elle ajoute le résultat et avance.

Les postconditions réelles démontrent notamment que le résultat,
s'il existe, comporte huit éléments, chacun égal à sa somme
mathématique. Elles établissent aussi que le résultat existe
exactement quand les huit additions sont représentables.

### Pourquoi les invariants de boucle sont-ils utiles ?

Prenons seulement deux destinations pour illustrer la méthode.

| Étape | Résultat calculé | Ce qui est établi |
|---|---|---|
| Avant | [] | Aucun élément n'a été calculé. |
| Après D1 : 2 + 3 | [5] | Le premier résultat est correct. |
| Après D2 : 1 + 4 | [5, 5] | Les deux résultats sont corrects. |

Verus doit montrer que la propriété est vraie avant la boucle,
qu'elle reste vraie à chaque tour et qu'en sortie elle porte sur
tous les éléments traités. Le code réel le fait pour huit
destinations, pas seulement pour les deux de l'exemple.

## 4. P1 — Conserver les occurrences

**Objectif : regrouper les observations sans en inventer ni en perdre.**

Reprenons les quatre observations du chapitre 1. P passe de trois
observations à une seule ligne, mais ses compteurs restent 2 pour
D1 et 1 pour D2. Q conserve son compteur de 1 pour D1.

La fonction [aggregate_checked](evd2_core.rs#L97-L113) démontre
deux propriétés si elle réussit :

- pour toute clé (empreinte d'identité et empreinte de contenu) et
  tout destinataire, le nombre d'occurrences est conservé ;
- le total des occurrences pour chaque destinataire est conservé.

Traduction en français de la première postcondition :

```text
Pour toute clé k et toute destination d,
    nombre_après(k, d) = nombre_avant(k, d)
```

Conserver le total seul ne suffirait pas : on pourrait perdre une
PDU et en ajouter une autre. La propriété par clé et destinataire
empêche précisément ce type d'erreur au niveau de l'agrégation.

Cette fonction est réellement appelée par
[ingest](evd2_io.rs#L302), et aussi par la construction des données
du témoin dans [evd2_query.rs](evd2_query.rs).

**Limite :** les entrées de cette preuve sont les observations
reçues et acceptées par le programme, non les émissions physiques
que A n'a jamais observées.

## 5. P2 — Accepter un bloc signé cohérent

**Objectif : ne pas accepter un corps dont les octets et les compteurs
ne correspondent pas au contenu authentifié par A.**

Un bloc comprend un en-tête, une signature et un corps de lignes.
L'en-tête atteste notamment le numéro du bloc, son prédécesseur,
l'empreinte SHA-256 du corps, sa racine de Merkle, son nombre de
lignes et les compteurs avant/après de chaque destinataire.

Exemple : avant le nouveau bloc, D1 a comptabilisé 10 observations,
D2 en a comptabilisé 7. Le bloc contient les quatre observations du
chapitre 1.

| Destinataire | Avant | Dans le bloc | Après |
|---|---:|---:|---:|
| D1 | 10 | 3 | 13 |
| D2 | 7 | 1 | 8 |
| D3 à D8 | 0 | 0 | 0 |

### La fonction à comprendre en premier

Voici le code réel de [transition](evd2_core.rs#L86-L94) :

```rust
pub fn transition(before:&Vec<u64>,rows:&Vec<Row>,after:&Vec<u64>)->(ok:bool)
    requires before@.len()==8,after@.len()==8,old::valid_rows(rows@)
    ensures ok ==> forall|d:int| 0<=d<8 ==> #[trigger] after@[d] as int==before@[d] as int+column(rows@,d)
{
    let t=match totals(rows){Some(t)=>t,None=>return false};
    let expected=match add_counts(before,&t){Some(t)=>t,None=>return false};
    counts_equal(&expected,after)
}
```

Lecture ligne par ligne :

| Ligne | Explication |
|---|---|
| `requires` | Deux vecteurs de huit compteurs, et des lignes valides. |
| `ensures` | Si le résultat est vrai, tous les compteurs après valent les compteurs avant plus les occurrences des lignes. |
| `totals(rows)` | Calcule les huit totaux du corps. |
| `add_counts(before,&t)` | Calcule les huit valeurs attendues en refusant tout débordement. |
| `counts_equal(...)` | Compare les nombres attendus avec les nombres proposés. |

Pour D1, la propriété démontrée est 13 = 10 + 3. Pour D2,
8 = 7 + 1. Dans le contrat, elle vaut pour les huit destinations
et pour toute entrée admissible, pas uniquement pour cet exemple.

### Comment les preuves s'assemblent

La fonction vérifiée [accept_body](evd2_core.rs#L266-L291) est le
point central de vérification du corps. Elle enchaîne :

```mermaid
flowchart TD
    B["Bloc à vérifier"] --> A["authenticate : signature + empreinte"]
    A --> D["decode_body : lignes exactes"]
    D --> M["body_root : racine Merkle"]
    M --> T["transition : compteurs"]
    T --> OK["Some(rows) : corps accepté"]
    A -. "échec" .-> NO["None : rejet"]
    D -. "échec" .-> NO
    M -. "échec" .-> NO
    T -. "échec" .-> NO
```

Si elle retourne Some(rows), ses postconditions établissent :

1. La signature vérifie sous la clé publique donnée, selon le
   contrat de la primitive de signature.
2. L'empreinte du corps et sa racine de Merkle correspondent aux
   références signées.
3. Chaque ligne retournée est associée aux octets correspondants
   du corps et le nombre de lignes est exact.
4. Les huit compteurs sont cohérents.

Elle est appelée dans le code effectivement exécuté :
[evd2_io::decode](evd2_io.rs#L108-L116). Des contrôles d'en-tête
et de continuité supplémentaires sont faits dans l'adaptateur.

La preuve de Rust ne démontre pas la sécurité de SHA-256 ou
ECDSA. L'égalité d'empreintes est contrôlée ; la difficulté
pratique de fabriquer un autre message de même empreinte relève
des hypothèses cryptographiques.

## 6. P3 — Reprendre après une panne

**Objectif : ne pas appliquer deux fois la même transaction locale
déjà engagée.**

Un WAL (Write-Ahead Log) est ici un fichier de transaction préparée
avant publication du bloc. Il lie les lignes au prédécesseur du
journal. A synchronise le WAL, puis le bloc, puis la nouvelle
tête du journal. Après engagement, A efface le WAL.

```mermaid
flowchart TD
    W["WAL synchronisé"] --> S["Segment signé enregistré"]
    S --> H["Tête engagée et synchronisée"]
    H --> E["WAL supprimé"]
    W -. "panne" .-> R["Redémarrage et décision recovery"]
    S -. "panne" .-> R
    H -. "panne" .-> R
    R --> D{"WAL déjà attesté par la tête ?"}
    D -->|Oui| A["AlreadyCommitted : ne pas ajouter"]
    D -->|Non| P{"Prédécesseur = tête actuelle ?"}
    P -->|Oui| AP["Apply : reprendre la transaction"]
    P -->|Non| C["Conflict : arrêter"]
```

Exemple : le compteur D1 vaut 10 avant le WAL. Ce WAL contient
3 nouvelles observations.

| État durable au redémarrage | Décision | Compteur final si reprise réussie |
|---|---|---:|
| Tête toujours à 10, WAL préparé compatible | Apply | 13 |
| Tête déjà à 13 et atteste ce même WAL | AlreadyCommitted | 13, pas 16 |
| WAL et tête incompatibles | Conflict | Arrêt, pas de nouveau compteur arbitraire |

La fonction [recovery](evd2_core.rs#L478-L486) démontre les trois
conditions exactes des décisions. [wal_binding](evd2_core.rs#L445-L473)
vérifie la correspondance du WAL, du corps et de l'en-tête signé.
[commit](evd2_core.rs#L436-L442) impose le passage par l'écriture
du segment avant publication de la tête.

La purge repose sur une prudence similaire :
[purge](evd2_core.rs#L496-L503) ne retourne vrai que si le bloc
a au moins 86 400 secondes et appelle l'écriture de l'ancre avant
l'effacement.

**La preuve de reprise n'est pas une preuve de durabilité physique.**
Les écritures et les synchronisations disque restent des opérations
externes. Les observations dans la file d'acquisition ou en RAM avant
le WAL peuvent disparaître pendant une extinction brutale.
Sans numéro d'événement persistant, on ne sait pas non plus
distinguer une nouvelle émission réellement observée d'une
observation resoumise par l'acquisiteur après une panne.

## 7. P4 — Attester une PDU avec Merkle

**Objectif : montrer le compteur d'une PDU dans un bloc signé
sans fournir tous les autres enregistrements du bloc.**

Une empreinte est une valeur de taille fixe calculée sur des
octets. Un arbre de Merkle combine des empreintes : chaque parent
dépend de ses deux enfants, jusqu'à la racine.

Dans EVD2, chaque feuille correspond à l'empreinte d'une ligne
contenant l'identité, le contenu et les huit compteurs. Les
calculs de feuille et de parent sont séparés par des préfixes.

```mermaid
flowchart TD
    ROOT["Racine signée"] --> AB["H(A,B)"]
    ROOT --> CD["H(C,D)"]
    AB --> A["H(ligne A)"]
    AB --> BB["H(ligne B)"]
    CD --> C["H(ligne C)"]
    CD --> D["H(ligne D)"]
    style C fill:#dbeafe,stroke:#2563eb,color:#111827
    style D fill:#dcfce7,stroke:#16a34a,color:#111827
    style AB fill:#dcfce7,stroke:#16a34a,color:#111827
```

Pour prouver la ligne C (bleu), il suffit notamment de transmettre
cette ligne, l'empreinte de D et l'empreinte du sous-arbre A/B
(verts). On calcule les parents dans le bon ordre et on doit
retrouver la racine signée.

[body_root](evd2_core.rs#L370) construit la racine du corps ;
[verify_path](evd2_core.rs#L393) vérifie le calcul depuis la ligne
et son chemin. Verus démontre les relations avec la spécification
mathématique de l'arbre. Le vérificateur de fichier EVR2 contrôle
également la signature de l'en-tête et le lien avec le témoin.

Cette preuve atteste le compteur de la ligne dans **ce bloc**.
Elle ne prouve ni son absence ailleurs, ni le nombre total de ses
occurrences sur une journée. Pour cela il faut parcourir tous les
blocs pertinents.

## 8. Comprendre le verdict PCAP

Le programme compare les compteurs attendus du journal signé avec
les compteurs observés dans le PCAP, après extraction. On sélectionne
un intervalle de blocs et une destination (ou les huit).

- **full** : le témoin est censé être complet pour ce périmètre.
- **partial** : on vérifie les occurrences présentées sans exiger
  que toutes les observations du journal apparaissent dans le témoin.

Exemple, P attestée deux fois pour D1 dans le journal :

| Nombre dans le témoin | Journal continu, full | Journal continu, partial |
|---:|---|---|
| 0 | Missing (manquant) | Omission non contrôlée |
| 1 | Missing (manquant) | Subset (sous-ensemble) |
| 2 | Exact | Exact |
| 3 | Excess (excédent) | Excess (excédent) |

La fonction Rust vérifiée [verdict](evidence_core.rs#L151-L165)
définit le classement d'une paire de compteurs. Elle est appelée
par [compare](evd2_query.rs#L115). Un champ protégé changé peut
donner une nouvelle variante de contenu non attestée. Si la date,
la position ou le label changent, l'identité elle-même change.
Un contenu absent du journal continu donne Absent.

Si B arrive tard ou perd un bloc de preuve, il ne peut pas déclarer
conforme un intervalle incomplet. Certains compteurs peuvent
rester vérifiables comme sous-ensembles observés, mais le bilan
global refuse la conformité du périmètre discontinu.

**Deux notions de couverture :**

1. La continuité du journal : les blocs nécessaires sont disponibles
   et leur chaîne est cohérente.
2. L'exhaustivité physique : toutes les émissions réseau ont été
   observées par A.

La première peut être contrôlée. La seconde reste inconnue avec
l'interface d'acquisition actuelle. EVD2 la marque explicitement
UNKNOWN ; un journal continu ne prouve pas une capture exhaustive.

## 9. Ce que la preuve ne garantit pas

| Question | Réponse |
|---|---|
| L'agrégation préserve-t-elle les compteurs ? | Oui, lorsque son contrat est satisfait et qu'elle réussit. |
| Le corps accepté concorde-t-il avec les compteurs signés ? | Oui, selon la postcondition de accept_body. |
| La décision de reprise d'un WAL est-elle démontrée ? | Oui, pour les conditions logiques portant sur les têtes et empreintes. |
| Le calcul du chemin Merkle est-il démontré ? | Oui, sous les contrats des primitives de hachage. |
| Le système entier est-il démontré exempt de bugs ? | Non. Le réseau, le stockage, le tri externe et d'autres adaptateurs ne sont pas prouvés de bout en bout. |
| La clé TPM appartient-elle réellement à A et n'est-elle pas exportable ? | Cela relève du provisionnement, du contrôle du TPM et de la politique de sécurité. Le matériel n'a pas été testé dans cette version. |
| Toutes les émissions physiques sont-elles enregistrées ? | Non démontrable sans information de couverture de l'acquisition. |
| Toutes les observations survivent-elles à la panne ? | Les garanties concernent les transactions locales durables, sous hypothèses de stockage ; le lot en RAM est vulnérable. |
| B peut-il détecter un ancien journal rejoué au premier contact ? | Non, sans une référence récente indépendante et authentifiée. |
| Une date PDU signée constitue-t-elle un horodatage certifié ? | Non. Elle atteste les octets de la date fournie par la source. |
| Est-ce une preuve de réception physique par B ? | Non. Elle concerne les observations signées par A. |

La rétention de 24 h se fonde sur l'heure d'engagement d'A.
B, sans horloge indépendante, ne peut pas garantir la purge au
temps mural pendant un silence d'A. Le test d'endurance à 8 000
observations/s pendant 24 h et les essais de coupure électrique sur
la cible restent à réaliser. Le protocole original UDP/TCP nécessite
un véritable extracteur adapté, distinct de la démonstration UDP.

Une annotation `external_body` matérialise une frontière de confiance :
le contrat est utilisé sans que le corps de la fonction soit prouvé.
Les interfaces externes doivent être auditées et testées séparément.

## 10. Reproduire la preuve et se former

Le fichier [preuve-evd2.txt](preuve-evd2.txt) contient le compte rendu
de la vérification EVD2 :

```text
EVD2 production
verification results:: 108 verified, 0 errors
EVD2 tests (fault injection enabled)
verification results:: 108 verified, 0 errors
```

Cela signifie que Verus a terminé les vérifications qu'il a comptées
pour chacune des deux compilations. Ce ne sont ni 108 tests, ni un
pourcentage de couverture, ni deux preuves indépendantes du système
complet. Il faut toujours lire les contrats et les frontières de
confiance pour savoir ce qui est établi.

Depuis la racine du dépôt, avec les versions compatibles indiquées
dans [preuve-evd2.txt](preuve-evd2.txt) et les dépendances expliquées
dans [README-EVD2.md](README-EVD2.md) :

```sh
VERUS=/chemin/vers/verus ./build-evd2.sh
python3 test_evd2.py
```

Le premier script vérifie et compile les binaires. Le deuxième
exécute les tests d'intégration, dont les résultats initiaux sont
dans [tests-evd2.txt](tests-evd2.txt). Le binaire de tests contient
des mécanismes de simulation des pannes, à ne pas utiliser en
production.

### Exercices de compréhension

1. P est observée deux fois pour D1 et une fois pour D2. Après
   agrégation, quelle ligne doit être produite ?
2. Le compteur avant de D1 est 10, le corps contient 3 occurrences
   D1, mais l'en-tête propose 12. Le corps est-il accepté ?
3. Un WAL est encore présent mais déjà attesté par la tête.
   Le compteur doit-il augmenter ?
4. Le journal de B commence au bloc 8. Peut-il déclarer conforme
   un PCAP couvrant les blocs 5 à 10 ?
5. Une preuve Merkle démontre 2 occurrences D1 dans le bloc 8.
   Peut-on en déduire qu'il n'y en a eu que 2 en 24 h ?
6. Si toutes les vérifications Verus passent, peut-on conclure
   que le TPM matériel et l'alimentation ont été testés ?

<details>
<summary>Afficher les réponses</summary>

1. Une ligne P avec les huit compteurs [2, 1, 0, 0, 0, 0, 0, 0].
2. Non. La fonction transition attend 13 et retourne faux.
3. Non. recovery choisit AlreadyCommitted.
4. Non. Les preuves des blocs 5 à 7 sont indisponibles.
5. Non. La preuve porte sur le bloc 8 uniquement.
6. Non. La vérification formelle du code et les essais matériels
   sont deux activités différentes.

</details>

### Ordre conseillé pour lire les sources

| Étape | Fonction | Pourquoi |
|---:|---|---|
| 1 | [add_counts](evd2_core.rs#L30-L51) | Comprendre contrat et invariant. |
| 2 | [transition](evd2_core.rs#L86-L94) | Relier la preuve aux huit destinataires. |
| 3 | [aggregate_checked](evd2_core.rs#L97-L113) | Comprendre les occurrences indépendamment de l'ordre. |
| 4 | [accept_body](evd2_core.rs#L266-L291) | Lire la propriété centrale d'acceptation. |
| 5 | [recovery](evd2_core.rs#L478-L486) | Comprendre l'effet d'un redémarrage. |
| 6 | [verify_path](evd2_core.rs#L393) | Comprendre la preuve d'inclusion. |
| 7 | [verdict](evidence_core.rs#L151-L165) | Relier les compteurs au rapport PCAP. |
| 8 | [Périmètre détaillé](EVD2-PREUVE.md) | Identifier les contrats et hypothèses de confiance. |

**À retenir :** la preuve formelle ne remplace ni les tests ni la
cryptographie. Elle démontre des propriétés explicites du code Rust
chargé de conserver, lire et comparer les observations attestées.
La cryptographie authentifie leurs références ; le TPM protège la
clé ; l'exploitation et la qualité de l'acquisition déterminent ce
que ces attestations signifient dans le monde réel.
