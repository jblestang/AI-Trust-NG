# Lire et comprendre la preuve EVD2

> Découverte de Verus : lire d’abord le [guide pas à pas pour débutants](PREUVE-FORMELLE-DEBUTANT.md).

**Ce que nous prouvons : une comparaison de multisets d'observations
authentifiées, pas une capture exhaustive du réseau.** Le code Rust exécuté
par A et B appelle directement les fonctions vérifiées par Verus. Il n'y a
pas un deuxième programme abstrait chargé de reproduire leur comportement.

## 1. L'exemple à garder en tête

La clé métier d'une PDU est (date d'origine, X, Y, Z, label).
Les autres champs sélectionnés font partie de l'empreinte du contenu.
Le journal associe à chaque paire (empreinte d'identité, empreinte du
contenu) un vecteur de huit compteurs, un par destinataire.

| PDU | Observations pour D1 | Observations pour D2 | D3 à D8 |
|---|---:|---:|---:|
| P | 2 | 1 | 0 |
| Q | 1 | 0 | 0 |
| Total du bloc | 3 | 1 | 0 |

L'ordre n'intervient jamais dans cette comparaison. Un PCAP montrant
P trois fois chez D1 présente un excédent d'une occurrence. P une fois
chez D1 est un sous-ensemble correct en mode partiel, mais il manque
une occurrence en mode complet. P montrant un champ protégé changé
n'a pas l'empreinte du contenu attesté. Ce raisonnement suppose les
primitives cryptographiques sûres et les champs correctement extraits.

Le PCAP est un témoin non fiable. Le journal signé par A est la référence.

## 2. Les quatre propriétés à relire

### P1 — L'agrégation conserve les occurrences

[`aggregate_checked`](evd2_core.rs) reçoit les lignes issues de la
source et additionne les répétitions. Si elle renvoie un résultat,
Verus démontre que, pour **toute** clé k et tout destinataire d :

    nombre(sortie, k, d) = nombre(entrée, k, d)

Elle démontre en plus la conservation du total par destinataire.
Le Rust effectif utilise les opérations vérifiées dans
[evidence_core.rs](evidence_core.rs), rejette les débordements et
est appelé aussi bien pour A que pour le témoin.

### P2 — Un bloc accepté représente exactement les octets signés

Point d'entrée de vérification : [`accept_body`](evd2_core.rs).
Chemin exécutable : `evd2_io::decode` → `accept_body`.
Si cette fonction retourne `Some(rows)`, ses postconditions établissent :

- la signature du message d'en-tête vérifie sous la clé publique donnée ;
- SHA-256 du corps correspond à celui signé ;
- la racine de Merkle du corps correspond à celle signée ;
- chaque ligne retournée correspond exactement aux 96 octets
  correspondants dans le corps ; le nombre signé de lignes correspond ;
- pour chacun des huit destinataires :

      compteur_après[d] = compteur_avant[d] + somme(lignes[d])

Les fonctions de décodage vérifiées excluent les lignes vides, les
longueurs incorrectes et les clés dupliquées ou non triées.
Le code de liaison `contiguous` contrôle également le flux, le numéro
consécutif, le prédécesseur, l'ordre temporel de journal et la concordance
des compteurs entre blocs. La primitive de liaison `next` est vérifiée ;
l'ensemble du stockage et le parcours de la chaîne sont des adaptateurs.

Pour la lecture, voici le cœur du code réel (extrait de `transition`,
dans evd2_core.rs, sans changer son contrat) :

```rust
pub fn transition(before:&Vec<u64>,rows:&Vec<Row>,after:&Vec<u64>)->(ok:bool)
    requires before@.len()==8,after@.len()==8,old::valid_rows(rows@)
    ensures ok ==> forall|d:int| 0<=d<8 ==>
        #[trigger] after@[d] as int==before@[d] as int+column(rows@,d)
{
    let t=match totals(rows){Some(t)=>t,None=>return false};
    let expected=match add_counts(before,&t){Some(t)=>t,None=>return false};
    counts_equal(&expected,after)
}
```

Cette fonction est appelée par `accept_body`, pas seulement par les tests.
Si les compteurs signés ne concordent pas avec les données, le bloc est
rejeté, même si sa signature est valide.

### P3 — Rejouer une transaction locale durable ne double pas son comptage

A écrit d'abord un WAL (transaction préparée) avec le prédécesseur,
la session, le type, l'heure et les lignes, puis synchronise le disque.
Le bloc signe l'empreinte de ce WAL.
[`wal_binding`](evd2_core.rs) vérifie que le WAL et le bloc correspondent.

[`recovery`](evd2_core.rs) décide exactement :

| État durable | Décision |
|---|---|
| Le WAL est celui attesté par la tête déjà engagée | AlreadyCommitted : ne pas ajouter les compteurs |
| Sinon le WAL référence la tête courante | Apply : appliquer la transaction |
| Sinon | Conflict : arrêter, ne pas inventer un historique |

La propriété porte sur ce WAL et ce journal. Elle ne s'étend pas aux
observations encore en RAM ou à une source qui réémet les mêmes champs.

Le code vérifié ordonne l'écriture du segment avant la publication de la
tête, et l'ancre de purge avant l'effacement. La réussite effective et la
durabilité de ces écritures dépendent de Linux, du système de fichiers
et du support. Les tests injectent quatre arrêts de processus entre les
étapes ; ce ne sont pas des essais de coupure électrique sur la cible.

### P4 — Une preuve Merkle atteste un compteur dans un bloc

[`body_root` et `verify_path`](evd2_core.rs) vérifient le calcul de
la racine et du chemin Merkle. Les empreintes feuilles et parents sont
séparées par un octet de domaine. Le code de vérification d'une preuve
contrôle, avec la clé publique, l'en-tête signé, la ligne et son chemin.

Le résultat atteste le vecteur de compteurs de cette ligne dans ce bloc,
sans transmettre tout le bloc. Il ne prouve ni l'absence de P ailleurs
ni son total sur toute la journée. Pour cela il faut parcourir les blocs
du périmètre et contrôler la continuité.

## 3. Comment lire Verus

| Notation | Lecture |
|---|---|
| `requires` | Ce que l'appelant doit établir avant l'appel. |
| `ensures` | Ce qui est démontré pour chaque retour normal. |
| `x@` | La vue mathématique d'une valeur Rust (par exemple une séquence). |
| `forall` | Pour toute valeur, pas seulement les exemples des tests. |
| `invariant` | Propriété conservée à chaque tour d'une boucle vérifiée. |
| `ghost` / `proof` / `spec` | Informations logiques effacées à la compilation. |
| `external_body` | Frontière de confiance : Verus utilise le contrat sans vérifier l'implémentation. |

Le résultat de compilation dans [preuve-evd2.txt](preuve-evd2.txt)
est reproductible avec `build-evd2.sh`. Le nombre de validations n'est
ni un pourcentage du code couvert ni une certification de sécurité.

## 4. Frontières explicites

| Élément | Nature de l'assurance |
|---|---|
| Agrégation, comparaison d'un compteur, addition, décodage de corps, racine et chemin Merkle, décision WAL, liaison et ordre d'engagement | Contrats Verus de fonctions exécutées |
| SHA-256 et ECDSA / Ed25519 | Primitives externes supposées correctes ; aucune hypothèse de hachage injectif |
| TPM, OpenSSL, provider PKCS#11, gestion des clés et référence publique | Base de confiance opérationnelle |
| Adaptateurs réseau, processus, lecture/écriture des runs de tri, système de fichiers et horloge A | Code Rust et tests d'intégration, non prouvés de bout en bout |
| Extracteur de PCAP et interprétation du protocole original | À fournir et valider à partir du format réel des PDU |
| Capture physique complète, détection des pertes en amont et attribution d'une répétition à une émission véritable | Non démontrables avec les entrées disponibles |
| Authenticité temporelle lors du premier contact de B | Non disponible sans horloge, ancre ou référence récente indépendante |

L'état signé `UNKNOWN` de la couverture physique est volontaire.
Même un journal sans lacune n'autorise pas une conclusion sur des
émissions jamais observées par A. Une signature TPM protège l'identité
de la clé et authentifie ce que A a signé ; elle ne protège pas contre
un logiciel A compromis qui transmettrait des mensonges au TPM.
