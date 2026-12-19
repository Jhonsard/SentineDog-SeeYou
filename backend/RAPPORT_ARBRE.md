# Rapport d'analyse statique — Arbre de décision (Decision Tree)

Date : 2026-12-19 — analyse en lecture seule, aucun réseau, aucun modèle modifié.
Modèles chargés avec le `.venv` du projet (`scikit-learn 1.6.1`). Le Python système 3.14 (`scikit-learn 1.10.0`) ne peut pas désérialiser cet arbre (`TypeError: __cinit__() takes exactly 4 positional arguments`).

---

## 1. Matériel lu et origine de l'arbre de production

### Fichiers lus (lecture seule)
- `backend/ids/pipeline_ids.py` (copie de travail du notebook ; `01_entrainement_ids.ipynb` contient le même script dans une cellule `%%writefile`).
- `~/Documents/Programation/TFC/01_entrainement_ids.ipynb`, `pipeline_ids.py` (racine TFC : absent hors notebook, le notebook écrit le script dans Kaggle).
- `backend/scripts/capture_real_flows.py`.
- `backend/services/flow_aggregator.py`, `backend/engine/processor.py` (`_extract_features`).
- `backend/ml_model/models/tree/{decision_tree.joblib, scaler.joblib, features.json}`.
- `backend/ids/travail/modeles/{decision_tree.joblib, scaler.joblib}`, `ids/travail/{X_train.npy, X_test.npy, caracteristiques.json}`.
- Jeux `~/Documents/Programation/TFC/` : `dataset_v0_full.csv`, `global_unif.csv`, `Attaq1-3.csv`, `normal_20261211_041356.csv`.

### Ce que dit le script d'entraînement fourni
- Binarisation multi-classes : `y = (y_brut != a.normal).astype("int8")` — **1 = attaque, 0 = normal** (`ids/pipeline_ids.py:145`). Toute classe différente de `--normal` (ex. `normal` ou `BENIGN`) devient 1.
- Dédoublonnage optionnel, `train_test_split(..., stratify=y, random_state=42)` (`ids/pipeline_ids.py:195-198`), `StandardScaler().fit(X_train)` uniquement (`ids/pipeline_ids.py:198`).
- Arbre : `DecisionTreeClassifier(random_state=42)` **sans** `max_depth`, `min_samples_leaf`, `class_weight` (`ids/pipeline_ids.py:72`).
- Les colonnes du modèle sont **toutes les colonnes numériques** restantes après retrait des constantes/NaN (`ids/pipeline_ids.py:137-155`) puis écrites dans `caracteristiques.json` (`ids/pipeline_ids.py:206`).

### Jeu réellement à l'origine de l'arbre de production : **indéterminable parmi les fichiers fournis — ce n'est PAS `dataset_v0_full.csv`**
Preuves mesurées :

| Indice | `dataset_v0_full.csv` | `scaler.joblib` du modèle de production |
|---|---|---|
| Colonne `destination_port` | **absente** (79 colonnes = `label` + 78 features) | présente en 1re position, `mean=8472.69`, `scale=18812.27` |
| `init_win_bytes_forward` | constante **-1** sur tout le jeu | `mean=7378.49`, `scale=14566.77` |
| `idle_mean` | constante **0** | `mean=9318302.14`, `scale=24817587.37` |
| `flow_duration` | `mean=2526`, `std=348222` | `mean=16778497`, `scale=35449777` |
| `active_mean` | `mean=2526`, `std=348222` | `mean=86914`, `scale=586127` |
| `bwd_packet_length_std` | `mean=11.65`, `std=500.7` | `mean=377.85`, `scale=881.53` |

- Aucun des CSV fournis (`dataset_v0_full.csv`, `global_unif.csv`, `Attaq1-3.csv`, `normal_20261211_041356.csv`) ne contient `destination_port` (vérifié sur les en-têtes).
- `ids/travail/caracteristiques.json` contient 70 noms **CamelCase** (`Destination Port`, `Flow Duration`, …) d'un ancien corpus, différents des 70 noms **snake_case** de `ml_model/models/tree/features.json` ; `X_train.npy` est `(35000, 70)`.
- Conclusion factuelle : l'arbre de production a été entraîné sur un corpus **différent** (avec `destination_port` et de vraies tailles de fenêtre TCP), produit par un script/jeu **hors dépôt** ou non fourni. Le notebook/pipeline fourni ne peut pas avoir généré ce couple `features.json` + `scaler.joblib` à partir de `dataset_v0_full.csv`.

### Libellés des jeux mesurés
- `dataset_v0_full.csv` : 124 294 lignes, 79 colonnes. `normal` = **285**, `icmp_flood` = 1, et 124 008 attaques multi-classes (`nmap_syn_scan` 20 005, `nmap_connect_scan` 20 003, `nmap_fin_scan`/`xmas`/`null` 20 000 chacune, `syn_flood`/`ack_flood`/`udp_flood` 8 000 chacune).
- `global_unif.csv` : ~3 329 151 lignes, 80 colonnes, `normal` = 2 273 382, mélange CIC-IDS2017 multi-classes + les classes nmap/flood ci-dessus.
- `Attaq1-3.csv`, `normal_20261211_041356.csv` : colonnes CamelCase (82), sans colonne de label.

---

## 2. Métadonnées du modèle de production

- `decision_tree.joblib` (production) et `ids/travail/modeles/decision_tree.joblib` : **SHA-256 identiques** (`eb7aa64e9226bb35…`).
- `scaler.joblib` des deux emplacements : **SHA-256 identiques** (`7775d0c6…`). (Le `travail/modele/scaler.joblib` de TFC est un autre fichier, `478839bd…`.)
- Version scikit-learn attendue à l'entraînement : **1.6.1** (`ids/versions.txt`, `ids/travail/resultats/environnement_Kaggle.json`, `ids_ips/exp2_mesures.py:39`). Version installée dans le `.venv` : **1.6.1**. Version système Python 3.14 : 1.10.0 (incompatible pour le chargement, pas pour l'exécution serveur qui utilise le `.venv`).
- `n_features_in_ = 70`, `classes_ = [0, 1]`, `criterion = gini`, `max_depth = None`, `min_samples_leaf = 1`, `class_weight = None`, profondeur = **22**, feuilles = **146**.
- Caractéristiques réellement utilisées (importance > 0) : **46 / 70**.
- 15 principales importances :

| Rang | Caractéristique | Importance |
|---|---|---|
| 1 | `bwd_packet_length_std` | 0,5220 |
| 2 | `flow_bytes_s` | 0,1175 |
| 3 | `average_packet_size` | 0,1044 |
| 4 | `bwd_header_length` | 0,0958 |
| 5 | `destination_port` | 0,0380 |
| 6 | `idle_mean` | 0,0188 |
| 7 | `max_packet_length` | 0,0159 |
| 8 | `init_win_bytes_forward` | 0,0131 |
| 9 | `fwd_packet_length_std` | 0,0093 |
| 10 | `flow_packets_s` | 0,0087 |
| 11 | `active_std` | 0,0074 |
| 12 | `fin_flag_count` | 0,0071 |
| 13 | `fwd_header_length_1` | 0,0070 |
| 14 | `fwd_iat_min` | 0,0055 |
| 15 | `init_win_bytes_backward` | 0,0032 |

- Cohérence : `feature_columns.json` = `features.json` (70, même ordre). `ids/travail/caracteristiques.json` ≠ `features.json` (noms CamelCase).

---

## 3. Hypothèses H1 à H5 et comparaison caractéristique par caractéristique

### H1 — Écart d'unités (secondes vs microsecondes) : **confirmée en partie, mais côté agrégateur/production, pas entre v0 et agrégateur pour durée/IAT**
- `flow_aggregator.py:33` : `US = 1e6`.
- `flow_duration` : `duration(secondes) * US` (`flow_aggregator.py:537`) → **microsecondes**, cohérent avec `dataset_v0_full` (max 54 616 555 µs, `nmap_connect_scan` max 1 005 420 µs).
- IAT (`flow_iat_*`, `fwd_iat_*`, `bwd_iat_*`) : `* US` (`flow_aggregator.py:552-569`) → **microsecondes**, cohérent avec v0 (`flow_iat_mean` max ≈ 1 005 419 µs).
- `flow_bytes_s`, `flow_packets_s`, `fwd_packets_s`, `bwd_packets_s` : divisés par `duration` en **secondes** (`flow_aggregator.py:550-551, 579-580`) → **octets/seconde et paquets/seconde**. Le `scaler` de production a `flow_bytes_s` `mean=1 258 436`, `scale=21 933 512`, très supérieur à v0 (`mean=432 306`).
- `active_*`/`idle_*` : en microsecondes (`flow_aggregator.py:38-67`), mais `duration=0`/un seul paquet → tous à 0 (mesuré : `active_mean=0`, `idle_mean=0` pour un SYN unique).
- `normal_20261211_041356.csv` : `flow_duration` max **151,8** et `flow_iat_mean` max **50,3** → échelle **secondes**, différence d'un facteur 1e6 avec v0/l'agrégateur. Ce fichier ne doit pas être concaténé tel quel avec v0 sans conversion.
- Conséquence pour la production : pour un scan SYN (1 paquet par flux), `duration=0` → `flow_bytes_s = flow_packets_s = 0` (`flow_aggregator.py:550-551`), alors que v0 a `nmap_syn_scan` `flow_bytes_s` moyen ≈ 1 929 (car `duration` y est non nul ~0,173 µs). Le seuil appris sur `flow_bytes_s` (≈ 161 000 octets/s en brut) est donc très au-dessus de 0.

### H2 — Déséquilibre de classes et découpage train/test : **confirmée pour v0 ; non vérifiable pour le corpus réel de l'arbre**
- `dataset_v0_full.csv` : 285 `normal` contre 124 009 attaques (0,23 % de normaux), `icmp_flood` = 1 seul exemple.
- Aucun `class_weight`, aucun rééchantillonnage dans le script fourni (`ids/pipeline_ids.py:72, 145-155`). Un arbre non élagué sur 0,23 % de normaux crée des feuilles « attaque » quasi pures.
- Découpage : `train_test_split(stratify=y, random_state=42)` après dédoublonnage optionnel (`--dedoublonner`) ; le scaler est ajusté sur `X_train` seul (`ids/pipeline_ids.py:195-201`) → **pas de fuite du test dans le scaler**. La stratification avec 285 normaux ne garantit qu'environ 57 normaux en test (test_size 0,2) : métriques très instables. (Les hyperparamètres `test_size` par défaut et le corpus réellement utilisé ne sont pas dans le dépôt pour l'arbre de production.)

### H3 — Extraction des drapeaux TCP : **correcte (pas de défaut trouvé)**
- `_extract_features` : `flags_int = int(tcp_layer.flags)` (`processor.py:245`), transmis à `flow_aggregator.add_packet(..., flags=f["flags_int"])` (`processor.py:845`).
- `flow_aggregator.py:508-522` agrège par masque binaire sur les deux sens : `FIN & 0x01`, `SYN & 0x02`, `RST & 0x04`, `PSH & 0x08`, `ACK & 0x10`, `URG & 0x20`, `CWE & 0x40`, `ECE & 0x80`.
- Cas SYN pur (`0x02`) : `syn_flag_count = 1`, les autres 0 ; RST+ACK (`0x14`) : `rst_flag_count = 1` et `ack_flag_count = 1`. Vérifié par simulation locale (SYN+RST : `rst_flag_count=1`, `ack_flag_count=1`).
- Nuance : un paquet sans aucun drapeau (`flags=0`, TCP NULL) n'est pas compté dans `flag_counts_*` (`flow_aggregator.py:383-384`, `if pkt.flags:`) → `fin/syn/rst/...` restent 0, ce qui est cohérent, mais les compteurs ne reflètent pas le nombre total de paquets NULL (information disponible via `total_fwd_packets`).
- Aucune différence de convention majeure entre entraînement et production sur les compteurs de drapeaux (mêmes noms/unités dans `dataset_v0_full` : `syn_flag_count`, `ack_flag_count`, `rst_flag_count`).

### H4 — Forward/backward et `bwd_packet_length_std` : **comportement attendu, pas un bug, mais distribution très différente**
- Sens « forward » = premier paquet vu (`flow_aggregator.py:368-373`) ; réponses dans le sens inverse en « backward » (`flow_aggregator.py:394`).
- Un scan SYN sans réponse : `bwd_lengths=[]` → `bwd_packet_length_std = 0` (`flow_aggregator.py:549`). Un scan avec RST : une seule réponse de 40 octets → `np.std([40]) = 0` (écart-type d'un échantillon unique).
- Dans `dataset_v0_full`, toutes les classes nmap ont `bwd_packet_length_std = 0` (moyenne 0), comme les flux de production sans réponse. Le split appris sur cette variable (4 seuils, brut ≈ 889 octets) envoyait déjà les scans dans la branche « faible ».
- Différence clé : le scaler de production a `bwd_packet_length_std` `mean=377,9`, `scale=881,5` (feuilles intermédiaires rares) alors que v0 a `mean=11,65`. Les flux de production à 0 sont donc très loin de la moyenne d'entraînement.
- `dataset_v0_full` : `init_win_bytes_forward = -1` partout ; en production l'agrégateur lit la vraie fenêtre TCP (`64240` pour un SYN local, `processor.py:251` + `flow_aggregator.py:386-388`). C'est un **écart de distribution majeur** sur la 8e variable la plus importante (`init_win_bytes_forward` pèse 1,31 %).

### H5 — `destination_port` absent des jeux listés mais présent dans `features.json` : **confirmée, et bloquante pour la reproductibilité**
- `features.json` contient `destination_port` en position 0 (70e nom ajouté) ; les 69 autres noms sont un sous-ensemble de `dataset_v0_full` (sans `protocol`, `bwd_psh_flags`, `bwd_urg_flags`, ni les 6 colonnes `*_avg_*_bulk`).
- Les CSV listés n'ont **aucune** colonne `destination_port`. Le scaler de production montre `mean=8472,69` / `scale=18812,27`, valeurs impossibles à obtenir sans colonne réelle ou synthétique.
- En production, `destination_port` est injecté par `tree_runtime.predict(row, destination_port=flow.key.dst_port)` (`tree_runtime.py:129-133`), et `flow_aggregator` met `0.0` en placeholder (`flow_aggregator.py:536`).
- L'arbre fait 21 splits sur `destination_port` (5e importance, 3,8 %) : les seuils en unité standardisée correspondent à des ports bas (≈ 0–50 et quelques ports hauts). Un scan sur des ports variés traverse donc des branches différentes selon le port, ce qui est un artefact d'apprentissage, pas une logique réseau.

### Comparaison des 15 caractéristiques principales (entraînement vs production)

| Caractéristique | Entraînement (`dataset_v0` ; scaler production) | Production (`flow_aggregator.py` / `processor.py`) | Écart |
|---|---|---|---|
| `bwd_packet_length_std` | v0 `mean=11,65` ; scaler `mean=377,9` | `np.std(bwd_lengths)` (`:549`) ; 0 si 0–1 paquet retour | Unité identique (octets), **distribution très différente** |
| `flow_bytes_s` | v0 `mean=432 306` ; scaler `mean=1 258 436` | `(fwd_bytes+bwd_bytes)/duration(s)` ; **0 si durée=0** (`:550`) | Unité identique, **0 systématique pour flux 1 paquet** |
| `average_packet_size` | v0 `mean=64,95` ; scaler `mean=215,0` | moyenne de toutes les tailles IP (`:583`) | OK |
| `bwd_header_length` | v0 `mean=12,73` ; scaler `mean=472,6` | somme `(packet_length - payload)` sens inverse (`:396`) | OK (définition ; à noter que `bwd_header_length` = somme et `bwd_header_length_1` = même somme dans l'agrégateur) |
| `destination_port` | **absent de v0** ; scaler `mean=8472,7` | port de la clé de flux, injecté par `tree_runtime` | **Source d'entraînement inconnue** |
| `idle_mean` | v0 `mean=0` ; scaler `mean=9 318 302` | `compute_active_idle` en µs (`:38-67`), 0 si <2 paquets | Unité µs OK, distribution différente |
| `max_packet_length` | v0 max variable | `_max(all_lengths)` (`:581`) | OK |
| `init_win_bytes_forward` | v0 **-1 constant** ; scaler `mean=7378,5` | fenêtre TCP réelle du 1er paquet (`:594`, `processor.py:251`) | **Écart majeur** |
| `fwd_packet_length_std` | v0 variable | `_std(fwd_lengths)` (`:547`) | OK |
| `flow_packets_s` | v0 `mean=3727,9` (normal) | `total/duration(s)` ; 0 si durée=0 (`:551`) | Unité OK, 0 systématique |
| `active_std` | scaler `mean=46 435` | µs, 0 si un seul paquet | Unité OK |
| `fin_flag_count` | v0 `mean=0,33` | comptage masque `0x01` (`:512`) | OK |
| `fwd_header_length_1` | — | `fwd_header_bytes` (`:588`, identique à `fwd_header_length`) | OK |
| `fwd_iat_min` | v0 µs | `min(fwd_iat) * 1e6` (`:563`) ; 0 si <2 paquets fwd | Unité OK |
| `init_win_bytes_backward` | scaler non nul | fenêtre TCP du 1er paquet retour (`:395`, `:595`) | Même remarque que forward |

Autres écarts notables :
- `flow_aggregator.py:413-424` : `get_flow_features` refuse les flux non clôturés ; en production les flux sont évalués uniquement une fois clos (timeout 5 s / FIN-RST / max 120 s, `flow_aggregator.py:630`), donc un scan nmap rapide produit des flux d'un paquet clos par timeout : durées nulles et taux nuls.
- `processor.py:196-253` : `payload_bytes = max(0, ip_total_len - ihl - dataofs*4)` ; `ip_total_len` est la longueur IP (pas d'Ethernet), conforme à CICFlowMeter.
- `flow_aggregator` calcule `fwd_header_length` = somme des en-têtes ; dans le fichier `dataset_v0_full`, `fwd_header_length` existe aussi. Pas d'écart d'unité.
- Aucun arrondi intermédiaire dans l'agrégateur ; valeurs `float`.

---

## 4. Pourquoi les prédictions sont strictement binaires (0.000 / 1.000)

Vérifié sur l'arbre : **146 feuilles, dont 78 à p=0.0 et 68 à p=1.0, 0 feuille intermédiaire**.
Causes cumulées :
1. Arbre **non élagué** (`max_depth=None`, `min_samples_leaf=1`, `criterion=gini`) : il continue à séparer jusqu'à ce que chaque feuille ne contienne plus qu'une classe → `predict_proba` vaut exactement 0 ou 1.
2. **Aucun `class_weight`** ni contrainte de pureté : l'arbre isole les 0,23 % de normaux dans quelques feuilles pures et met toutes les attaques (124 009 lignes quasi identiques) dans des feuilles pures d'attaque.
3. Les feuilles étant pures, le passage par le seuil `alert=0.20` / `block=0.50` (`tree_runtime.py:52-53`) ne produit jamais de zone intermédiaire : `p_attaque=0.000 → allow`, `p_attaque=1.000 → block`.

Ce n'est donc pas un défaut de `tree_runtime` mais une conséquence directe des hyperparamètres d'entraînement et du déséquilibre.

---

## 5. Conclusion (5 lignes max)

1. **Cause n°1** : l'arbre/s`scaler` de production a été entraîné sur un corpus **avec `destination_port` et de vraies fenêtres TCP**, différent de `dataset_v0_full` (où `destination_port` est absent et `init_win_bytes_forward=-1`) ; les distributions vues par le modèle en production sont hors domaine d'entraînement (fenêtre réelle 64240 vs -1, `idle_mean`/`active_*` nuls pour un paquet, `flow_bytes_s=0` à durée nulle).
2. **Cause n°2** : 99,3 % des flux d'un scan nmap sont des flux d'**un seul paquet** : `duration=0` ⇒ `flow_bytes_s=0`, `flow_packets_s=0`, `bwd_packet_length_std=0`, IAT nuls, alors que les seuils appris (notamment `flow_bytes_s`) attendent des valeurs non nulles ; la branche « faible volume » mène à p=0.
3. **Cause n°3** : déséquilibre extrême (285 normaux / 124 009 attaques) + arbre non élagué sans `class_weight` ⇒ frontière très étroite autour des flux d'entraînement (dont le surpoids de `bwd_packet_length_std`, 52 %) et prédictions binaires.
4. **À mesurer avec `flow_dump.jsonl`** (activer `FLOW_DEBUG_DUMP_ENABLED=true`) : distribution live des 15 features principales par type de flux (SYN isolé, SYN+RST, scan multi-ports, trafic normal), comparaison `(moyenne, écart-type)` avec `scaler.mean_`/`scaler.scale_`, et chemin de décision (`p_attaque`) pour les ports scannés.
5. **Recommandation (hors code)** : réentraîner l'arbre sur un corpus unique incluant `destination_port`, avec `class_weight="balanced"` ou rééchantillonnage des normaux et une contrainte de feuille (`min_samples_leaf`, `max_depth`), après avoir aligné les unités (durée/IAT en µs, débits en s⁻¹) et la définition de `init_win_bytes_forward` ; vérifier ensuite sur `flow_dump.jsonl` que les scans ne tombent plus systématiquement à p=0.
