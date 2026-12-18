# RAPPORT — MLP 78 → 1 : pré-entraînement CIC puis fine-tuning (notebook Kaggle)

**Date** : 29/11/2026
**Notebook** : `backend/scripts/train_mlp_kaggle.ipynb` (25 cellules, 13 cellules code)
**Notebook exécuté (avec outputs)** : `backend/scripts/train_mlp_kaggle_exécuté.ipynb`
**Artefacts** : `backend/ml_model/exports_mlp_78_1/`

---

## 1. Vérification de l'état initial

Le notebook `train_mlp_kaggle.ipynb` existait **écrit à 100 %** (les 10 étapes
demandées étaient implémentées, code commenté en français, graine SEED = 42,
protocole anti-fuite intégré), mais **aucune cellule n'avait été exécutée** :
pas de `execution_count`, pas un seul output. Il restait donc :

| Tâche | État initial | Action faite |
|---|---|---|
| 1. Détection des chemins | Écrite, non testée | Exécutée ✓ |
| 2. Chargement train/test + contrôles (5801/2485) | Écrite, non testée | Exécutée ✓ |
| 3. Préparation CIC (mapping strict, inf→NaN, plafond/label) | Écrite, non testée | Exécutée ✓ |
| 4. Pipeline médiane+scaler sur CIC, MLP 78→128→64→1, early stopping, poids de départ | Écrite, non testée | Exécutée ✓ |
| 5. Fine-tuning (val 15 % avant rééquilibrage, sous-échantillonnage, SMOTE, reprise poids CIC, lr=1e-4) | Écrite, non testée | Exécutée ✓ |
| 6. Seuil (rappel max, TFP ≤ 1 % sur validation) | Écrite, non testée | Exécutée ✓ |
| 7. Évaluation test.csv (rapport binaire, rappel par label sans icmp_flood, TFP normal) | Écrite, non testée | Exécutée ✓ |
| 8. Comparaison (MLP CIC seul, MLP zéro, RF, XGBoost) + tableau CSV | Écrite, non testée | Exécutée ✓ |
| 9. Latence 1 vecteur (100 échauffements + 1000 mesures, RF n_jobs=1) | Écrite, non testée | Exécutée ✓ |
| 10. Export (`.keras`, joblib, 4 JSON, zip) | Écrite, non testée | Exécutée ✓ |

Dépendances installées pour l'exécution : `xgboost 3.4.1` (absent),
`nbclient`, `nbformat`, `ipykernel` (kernels Jupyter manquants).

## 2. Conditions de l'exécution locale

Le notebook est conçu pour Kaggle (`/kaggle/input`, `/kaggle/working`) mais
rejoutable hors Kaggle via `IDS_ENTREE` / `IDS_SORTIE`. Exécution locale :

- **Paquet TFC** : `~/dataset/kaggle/` (`train.csv` 5 801 lignes, `test.csv`
  2 485 lignes, `feature_columns.json` 78 attributs — identique au
  `feature_columns.json` du backend, vérifié byte à byte).
- **CIC** : ⚠️ les CSV officiels CIC-IDS2017 (`MachineLearningCVE/*.csv`) ne
  sont **pas présents sur la machine**. Le dataset de substitution
  `backend/data/synthetic_cicids.csv` (18 000 lignes, 78 colonnes CICFlowMeter
  + colonne `Label` : BENIGN/DDoS/PortScan/SSH-Patator/FTP-Patator/Bot) a
  été utilisé pour l'étape 3. Le mapping strict du notebook s'est validé
  : 78/78 attributs couverts, aucune colonne absente ni ambigüe.
- **Sur Kaggle** : le même notebook détecte automatiquement les CSV officiels
  du dossier `MachineLearningCVE` (priorité déclarée dans la cellule 2) et
  les utiliserait en place du fichier de substitution. Aucun code modifié.

## 3. Résultats mesurés

### 3.1 Pré-entraînement CIC
- 18 000 lignes conservées (plafond 30 000/label non atteint),
  0 ligne écartée (inf/NaN).
- 11 époques, early stopping, **meilleure AUC de validation = 0.5906**
  (faible, attendu : le dataset CIC de substitution est synthétique et ne
  correspond pas aux distributions réelles).
- Poids de départ sauvegardés (`artefacts/mlp_cic_poids_init.weights.h5`).

### 3.2 Fine-tuning
- Découpage 4 930 train / 871 validation (15 %, **prélevé avant**
  rééquilibrage — cohérence validée par le contrôle anti-fuite).
- Sous-échantillonnage : 4 930 → 4 920 lignes (nmap_syn_scan 609→600,
  syn_flood 601→600 ; normal 170 intact).
- SMOTE(k_neighbors=5) : 4 920 → 9 500 lignes (parité 4 750/4 750).
- 6 époques, **AUC de validation = 1.0000**.

### 3.3 Seuil
- **Seuil = 0.541133** (rappel val = 1.0000, TFP val = 0.0000, contrainte
  ≤ 0.01 respectée). Choisi uniquement sur la validation.

### 3.4 Évaluation sur test.csv (premier et unique usage du test)
- Matrice de confusion : 82 TP_n / 3 FP / 0 FN / 2400 TP.
- Rappel attaque = 1.0000, précision attaque = 0.9988, F1 = 0.9994.
- **TFP sur le normal = 3.53 %** (3 faux positifs / 85 flux normaux).
  Le TFP de validation était 0 mais 30 flux normaux seulement ; en test,
  3/85 franchissent le seuil. À consigner tel quel.
- Rappel par label d'attaque = 1.0000 pour les 8 labels (icmp_flood exclu du
  rapport, absent du test ; il n'a qu'1 exemple en train).

### 3.5 Comparaison des 5 modèles (test.csv, chacun avec son seuil validé)

| Modèle | Seuil | Rappel attaque | TFP normal | Latence moyenne |
|---|---|---|---|---|
| MLP CIC seul | 1.0000 | 0.0000 | 0.0000 | 7.81 ms |
| MLP depuis zéro | 0.6206 | 1.0000 | 0.0000 | 7.90 ms |
| **MLP fine-tuné** | 0.5411 | 1.0000 | **0.0353** | **7.94 ms** |
| Random Forest (n_jobs=1) | 0.9836 | 1.0000 | 0.0000 | 29.35 ms |
| XGBoost | 0.9998 | 1.0000 | 0.0000 | 3.58 ms |

- Le **MLP CIC seul ne détecte aucune attaque** (AUC de pré-entraînement
  faible sur le dataset de substitution) : le fine-tuning est nécessaire,
  résultat attendu et documenté.
- **Objectif latence < 50 ms atteint** : MLP fine-tuné = 7.94 ms
  (prétraitement + modèle inclus, p95 = 10.63 ms).

## 4. Contrôles anti-fuite (reproduits par le récapitulatif du notebook)

- [OK] Normalisation CIC ajustée sur CIC train seul (16 200 lignes),
  validation CIC (1 800) seulement transformée.
- [OK] Normalisation fine-tuning ajustée sur les 85 % de train.csv
  (4 930 lignes), validation et SMOTE exclus (documenté dans
  `normalization.json` → `ajuste_sur`).
- [OK] Validation 15 % prélevée **avant** sous-échantillonnage et SMOTE.
- [OK] SMOTE appliqué au train seulement.
- [OK] Seuil choisi sur la validation seule (`threshold.json` :
  `test_utilise: false`).
- [OK] test.csv ouvert uniquement à l'étape 7 (`df_test_verrouille`).
- [OK] Graine unique SEED = 42 (Python, NumPy, Keras, splits, SMOTE).

## 5. Artefacts livrés (`backend/ml_model/exports_mlp_78_1/`)

| Fichier | Contenu |
|---|---|
| `mlp_78_1_finetune.keras` (246 Ko) | Modèle final (MLP 78→1, fine-tuné) |
| `preprocesseur_mlp_78_1.joblib` (5 Ko) | Pipeline imputation médiane + StandardScaler (extraible via `named_steps["imputation"]` / `["normalisation"]` pour `app/ml/preprocessing.py`) |
| `normalization.json` (12 Ko) | Médianes, moyennes, écarts-types, colonnes à variance nulle (10), règles, provenance de l'ajustement |
| `threshold.json` (388 B) | Seuil 0.541133 + règle + stats de validation + `test_utilise: false` |
| `versions.json` (345 B) | Python 3.13.15, TF 2.21.0, Keras 3.15.1, sklearn 1.6.1, numpy 2.5.3, pandas 3.0.6, imblearn 0.14.2, xgboost 3.4.1, joblib 1.6.0 |
| `comparaison_modeles.csv` | Tableau comparatif complet (métriques + rappels par label + latences) |
| `export_mlp_78_1.zip` (194 Ko) | Archive des 6 fichiers ci-dessus (vérifiée) |

## 6. Limites et suite à faire sur Kaggle

1. **CIC de substitution** : l'exécution locale a utilisé
   `synthetic_cicids.csv` (18 000 lignes, synthétique). L'AUC de
   pré-entraînement (0.59) est donc représentative du pipeline, pas du
   volume officiel. Sur Kaggle, joindre le dataset officiel
   `CIC-IDS2017 MachineLearningCVE` : le notebook détectera
   automatiquement le dossier `MachineLearningCVE` et aucun code ne
   change (plafond 30 000/label, `SUBSTITUTIONS_DECLAREES` restant vide
   si la colonne `Protocol` est présente dans l'export fourni ; sinon
   déclarer la constante dans la cellule 1, ex. `{"protocol": 0.0}`).
2. **TFP en test (3.53 %)** : la contrainte TFP ≤ 1 % est garantie sur la
   validation, pas sur le test. À mentionner au chapitre 3 : le taux de
   faux positifs réel dépend du jeu de test (ici 85 flux normaux, petite
   base).
3. **icmp_flood** (1 exemple en train) : exclu du rapport de rappel par
   label conformément à la demande ; le garde-fou de duplication
   (au lieu de SMOTE) est tracé dans le log de l'étape 5.
