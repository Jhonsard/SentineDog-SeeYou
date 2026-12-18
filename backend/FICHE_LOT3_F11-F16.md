# FICHE DE TRANSMISSION — Lot 3 : F11 à F16

## État des fonctionnalités vérifiées

| ID | Statut | Preuve |
|----|--------|--------|
| **F11** | **PRÉSENT** | Heuristiques : balayages de ports, inondations SYN |
| | | - `_detect_port_scan()` dans `app/engine/processor.py` : détecte quand `len(scanned_ports) > settings.ALERT_THRESHOLD_PORT_SCAN` (seuil 10) → alerte matrice ID 7 |
| | | - `_detect_syn_flood()` dans `app/engine/processor.py` : compte SYN p/s dans fenêtre 1s → alerte matrice ID 76 (SYN Flood) quand > seuil (défaut 100) |
| | | - Circuit breaker `_circuit_open`/FAIL_CLOSE après 3 erreurs consécutives dans le loop de traitement |
| **F12** | **PRÉSENT** | Probabilité d'attaque par flux ; indiquer le modèle réellement chargé |
| | | - `tree_runtime.get_stats()` retourne `model_loaded`, `feature_count`, `degrade_reason`, `threshold` |
| | | - Endpoint `GET /api/v1/ai/status` expose : `model_loaded`, `model_version`, `fallback_count`, `total_predictions`, `nan_filled_total` |
| | | - `TreeRuntime.predict()` retourne `TreeResult(action, p_attack, threshold, degraded, reason)` |
| | | - Mode dégradé affiché quand modèle non chargé ou features manquantes |
| **F13** | **PARTIEL** | Agent Double DQN : attributs + probabilité, actions autoriser, alerter, bloquer |
| | | - **Code présent** mais manquant source .py compilée : `app/ml/dqn_runtime.py`, `app/ml/rl_inference.py` supprimés (marqué D dans git) |
| | | - En production : seul le **Decision Tree** (48 features) est utilisé via `tree_runtime.predict()` |
| | | - `MlpRuntime` est un stub de compatibilité pour les tests (ne charge aucun `.keras`) |
| | | - Statut : F13 "présent" en concept mais **source code absente** (seulement .pyc compilé, plus de fichier source) |
| **F14** | **PRÉSENT** | Démarrage et arrêt de l'agent, mode manuel ou automatique |
| | | - `engine_state.set_mode(EngineMode.MANUAL/ASSISTED)` dans `app/core/engine_state.py` |
| | | - `AIModeRequest` endpoint `POST /api/v1/ai/mode` : active/désactive `ai_mode_enabled` |
| | | - Vérification prérequis : moteur de capture doit être démarré avant d'activer l'agent |
| | | - `engine_state.mode` propriété `is_manual` / `is_assisted` |
| **F15** | **PRÉSENT** | Score de risque en pourcentage et deux seuils : surveillé, alerte avec blocage PENDING, blocage ACTIVE en mode automatique si l'agent le propose |
| | | - `RiskScorer.score()` retourne `RiskScore(score 0-100, contributions, sources_available, explanation)` |
| | | - Seuils configurables via `settings.RISK_BLOCK_THRESHOLD` (défaut 85) et `RISK_REVIEW_THRESHOLD` (défaut 60) |
| | | - `DecisionEngine.evaluate()` matrice de décision :
   - score >= 85 + agent block → ACTIVE (review A_REVOIR)
   - score >= 85 + agent allow/alert/unavailable → PENDING (validation humaine)
   - 60 <= score < 85 + agent block → PENDING
   - score < 60 → surveiller (journal "surveille") |
| | | - Endpoint `POST /api/v1/ai/decision` retourne `decision` (auto|pending|none), `score`, `mitigation_id`, `severity` |
| **F16** | **PRÉSENT** | Repli en mode manuel avec compteur si le modèle est absent ou l'état mal formé |
| | | - `tree_runtime.predict()` fallback : retourne `TreeResult(AGENT_ALLOW, None, threshold, True, reason)` si modèle non chargé |
| | | - `RiskScorer` plafonne score à 84 si < 2 sources indépendantes (`RISK_MIN_INDEPENDENT_SOURCES=2`, `RISK_MAX_SCORE_FEW_SOURCES=84`) |
| | | - `DecisionEngine.decide_sync()` version synchrone pour tests : retourne `DECISION_NONE` si score < seuil |
| | | - Endpoint `POST /auth/forgot-password` + `POST /reset-password` gestion échec gracefully |
| | | - `MitigationService.request_block()` avec `force_pending=True` mode manuel |

## Divergences entre documents et code

1. **F13 — Agent Double DQN absent en source** : Le code git history montre que `dqn_runtime.py` et `rl_inference.py` ont été supprimés (D dans git status). Seule subsiste l'implémentation du Decision Tree (48 features) via `tree_runtime.py`. Le MLP legacy stub (`mlp_runtime.py`) ne charge aucun modèle `.keras` — il sert uniquement de coquille importable pour les tests de non-régression.

2. **Deux main.py** : Identique aux lots précédents :
   - `app/main.py` : MCP en commentaire, subset de routes.
   - `main.py` (racine) : MCP activé, routes complètes, middlewares additionnels.
   - Point d'entrée selon déploiement.

3. **TreeRuntime features.json** : Le fichier `ml_model/models/tree/features.json` doit contenir exactement 48 noms de features. Ce fichier a été migré : `backend/ml_model/models/tree/features.json` → `ml_model/models/tree/features.json` (relabeling git). Si absent, le modèle ne se charge pas.

4. **Mode manuel vs assisté** : Le code bascule entre `EngineMode.MANUAL` et `EngineMode.ASSISTED` selon configuration. En mode manuel, tout blocage devient PENDING (validation humaine). En mode assisté, la matrice de décision s'applique avec les seuils configurables.

## Points NON VÉRIFIABLES (Lot 3)

| ID | Raison non vérifiable |
|----|----------------------|
| F13 | L'ancien agent Double DQN (source `.py` maintenant supprimée) : sa logique exacte et son interface API ne sont plus disponibles à la vérification. Seul le Decision Tree subsiste. |
| F15 | Comportement réel du seuil de blocage 85 / review 60 en production : pas d'environnement de déploiement avec données d'attaque réelles pour valider les transitions de décision. |
| F16 | Comptage des fallback dans des conditions réelles (modèle absent/état mal formé) : les compteurs `fallback_count`, `nan_filled_total` ne sont visibles que via les stats endpoints. |

---

**Résumé** : F11-F12 pleinement implémentés. F13 est **PARTIEL** : concept Double DQN absent en source (supprimé), mais Decision Tree remplit le rôle d'agent de décision. F14-F16 présents avec mécanismes de fallback et seuils configurables. Le mismatch 78→48 features (Lot 2) impacte F13/F15 par le mécanisme de fallback en `allow` quand features manquantes.