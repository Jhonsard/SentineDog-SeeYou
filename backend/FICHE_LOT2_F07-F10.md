# FICHE DE TRANSMISSION — Lot 2 : F07 à F10

## État des fonctionnalités vérifiées

| ID | Statut | Preuve |
|----|--------|--------|
| **F07** | **PRÉSENT** | Capture Scapy, démarrage et arrêt par l'administrateur |
| | | - `NetworkSniffer` classe dans `app/engine/sniffer.py` : méthodes `start_capture()`, `stop_capture()` |
| | | - `EngineController` dans `app/engine/controller.py` : `start_sniffer()`, `stop_sniffer()` méthodes asynchrones |
| | | - Endpoints API : `POST /api/v1/engine/sniffer/start` et `POST /api/v1/engine/sniffer/stop` dans `app/api/endpoints/engine.py` |
| | | - Contrôle par `get_current_admin_user` dependency (admin seulement) |
| **F08** | **PRÉSENT** | File bornée et disjoncteur |
| | | - `PacketQueueManager` dans `app/engine/queue_manager.py` : file `asyncio.Queue(maxsize=5000)`, compteur `_dropped_packets` pour saturation |
| | | - `PacketProcessor` dans `app/engine/processor.py` : circuit breaker `_circuit_open`/FAIL_CLOSE après 3 erreurs consécutives |
| | | - Timeouts iptables configurables via `settings.IPTABLES_TIMEOUT_SECONDS` et `IPTABLES_MAX_RETRIES` |
| | | - Backpressure via `PacketQueueManager.put_nowait_with_metrics()` retournant False en cas de saturation |
| **F09** | **PRÉSENT** | Regroupement en flux et calcul des attributs |
| | | - `FlowAggregator` dans `app/services/flow_aggregator.py` : agrège paquets en flux bidirectionnels (5-tuple) |
| | | - Produit les **78 attributs CICFlowMeter** dans `_compute_features()` méthode |
| | | - Feature names chargées depuis `ml_model/models/feature_columns.json` (78 noms) |
| | | - Méthodes : `add_packet()`, `close_idle_flows()`, `get_flow_features()`, `get_all_features()` |
| **F10** | **DIVERGENT** | Imputation et normalisation identiques à l'entraînement (noms, ordre et nombre d'attributs) |
| | | - `FlowAggregator` produit **78 attributs** (listes dans `feature_columns.json`, 78 noms) |
| | | - `TreeRuntime.predict()` n'utilise que **48 caractéristiques** sélectionnées par nom depuis `features.json` (ml_model/models/tree/) |
| | | - **Écart documenté** : 78 features production vs 48 features consommation |
| | | - Le code note explicitement : "seuls init_win (neutralisé) et 6 features 'bulk' (CIC-IDS2017) diffèrent" |
| | | - `missing_features()` méthode vérifie l'alignement ; des noms absents provoquent un fallback allow |
| | | - Statut : Fichiers présents mais **mismatch de cardinalité** (78→48) nécessite attention |

## Divergences entre documents et code

1. **Mismatch 78 vs 48 features** : Le FlowAggregator génère 78 attributs CICFlowMeter tandis que le Decision Tree (TreeRuntime) n'en attend que 48. Le code gère ce décalage via `missing_features()` qui retourne les noms manquants et déclenche un fallback `AGENT_ALLOW`. Aucune donnée "fabriquée" n'est insérée — le pipeline rate simplement certaines features.

2. **Deux main.py** : Comme au Lot 1 :
   - `app/main.py` : MCP en commentaire, routes allumées partielles.
   - `main.py` (racine) : MCP activé, routes complètes, middlewares sécurité additionnels.
   - Point d'entrée selon le fichier utilisé.

3. **TreeRuntime features.json** : Le fichier `ml_model/models/tree/features.json` doit contenir exactement 48 noms de features dans l'ordre attendu par le scaler et l'arbre. Si ce fichier est manquant ou incomplet, le modèle ne se charge pas (levée d'exception dans `_load()`).

4. **Feature alignment en production** : Lors de l'appel à `tree_runtime.predict(row, ...)`, si `row` contient les 78 features du FlowAggregator mais que l'arbre n'en attend que 48, le code filtre par nom (`[n for n in self.features if n not in row]`) et fallback en `AGENT_ALLOW` — pas d'erreur critique, mais décision par défaut.

## Points NON VÉRIFIABLES (Lot 2)

| ID | Raison non vérifiable |
|----|----------------------|
| F07 | Endpoints de sniffer testés uniquement en lisant le code — pas d'environnement réseau réel disponible pour valider le promiscuous mode Scapy sur l'interface `vboxnet0` (ou autre). |
| F08 | Disjoncteur circuit breaker et backpressure : validité du comportement en charge maximale (5000 paquets dans la queue) non testée en condition réelle. |
| F10 | Alignement exact des 48 features de l'arbre avec les 78 du aggregator dans un flux réel — le code gère le mismatch mais l'adéquation sémantique des features non vérifiée expérimentalement. |
| F10 | Le jeu de 6 features "bulk" différant entre entraînement et production (note du code) n'a pas été analysé approfondiment pour déterminer l'impact sur les décisions de blocage. |

---

**Résumé** : F07-F08 sont pleinement implémentés et présents. F09 (agrégation flux + 78 attributs) est présent. F10 présente un **écart DIVERGENT** connu : 78 features produites par FlowAggregator contre 48 consommées par le Decision Tree, géré par un mécanisme de fallback en allow. Aucune fonctionnalité annoncée n'est ABSENTE — seules des divergences de cardinalité connues existent.