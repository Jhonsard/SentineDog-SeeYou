# FICHE DE TRANSMISSION — Lot 4 : F17 à F22

## État des fonctionnalités vérifiées

| ID | Statut | Preuve |
|----|--------|--------|
| **F17** | **PRÉSENT** | Point d'entrée unique du blocage, règle DROP sur l'IP source |
| | | - `FirewallManager.block_ip()` applique `sudo iptables -A INPUT -s <ip> -j DROP` (via `_execute_system_command`) |
| | | - Unique point d'entrée : `MitigationService.request_block()` → `_apply_firewall()` → `FirewallManager.block_ip()` |
| | | - Règle iptables unique chaîne INPUT par défaut (`IPTABLES_CHAIN = "INPUT"`) |
| **F18** | **PRÉSENT** | Valider ou annuler un blocage, avec retrait de la règle ; blocage manuel |
| | | - `MitigationService.validate()` : Passe règle PENDING → ACTIVE, applique firewall, retourne règle |
| | | - `MitigationService.cancel()` : Passe règle ACTIVE/CANCELLED → CANCELLED, lève blocage iptables (`sudo iptables -D`) |
| | | - `POST /api/v1/mitigations/{rule_id}/validate` endpoint admin |
| | | - `POST /api/v1/mitigations/{rule_id}/cancel` endpoint admin |
| | | - Verrouillage C5 : `validate_and_execute_block` alerte si alerte verrouillée par autre opérateur |
| **F19** | **PRÉSENT** | Adresse protégée ou déjà bloquée jamais rebloquée |
| | | - `FirewallManager.is_protected()` vérifie `PROTECTED_IPS` config (localhost, 127.0.0.1, ::1 par défaut) |
| | | - `MitigationService.request_block()` : si `fw.is_protected(ip)` → refuse + alerte, aucune règle créée |
| | | - `ProtectedIPError` levé si tentative de blocage d'IP protégée |
| **F20** | **PRÉSENT** | Verrou : une alerte en cours de traitement n'est pas traitée par un autre utilisateur |
| | | - Modèle `Alert.locked_by` + `Alert.locked_at` champs de suivi |
| | | - `validate_and_execute_block` : vérifie `if alert.locked_by and alert.locked_by != current_user.username` → 409 Conflict |
| | | - `lock_alert` endpoint : même vérification de verrouillage exclusif |
| | | - `unlock_alert` / `release_alert_lock` libère le verrou |
| **F21** | **PRÉSENT** | Persistance des alertes, blocages et flux « surveillé » ; historique consultable |
| | | - Modèle `Alert` : persisted dans `IntrusionsAlerts` table avec `risk_score`, `decision`, `severity` |
| | | - Modèle `BlockedRule` : persisted dans `blocked_rules` table avec cycle de vie PENDING→ACTIVE→CANCELLED/EXPIRED |
| | | - `AlertManager.get_global_stats()` : statistiques globales depuis la base |
| | | - `get_alerts_log_history()` : historique complet des alertes |
| | | - `get_alerts_history_daily()` : agrégation quotidienne |
| | | - `get_alerts_history()` : moyenne occurrences/minute attaque |
| **F22** | **PRÉSENT** | Alertes en direct par WebSocket |
| | | - Endpoint `WS /api/v1/alerts/ws/alerts` dans `app/api/endpoints/alert.py` |
| | | - `WebSocketManager` : `connect()`, `disconnect()`, `broadcast()` méthodes |
| | | - `AlertManager.process_new_alert()` : broadcast WebSocket + email critique si severity crit/tres_crit |
| | | - `validate_and_execute_block` / `cancel_mitigation` : broadcast `mitigation_updated` / `mitigation_pending` |
| | | - Authentification WS JWT via `authenticate_websocket()` + `validate_websocket_origin()` |

## Divergences entre documents et code

1. **Deux main.py** : Comme aux lots précédents :
   - `app/main.py` : MCP en commentaire, routes partielles.
   - `main.py` (racine) : MCP activé, routes complètes, middlewares sécurité additionnels (SecurityHeadersMiddleware, AuditMiddleware).
   - Point d'entrée selon déploiement.

2. **Mode iptables real vs simulation** :
   - Le mode `IPTABLES_DRY_RUN=True` (défaut) simule tout : règles enregistrées en mémoire seulement, aucune commande système.
   - Le mode `IPTABLES_DRY_RUN=False` nécessite Linux + sudo sans mot de passe pour `iptables -A/D`.
   - Le commutateur se fait via `POST /api/v1/firewall-mode` ou modification directe `.env`.
   - En production, `IPTABLES_DRY_RUN` doit être mis à `False` et le service redémarré pour activer le blocage réel.

3. **Persistance des règles iptables au redémarrage** :
   - `MitigationService._sync_active_rules_from_db()` au démarrage resynchronise les règles ACTIVE de la base vers iptables (en dry-run ou réel).
   - Les règles bloquées manuellement via `POST /api/v1/mitigations/request` avec source MANUAL/MCP sont aussi chargées.
   - En l'absence de règles ACTIVE en base, le démarrage est silencieux.

4. **Routeur mitigations en double** :
   - `app/api/endpoints/mitigations.py` définit `router` avec prefix `/mitigations`.
   - Le même préfixe est aussi inclus via `app.include_router(mitigations_router, prefix="/api/v1")` dans `main.py` (racine) mais pas dans `app/main.py`.
   - Résultat : selon le main.py utilisé, `/api/v1/mitigations/*` peut ou non être disponible.

## Points NON VÉRIFIABLES (Lot 4)

| ID | Raison non vérifiable |
|----|----------------------|
| F17 | Application réelle des règles iptables dans l'environnement hôte : ce système tourne dans un contexte virtualisé (vboxnet0) où iptables may not être disponible ou avoir effet. |
| F20 | Comportement de verrouillage concurrentiel à charge réelle : le mécanisme `locked_by`/optimistic lock a été lu dans le code mais n'a pas été testé avec plusieurs utilisateurs simultanés. |
| F22 | Diffusion WebSocket d'alertes en condition réelle : les clients connectés et la réception en temps réel n'ont pas été validés dans un environnement de production. |

---

**Résumé** : F17-F21 pleinement implémentés avec mécanismes de sécurité (protection IP, verrouillage, mode securable). F22 présent (WebSocket alerts) mais validation en environnement réel non effectuée. Les deux main.py créent une divergence d'endpoints selon le déploiement.