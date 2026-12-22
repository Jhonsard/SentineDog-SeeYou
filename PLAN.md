# Plan d'exécution — Refonte A → D → C → B

## Phase 0 : Préparation (Terminé)
- ✅ `git status` → branche `refonte-ids` créée
- ✅ Commit baseline : `9093e9ce` "Baseline: état initial avant refonte A → D → C → B"
- ✅ Tests backend baseline : 1 échec préexistant (test_mcp_auth), autres bloqués par SECRET_KEY manquant dans l'env de test
- ✅ Build frontend : OK (17.47s)

## Faits confirmés (Section 2 du prompt)

### Chantier A : Dashboard
- ✅ `SidebarLayout.tsx:131-139` : stats initialisées à 0, chargement `?limit=100` uniquement
- ✅ `SidebarLayout.tsx:224-314` : WebSocket ne connecte que si `isMonitoring`
- ✅ `SidebarLayout.tsx:255-273` : `onmessage` ne filtre pas par `type`, incrémente `total_alerts` + `active_critical` localement
- ✅ `SidebarLayout.tsx:464-493` : `refreshWidgets` compte sur 100 lignes, `blocked_hosts` = `is_blocked` (jamais true) ou +1 manuel
- ✅ `MetricCardsGrid.tsx:44-49` : 4ème carte = `wsConnected` au lieu de sniffer
- ✅ Backend : aucun endpoint `/dashboard/summary`

### Chantier D : Blocage critique
- ✅ `decision_engine.py:113` : `find_rule` appelé SANS `await` → lit `.status` sur coroutine
- ✅ `decision_engine.py:164-168` : promotion seulement si `mitigation_id is None` → jamais exécutée car `request_block` est idempotente
- ✅ `mitigations.py:29` : `list_rules` appelé sans `await` (méthode async)
- ✅ `main.py` : `mitigations_router` NON monté (404)
- ✅ `processor.py:537-552` : `_evaluate_packet_risk` appelé par paquet, crée alerte à chaque match → ~754 "Scan NULL"
- ✅ `processor.py:258-285` : `_trigger_matrix_alert` crée tâche async par alerte, pas de coalescence

### Chantier C : Emails
- ✅ `alert_manager.py:93-94` : `_sync_send_email_alert` lancé pour CHAQUE alerte critique/tres_critique
- ✅ `email_service.py` : 4 méthodes d'envoi indépendantes (`send_intrusion_alert`, `send_suspicious_connection_alert`, `send_login_alert`, `send_password_reset_email`)
- ✅ `.env` : `SMTP_USERNAME=jhonsard` vs `SMTP_SENDER_EMAIL=jhonsardm@gmail.com` ; DEUX lignes `ADMIN_EMAIL`
- ✅ Aucun `incident_notifier.py`, table `incident_notifications` inexistante

### Chantier B : Page Alertes
- ✅ `Alerts.tsx:28` : `PAGE_SIZE = 8`, pagination locale sur `alerts` prop (plafond 100)
- ✅ `alert.py:41-42` : `/history` a `limit=100` sans offset, sans filtre, sans total
- ✅ `ThreatIntel.tsx` / `NetworkLogs.tsx` : même plafond 100 (HORS PÉRIMÈTRE)

---

## Plan détaillé par chantier

### CHANTIER A : Dashboard exact

#### A.1 Backend — `GET /api/v1/dashboard/summary` (nouveau `dashboard.py`)
- **Fichiers à créer** : `backend/app/api/endpoints/dashboard.py`
- **Fichiers à modifier** : `backend/app/main.py` (montage router)
- **Endpoint** : `GET /api/v1/dashboard/summary` (admin, synchrone)
- **Réponse** :
  ```json
  {
    "total_alerts": int,        // COUNT IntrusionsAlerts
    "alerts_24h": int,          // COUNT timestamp >= now-24h (UTC naïf)
    "blocked_active": int,      // COUNT BlockedRule status=ACTIVE
    "blocked_pending": int,     // COUNT BlockedRule status=PENDING
    "open_incidents": int,      // IP distinctes avec alerte critique/tres_critique 24h SANS règle ACTIVE
    "sniffer_running": bool     // app.state.engine.sniffer_running
  }
  ```

#### A.2 Frontend — Modifications `SidebarLayout.tsx` + `MetricCardsGrid.tsx`
- **Ajouter** : `summaryTimerRef`, `fetchSummaryRef`, `scheduleSummaryRefresh` (débounce 500ms)
- **Ajouter** : `fetchSummary` (useCallback) appelant `API_ENDPOINTS.DASHBOARD.SUMMARY`
- **Modifier** : `onmessage` → si `type` présent, `scheduleSummaryRefresh()` + return
- **Modifier** : `handleValidateBlock` → `scheduleSummaryRefresh()` au lieu de `blocked_hosts + 1`
- **Modifier** : `refreshWidgets` → appelle `fetchSummary()` + `setLastSync`
- **Modifier** `MetricCardsGrid.tsx` :
  - 4ème carte : `capturing = stats.sniffer_running ?? wsConnected`
  - Footnotes : "N sur les dernières 24h", "Règles actives · N en attente", "IP critiques non bloquées (24h)"

#### A.3 Tests
- Créer `backend/tests/test_dashboard_summary.py`

---

### CHANTIER D : Blocage critique immédiat

#### D.1 Correctifs cause racine
- **`decision_engine.py:113`** : ajouter `await` sur `find_rule`
- **`decision_engine.py:164-168`** : changer logique — si `request_block` renvoie règle PENDING existante ET conditions de blocage direct réunies → appeler `promote_pending_to_active`
- **`mitigations.py:29`** : ajouter `await` sur `list_rules` + vérifier tous handlers
- **`main.py`** : monter `mitigations_router` avec `prefix="/api/v1"`

#### D.2 Nouveau service : `services/critical_trigger.py`
- **Module autonome**, testable sans réseau, fenêtres glissantes par IP source (O(1) amorti)
- **Signaux surveillés** (fenêtre `CRITICAL_WINDOW_SECONDS`) :
  - SYN purs, ports destination distincts TCP/UDP, paquets/s total, paquets ICMP
- **Variables .env / config.py** (défauts prudents) :
  ```
  CRITICAL_TRIGGER_ENABLED=true
  CRITICAL_WINDOW_SECONDS=5
  CRITICAL_SYN_COUNT=150
  CRITICAL_DISTINCT_PORTS=40
  CRITICAL_PACKETS_PER_SECOND=300
  CRITICAL_ICMP_COUNT=200
  CRITICAL_COOLDOWN_SECONDS=300
  ```
- **Comportement** :
  - Appelé depuis `processor.py` dans `start_processing` (à côté de `_detect_syn_flood`)
  - Seuil franchi + IP non traitée → vérifier protégée → `request_block` (force_pending=False) → si PENDING existe → `promote_pending_to_active`
  - Mode `manual` : règle reste PENDING
  - Créer alerte `seuil_critique`, `tres_critique`, `decision=auto|pending`, `is_blocked=True` si ACTIVE
  - Marquer IP "traitée" pour `CRITICAL_COOLDOWN_SECONDS`
  - Émettre `CriticalEvent` via bus `critical_events` (subscribe/emit, exceptions isolées)

#### D.3 Coalescence alertes par paquet
- **`processor.py`** : dans `_trigger_matrix_alert` (dernière définition, ligne ~600+)
- Regrouper par `(source_ip, attack_id, destination_ip)` sur `ALERT_COALESCE_WINDOW_SECONDS` (défaut 10, 0=désactivé)
- Première occurrence = crée ligne ; suivantes = incrémentent compteur mémoire → flush `UPDATE event_count` à expiration fenêtre

#### D.4 Tests
- Créer `backend/tests/test_critical_trigger.py` (horloge injectable, sans réseau)

---

### CHANTIER C : E-mails (2 max par IP/incident)

#### C.1 Diagnostic SMTP — `backend/scripts/smtp_check.py`
- Lit settings, affiche serveur:port, username (password masqué)
- Un envoi test `set_debuglevel(1)` → affiche étape exacte d'échec
- Rapporter : identifiant Gmail = adresse complète, mot de passe application, doublon ADMIN_EMAIL

#### C.2 Service incidents : `services/incident_notifier.py`
- S'abonne à `critical_events` (abonnement dans `main.py` au démarrage)
- **Nouvelle table** `incident_notifications` dans `models.py` :
  `id, source_ip, incident_id(uuid), kind(initial|reminder), status(sent|failed|skipped), attempts, rule_id, alert_id, score, error(sans secret), created_at, sent_at`
  - Contrainte unicité `(incident_id, kind)`
- **Règles** (configurables .env) :
  - `EMAIL_REMINDER_DELAY_SECONDS=300`, `EMAIL_INCIDENT_SILENCE_SECONDS=1800`
  - `EMAIL_MAX_RETRIES=3`, `EMAIL_RETRY_BACKOFF_SECONDS=30`, `EMAIL_SEND_TIMEOUT_SECONDS=15`
  - Mail n°1 : à réception `CriticalEvent` si pas d'incident ouvert pour l'IP
  - Mail n°2 (rappel) : après `EMAIL_REMINDER_DELAY_SECONDS` si non traité (règle PENDING ou ACTIVE+A_REVOIR)
  - Max 2 mails par `(IP, incident_id)`, garanti par BD
  - Nouvel incident après `EMAIL_INCIDENT_SILENCE_SECONDS` sans événement critique
- **Résilience** : envoi hors boucle paquets (`asyncio.to_thread` + timeout), retry borné, disjoncteur, sémaphore 1

#### C.3 Suppression du flot
- `AlertManager.process_new_alert` : retirer appel `_sync_send_email_alert`
- Conserver `_sync_send_email_alert` (appelé par `firewall.py`) → passer par même limiteur
- `EmailService.send_email` : signature inchangée (auth.py l'utilise pour reset password)

#### C.4 Test sans attaque
- `POST /api/v1/email/test-incident` (admin, dans `email_config.py`)
- Simule `CriticalEvent` IP `203.0.113.10`, sujet `[TEST]`, sans règle iptables

#### C.5 Tests
- Créer `backend/tests/test_incident_notifier.py` (SMTP simulé)

---

### CHANTIER B : Page Alertes

#### B.1 Backend — AJOUTS dans `alert.py` (handlers existants intacts)
- `GET /api/v1/alerts/search` (admin) : `limit` (défaut 50, max 500), `offset`, `ip`, `protocol`, `severity`, `status`, `alert_type`, `since`, `until`, `q` (texte libre)
  - Réponse : `{"items": [...], "total": int, "limit": int, "offset": int}`
  - Tri `timestamp desc, id desc`
- `GET /api/v1/alerts/grouped?by=ip|protocol|severity|type` (mêmes filtres)
  - `by=ip` : `source_ip, count, protocols: {"TCP": n...}, max_severity, first_seen, last_seen, blocked(bool), pending(bool)`
  - Autres `by` : `key, count, max_severity, first_seen, last_seen`
  - Pagination + tri `count desc`
  - Validation stricte paramètres, SQLAlchemy paramétré

#### B.2 Frontend — Ajouts dans `pages/Alerts.tsx` (rien d'existant ne bouge)
- **Sélecteur mode affichage** (barre filtres) : "Détaillée" (défaut), "Par IP", "Par protocole", "Par sévérité", "Par type"
- **Vue détaillée** : même tableau, source `/alerts/search` pagination serveur, compteur "N alertes au total (X filtrées)", choix taille page (8/25/50/100)
- **Vue "Par IP"** : ligne par IP (mono, count, protocoles pastilles, sévérité max, first/last, statut blocage), clic = déplie détail (`/alerts/search?ip=`)
- **Vues agrégées** : liste avec comptage + barre proportion, clic = filtre vue détaillée
- **Filtres combinables** : IP, protocole, sévérité, statut, période, recherche ; bouton "Réinitialiser"
- **Temps réel sans fatigue** : hook `useLiveAlertBuffer` → agrégation par IP en bandeau compact, bouton Pause/Reprendre, maj max 1x/s

#### B.3 Design
- Réutiliser EXACTEMENT composants/tokens existants (`Panel`, `Widget`, pastilles, `font-data-mono`, `text-[11px]`/`text-xs`, couleurs sémantiques)
- Responsive : tableau scroll horizontal, contrôles repliés sous `min-[1100px]`

#### B.4 Branchement
- `<Alerts alerts={alerts} onValidateBlock={handleOpenBanModal} />` inchangé
- `SidebarLayout.tsx` touché seulement si strictement nécessaire (ex: exposer token)

#### B.5 Tests
- Créer `backend/tests/test_alerts_search.py`

---

## Ordre d'exécution
1. **Phase 0** ✅ Fait
2. **Chantier A** → Dashboard exact
3. **Chantier D** → Blocage critique (fournit déclencheur pour C)
4. **Chantier C** → E-mails (se branche sur D)
5. **Chantier B** → Page Alertes (le plus lourd UI)

## Points de vigilance (Règles absolues)
- ✅ Liste blanche stricte : seuls fichiers section 3 modifiés
- ✅ Frontend intouchable sauf 6.0
- ✅ Aucune nouvelle dépendance
- ✅ Sauvegarde `.bak` avant modification
- ✅ iptables : jamais -F/-X/-Z, seulement -D ciblé
- ✅ Secrets masqués dans logs
- ✅ Une seule salve de questions si ambiguïté stratégique
- ✅ Plan → Code → Test → Commit par chantier
- ✅ Backend démarre, build front passe à chaque commit