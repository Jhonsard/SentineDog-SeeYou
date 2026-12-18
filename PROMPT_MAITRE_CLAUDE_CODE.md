# PROMPT MAÎTRE : SentineDog-SeeYou (IDS/IPS), refonte ciblée A → D → C → B

Tu es ingénieur logiciel senior (Python/FastAPI, sécurité réseau) et designer d'interface. Tu interviens sur un projet existant qui FONCTIONNE. Ta mission est chirurgicale : corriger et ajouter ce qui est décrit ici, rien d'autre. Réponds en français naturel, direct, sans introduction.

---

## 0. RÈGLES ABSOLUES (priment sur tout le reste)

1. **Liste blanche stricte.** Tu ne modifies QUE les fichiers de la section 3. Tout autre fichier est en lecture seule. Si une correction semble exiger un fichier hors liste, tu t'arrêtes et tu me poses la question (voir règle 9).
2. **Frontend intouchable par défaut.** Aucun bouton, libellé, emplacement, classe CSS, prop existante, export ou comportement existant ne change. Seuls sont permis : les AJOUTS décrits en section 6 et les exceptions listées en 6.0. Les props existantes gardent leur nom et leur signature ; toute nouvelle prop est optionnelle.
3. **Aucune nouvelle dépendance** (ni npm, ni pip) sans mon accord explicite.
4. **Sauvegarde avant modification** : pour chaque fichier existant, copie `<fichier>.bak` (sans écraser un `.bak` existant : utilise `.bak2`, `.bak3`...) AVANT la première édition.
5. **Git.** Avant toute modification : `git status`, puis crée la branche `refonte-ids` et un commit de l'état actuel. Un commit par chantier terminé (message clair). Jamais de `git reset --hard`, `git clean`, `git push`.
6. **iptables : jamais `iptables -F`, `-X`, `-Z`, ni de flush** (règles Docker et ufw présentes). Uniquement `iptables -D` ciblé ou l'annulation via l'API. Jamais d'insertion de règle hors du chemin applicatif existant (`firewall.py`, non modifié).
7. **Secrets.** Ne jamais afficher, journaliser ni copier `SMTP_PASSWORD`, `INIT_ADMIN_PASSWORD`, jetons ou clés. Dans les logs et rapports, masque-les (`<masqué>`). Le `.env` : tu n'y AJOUTES que les nouvelles variables en fin de fichier (après `.env.bak` si absent), sans modifier les valeurs existantes.
8. **Ne corrige pas ce qui n'est pas demandé.** Constats hors périmètre (liste en section 9) : note-les dans le rapport final, ne les corrige pas. Ne refactore pas (les méthodes dupliquées de `processor.py` restent ; si tu dois toucher une méthode dupliquée, édite la DERNIÈRE définition (celle qui est effective) et signale-le).
9. **Une seule salve de questions.** Si un point est ambigu et stratégique, pose TOUTES tes questions en une fois, avant de coder le chantier concerné. Sinon applique les décisions par défaut de ce document sans redemander.
10. **Plan avant code.** Pour chaque chantier : (a) confirme par lecture du code les faits de la section 2 (une ligne par fait : confirmé / infirmé, avec fichier:ligne), (b) écris le plan, (c) code, (d) teste, (e) commit. Si un fait est infirmé, adapte et dis-le.
11. **Ne casse pas le démarrage.** Le backend doit toujours démarrer et le build du front doit passer à chaque commit.

---

## 1. CONTEXTE

- **Projet** : SentineDog-SeeYou, IDS/IPS d'un étudiant en génie informatique. Racine : `~/Documents/Programation/TFC/SentineDog-SeeYou`. Système : Kali Linux.
- **Backend** (`backend/`) : FastAPI + SQLAlchemy 2 (SQLite `ids_ips_local.db`), Scapy, arbre de décision scikit-learn, iptables. Point d'entrée : `app/main.py` (pas le `main.py` de la racine). Lancement, depuis `backend/` avec le venv `.venv` (Python 3.13) :
  `sudo "$(which python)" -m uvicorn app.main:app --host 0.0.0.0 --port 8000`
- **Frontend** (`frontend/client/src/`, Vite sur le port 3000, proxy `/api` vers `localhost:8000`, WebSocket inclus) : React + Tailwind. Config URL : `config.ts`.
- **Réseau de test** : l'hôte Kali est le serveur (`wlan0 192.168.1.205`, passerelle `192.168.1.1`). Une VM Kali attaquante en host-only `vboxnet0` (`192.168.56.0/24`, l'hôte = `192.168.56.1`, la VM attaquante apparaît en `192.168.56.20` dans la base). Le sniffer écoute `vboxnet0`, `SNIFFER_AUTOSTART=False` (armé via `POST /api/v1/engine/sniffer/start`).
- **`.env` (valeurs non secrètes)** : `IPTABLES_DRY_RUN=false`, `NETWORK_INTERFACE=vboxnet0`, `RISK_BLOCK_THRESHOLD=75` (réglage de test), `PROTECTED_IPS=["127.0.0.1","::1","192.168.1.205","192.168.1.1","192.168.56.1"]` : l'IP de la VM attaquante n'y est PAS et ne doit JAMAIS y être ajoutée.
- **Authentification** : routes admin via `Depends(get_current_admin_user)` (`app/core/dependencies.py`). Le login admin utilise `INIT_ADMIN_USERNAME` / `INIT_ADMIN_PASSWORD` du `.env` (lis-les en mémoire pour obtenir un jeton de test, sans jamais les afficher). Endpoint : `POST /api/v1/auth/token` (formulaire `username`, `password`).
- **Déjà fait et fonctionnel (ne pas toucher)** : capture, arbre, score, blocage iptables bout en bout ; `firewall.py` (`-I INPUT 1`) ; `tree_runtime.py` (correctif `destination_port`) ; 70 features alignées.

---

## 2. FAITS ÉTABLIS PAR DIAGNOSTIC (à vérifier dans le code avant d'agir)

### Chantier A : compteurs du dashboard à 0
- `SidebarLayout.tsx` : `stats` démarre à 0. L'historique chargé ne fait que `setAlerts(data)` (appel `GET /alerts/history?limit=100`) ; les compteurs ne bougent que sur message WebSocket ou clic sur le bouton de rafraîchissement.
- Le WebSocket ne se connecte que si `isMonitoring` (sniffer actif) ; sniffer arrêté, plus aucune mise à jour.
- `refreshWidgets` compte `data.length` sur `?limit=100` : plafonné à 100 alors que la base contient ~908 alertes. « Menaces bloquées » compte `alert.is_blocked` (aucune alerte n'a `is_blocked=1`) ou ajoute +1 à chaque blocage manuel ; les règles `BlockedRule` ACTIVE ne sont jamais lues.
- `onmessage` ne filtre pas le champ `type` : un message `mitigation_pending` / `mitigation_updated` serait ajouté au flux comme fausse alerte et compterait +1.
- La 4ᵉ carte s'appelle « Capteurs actifs » et affiche l'état du WebSocket (`wsConnected`), pas celui du sniffer.
- La table des alertes s'appelle `IntrusionsAlerts` (modèle `Alert`). `event_count` est un compteur cumulatif par IP et type, PAS un volume : ne jamais le sommer. Il n'y a ni table d'incidents ni statut de traitement sur les alertes. Base actuelle : ~908 alertes dont ~756 critiques, quasi toutes de `192.168.56.20` ; règles : 4 ACTIVE, 5 PENDING, 44 CANCELLED.
- Aucun endpoint de totaux n'existe.

### Chantier D : blocage critique
- `decision_engine.evaluate` ne bloque en auto que si `score >= RISK_BLOCK_THRESHOLD` ET `agent_action == "block"` ET mode `assisted`. Sur une première attaque, le score tourne autour de 79 et l'agent est « unavailable » (le cache `_agent_cache` par IP n'est rempli qu'à la clôture d'un flux, TTL 30 s) : la décision est donc PENDING.
- **Cause racine du « reste PENDING »** : `mitigation_service.request_block` est idempotent. Si l'IP a déjà une règle PENDING ou ACTIVE, il renvoie la règle existante. Une fois la première règle PENDING créée, un second passage (score ≥ seuil + agent = block) reçoit cette règle PENDING, `mitigation_id` n'est plus `None`, et `_promote_existing_pending()` n'est jamais appelé. La promotion en ACTIVE n'a donc jamais lieu.
- **Bug adjacent** : dans `decision_engine._promote_existing_pending`, `mitigation_service.find_rule(...)` est `async` mais appelé SANS `await` (on lit ensuite `.status` sur une coroutine).
- `app/api/endpoints/mitigations.py` n'est JAMAIS monté dans `main.py` (404 sur `/api/v1/mitigations`). Dans ce fichier, `list_mitigations` appelle `mitigation_service.list_rules(...)` sans `await` alors que la méthode est `async` ; vérifie les autres handlers pour le même défaut.
- `processor._evaluate_packet_risk` est exécuté pour CHAQUE paquet ; `_trigger_matrix_alert` crée une alerte (un `asyncio.create_task(alert_callback)`) pour CHAQUE paquet qui matche : ~754 lignes « Scan NULL » (flags TCP == 0) pour une seule IP. Après un blocage iptables, le sniffer (AF_PACKET) voit encore les paquets : il faut un état « déjà traité » en mémoire pour ne pas re-déclencher.
- Heuristiques existantes réutilisables : `port_scan_tracker`, `syn_flood_tracker` (fenêtre `SYN_FLOOD_WINDOW_SECONDS`), `generic_event_tracker`, `_heuristic_counts(src_ip)`. Réglages : `ALERT_THRESHOLD_PORT_SCAN` (10), `ALERT_THRESHOLD_SYN_FLOOD` (100).

### Chantier C : e-mails
- Journaux : tous les échecs sont `Connection unexpectedly closed` (aucun `535` d'authentification). Ce n'est donc PAS d'abord un problème de mot de passe : c'est cohérent avec un flot de connexions SMTP simultanées que Gmail coupe, et/ou un blocage réseau/TLS. À confirmer par un envoi de test unique avec `smtplib` en `set_debuglevel(1)` (masque le mot de passe).
- `AlertManager.process_new_alert` lance `_sync_send_email_alert` pour CHAQUE alerte critique ou très critique : ~756 envois en threads parallèles pour un scan.
- Il existe plusieurs chemins d'envoi indépendants : `EmailService` (copie les réglages à l'init ; `email_config.py` la met à jour à chaud), `AlertManager._sync_send_email_alert` (lit `settings` directement ; appelé aussi par `firewall.py` ligne ~160), `threat_detector.py` (`send_intrusion_alert`, `send_suspicious_connection_alert`, `send_login_alert`), et `auth.py` (`send_password_reset_email`). Les e-mails d'authentification doivent CONTINUER à fonctionner.
- `.env` contient `SMTP_USERNAME=jhonsard` alors que `SMTP_SENDER_EMAIL=jhonsardm@gmail.com` : l'identifiant Gmail est normalement l'adresse complète, et le mot de passe doit être un mot de passe d'application. Le `.env` contient aussi DEUX lignes `ADMIN_EMAIL` (`jhonsard.learn@gmail.com` puis `admin@example.com`) : la dernière l'emporte probablement. Ne corrige pas toi-même ces valeurs : signale-les-moi avec la ligne concernée (sans secret) et dis-moi quoi changer.
- Un nmap sur 1000 ports génère aujourd'hui ~1000 alertes critiques donc ~1000 tentatives d'envoi.

### Chantier B : page Alertes
- Plafond 100 : (1) `SidebarLayout.tsx` charge `GET /alerts/history?limit=100` ; (2) `onmessage` fait `[newAlert, ...prev].slice(0, 100)` ; (3) côté backend, `/alerts/history` (`alert.py`) a `limit: int = 100`, sans `offset`, sans filtre, sans total.
- `pages/Alerts.tsx` reçoit `alerts` en prop (`<Alerts alerts={alerts} onValidateBlock={handleOpenBanModal} />`, SidebarLayout ligne ~725), filtre et pagine localement (`PAGE_SIZE = 8`) ; filtres actuels : recherche texte, sévérité, statut (boutons `StatusFilterButton`), bouton « Exporter CSV » ; colonnes : (chevron), ID, Horodatage, Sévérité, Type, Source → Destination, Protocole, Statut, Action.
- Répartition réelle de la base : TCP 865, ICMP 34, UDP 9 ; types : « Scan NULL » 754, « Scan de ports TCP » 105, « Découverte des hôtes » 34, « Scan de ports UDP » 9 ; IP : `192.168.56.20` = 814 lignes.
- `ThreatIntel.tsx` et `NetworkLogs.tsx` utilisent aussi `?limit=100` : HORS PÉRIMÈTRE, ne pas toucher.

---

## 3. LISTE BLANCHE DES FICHIERS MODIFIABLES

**Backend (`backend/app/`)**
- Modifier : `main.py` (montages de routers, abonnements au démarrage), `core/config.py` (nouveaux réglages, ajout seul), `api/endpoints/alert.py` (AJOUT de nouveaux endpoints uniquement, aucun handler existant modifié), `api/endpoints/mitigations.py` (corrections `await` + montage), `api/endpoints/email_config.py` (AJOUT d'un endpoint de test d'incident), `services/decision_engine.py`, `services/mitigation_service.py` (modifications minimales), `services/alert_manager.py`, `services/email_service.py` (ajouts ; `send_email` conserve sa signature), `engine/processor.py` (branchement du déclencheur critique + coalescence d'alertes, dernière définition des méthodes dupliquées), `db/models.py` (nouvelle table uniquement).
- Créer : `api/endpoints/dashboard.py`, `services/critical_trigger.py`, `services/incident_notifier.py`, `backend/scripts/smtp_check.py`, éventuellement une migration Alembic (suis la convention du dépôt : vérifie comment `alembic` et `create_all` sont utilisés dans `main.py` avant de choisir).
- Tests : crée `backend/tests/test_critical_trigger.py`, `test_incident_notifier.py`, `test_dashboard_summary.py` (ajout seul). Ne touche pas aux tests existants, même périmés (certains attendent 78 colonnes).

**Frontend (`frontend/client/src/`)**
- Modifier : `config.ts` (ajout d'URL), `components/types.ts` (champs optionnels), `components/MetricCardsGrid.tsx`, `components/SidebarLayout.tsx` (uniquement les points listés en 6.0), `pages/Alerts.tsx` (AJOUTS uniquement).
- Créer : `components/alerts/AlertViewSwitcher.tsx`, `components/alerts/AlertGroupedViews.tsx`, `components/alerts/AlertToolbarExtras.tsx` (si utile), `hooks/useAlertsQuery.ts`, `hooks/useLiveAlertBuffer.ts`.

**INTERDIT de modifier** : `engine/firewall.py`, `ml/*`, `services/flow_aggregator.py`, `services/risk_scorer.py`, `services/risk_signals.py` (pondérations incluses), `engine/sniffer.py`, `engine/controller.py`, `core/dependencies.py`, `core/engine_state.py`, tout composant `components/ui/*`, les autres pages (`ThreatIntel`, `NetworkLogs`, `Reports`, `Settings`, `NodesManagement`...), `AlertFeed.tsx`, `RecentAlertsPanel.tsx`, `NetworkTrafficView.tsx`, les styles globaux, `package.json`, les tests existants, `RISK_BLOCK_THRESHOLD` et les autres valeurs existantes du `.env`.

---

## 4. PHASE 0 : préparation (lecture seule, puis sauvegardes)

1. `git status` ; branche `refonte-ids` ; commit de l'état actuel.
2. Baseline : lance les tests backend existants (`pytest -q`) et note les échecs EXISTANTS (périmés, non bloquants) pour pouvoir prouver que tu n'en ajoutes aucun. Lance `npm run build` (ou `npx tsc --noEmit` selon `package.json`) dans `frontend/` et note le résultat.
3. Vérifie chaque fait de la section 2 (fichier:ligne). Écris le plan global (une dizaine de lignes) et mon éventuelle salve de questions unique.
4. Ordre d'exécution : **A → D → C → B.** (D fournit le déclencheur sur lequel C se branche ; B est le plus lourd côté interface.)

---

## 5. CHANTIER A : dashboard exact

### 5.1 Backend : `GET /api/v1/dashboard/summary` (nouveau `dashboard.py`, admin)
Fonction synchrone (`def`, pas `async def`) avec `Depends(get_db)` et `Depends(get_current_admin_user)`. Quelques `COUNT` SQL, un seul appel. Réponse :
```json
{"total_alerts": int, "alerts_24h": int, "blocked_active": int, "blocked_pending": int, "open_incidents": int, "sniffer_running": bool}
```
- `total_alerts` : nombre de lignes de `IntrusionsAlerts` (jamais la somme de `event_count`).
- `alerts_24h` : lignes dont `timestamp >= now - 24 h`. SQLite stocke `CURRENT_TIMESTAMP` en UTC sans fuseau : compare avec `datetime.now(timezone.utc).replace(tzinfo=None)`. Vérifie par un `sqlite3` que le résultat concorde avec `datetime('now','-24 hours')`.
- `blocked_active` / `blocked_pending` : `BlockedRule.status == "ACTIVE"` / `"PENDING"`.
- `open_incidents` : nombre d'IP source DISTINCTES ayant au moins une alerte `critique` ou `tres_critique` sur 24 h ET aucune règle `ACTIVE` pour cette IP.
- `sniffer_running` : `bool(getattr(request.app.state, "engine", None) and request.app.state.engine.sniffer_running)`.
- `main.py` : import + `app.include_router(dashboard_router, prefix="/api/v1")` juste après `engine_router`.

### 5.2 Frontend
Voir 6.0 (modifications de `SidebarLayout.tsx` et `MetricCardsGrid.tsx`).

### 5.3 Critères d'acceptation A
- Au chargement, sniffer arrêté : cartes = valeurs de `sqlite3` (alertes = total lignes ; menaces bloquées = nombre de règles ACTIVE ; incidents = IP distinctes comme défini).
- Pendant une attaque : les cartes bougent en moins de 2 s, sans double comptage, sans messages `mitigation_*` dans le flux d'alertes.
- Test `test_dashboard_summary.py` : base de test avec lignes connues, valeurs exactes, 401 sans jeton, 403 non admin.

---

## 6. FRONTEND : spécifications exactes

### 6.0 Modifications autorisées dans des fichiers existants (exhaustif)

**`config.ts`** : ajouter `DASHBOARD: { SUMMARY }` ; pour B ajouter `ALERTS.SEARCH` et `ALERTS.GROUPED`. Rien d'autre.

**`types.ts`** : champs OPTIONNELS dans `SnifferStats` (`alerts_24h?`, `blocked_pending?`, `sniffer_running?`) ; types additionnels pour B (réponses `search` / `grouped`).

**`MetricCardsGrid.tsx`** : signature des props inchangée ; ordre, libellés des cartes et emplacements inchangés (« Alertes détectées », « Menaces bloquées », « Incidents ouverts », « Capteurs actifs »). Changent seulement les sous-libellés (`footnote`) et la valeur de la 4ᵉ carte : `capturing = stats.sniffer_running ?? wsConnected` ; « Flux actif » / « Inactif ». Sous-libellés : alertes → « N sur les dernières 24 h » ; menaces → « Règles actives · N en attente » ; incidents → « IP critiques non bloquées (24 h) ».

**`SidebarLayout.tsx`** (points exhaustifs) :
1. Ajouter `summaryTimerRef`, `fetchSummaryRef` et `scheduleSummaryRefresh` (déclenchement groupé : au plus un rechargement toutes les 500 ms, quel que soit le nombre de messages reçus ; idempotent, aucun +1 local).
2. Ajouter `fetchSummary` (`useCallback`, dépend de `token`) qui appelle `API_ENDPOINTS.DASHBOARD.SUMMARY` et met à jour `stats` (`total_alerts`, `alerts_24h`, `blocked_hosts` ← `blocked_active`, `blocked_pending`, `active_critical` ← `open_incidents`, `sniffer_running`) ; chargement au montage puis toutes les 10 s même sniffer arrêté ; nettoyage du timer au démontage.
3. `onmessage` : si le message JSON a un champ `type`, appeler `scheduleSummaryRefresh()` et `return` (jamais dans `setAlerts`) ; sinon traiter comme alerte (déduplication par `id` conservée) ; supprimer le `+1` local sur `total_alerts` / `active_critical`, conserver la mise à jour de `pps`, puis `scheduleSummaryRefresh()`.
4. `handleValidateBlock` : remplacer le `setStats(... blocked_hosts + 1)` par `scheduleSummaryRefresh()` (le comportement du bouton, les toasts et la mise à jour de l'alerte ne changent pas).
5. **Exception explicite au « aucun bouton »** : le bouton de rafraîchissement (`onClick={refreshWidgets}`) garde le même libellé, le même emplacement et la même apparence ; seule la fonction `refreshWidgets` change : elle appelle `fetchSummary()` (au lieu de compter `data.length` sur 100 lignes) puis `setLastSync(formatSyncTime())` si succès.
6. (Chantier B, voir 9.3) uniquement : alimenter `Alerts` avec les nouvelles données/props optionnelles, sans toucher aux autres usages de `alerts`.

Tout le reste de `SidebarLayout.tsx` est intact (le chargement initial de `alerts` avec `?limit=100` peut rester pour les autres vues qui consomment `alerts`).

---

## 7. CHANTIER D : blocage critique immédiat

### 7.1 Correctifs de la cause racine
1. `decision_engine._promote_existing_pending` : ajouter le `await` manquant sur `find_rule`.
2. Corriger la logique : quand `request_block` renvoie une règle déjà PENDING alors que la décision exige un blocage direct (score ≥ seuil ET agent = block, ou déclencheur critique), appeler `promote_pending_to_active` (la promotion est testée sur le statut retourné, plus sur `mitigation_id is None`).
3. `mitigations.py` : ajouter les `await` manquants (vérifie TOUS les handlers) ; monter le router dans `main.py` avec `prefix="/api/v1"` (ajout de lignes uniquement). Vérifie qu'il est protégé par `get_current_admin_user` (401 sans jeton).

### 7.2 Nouveau déclencheur : `services/critical_trigger.py`
Module autonome, testable sans réseau, avec fenêtres glissantes par IP source (structures légères, O(1) amorti, nettoyage périodique ; ne ralentit pas la boucle de paquets).

Signaux surveillés (par IP source, sur une fenêtre de `CRITICAL_WINDOW_SECONDS`) :
- nombre de SYN purs ;
- nombre de ports de destination DISTINCTS (TCP/UDP) ;
- nombre total de paquets (`paquets/s` moyen) ;
- nombre de paquets ICMP.

Variables `.env` / `config.py` (valeurs par défaut prudentes, tout désactivable) :
```
CRITICAL_TRIGGER_ENABLED=true
CRITICAL_WINDOW_SECONDS=5
CRITICAL_SYN_COUNT=150
CRITICAL_DISTINCT_PORTS=40
CRITICAL_PACKETS_PER_SECOND=300
CRITICAL_ICMP_COUNT=200
CRITICAL_COOLDOWN_SECONDS=300
```
Un seuil à `0` désactive ce signal. Les valeurs sont ajoutées en fin de `.env` avec leurs défauts ; documente-les dans `config.py` (`Field(default=..., ge=0)`).

Comportement :
- Appelé depuis `processor.py` dans la boucle de paquets (`start_processing`), à côté de `_detect_syn_flood`, avec `features` ; un seul appel O(1).
- Quand un seuil est franchi pour une IP non déjà « traitée » :
  1. refuser si l'IP est protégée (`firewall_manager.is_protected` ; le `MitigationError` est attrapé et tracé, aucun blocage) ;
  2. appeler `mitigation_service.request_block(ip, source=SOURCE_AUTO_SCORE, reason="seuil critique: <signal>=<valeur>/<fenêtre>s", score=100 ou None selon la convention existante (« jamais de score inventé » : si doute, `None` et raison explicite), force_pending=False)` ; si une règle PENDING existe déjà, appeler `promote_pending_to_active(rule_id, actor="critical_trigger")` ;
  3. respecter le mode : en mode `manual` (`engine_state.is_manual`), la règle reste PENDING (le déclencheur ne contourne pas le mode manuel) mais l'événement est émis quand même ;
  4. créer UNE alerte `alert_type="seuil_critique"`, `severity="tres_critique"`, `decision="auto"` (ou `"pending"`), `is_blocked=True` si la règle est ACTIVE, `risk_contributions` = JSON des valeurs mesurées, via le `alert_callback` existant (pour que la page Alertes et le WebSocket la voient comme un blocage actif, annulable/validable via les boutons existants) ;
  5. marquer l'IP « traitée » en mémoire pour `CRITICAL_COOLDOWN_SECONDS` : plus aucun déclenchement ni alerte pour cette IP pendant ce délai, même si le sniffer voit encore ses paquets après le DROP ;
  6. émettre l'événement `CriticalEvent` (dataclass : `ip`, `signal`, `value`, `window_s`, `protocols: dict[str,int]`, `event_count`, `score`, `rule_id`, `rule_status` (`ACTIVE`|`PENDING`), `alert_id`, `ts`) à tous les abonnés.
- **Interface pour le chantier C** : `critical_events.subscribe(async_callback)` / `critical_events.emit(event)` (petit bus en mémoire, exceptions d'un abonné isolées et journalisées : un abonné en échec ne bloque ni le pipeline ni les autres abonnés).
- La matrice actuelle (`decision_engine`) reste en place pour les cas ambigus (PENDING).

### 7.3 Coalescence des alertes par paquet (réduit la fatigue en B et le bruit en C)
Dans `processor._trigger_matrix_alert` (dernière définition), regrouper les alertes de même `(source_ip, attack_id, destination_ip)` sur `ALERT_COALESCE_WINDOW_SECONDS` (défaut 10 ; `0` = désactivé, comportement actuel) : la première occurrence crée la ligne comme aujourd'hui ; les suivantes incrémentent un compteur mémoire, flushé en un seul `UPDATE event_count` de la ligne existante à l'expiration de la fenêtre (pas de nouvelle ligne, pas de nouvel e-mail). Ne change ni les champs ni les noms de colonnes ; le WebSocket continue d'émettre les nouvelles alertes (la première de chaque fenêtre).

### 7.4 Critères d'acceptation D
- `test_critical_trigger.py` (horloge injectable, sans réseau) : un nombre de SYN / ports distincts / paquets/s au-dessus du seuil déclenche ; en dessous non ; une IP protégée n'est jamais bloquée ; le cooldown empêche tout redéclenchement ; une règle PENDING préexistante est promue en ACTIVE ; en mode manuel la règle reste PENDING ; un abonné qui lève une exception n'empêche pas les autres.
- Scénario réel (VM → hôte, sniffer armé, VM démarrée avant le backend) :
  1. `nmap -sS -p 1-1000 192.168.56.1` → règle ACTIVE pour la VM en quelques secondes, raison « seuil critique », visible comme blocage dans l'interface, UNE alerte `seuil_critique`, un seul événement émis ; ensuite `ping 192.168.56.1` depuis la VM ne passe plus.
  2. Nettoyage : annule la règle via l'API (`POST /api/v1/mitigations/{id}/cancel` ou l'endpoint existant) ; vérifie avec `sudo iptables -L INPUT -n --line-numbers` ; si besoin, supprime UNIQUEMENT la règle de la VM : `sudo iptables -D INPUT -s 192.168.56.20 -j DROP`. Jamais `-F`.
  3. `hping3 -S --flood -p 80 192.168.56.1` (depuis la VM, quelques secondes) → même résultat ; même nettoyage.
  4. Vérifie qu'aucune IP de `PROTECTED_IPS` n'est bloquable (simulation par test unitaire, pas en réel).
- Aucune régression : tests existants identiques à la baseline.

---

## 8. CHANTIER C : e-mails (2 maximum par IP et par incident)

### 8.1 Diagnostic SMTP (avant tout code)
Crée `backend/scripts/smtp_check.py` : lit les réglages via `settings`, affiche `serveur:port`, `username` (jamais le mot de passe, remplacé par `<masqué>`), fait UN envoi de test avec `set_debuglevel(1)` et affiche l'étape exacte qui échoue (connexion / EHLO / STARTTLS / LOGIN / envoi). Mets aussi dans le rapport : (1) l'identifiant Gmail doit être l'adresse complète et le mot de passe un mot de passe d'application ; (2) la ligne `ADMIN_EMAIL` en double ; (3) si l'envoi unique réussit, la cause principale était le flot de connexions parallèles. Si l'envoi unique échoue, donne-moi la cause précise et ce que je dois changer MOI dans le `.env` (tu ne modifies pas mes identifiants).

### 8.2 Service d'incidents : `services/incident_notifier.py`
- S'abonne à `critical_events` (abonnement dans `main.py` au démarrage).
- **Table `incident_notifications`** (nouvelle, `models.py`) : `id`, `source_ip`, `incident_id` (uuid), `kind` (`initial` | `reminder`), `status` (`sent` | `failed` | `skipped`), `attempts`, `rule_id`, `alert_id`, `score`, `error` (message assaini, sans secret), `created_at`, `sent_at`. Respecte la convention de migration du dépôt.
- Règles (défauts, configurables dans `.env`) :
  - `EMAIL_REMINDER_DELAY_SECONDS=300` ; `EMAIL_INCIDENT_SILENCE_SECONDS=1800` ; `EMAIL_MAX_RETRIES=3` ; `EMAIL_RETRY_BACKOFF_SECONDS=30` ; `EMAIL_SEND_TIMEOUT_SECONDS=15` ; `EMAIL_NOTIFICATIONS_ENABLED=true`.
  - **Mail n°1** : à la réception d'un `CriticalEvent` pour une IP sans incident ouvert. Contenu : IP, protocoles et leur nombre, nombre d'événements, sévérité, score (ou « n/d »), action (« bloquée (règle #id) » / « en attente de validation »), signal déclencheur et valeurs, horodatage UTC. Texte brut + HTML simple, sujet explicite : `[SentineDog] Attaque critique depuis <IP> (<action>)`.
  - **Mail n°2 (rappel)** : un seul, après `EMAIL_REMINDER_DELAY_SECONDS`, uniquement si l'incident n'a pas été traité (règle toujours `PENDING`, ou `ACTIVE` avec `review_status == "A_REVOIR"` non revu ; lis l'état réel en base au moment du rappel). Si l'admin a validé ou annulé, aucun rappel (`status="skipped"`, raison tracée).
  - Ensuite plus aucun mail pour cette IP ; un nouvel incident n'est ouvert qu'après `EMAIL_INCIDENT_SILENCE_SECONDS` sans nouvel événement critique pour cette IP. Maximum absolu : 2 mails par `(IP, incident_id)`, garanti par la base (contrainte d'unicité `(incident_id, kind)`), y compris après redémarrage.
- **Résilience** : l'envoi s'exécute hors de la boucle de paquets (`asyncio.to_thread` + timeout, tâche d'arrière-plan) ; un échec est tracé (`status="failed"`, `error` assaini) puis réessayé jusqu'à `EMAIL_MAX_RETRIES` avec attente croissante ; au-delà, abandon tracé. Un disjoncteur évite de marteler Gmail après des échecs consécutifs (pause configurable). Aucune exception ne remonte au pipeline.
- **Un seul envoi à la fois** (file ou sémaphore de 1) pour ne plus saturer Gmail.

### 8.3 Suppression du flot
- `AlertManager.process_new_alert` : supprimer l'envoi d'e-mail par alerte (`_sync_send_email_alert` n'est plus appelé dans cette méthode). Conserve la méthode `_sync_send_email_alert` (appelée par `firewall.py`) mais fais-la passer par le même limiteur : au plus un e-mail par IP et par incident, sinon `skipped`. N'en change pas la signature.
- `threat_detector.py` n'est pas modifié ; si ses appels génèrent du flot, signale-le dans le rapport.
- `EmailService.send_email` garde sa signature (utilisée par `auth.py` pour la réinitialisation de mot de passe) ; ces e-mails ne passent PAS par le limiteur d'incidents.

### 8.4 Test sans attaque
- `POST /api/v1/email/test-incident` (admin, dans `email_config.py`) : simule un `CriticalEvent` avec une IP fictive de la plage de documentation (`203.0.113.10`), sujet préfixé `[TEST]`, ne crée aucune règle iptables ; renvoie le statut d'envoi.
- Le bouton/écran de configuration e-mail existant n'est pas modifié.

### 8.5 Critères d'acceptation C
- `test_incident_notifier.py` (SMTP simulé) : 1000 événements pour une même IP → 1 seul mail n°1 ; rappel envoyé une fois si non traité, jamais si traité ; panne SMTP → `failed` + retries bornés + pipeline non bloqué ; pas de mail n°3 ; nouvel incident après le silence ; unicité garantie après redémarrage simulé.
- Scénario réel : `nmap -sS -p 1-1000` depuis la VM → 1 mail (puis 1 rappel après le délai si je ne valide pas) ; `POST /email/test-incident` fonctionne.

---

## 9. CHANTIER B : page Alertes

### 9.1 Backend (AJOUTS dans `alert.py`, handlers existants intacts)
- `GET /api/v1/alerts/search` (admin) : paramètres `limit` (défaut 50, max 500), `offset`, `ip` (contient), `protocol`, `severity`, `status` (`blocked`|`pending`|`monitored`, cohérent avec la logique actuelle de statut de `Alerts.tsx`), `alert_type`, `since`, `until` (ISO 8601), `q` (texte libre sur id/ip/type/description). Réponse : `{"items":[...mêmes champs que /history...], "total": int, "limit": int, "offset": int}`. Tri `timestamp desc, id desc`. `total` est le vrai total filtré (COUNT).
- `GET /api/v1/alerts/grouped?by=ip|protocol|severity|type` (mêmes filtres) : `{"groups":[...], "total_groups": int, "total_alerts": int}`. Pour `by=ip` : `source_ip`, `count`, `protocols: {"TCP": n, ...}`, `max_severity` (ordre `normal < warning < critique < tres_critique`), `first_seen`, `last_seen`, `blocked` (bool : règle ACTIVE pour l'IP OU alerte `is_blocked`), `pending` (bool). Pour les autres `by` : `key`, `count`, `max_severity`, `first_seen`, `last_seen`. Pagination (`limit`/`offset`) et tri par `count desc` par défaut. Un seul `GROUP BY` SQL par requête ; index existants utilisés (`source_ip`, `protocol`, `severity`, `alert_type`, `timestamp`).
- Valide les paramètres (énumérations strictes, bornes), SQLAlchemy paramétré (aucune concaténation de chaîne SQL).
- `test` : `test_alerts_search.py` (filtres, total exact au-delà de 100, regroupements, bornes de pagination).

### 9.2 Frontend : ajouts dans `pages/Alerts.tsx` (rien d'existant ne bouge)
- **Sélecteur de mode d'affichage** (nouveau contrôle, placé dans la barre de filtres à côté des contrôles existants, sans les déplacer) : « Détaillée » (défaut : le tableau actuel, mêmes colonnes dans le même ordre : ID, Horodatage, Sévérité, Type, Source → Destination, Protocole, Statut, Action), « Par IP », « Par protocole », « Par sévérité », « Par type ». Le mode choisi est conservé dans l'état (pas de nouvelle dépendance).
- **Vue détaillée** : mêmes lignes, mêmes boutons (Action, Exporter CSV, filtres existants) ; la source des données devient `/alerts/search` en pagination serveur (plus de plafond à 100). Un compteur lisible « N alertes au total (X filtrées) » = vrais totaux de la base. `PAGE_SIZE` actuel (8) reste le défaut de la pagination visible ; ajoute un choix de taille de page (8/25/50/100) sans modifier la pagination existante. L'export CSV conserve son comportement actuel et exporte ce qui est affiché (indique-le clairement s'il y a plus de lignes côté serveur).
- **Vue « Par IP »** : une ligne par IP : IP (police mono), nombre d'alertes, protocoles avec leur nombre (pastilles « TCP 865 · ICMP 34 »), sévérité maximale (même composant visuel de sévérité que le tableau actuel), première / dernière activité, statut de blocage (bloquée / en attente / surveillée). Clic sur la ligne = déplie le détail (les alertes de l'IP, paginées, chargées à la demande via `/alerts/search?ip=`). Mêmes boutons d'action que le tableau détaillé pour les alertes dépliées.
- **Vues par protocole / sévérité / type** : liste agrégée avec comptage et barre de proportion discrète, clic = filtre la vue détaillée sur cette valeur.
- **Filtres combinables** : IP, protocole, sévérité, statut, période (début/fin) ; se combinent avec la recherche existante ; bouton « Réinitialiser » nouveau ; les filtres existants (recherche, sévérité, statut) continuent de fonctionner et pilotent les mêmes paramètres serveur.
- **Temps réel sans fatigue** : hook `useLiveAlertBuffer` : les nouvelles alertes reçues (props `alerts` déjà alimentées par le WebSocket) sont AGRÉGÉES par IP en direct dans un bandeau compact (« 3 IP actives · 412 nouvelles alertes ») sans faire défiler le tableau ; bouton **Pause / Reprendre** (nouveau) : en pause, rien ne change à l'écran, un badge compte les nouveautés ; à la reprise, une seule mise à jour groupée. Mise à jour d'affichage limitée (au plus 1 fois par seconde).
- **États** : chargement (squelette), vide (message utile), erreur (réessayer), tout en français. Accessibilité : `aria-*` cohérents avec le code existant, navigation clavier (`Enter`/`Space` pour déplier), contrastes identiques aux composants existants.

### 9.3 Design (niveau designer produit)
Réutilise EXACTEMENT les composants et tokens existants (`Panel`, `Widget`, pastilles de sévérité, `font-data-mono` pour IP/nombres, tailles `text-[11px]`/`text-xs`, couleurs sémantiques existantes). Aucune couleur ni police nouvelle. Densité d'information identique au tableau actuel. Responsive : le tableau garde son défilement horizontal, les contrôles se replient proprement sous `min-[1100px]`. Si un nouveau composant a besoin d'une variante visuelle, elle est dérivée des classes déjà utilisées dans `Alerts.tsx` et `MetricCardsGrid.tsx`.

### 9.4 Branchement
`<Alerts alerts={alerts} onValidateBlock={handleOpenBanModal} />` reste valide tel quel (props existantes inchangées ; toute nouvelle prop est optionnelle). `SidebarLayout.tsx` n'est touché pour B que si c'est strictement nécessaire (par exemple exposer le jeton) ; préfère que `Alerts.tsx` lise le jeton via le même mécanisme que `SidebarLayout` (`useAuth` ou équivalent déjà utilisé) pour ne pas modifier `SidebarLayout.tsx` davantage.

### 9.5 Critères d'acceptation B
- La vue détaillée parcourt TOUTES les alertes (total réel affiché, pagination au-delà de 100), sans geler l'interface avec ~10 000 lignes en base (pagination serveur, pas de chargement complet).
- « Par IP » sur la base actuelle : `192.168.56.20` apparaît avec son total, ses protocoles et son statut de blocage corrects ; clic = détail ; les compteurs correspondent à `sqlite3`.
- En attaque : le tableau ne défile pas ; le bandeau agrège par IP ; Pause/Reprendre fonctionne.
- Tous les boutons et libellés existants sont présents, au même endroit, avec le même comportement (vérifie par comparaison avec `Alerts.tsx.bak`).

---

## 10. HORS PÉRIMÈTRE (à signaler dans le rapport, sans corriger)

`ThreatIntel.tsx` et `NetworkLogs.tsx` plafonnés à `?limit=100` ; tests de parité attendant 78 colonnes ; méthodes dupliquées de `processor.py` ; `RISK_BLOCK_THRESHOLD=75` (réglage de test, défaut 85) ; duplication `ADMIN_EMAIL` dans le `.env` ; `threat_detector.py` ; tout autre défaut que tu rencontres.

---

## 11. LIVRABLES ET VÉRIFICATION FINALE

1. Après chaque chantier : tests backend (les nouveaux + baseline inchangée), build front OK, commit `chantier X : <résumé>`.
2. Rapport final (court, factuel) : par chantier, fichiers modifiés/créés (avec les `.bak`), faits de la section 2 confirmés/infirmés, tests passés, résultats des scénarios réels que j'ai pu lancer, écarts, points hors périmètre rencontrés, variables `.env` ajoutées (noms et valeurs par défaut, sans secret).
3. Preuve de non-régression du front : liste des boutons de `Alerts.tsx`, `SidebarLayout.tsx` et `MetricCardsGrid.tsx` avant/après (libellé, emplacement), identique hors exceptions de 6.0.
4. Pour les scénarios réels qui exigent la VM (nmap/hping3), donne-moi les commandes exactes à lancer et ce que je dois observer ; ne lance jamais d'attaque toi-même.
5. Termine par un mini-contrôle de compréhension (2 questions) sans bloquer l'avancement.

Commence par la Phase 0 (lecture seule + branche git + baseline), puis ton plan et ta salve de questions unique, avant d'écrire du code.
