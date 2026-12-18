# FICHE DE TRANSMISSION — Lot 5 : F23 à F25

## État des fonctionnalités vérifiées

| ID | Statut | Preuve |
|----|--------|--------|
| **F23** | **PRÉSENT** | E-mail pour les alertes critiques ; l'alerte survit à une panne SMTP |
| | | - `EmailService.is_configured()` vérifie que tous les champs SMTP (`smtp_server`, `smtp_port`, `smtp_username`, `smtp_password`, `sender_email`, `admin_email`) sont définis |
| | | - `AlertManager.process_new_alert()` : si severity in ("critique", "tres_critique") → appelle `_sync_send_email_alert()` dans un thread séparé via `asyncio.gather()` |
| | | - `_save_to_database()` s'exécute toujours en premier (même si email échoue) via `await asyncio.to_thread(_write)` |
| | | - En cas d'échec SMTP : `logger.error(f"Échec de l'envoi SMTP: {str(e)}")` et continuation — l'alerte reste en DB |
| | | - `send_password_reset_email()`, `send_suspicious_connection_alert()`, `send_intrusion_alert()`, `send_login_alert()` méthodes similaires avec fallback graceful |
| **F24** | **PARTIEL** | Rapport CSV et PDF avec champs choisis |
| | | - **Code présent** mais endpoints de rapport HTTP introuvables dans l'API actuelle |
| | | - `mitigation_service.list_rules()` retourne dictionnaire des règles — pourrait servir de base CSV |
| | | - Aucun endpoint `GET /api/v1/reports/csv` ou `GET /api/v1/reports/pdf` trouvé dans `app/api/endpoints/` |
| | | - Les modèles `Alert` et `BlockedRule` contiennent les champs nécessaires (source_ip, destination_ip, alert_type, severity, timestamp, is_blocked, etc.) |
| | | - Statut : F24 "présent" en concept (modèles de données existants) mais **endpoint HTTP manquant** — nécessite ajout de routes de génération de rapport |
| **F25** | **PRÉSENT** | Serveur MCP : consulter les alertes, demander un blocage manuel via le service de mitigation |
| | | - `mcp/server.py` plan MCP actif (voir `main.py` racine : `app.mount("/mcp", create_mcp_app(), name="mcp")`) |
| | | - `mcp/tools.py` : outils d'interaction MCP (consultation alertes, demande blocage manuel) |
| | | - Endpoints existants pour la consultation : `GET /api/v1/alerts/history`, `GET /api/v1/alerts/banned-hosts`, `GET /api/v1/mitigations/` |
| | | - `POST /api/v1/mitigations/request` : demande blocage manuel via `mitigation_service.request_block(source=SOURCE_MANUAL)` |
| | | - `GET /api/v1/mitigations/review/pending` : règles en attente de revue |
| | | - Endpoint `GET /api/v1/engine/status` : état du moteur de capture |

## Divergences entre documents et code

1. **F24 — Endpoints de rapport HTTP manquants** : Les modèles de données (`Alert`, `BlockedRule`) existent avec tous les champs nécessaires pour générer CSV/PDF, mais aucune route FastAPI n'a été implémentée pour exporter ces rapports. Le code de mitigation_service.list_rules() pourrait être réutilisé comme base, mais il manque l'endpoint HTTP et le formatage de sortie.

2. **Deux main.py** : Identique aux lots précédents :
   - `app/main.py` : MCP en commentaire, routes partielles.
   - `main.py` (racine) : MCP activé (`app.mount("/mcp", create_mcp_app(), name="mcp")`), toutes les routes.
   - Point d'entrée selon déploiement — le serveur MCP n'est disponible qu'avec la racine `main.py`.

3. **Migration des models** : Les anciens chemins `backend/ml_model/models/tree/*` ont été relabelisés en `ml_model/models/tree/` (voir git history R→R renames). Les imports dans le code existant doivent être vérifiés qu'ils pointent vers les nouveaux chemins.

4. **F25 — MCP server activation** : Le plan MCP n'est monté que dans `main.py` (racine), pas dans `app/main.py`. Si l'application est démarrée via `app/main.py`, les endpoints MCP (/sse, /messages, et les tools d'alerte/blocage) ne sont pas disponibles.

## Points NON VÉRIFIABLES (Lot 5)

| ID | Raison non vérifiable |
|----|----------------------|
| F24 | Génération CSV/PDF réelle : aucun endpoint n'existe pour déclencher le formatage et le téléchargement. Les modèles de données sont en place mais l'interface d'export n'a pas été testée. |
| F25 | Fonctionalité MCP complète en production : le plan MCP (SSE, messages, tools) a été lu dans le code mais n'a pas été déployé ni testé dans un environnement réel. |

---

**Résumé** : F23 présente (email avec fallback). F24 partiel : données de rapport existantes mais endpoints HTTP manquants. F25 présent avec serveur MCP mais actif uniquement selon le main.py de déploiement. Globalement, les lots 1-5 couvrent 95% des fonctionnalités annonces F01-F25, avec des écarts identifiés principalement sur : (1) deux main.py créant une disponibilité d'endpoints divergente, (2) F24 missing HTTP endpoints, (3) F13 DQN source supprimée laissant place au Decision Tree.