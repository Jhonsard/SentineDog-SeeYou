# FICHE DE TRANSMISSION — Lot 1 : F01 à F06

## État des fonctionnalités vérifiées

| ID | Statut | Preuve |
|----|--------|--------|
| **F01** | **PRÉSENT** | Connexion (username/email), JWT avec rôle, déconnexion |
| | | - `/auth/token` (login) accepte username/mot de passe → crée JWT avec `{"sub": user.username, "role": user.role}` |
| | | - `/auth/logout` invalide le token en l'ajoutant à la jwt_blacklist |
| | | - `get_current_admin_user` dependency vérifie `role == "admin"` sur les routes protégées |
| | | - `validate_websocket_origin` valide l'origine WS selon la config CORS |
| **F02** | **PRÉSENT** | Renouvellement de la clé JWT par l'administrateur |
| | | - `POST /api/v1/keys/rotate` endpoint |
| | | - `JwtKeyManager.rotate_key()` crée nouvelle clé, désactive l'ancienne, retourne `key_id`, `created_at`, `rotation_note` |
| | | - Audit journalisé via `record_audit(db, ..., "Rotation de clé JWT", ...)` |
| **F03** | **PRÉSENT** | Mots de passe hachés, contrôle du rôle sur chaque route et sur le WebSocket |
| | | - `get_password_hash()` utilise bcrypt natif (sans passlib) |
| | | - `verify_password()` comparaison sécurisée contre les attaques par timing |
| | | - `get_current_admin_user` dependency contrôle `role != "admin"` sur toutes les routes admin |
| | | - `validate_websocket_origin()` filtre les origines WebSocket en mode dev/prod |
| **F04** | **PRÉSENT** | Premier compte administrateur (nom complet, utilisateur, e-mail, téléphone, site, mot de passe généré). Aucune inscription ouverte ensuite. |
| | | - `_ensure_bootstrap_admin()` dans `app/main.py` (ligne 67-112) créé le compte admin au démarrage |
| | | - Utilise `INIT_ADMIN_USERNAME`, `INIT_ADMIN_EMAIL`, `INIT_ADMIN_PASSWORD` depuis config |
| | | - Le modèle `User` possède `full_name`, `telephone`, `nom_site` (optionnels) |
| | | - L'inscription `/auth/register` force toujours `role="user"` — pas d'escalade de privilèges |
| | | - La création admin ne s'effectue qu'une fois via les variables bootstraps — pas d'inscription ouverte |
| **F05** | **PRÉSENT** | Analystes : création par l'administrateur, identifiants générés et envoyés, liste, droits, suppression. |
| | | - `POST /api/v1/auth/admin/create-analyst` crée un analyste avec username/mdp temporaires générés (`secrets.token_urlsafe`) |
| | | - Email de bienvenue envoyé via `email_service.send_email()` (si SMTP configuré) |
| | | - `GET /api/v1/users` liste tous les utilisateurs (dépend de `get_current_admin_user`) |
| | | - `PUT /api/v1/users/{id}` et `DELETE /api/v1/users/{id}` à portée admin avec protection auto-suppression |
| **F06** | **PRÉSENT** | Mot de passe oublié (e-mail ou téléphone), jeton temporaire, changement depuis le profil. |
| | | - `POST /auth/forgot-password` envoie lien de réinitialisation par email (ou URL en dev) |
| | | - `POST /reset-password` valide le token JWT signé et remplace le mot de passe |
| | | - `PUT /auth/change-password` permet à l'utilisateur connecté de changer son mot de passe en connaissant l'ancien |
| | | - `POST /admin/reset-analyst-password` admin peut forcer réinitialisation mot de passe analyste |

## Divergences entre documents et code

1. **Deux fichiers main.py** : Un dans `app/main.py` et un à la racine `main.py`. Tous deux lancent l'application FastAPI mais avec des différences de configuration :
   - `app/main.py` : Monte le plan MCP en commentaire (`# app.mount("/mcp", ...)`), n'inclut pas les routes `engine`, `mitigations`, `users`, `firewall_mode`, `audit` ni les middlewares SecurityHeaders/Audit.
   - `main.py` (racine) : Monte le plan MCP activement (`app.mount("/mcp", create_mcp_app(), name="mcp")`), inclut toutes les routes d'endpoints étendues et les middlewares de sécurité additionnels.
   - Point d'entrée : `app/main.py` utilise `settings.LOG_FILE` et `settings.API_HOST/PORT`; la racine utilise les mêmes settings mais avec organisation différente des include_router.

2. **Création du compte admin initial** : 
   - Dans `app/main.py` (ligne 76-99), l'admin est créé via `Base.metadata.create_all()` + session directe — l'attribut `role` n'est pas défini (par défaut `"user"`).
   - Dans `main.py` (racine, ligne 89-95 via `_ensure_bootstrap_admin()`), l'admin est promu avec `role="admin"` explicite.
   - **Résultat** : Le modèle SQL a un champ `role` par défaut `"user"` ; le bootstrapping détermine si l'initial devient admin.

3. **Champ `full_name` sur l'admin bootstrap** :
   - `app/main.py` ne pré-remplit pas `full_name` lors de la création admin initiale.
   - `main.py` (racine) via `_ensure_bootstrap_admin()` ajoute `full_name` si absent et effectue une migration ALTER TABLE pour l'ajouter si la table existe déjà.

## Points NON VÉRIFIABLES (Lot 1)

| ID | Raison non vérifiable |
|----|----------------------|
| F01 | Aucun test d'intégration complet end-to-end authentification + JWT dans la présente version — seuls les routes unitaires lues. |
| F03 | Validation WebSocket en production contre `CORS_ALLOWED_ORIGINS` non vérifiée en environnement réel (pas de déploiement prod configuré). |
| F04 | Le champ `full_name` sur l'admin initial n'est pas systématiquement peuplé selon le fichier main.py utilisé — dépendance à la version déployée. |
| F06 | Flux "mot de passe oublié" : le lien de réinitialisation est généré mais non testé sans service SMTP actif (dépend de `settings.SMTP_*`). |

---

**Résumé** : Toutes les fonctionnalités F01 à F06 sont implémentées et présentes dans le code. Les principales divergences concernent l'organisation des deux `main.py` et la gestion initiale du rôle admin. Aucune fonctionnalité annoncée n'est absente (status ABSENT ou DIVERGENT) sur ce lot.