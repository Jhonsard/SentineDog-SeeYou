import logging
from contextlib import asynccontextmanager
import time
import asyncio
from typing import Dict, Any
from fastapi import FastAPI, Depends, Request
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse
from sqlalchemy.orm import Session
from sqlalchemy import inspect, text
from slowapi.middleware import SlowAPIMiddleware
from slowapi.errors import RateLimitExceeded

# Importations des composants d'infrastructure centralisés (Strictement conformes à votre version d'origine)
from app.core.config import settings
from app.db.models import Base, User
from app.core.dependencies import get_db, SessionLocal, engine
from app.engine.sniffer import NetworkSniffer
from app.engine.processor import PacketProcessor
from app.engine.queue_manager import PacketQueueManager
from app.engine.controller import EngineController
from app.services.alert_manager import AlertManager
from app.services.websocket_manager import websocket_manager
from app.api.endpoints.auth import router as auth_router
from app.api.endpoints.admin_users import (
    analysts_router,
    access_router,
    audit_router,
)
from app.api.endpoints.alert import router as alerts_router
from app.api.endpoints.email_config import router as email_config_router
from app.api.endpoints.nodes import router as nodes_router
from app.api.endpoints.keys import router as keys_router
from app.api.endpoints.ai import router as ai_router
from app.api.endpoints.engine import router as engine_router
from app.api.endpoints.dashboard import router as dashboard_router
from app.api.endpoints.mitigations import router as mitigations_router
from app.core.rate_limiter import limiter
from app.core.thread_pools import prewarm_threadpools, shutdown_threadpools
from app.core.engine_state import engine_state
from app.engine.firewall import firewall_manager
from app.core.json_logger import configure_logging
from app.mcp.server import create_mcp_app
from app.services.mitigation_service import mitigation_service

configure_logging(level=logging.INFO, log_file=settings.LOG_FILE)
logger = logging.getLogger("ids_ips.main")


async def _periodic_expire_task() -> None:
    """
    Tâche d'arrière-plan : appelle mitigation_service.expire() périodiquement.
    Intervalle : 60 secondes.
    """
    while True:
        try:
            await asyncio.sleep(60)
            expired = await mitigation_service.expire()
            if expired:
                logger.info("Expiration périodique : %d règle(s) expirée(s)", len(expired))
        except asyncio.CancelledError:
            logger.info("Tâche d'expiration périodique annulée")
            break
        except Exception as e:
            logger.error("Erreur dans la tâche d'expiration périodique : %s", e)


def _ensure_bootstrap_admin() -> None:
    """Crée (ou promeut) le compte administrateur de démarrage.

    Corrige un bug historique : le compte était créé avec un attribut inexistant
    (``is_superuser``) et sans ``role="admin"``. Résultat : toutes les routes
    d'administration renvoyaient 403 (dont /ai/* et /engine/*), et le front
    silencieusement retombait sur des données de démonstration.
    """
    username = settings.INIT_ADMIN_USERNAME
    if not username:
        return
    from app.core.auth_utils import get_password_hash

    db = SessionLocal()
    try:
        admin_user = db.query(User).filter(User.username == username).first()
        if admin_user is None:
            if not settings.INIT_ADMIN_PASSWORD:
                logger.warning(
                    "INIT_ADMIN_PASSWORD absent : aucun administrateur de démarrage créé."
                )
                return
            admin_user = User(
                username=username,
                email=settings.INIT_ADMIN_EMAIL,
                hashed_password=get_password_hash(settings.INIT_ADMIN_PASSWORD),
                role="admin",
                is_active=True,
            )
            db.add(admin_user)
            db.commit()
            logger.info("Compte administrateur de démarrage '%s' créé (role=admin).", username)
            return
        if admin_user.role != "admin":
            admin_user.role = "admin"
            if not admin_user.is_active:
                admin_user.is_active = True
            db.commit()
            logger.warning(
                "Compte de démarrage '%s' promu 'admin' (correction automatique du rôle).",
                username,
            )
    except Exception as exc:
        logger.warning("Impossible d'initialiser le compte administrateur : %s", exc)
    finally:
        db.close()


@asynccontextmanager
async def app_lifespan(app: FastAPI):
    app.state.start_time = time.time()
    logger.info("--- INITIALISATION DU BACKEND IDS/IPS ULPGL ---")

    if len(settings.SECRET_KEY) < 32:
        logger.critical("SECRET_KEY trop courte (<32 caracteres). Arret immediat.")
        raise RuntimeError("SECRET_KEY invalide: longueur minimum 32 caracteres.")

    # 1. Sécurité : Création / vérification directe des tables PostgreSQL
    try:
        Base.metadata.create_all(bind=engine)
        logger.info("Tables PostgreSQL initialisées/vérifiées avec succès (Base.metadata).")
    except Exception as db_err:
        logger.error(f"Erreur lors de la création directe des tables : {str(db_err)}")

    # 1 bis. Colonnes ajoutees apres la creation initiale : create_all ne modifie pas les tables existantes.
    try:
        inspector = inspect(engine)
        is_sqlite = engine.dialect.name == "sqlite"
        bool_default = "BOOLEAN DEFAULT 0" if is_sqlite else "BOOLEAN DEFAULT FALSE"
        if "users" in inspector.get_table_names():
            user_columns = {column["name"] for column in inspector.get_columns("users")}
            user_additions = {
                "full_name": "VARCHAR(100)",
                "telephone": "VARCHAR(20)",
                "nom_site": "VARCHAR(100)",
                "permissions": "TEXT",
                "must_change_password": bool_default,
                "password_expires_at": "TIMESTAMP",
                "failed_login_attempts": "INTEGER DEFAULT 0",
                "locked_until": "TIMESTAMP",
                "last_login": "TIMESTAMP",
                "token_version": "INTEGER DEFAULT 0",
                "created_at": "TIMESTAMP",
            }
            with engine.begin() as connection:
                for column_name, column_ddl in user_additions.items():
                    if column_name not in user_columns:
                        connection.execute(
                            text(f"ALTER TABLE users ADD COLUMN {column_name} {column_ddl}")
                        )
                        logger.info("Colonne users.%s ajoutee automatiquement.", column_name)
        if "audit_logs" in inspector.get_table_names():
            audit_columns = {column["name"] for column in inspector.get_columns("audit_logs")}
            if "ip_address" not in audit_columns:
                with engine.begin() as connection:
                    connection.execute(text("ALTER TABLE audit_logs ADD COLUMN ip_address VARCHAR(45)"))
                logger.info("Colonne audit_logs.ip_address ajoutee automatiquement.")
    except Exception as migration_err:
        logger.error(f"Impossible d'appliquer les colonnes ajoutees : {str(migration_err)}")

    # 2. Synchronisation Alembic (sans bloquer le lancement en cas d'exception)
    try:
        from alembic.config import Config
        from alembic import command
        alembic_cfg = Config("alembic.ini")
        alembic_cfg.set_main_option("sqlalchemy.url", settings.DATABASE_URL)
        # Ne pas laisser Alembic remplacer les handlers de logging de l'app.
        alembic_cfg.attributes["skip_logging_config"] = True
        command.upgrade(alembic_cfg, "head")
        logger.info("Schema de base de donnees synchronise via Alembic.")
    except Exception as e:
        logger.warning(f"Alembic n'a pas pu s'exécuter (fallback direct actif) : {str(e)}")

    # 3. Création / correction automatique du compte administrateur de démarrage
    _ensure_bootstrap_admin()

    # 3 bis. Les anciens comptes non-admin (role='user') deviennent analystes.
    try:
        db = SessionLocal()
        try:
            migrated = (
                db.query(User)
                .filter(~User.role.in_(["admin", "analyst"]))
                .update({User.role: "analyst"}, synchronize_session=False)
            )
            db.commit()
            if migrated:
                logger.info("%d compte(s) existant(s) migre(s) vers le role analyst.", migrated)
        finally:
            db.close()
    except Exception as role_err:
        logger.warning("Migration des roles existants impossible : %s", role_err)

    packet_queue: PacketQueueManager = PacketQueueManager(maxsize=5000)
    app.state.packet_queue = packet_queue

    # Pools de threads dédiés (DB / iptables / TensorFlow) : ils sont libérés
    # dans le finally du lifespan. L'app MCP montée ne recevant pas le scope
    # lifespan, c'est le seul endroit fiable pour les arrêter.
    prewarm_threadpools()

    alert_manager = AlertManager(db_session_factory=SessionLocal)
    firewall_manager.block_failure_callback = alert_manager.process_new_alert
    processor = PacketProcessor(alert_callback=alert_manager.process_new_alert)
    sniffer = NetworkSniffer(packet_queue=packet_queue, interface=settings.NETWORK_INTERFACE)

    # Le moteur est piloté par l'API (/api/v1/engine/sniffer/start|stop).
    # Le processeur consomme la file ; le sniffer ne capture qu'à la demande
    # (sauf si SNIFFER_AUTOSTART=true).
    engine_ctl = EngineController(packet_queue=packet_queue, processor=processor, sniffer=sniffer)
    app.state.engine = engine_ctl
    await engine_ctl.start_processor()
    if getattr(settings, "SNIFFER_AUTOSTART", False):
        await engine_ctl.start_sniffer()
    else:
        logger.info(
            "Sniffer réseau en attente : armez-le via POST /api/v1/engine/sniffer/start."
        )

    # Phase 6 : planification périodique de l'expiration des règles (mitigation_service.expire)
    # Tâche en arrière-plan qui s'exécute toutes les 60 secondes
    expire_task: asyncio.Task = asyncio.create_task(_periodic_expire_task())
    app.state.expire_task = expire_task

    try:
        from app.ml.tree_runtime import tree_runtime
        from app.api.endpoints.ai import _ai_service
        app.state.ai_service = _ai_service
        stats = tree_runtime.get_stats()          # declenche le chargement
        ok = bool(stats["model_loaded"])
        engine_state.set_agent_loaded(ok, version=stats.get("model_version"))
        if ok:
            logger.info("Decision Tree charge (%d caracteristiques).", stats["feature_count"])
        else:
            logger.warning("Decision Tree indisponible : %s", stats["degrade_reason"])
    except Exception as exc:
        logger.warning("Agent Decision Tree non disponible au demarrage : %s", exc)
        app.state.ai_service = None

    # Phase 6 : resynchronisation des règles ACTIVE au démarrage
    # Réapplique les règles qui manquent dans iptables
    try:
        await mitigation_service._sync_active_rules_from_db()
    except Exception as e:
        logger.warning("Resynchronisation des règles ACTIVE échouée au démarrage : %s", e)

    # Chantier D : Démarrer le déclencheur critique
    try:
        from app.services.critical_trigger import critical_trigger
        critical_trigger.start()
        app.state.critical_trigger = critical_trigger
        logger.info("CriticalTrigger démarré.")
    except Exception as e:
        logger.warning("Impossible de démarrer CriticalTrigger : %s", e)

    # Backend V2 : notifier d'incidents abonné au bus critical_events
    try:
        from app.services.incident_notifier import incident_notifier
        incident_notifier.start()
        app.state.incident_notifier = incident_notifier
        logger.info("IncidentNotifier démarré.")
    except Exception as e:
        logger.warning("Impossible de démarrer IncidentNotifier : %s", e)

    app.state.engine_state = engine_state
    logger.info("Moteurs d'interception et d'analyse comportementale déployés avec succès.")

    yield

    logger.info("--- FERMETURE DES SYSTÈMES DE SÉCURITÉ ---")
    # Annuler la tâche d'expiration périodique
    expire_task = getattr(app.state, "expire_task", None)
    if expire_task is not None:
        expire_task.cancel()
        try:
            await expire_task
        except asyncio.CancelledError:
            pass

    # Arrêt du notifier d'incidents
    incident_notifier = getattr(app.state, "incident_notifier", None)
    if incident_notifier is not None:
        try:
            await incident_notifier.stop()
        except Exception as e:
            logger.warning("Erreur à l'arrêt d'IncidentNotifier : %s", e)

    # Arrêt du déclencheur critique
    critical_trigger = getattr(app.state, "critical_trigger", None)
    if critical_trigger is not None:
        await critical_trigger.stop()
        logger.info("CriticalTrigger arrêté.")

    engine_ctl = getattr(app.state, "engine", None)
    if engine_ctl is not None:
        await engine_ctl.shutdown()

    # Arrêt des pools de threads dédiés (DB / iptables / TensorFlow).
    await shutdown_threadpools()

    logger.info("Ressources système libérées. Extinction complète de l'application.")

# Initialisation de l'instance maîtresse de FastAPI
app = FastAPI(
    title=settings.APP_NAME,
    description="Cœur d'analyse, de détection et de prévention d'intrusions pour le réseau local de l'ULPGL.",
    version="2.0.0",
    lifespan=app_lifespan
)
app.state.limiter = limiter
app.state.firewall_manager = firewall_manager

@app.exception_handler(RateLimitExceeded)
async def rate_limit_exceeded_handler(request: Request, exc: RateLimitExceeded):
    retry_after = exc.detail or str(settings.RATE_LIMIT_AUTH_WINDOW_SECONDS)
    return JSONResponse(
        status_code=429,
        content={"detail": "Trop de tentatives. Réessayez dans quelques instants."},
        headers={"Retry-After": retry_after},
    )

# Configuration de la sécurité des partages de ressources (CORS) pour le Dashboard Front-End
# Injectée depuis la configuration centralisée, avec validation stricte en production
app.add_middleware(
    CORSMiddleware,
    allow_origins=settings.CORS_ALLOWED_ORIGINS,
    allow_credentials=settings.CORS_ALLOW_CREDENTIALS,
    allow_methods=["GET", "POST", "PUT", "DELETE", "OPTIONS"] if settings.CORS_ENVIRONMENT != "dev" else ["*"],
    allow_headers=["*"] if settings.CORS_ENVIRONMENT == "dev" else ["Authorization", "Content-Type", "Accept"],
    expose_headers=[
        "X-Total-Count",
        "X-Limit",
        "X-Offset",
        "X-Period-Start",
        "X-Period-End",
        "X-Timezone",
    ],
)

# Rate limiting global sur les endpoints sensibles
if settings.RATE_LIMIT_ENABLED:
    app.add_middleware(SlowAPIMiddleware)

# Branchement des routeurs d'API modulaires (Routage explicite)
app.include_router(auth_router, prefix="/api/v1")
app.include_router(analysts_router, prefix="/api/v1")
app.include_router(access_router, prefix="/api/v1")
app.include_router(audit_router, prefix="/api/v1")
app.include_router(alerts_router, prefix="/api/v1")
app.include_router(email_config_router, prefix="/api/v1")
app.include_router(nodes_router, prefix="/api/v1")
app.include_router(keys_router, prefix="/api/v1")
app.include_router(ai_router, prefix="/api/v1")
app.include_router(engine_router, prefix="/api/v1")
app.include_router(dashboard_router, prefix="/api/v1")
app.include_router(mitigations_router, prefix="/api/v1")

app.mount("/mcp", create_mcp_app(), name="mcp")

@app.get("/api/v1/health", summary="Vérification de l'état de santé du système (Health Check)")
async def health_check(db: Session = Depends(get_db)):
    uptime = time.time() - app.state.start_time
    queue_metrics = app.state.packet_queue.get_metrics()
    engine_ctl = getattr(app.state, "engine", None)
    sniffer_running = bool(engine_ctl and engine_ctl.sniffer_running)
    processor_running = bool(engine_ctl and engine_ctl.processor_running)
    engine_status = {
        "sniffer": "running" if sniffer_running else "stopped",
        "processor": "running" if processor_running else "stopped",
        "firewall": "active" if len(firewall_manager.blocked_ips) == 0 else f"{len(firewall_manager.blocked_ips)} IP(s) bloquées",
        "uptime_seconds": round(uptime, 2),
    }
    try:
        db.execute(text("SELECT 1"))
        db_status = "connected"
        status = "healthy"
        from app.db.models import Node
        nodes_count = db.query(Node).filter(Node.is_active == True).count()
    except Exception as e:
        logger.error(f"Erreur lors du Health Check: {str(e)}")
        db_status = "disconnected"
        status = "unhealthy"
        nodes_count = 0

    return {
        "status": status,
        "database": db_status,
        "system": "operational",
        "packet_queue": queue_metrics,
        "engine": engine_status,
        "nodes": {
            "active_count": nodes_count
        }
    }

if __name__ == "__main__":
    # Point d'entrée de démarrage manuel pour le développement (ex: python -m app.main)
    import uvicorn
    uvicorn.run(
        "app.main:app",
        host=settings.API_HOST,
        port=settings.API_PORT,
        reload=False  # Rechargement désactivé pour ne pas perturber les threads Scapy
    )