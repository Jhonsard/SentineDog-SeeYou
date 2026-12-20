"""Journal d'audit persistant des actions de contrôle.

Une action métier ne doit jamais échouer parce que sa trace n'a pas pu être
écrite : les erreurs d'audit sont journalisées puis ignorées.
"""
from __future__ import annotations

import logging
from typing import Optional

from sqlalchemy.orm import Session

from app.db.models import AuditLog

logger = logging.getLogger(__name__)


def _add_missing_columns_if_needed(db: Session) -> None:
    """Les colonnes ip_address/site_id peuvent manquer si la base n'a pas été migrée."""
    try:
        from sqlalchemy import inspect, text

        inspector = inspect(db.bind)
        if "audit_logs" in inspector.get_table_names():
            columns = {col["name"] for col in inspector.get_columns("audit_logs")}
            with db.bind.begin() as connection:
                if "ip_address" not in columns:
                    connection.execute(text("ALTER TABLE audit_logs ADD COLUMN ip_address VARCHAR(45)"))
                if "site_id" not in columns:
                    connection.execute(text("ALTER TABLE audit_logs ADD COLUMN site_id INTEGER"))
    except Exception:
        pass


def _resolve_site_id(db: Session, actor: Optional[str]) -> Optional[int]:
    """Rattache l'entrée d'audit au site de l'acteur, sinon au premier site."""
    try:
        from app.db.models import Site, User

        if actor:
            user = db.query(User).filter(User.username == actor).first()
            if user is not None and getattr(user, "site_id", None):
                return int(user.site_id)
        site = db.query(Site).order_by(Site.id.asc()).first()
        return int(site.id) if site is not None else None
    except Exception:
        return None


def record_audit(
    db: Session,
    actor: str,
    action: str,
    target: Optional[str] = None,
    detail: Optional[str] = None,
    ip_address: Optional[str] = None,
    site_id: Optional[int] = None,
) -> None:
    """Enregistre une entrée d'audit sur la session fournie.

    Ne contient jamais de mot de passe, de jeton ni de secret.
    """
    resolved_site_id = site_id if site_id is not None else _resolve_site_id(db, actor)
    try:
        entry = AuditLog(
            actor=actor or "system",
            action=action,
            target=target,
            detail=detail,
            ip_address=ip_address,
            site_id=resolved_site_id,
        )
        db.add(entry)
        db.commit()
    except Exception as exc:  # pragma: no cover - dépend du stockage
        db.rollback()
        try:
            _add_missing_columns_if_needed(db)
            db.add(
                AuditLog(
                    actor=actor or "system",
                    action=action,
                    target=target,
                    detail=detail,
                    site_id=None,
                )
            )
            db.commit()
            return
        except Exception:
            db.rollback()
        logger.warning(
            "Audit non enregistre (action=%s, cible=%s) : %s", action, target, exc
        )
