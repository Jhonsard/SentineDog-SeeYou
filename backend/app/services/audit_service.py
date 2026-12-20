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


def _add_ip_column_if_needed(db: Session) -> None:
    """La colonne ip_address peut manquer si la base n'a pas encore été migrée."""
    try:
        from sqlalchemy import inspect, text

        inspector = inspect(db.bind)
        if "audit_logs" in inspector.get_table_names():
            columns = {col["name"] for col in inspector.get_columns("audit_logs")}
            if "ip_address" not in columns:
                with db.bind.begin() as connection:
                    connection.execute(text("ALTER TABLE audit_logs ADD COLUMN ip_address VARCHAR(45)"))
    except Exception:
        pass


def record_audit(
    db: Session,
    actor: str,
    action: str,
    target: Optional[str] = None,
    detail: Optional[str] = None,
    ip_address: Optional[str] = None,
) -> None:
    """Enregistre une entrée d'audit sur la session fournie.

    Ne contient jamais de mot de passe, de jeton ni de secret.
    """
    try:
        entry = AuditLog(
            actor=actor or "system",
            action=action,
            target=target,
            detail=detail,
            ip_address=ip_address,
        )
        db.add(entry)
        db.commit()
    except Exception as exc:  # pragma: no cover - dépend du stockage
        db.rollback()
        try:
            _add_ip_column_if_needed(db)
            db.add(
                AuditLog(
                    actor=actor or "system",
                    action=action,
                    target=target,
                    detail=detail,
                )
            )
            db.commit()
            return
        except Exception:
            db.rollback()
        logger.warning(
            "Audit non enregistre (action=%s, cible=%s) : %s", action, target, exc
        )
