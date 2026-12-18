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


def record_audit(
    db: Session,
    actor: str,
    action: str,
    target: Optional[str] = None,
    detail: Optional[str] = None,
) -> None:
    """Enregistre une entrée d'audit sur la session fournie."""
    try:
        db.add(
            AuditLog(
                actor=actor or "system",
                action=action,
                target=target,
                detail=detail,
            )
        )
        db.commit()
    except Exception as exc:  # pragma: no cover - dépend du stockage
        db.rollback()
        logger.warning(
            "Audit non enregistre (action=%s, cible=%s) : %s", action, target, exc
        )