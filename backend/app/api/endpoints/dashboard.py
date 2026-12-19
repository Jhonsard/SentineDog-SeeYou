"""
Endpoint de résumé du tableau de bord — Chantier A.

Fournit les compteurs exacts pour les 4 cartes KPI sans double-comptage.
"""
from datetime import datetime, timezone, timedelta
from typing import Dict, Any
from fastapi import APIRouter, Depends, Request
from sqlalchemy.orm import Session
from sqlalchemy import func, text, select

from app.core.dependencies import get_db, get_current_admin_user
from app.db.models import Alert, BlockedRule
from app.core.engine_state import engine_state

router = APIRouter(prefix="/dashboard", tags=["Dashboard"])


@router.get("/summary", summary="Résumé des compteurs du tableau de bord")
def get_dashboard_summary(
    request: Request,
    db: Session = Depends(get_db),
    current_user = Depends(get_current_admin_user),
) -> Dict[str, Any]:
    """
    Retourne les compteurs exacts pour les 4 cartes KPI.

    - total_alerts     : total lignes IntrusionsAlerts (jamais somme de event_count)
    - alerts_24h       : lignes dont timestamp >= now - 24h (UTC naïf comme stocké en base)
    - blocked_active   : règles BlockedRule status = ACTIVE
    - blocked_pending  : règles BlockedRule status = PENDING
    - open_incidents   : IP sources DISTINCTES avec alerte critique/tres_critique sur 24h
                         SANS règle ACTIVE pour cette IP
    - sniffer_running  : état du sniffer (app.state.engine.sniffer_running)
    """
    # 1. Total alertes
    total_alerts = db.query(func.count(Alert.id)).scalar() or 0

    # 2. Alertes 24h — SQLite stocke CURRENT_TIMESTAMP en UTC sans fuseau
    # On compare avec datetime.now(timezone.utc).replace(tzinfo=None) = UTC naïf
    now_utc_naive = datetime.now(timezone.utc).replace(tzinfo=None)
    since_24h = now_utc_naive - timedelta(hours=24)
    alerts_24h = db.query(func.count(Alert.id)).filter(Alert.timestamp >= since_24h).scalar() or 0

    # 3. Règles ACTIVE
    blocked_active = db.query(func.count(BlockedRule.id)).filter(
        BlockedRule.status == "ACTIVE"
    ).scalar() or 0

    # 4. Règles PENDING
    blocked_pending = db.query(func.count(BlockedRule.id)).filter(
        BlockedRule.status == "PENDING"
    ).scalar() or 0

    # 5. Incidents ouverts = IP distinctes avec alerte critique/tres_critique sur 24h
    #    qui n'ont PAS de règle ACTIVE
    # select() explicite (pas de Subquery) pour éviter le SAWarning de coercion.
    active_ips_select = select(BlockedRule.ip_address).where(BlockedRule.status == "ACTIVE")

    open_incidents = db.query(func.count(func.distinct(Alert.source_ip))).filter(
        Alert.timestamp >= since_24h,
        Alert.severity.in_(["critique", "tres_critique"]),
        ~Alert.source_ip.in_(active_ips_select)
    ).scalar() or 0

    # 6. État du sniffer
    engine_ctl = getattr(request.app.state, "engine", None)
    sniffer_running = bool(engine_ctl and engine_ctl.sniffer_running)

    return {
        "total_alerts": total_alerts,
        "alerts_24h": alerts_24h,
        "blocked_active": blocked_active,
        "blocked_pending": blocked_pending,
        "open_incidents": open_incidents,
        "sniffer_running": sniffer_running,
    }