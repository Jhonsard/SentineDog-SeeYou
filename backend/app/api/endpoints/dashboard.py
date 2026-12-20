"""
Endpoint de résumé du tableau de bord — Chantier A.

Fournit les compteurs exacts pour les 4 cartes KPI sans double-comptage.
Statistiques temporelles pour graphiques (quotidien, hebdomadaire, mensuel, annuel).
"""
from datetime import datetime, timezone, timedelta
from typing import Dict, Any, List, Optional
from fastapi import APIRouter, Depends, HTTPException, Request, Query
from sqlalchemy.orm import Session
from sqlalchemy import func, text, select, case

from app.core.dependencies import get_db
from app.core.permissions import require_permission
from app.db.models import Alert, BlockedRule
from app.core.engine_state import engine_state
from app.core.time_period import PeriodError, resolve_period

# Même définition que la carte Alertes : critique = critique/tres_critique/critical/high.
_CRITICAL_SEVERITIES = ("critique", "tres_critique", "critical", "high")


def _resolve_period_or_400(db: Session, date_value, period, date_from, date_to, default_today=False):
    try:
        return resolve_period(
            db,
            date_value=date_value,
            period=period,
            date_from=date_from,
            date_to=date_to,
            default_today=default_today,
        )
    except PeriodError as exc:
        raise HTTPException(status_code=exc.status_code, detail=str(exc))

router = APIRouter(prefix="/dashboard", tags=["Dashboard"])


@router.get("/summary", summary="Résumé des compteurs du tableau de bord")
def get_dashboard_summary(
    request: Request,
    date_value: Optional[str] = Query(None, alias="date"),
    period: Optional[str] = Query(None, max_length=20),
    date_from: Optional[str] = Query(None, alias="from"),
    date_to: Optional[str] = Query(None, alias="to"),
    db: Session = Depends(get_db),
    current_user = Depends(require_permission("alerts.view")),
) -> Dict[str, Any]:
    """
    Retourne les compteurs des cartes KPI.

    Champs historiques (inchangés) :
    - total_alerts     : total lignes IntrusionsAlerts (jamais somme de event_count)
    - alerts_24h       : lignes dont timestamp >= now - 24h (UTC naïf comme stocké en base)
    - blocked_active   : règles BlockedRule status = ACTIVE
    - blocked_pending  : règles BlockedRule status = PENDING
    - open_incidents   : IP sources DISTINCTES avec alerte critique/tres_critique sur 24h
                         SANS règle ACTIVE pour cette IP
    - sniffer_running  : état du sniffer (app.state.engine.sniffer_running)

    Champs du jour local du site (D3), période choisie par date/from/to/period
    (par défaut : aujourd'hui dans le fuseau du site) :
    - alerts_today, critical_today, blocked_today, pending_today,
      open_incidents_today, period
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

    # 5 bis. Compteurs de la journée locale (bornes [00:00, 24:00) fuseau site)
    bounds = _resolve_period_or_400(
        db, date_value, period, date_from, date_to, default_today=True
    )
    day_filter = (
        Alert.timestamp >= bounds.start_utc,
        Alert.timestamp < bounds.end_utc,
    )
    critical_filter = func.lower(Alert.severity).in_(list(_CRITICAL_SEVERITIES))
    alerts_today = db.query(func.count(Alert.id)).filter(*day_filter).scalar() or 0
    critical_today = (
        db.query(func.count(Alert.id)).filter(*day_filter, critical_filter).scalar() or 0
    )
    blocked_today = (
        db.query(func.count(Alert.id))
        .filter(*day_filter, Alert.is_blocked == True)  # noqa: E712
        .scalar()
        or 0
    )
    pending_today = (
        db.query(func.count(Alert.id))
        .filter(
            *day_filter,
            Alert.is_blocked == False,  # noqa: E712
            Alert.validated_by_admin == False,  # noqa: E712
        )
        .scalar()
        or 0
    )
    open_incidents_today = (
        db.query(func.count(func.distinct(Alert.source_ip)))
        .filter(
            *day_filter,
            critical_filter,
            ~Alert.source_ip.in_(active_ips_select),
        )
        .scalar()
        or 0
    )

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
        "alerts_today": alerts_today,
        "critical_today": critical_today,
        "blocked_today": blocked_today,
        "pending_today": pending_today,
        "open_incidents_today": open_incidents_today,
        "period": bounds.to_dict(),
    }


# =====================================================================
# Statistiques temporelles pour graphiques (Chantier Dashboard Stats)
# =====================================================================

@router.get("/stats/timeline", summary="Statistiques temporelles des alertes")
def get_dashboard_timeline(
    period: str = Query("daily", pattern="^(daily|weekly|monthly|yearly)$"),
    days: int = Query(30, ge=1, le=365),
    db: Session = Depends(get_db),
    current_user = Depends(require_permission("alerts.view")),
) -> Dict[str, Any]:
    """
    Retourne les alertes groupées par période temporelle.

    - period=daily   : par jour (format YYYY-MM-DD), sur `days` jours
    - period=weekly  : par semaine (format YYYY-WW), sur `days` jours
    - period=monthly : par mois (format YYYY-MM), sur `days` jours
    - period=yearly  : par année (format YYYY), sur `days` jours

    Inclut: total, blocked, critical (critique+tres_critique), by_severity
    """
    now_utc_naive = datetime.now(timezone.utc).replace(tzinfo=None)
    since = now_utc_naive - timedelta(days=days)

    # Format de groupement selon la période
    if period == "daily":
        group_format = "%Y-%m-%d"
    elif period == "weekly":
        group_format = "%Y-%W"  # ISO week
    elif period == "monthly":
        group_format = "%Y-%m"
    else:  # yearly
        group_format = "%Y"

    # Requête de base
    base_query = db.query(Alert).filter(Alert.timestamp >= since)

    # Total par période
    total_by_period = base_query.with_entities(
        func.strftime(group_format, Alert.timestamp).label("period"),
        func.count(Alert.id).label("total")
    ).group_by("period").order_by("period").all()

    # Bloquées par période
    blocked_by_period = base_query.filter(Alert.is_blocked == True).with_entities(
        func.strftime(group_format, Alert.timestamp).label("period"),
        func.count(Alert.id).label("blocked")
    ).group_by("period").order_by("period").all()

    # Critiques par période (critique + tres_critique)
    critical_by_period = base_query.filter(Alert.severity.in_(["critique", "tres_critique"])).with_entities(
        func.strftime(group_format, Alert.timestamp).label("period"),
        func.count(Alert.id).label("critical")
    ).group_by("period").order_by("period").all()

    # Par sévérité
    severity_by_period = base_query.with_entities(
        func.strftime(group_format, Alert.timestamp).label("period"),
        Alert.severity,
        func.count(Alert.id).label("count")
    ).group_by("period", Alert.severity).order_by("period").all()

    # Convertir en dictionnaires pour jointure facile
    total_dict = {r.period: r.total for r in total_by_period}
    blocked_dict = {r.period: r.blocked for r in blocked_by_period}
    critical_dict = {r.period: r.critical for r in critical_by_period}

    # Construire la sévérité par période
    severity_dict = {}
    for r in severity_by_period:
        if r.period not in severity_dict:
            severity_dict[r.period] = {}
        severity_dict[r.period][r.severity] = r.count

    # Fusionner toutes les périodes
    all_periods = sorted(set(total_dict.keys()) | set(blocked_dict.keys()) | set(critical_dict.keys()))

    timeline = []
    for period_key in all_periods:
        timeline.append({
            "period": period_key,
            "total": total_dict.get(period_key, 0),
            "blocked": blocked_dict.get(period_key, 0),
            "critical": critical_dict.get(period_key, 0),
            "by_severity": severity_dict.get(period_key, {}),
        })

    # Statistiques globales
    total_all = sum(total_dict.values())
    blocked_all = sum(blocked_dict.values())
    critical_all = sum(critical_dict.values())

    return {
        "period_type": period,
        "days_analyzed": days,
        "timeline": timeline,
        "summary": {
            "total_alerts": total_all,
            "blocked_alerts": blocked_all,
            "critical_alerts": critical_all,
            "blocked_rate": round(blocked_all / total_all * 100, 2) if total_all > 0 else 0,
            "critical_rate": round(critical_all / total_all * 100, 2) if total_all > 0 else 0,
        }
    }


@router.get("/stats/threats", summary="Résumé des menaces (détectées, bloquées, critiques)")
def get_threats_summary(
    days: int = Query(30, ge=1, le=365),
    db: Session = Depends(get_db),
    current_user = Depends(require_permission("alerts.view")),
) -> Dict[str, Any]:
    """
    Retourne un résumé des menaces pour la période donnée.
    - detected: total alertes
    - blocked: alertes bloquées
    - critical: alertes critique + tres_critique
    - by_type: répartition par alert_type
    - by_protocol: répartition par protocole
    - top_sources: top 10 IP sources
    """
    now_utc_naive = datetime.now(timezone.utc).replace(tzinfo=None)
    since = now_utc_naive - timedelta(days=days)

    base_query = db.query(Alert).filter(Alert.timestamp >= since)

    # Comptages globaux
    total = base_query.count()
    blocked = base_query.filter(Alert.is_blocked == True).count()
    critical = base_query.filter(Alert.severity.in_(["critique", "tres_critique"])).count()

    # Par type d'alerte
    by_type = base_query.with_entities(
        Alert.alert_type,
        func.count(Alert.id).label("count")
    ).group_by(Alert.alert_type).order_by(func.count(Alert.id).desc()).limit(10).all()

    # Par protocole
    by_protocol = base_query.with_entities(
        Alert.protocol,
        func.count(Alert.id).label("count")
    ).group_by(Alert.protocol).order_by(func.count(Alert.id).desc()).all()

    # Top 10 sources
    top_sources = base_query.with_entities(
        Alert.source_ip,
        func.count(Alert.id).label("count"),
        func.max(Alert.severity).label("max_severity")
    ).group_by(Alert.source_ip).order_by(func.count(Alert.id).desc()).limit(10).all()

    # Alertes bloquées par source (règles actives)
    active_blocked_rules = db.query(BlockedRule).filter(
        BlockedRule.status == "ACTIVE"
    ).count()

    return {
        "period_days": days,
        "detected": total,
        "blocked": blocked,
        "critical": critical,
        "active_blocked_rules": active_blocked_rules,
        "by_type": [{"type": r.alert_type, "count": r.count} for r in by_type],
        "by_protocol": [{"protocol": r.protocol, "count": r.count} for r in by_protocol],
        "top_sources": [
            {"source_ip": r.source_ip, "count": r.count, "max_severity": r.max_severity}
            for r in top_sources
        ],
    }


@router.get("/stats/report", summary="Rapport complet exportable (JSON)")
def get_full_report(
    days: int = Query(30, ge=1, le=365),
    include_details: bool = Query(False),
    db: Session = Depends(get_db),
    current_user = Depends(require_permission("reports.generate")),
) -> Dict[str, Any]:
    """
    Génère un rapport complet structuré, exportable en JSON.
    - include_details=true : inclut la liste des alertes (attention volume)
    """
    now_utc_naive = datetime.now(timezone.utc).replace(tzinfo=None)
    since = now_utc_naive - timedelta(days=days)

    base_query = db.query(Alert).filter(Alert.timestamp >= since)

    # Métadonnées du rapport
    report_meta = {
        "generated_at": now_utc_naive.isoformat(),
        "period_days": days,
        "period_start": since.isoformat(),
        "period_end": now_utc_naive.isoformat(),
        "generated_by": current_user.username if hasattr(current_user, "username") else "admin",
    }

    # Résumé global
    total = base_query.count()
    blocked = base_query.filter(Alert.is_blocked == True).count()
    critical = base_query.filter(Alert.severity.in_(["critique", "tres_critique"])).count()
    warning = base_query.filter(Alert.severity == "warning").count()
    normal = base_query.filter(Alert.severity == "normal").count()

    # Par sévérité
    severity_dist = {
        "critique": base_query.filter(Alert.severity == "critique").count(),
        "tres_critique": base_query.filter(Alert.severity == "tres_critique").count(),
        "warning": warning,
        "normal": normal,
    }

    # Par type
    by_type = base_query.with_entities(
        Alert.alert_type,
        func.count(Alert.id).label("count")
    ).group_by(Alert.alert_type).order_by(func.count(Alert.id).desc()).all()

    # Par protocole
    by_protocol = base_query.with_entities(
        Alert.protocol,
        func.count(Alert.id).label("count")
    ).group_by(Alert.protocol).order_by(func.count(Alert.id).desc()).all()

    # Top sources
    top_sources = base_query.with_entities(
        Alert.source_ip,
        func.count(Alert.id).label("count"),
        func.max(Alert.severity).label("max_severity"),
        func.max(Alert.timestamp).label("last_seen")
    ).group_by(Alert.source_ip).order_by(func.count(Alert.id).desc()).limit(20).all()

    # Règles de blocage actives
    active_rules = db.query(BlockedRule).filter(BlockedRule.status == "ACTIVE").all()

    # Timeline quotidienne (pour graphiques)
    daily_timeline = base_query.with_entities(
        func.strftime("%Y-%m-%d", Alert.timestamp).label("day"),
        func.count(Alert.id).label("total"),
        func.sum(case((Alert.is_blocked == True, 1), else_=0)).label("blocked"),
        func.sum(case((Alert.severity.in_(["critique", "tres_critique"]), 1), else_=0)).label("critical")
    ).group_by("day").order_by("day").all()

    report = {
        "meta": report_meta,
        "summary": {
            "total_alerts": total,
            "blocked_alerts": blocked,
            "critical_alerts": critical,
            "warning_alerts": warning,
            "normal_alerts": normal,
            "blocked_rate_pct": round(blocked / total * 100, 2) if total > 0 else 0,
            "critical_rate_pct": round(critical / total * 100, 2) if total > 0 else 0,
        },
        "by_severity": severity_dist,
        "by_type": [{"type": r.alert_type, "count": r.count} for r in by_type],
        "by_protocol": [{"protocol": r.protocol, "count": r.count} for r in by_protocol],
        "top_sources": [
            {
                "source_ip": r.source_ip,
                "count": r.count,
                "max_severity": r.max_severity,
                "last_seen": r.last_seen.isoformat() if r.last_seen else None
            }
            for r in top_sources
        ],
        "active_blocked_rules": [
            {
                "id": r.id,
                "ip_address": r.ip_address,
                "source": r.source,
                "reason": r.reason,
                "created_at": r.created_at.isoformat() if r.created_at else None,
                "review_status": r.review_status,
            }
            for r in active_rules
        ],
        "daily_timeline": [
            {
                "date": r.day,
                "total": r.total or 0,
                "blocked": r.blocked or 0,
                "critical": r.critical or 0,
            }
            for r in daily_timeline
        ],
    }

    if include_details:
        alerts = base_query.order_by(Alert.timestamp.desc()).limit(500).all()
        report["alerts"] = [
            {
                "id": a.id,
                "timestamp": a.timestamp.isoformat() if a.timestamp else None,
                "source_ip": a.source_ip,
                "destination_ip": a.destination_ip,
                "protocol": a.protocol,
                "alert_type": a.alert_type,
                "description": a.description,
                "severity": a.severity,
                "is_blocked": a.is_blocked,
                "event_count": a.event_count,
            }
            for a in alerts
        ]

    return report