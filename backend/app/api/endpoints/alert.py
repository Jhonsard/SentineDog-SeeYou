from fastapi import APIRouter, Depends, HTTPException, status, WebSocket, WebSocketDisconnect, Query, Response
from sqlalchemy.orm import Session
from sqlalchemy import func, case, or_
from typing import Dict, Any, List, Optional
from datetime import datetime, timedelta, timezone

from app.core.dependencies import get_db
from app.core.time_period import (
    PeriodBounds,
    PeriodError,
    get_zone,
    resolve_period,
    site_timezone_name,
)
from app.core.permissions import require_permission
from app.db.models import Alert, User, BlockedRule
from app.engine.firewall import firewall_manager
from app.services.websocket_manager import websocket_manager
from app.services.threat_detector import threat_detector
from app.services.mitigation_service import mitigation_service, MitigationError
from app.core.auth_utils import authenticate_websocket, get_user_from_ws_token, validate_websocket_origin
from app.core.jwt_manager import jwt_key_manager

router = APIRouter(prefix="/alerts", tags=["Alertes & Pare-feu"])

# Sévérités considérées comme critiques (même définition que la carte Alertes).
_CRITICAL_SEVERITIES = ("critique", "tres_critique", "critical", "high")


def _resolve_period_or_400(
    db: Session,
    date_value: Optional[str],
    period: Optional[str],
    date_from: Optional[str],
    date_to: Optional[str],
    default_today: bool = False,
) -> Optional[PeriodBounds]:
    """Convertit PeriodError en HTTPException (422 format, 400 date future)."""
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


@router.get("/banned-hosts", summary="Récupérer la liste des hôtes actuellement bloqués (toutes sources)")
async def get_banned_hosts(
    include_inactive: bool = Query(False, description="Inclure aussi les règles CANCELLED/EXPIRED/PENDING."),
    date_value: Optional[str] = Query(None, alias="date"),
    period: Optional[str] = Query(None, max_length=20),
    date_from: Optional[str] = Query(None, alias="from"),
    date_to: Optional[str] = Query(None, alias="to"),
    db: Session = Depends(get_db),
    current_user: User = Depends(require_permission("alerts.view"))
) -> List[Dict[str, Any]]:
    bounds = _resolve_period_or_400(db, date_value, period, date_from, date_to)
    try:
        result = []

        # 1. Récupérer les alertes bloquées (source: MANUAL / AI / AUTO_SCORE via Alert)
        alerts_query = db.query(Alert).filter(Alert.is_blocked == True)  # noqa: E712
        if bounds is not None:
            alerts_query = alerts_query.filter(
                Alert.timestamp >= bounds.start_utc, Alert.timestamp < bounds.end_utc
            )
        banned_alerts = alerts_query.order_by(Alert.timestamp.desc()).all()
        for alert in banned_alerts:
            result.append({
                "id": alert.id,
                "source_ip": alert.source_ip,
                "alert_type": alert.alert_type,
                "timestamp_block": alert.timestamp.isoformat() if alert.timestamp else None,
                "reason": (
                    f"Blocage manuel (opérateur) - Alerte #{alert.id}"
                    if alert.is_manual_block
                    else f"Bloqué via Console (ID #{alert.id})"
                ),
                "source": "ALERT",
                "status": "BLOCKED",
                "record_type": "alert",
            })

        # 2. Règles de blocage (source: AUTO_SCORE, AI, MANUAL, MCP via MitigationService)
        rules_query = db.query(BlockedRule)
        if not include_inactive:
            rules_query = rules_query.filter(BlockedRule.status == "ACTIVE")
        if bounds is not None:
            rules_query = rules_query.filter(
                BlockedRule.created_at >= bounds.start_utc,
                BlockedRule.created_at < bounds.end_utc,
            )
        blocked_rules = rules_query.order_by(BlockedRule.created_at.desc()).all()
        for rule in blocked_rules:
            # Éviter les doublons si l'IP est déjà dans les alertes
            if not include_inactive and any(r["source_ip"] == rule.ip_address for r in result):
                continue
            result.append({
                "id": rule.id,
                "source_ip": rule.ip_address,
                "alert_type": rule.reason or "Règle de blocage",
                "timestamp_block": rule.created_at.isoformat() if rule.created_at else None,
                "reason": f"{rule.source} - {rule.reason or 'Sans motif'}",
                "source": rule.source,
                "status": rule.status,
                "record_type": "rule",
                "rule_id": rule.id,
                "review_status": rule.review_status,
            })

        # Trier par timestamp décroissant
        result.sort(key=lambda x: x["timestamp_block"] or "", reverse=True)
        return result
    except HTTPException:
        raise
    except Exception as e:
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail=f"Erreur lors de la récupération des hôtes bannis: {str(e)}"
        )

@router.get("/history", summary="Récupérer l'historique global des alertes")
async def get_alerts_log_history(
    response: Response,
    limit: int = Query(100, ge=1, le=1000),
    offset: int = Query(0, ge=0),
    date_value: Optional[str] = Query(None, alias="date"),
    period: Optional[str] = Query(None, max_length=20),
    date_from: Optional[str] = Query(None, alias="from"),
    date_to: Optional[str] = Query(None, alias="to"),
    db: Session = Depends(get_db),
    current_user: User = Depends(require_permission("alerts.view"))
) -> List[Dict[str, Any]]:
    """
    Extrait l'historique permanent et formate le timestamp pour éviter le bug Invalid Date sur le client.
    La forme de la réponse reste une liste ; la pagination est exposée via les en-têtes
    X-Total-Count, X-Limit, X-Offset et X-Period-Start / X-Period-End / X-Timezone.
    """
    bounds = _resolve_period_or_400(db, date_value, period, date_from, date_to)
    try:
        query = db.query(Alert)
        if bounds is not None:
            query = query.filter(
                Alert.timestamp >= bounds.start_utc, Alert.timestamp < bounds.end_utc
            )
        total = query.order_by(None).count()
        history = (
            query.order_by(Alert.timestamp.desc(), Alert.id.desc())
            .offset(offset)
            .limit(limit)
            .all()
        )
        result = []
        for alert in history:
            # Sécurité de formatage ISO standard (remplace l'espace par un 'T')
            formatted_timestamp = None
            if alert.timestamp:
                if isinstance(alert.timestamp, str):
                    formatted_timestamp = alert.timestamp.replace(" ", "T")
                else:
                    formatted_timestamp = alert.timestamp.isoformat()

            result.append({
                "id": alert.id,
                "source_ip": alert.source_ip,
                "destination_ip": alert.destination_ip,
                "source_port": alert.source_port,
                "destination_port": alert.destination_port,
                "protocol": alert.protocol,
                "alert_type": alert.alert_type,
                "description": alert.description,
                "is_blocked": alert.is_blocked,
                "is_manual_block": alert.is_manual_block,
                "validated_by_admin": alert.validated_by_admin,
                "severity": alert.severity,
                "event_count": alert.event_count if hasattr(alert, 'event_count') else 1,
                "timestamp": formatted_timestamp
            })
        response.headers["X-Total-Count"] = str(int(total))
        response.headers["X-Limit"] = str(limit)
        response.headers["X-Offset"] = str(offset)
        if bounds is not None:
            response.headers["X-Period-Start"] = bounds.start_utc.isoformat()
            response.headers["X-Period-End"] = bounds.end_utc.isoformat()
            response.headers["X-Timezone"] = bounds.timezone
        return result
    except HTTPException:
        raise
    except Exception as e:
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail=f"Erreur lors de la récupération de l'historique : {str(e)}"
        )

@router.post("/{alert_id}/validate-block", summary="Validation administrative et exécution d'un bannissement IP")
async def validate_and_execute_block(
    alert_id: int,
    db: Session = Depends(get_db),
    current_user: User = Depends(require_permission("blocks.manage"))
) -> Dict[str, str]:
    try:
        alert = db.query(Alert).filter(Alert.id == alert_id).with_for_update().first()
        
        if not alert:
            raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Enregistrement d'alerte introuvable.")
            
        if alert.is_blocked:
            return {"status": "ignored", "message": "Cette anomalie a déjà fait l'objet d'un ajustement pare-feu."}

        firewall_success = await firewall_manager.block_ip(alert.source_ip, reason=f"Manuel - Opérateur: {current_user.username}")
        
        if firewall_success:
            alert.is_blocked = True
            alert.is_manual_block = True
            alert.validated_by_admin = True
            db.commit()
            
            # Analyser l'alerte pour déclencher les notifications email
            alert_dict = {
                "source_ip": alert.source_ip,
                "destination_ip": alert.destination_ip,
                "source_port": alert.source_port,
                "destination_port": alert.destination_port,
                "protocol": alert.protocol,
                "alert_type": alert.alert_type,
                "description": alert.description,
                "severity": alert.severity,
                "is_blocked": True,
                "timestamp": alert.timestamp.isoformat() if alert.timestamp else datetime.now().isoformat()
            }
            threat_detector.analyze_alert(alert_dict)
            
            return {"status": "success", "message": f"Hôte {alert.source_ip} banni avec succès du réseau local."}
        else:
            db.rollback()  
            raise HTTPException(
                status_code=status.HTTP_500_INTERNAL_SERVER_ERROR, 
                detail="Échec de couplage avec le sous-système de filtrage matériel de l'OS."
            )
            
    except HTTPException:
        raise
    except Exception as e:
        db.rollback()
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR, 
            detail=f"Erreur critique d'accès concurrentiel ou de transaction: {str(e)}"
        )

@router.post("/{alert_id}/unban", summary="Révocation manuelle d'une règle de bannissement")
async def unblock_ip_address(
    alert_id: int,
    payload: Dict[str, Any], 
    db: Session = Depends(get_db),
    current_user: User = Depends(require_permission("blocks.manage"))
) -> Dict[str, str]:
    ip_address = payload.get("ip")
    if not ip_address:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="L'adresse IP source est requise.")

    try:
        alert = db.query(Alert).filter(Alert.id == alert_id).with_for_update().first()
        firewall_success = await firewall_manager.unblock_ip(ip_address, admin_username=current_user.username)
        
        if firewall_success:
            if alert:
                alert.is_blocked = False
            # Annule aussi les règles de mitigation encore ACTIVE pour cette IP
            # (blocage agent IA, système AUTO_SCORE, manuel ou MCP).
            active_rules = (
                db.query(BlockedRule)
                .filter(BlockedRule.ip_address == ip_address, BlockedRule.status == "ACTIVE")
                .all()
            )
            for rule in active_rules:
                try:
                    await mitigation_service.cancel(rule.id, actor=current_user.username)
                except MitigationError:
                    rule.status = "CANCELLED"
                    if rule.review_status == "A_REVOIR":
                        rule.review_status = "DEBLOQUE"
            db.commit()
            return {"status": "success", "message": f"L'adresse IP {ip_address} a été réintégrée au trafic réseau."}
        else:
            db.rollback()
            raise HTTPException(
                status_code=status.HTTP_404_NOT_FOUND, 
                detail="L'adresse réseau spécifiée ne figure pas parmi les politiques de filtrage actives."
            )
            
    except HTTPException:
        raise
    except Exception as e:
        db.rollback()
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR, 
            detail=f"Incident d'exécution lors du déblocage réseau: {str(e)}"
        ) 

@router.websocket("/ws/alerts")
async def websocket_endpoint(websocket: WebSocket, db: Session = Depends(get_db)):
    # Valider l'origine CORS pour WebSocket
    if not validate_websocket_origin(websocket):
        await websocket.close(code=1008, reason="Origine non autorisée")
        return
    
    await websocket.accept()
    active_secret = jwt_key_manager.get_active_key(db)
    token_data = await authenticate_websocket(websocket, secret_key=active_secret)
    if token_data is None or token_data.username is None:
        return
    
    user = await get_user_from_ws_token(token_data)
    if user is None or not user.is_active:
        await websocket.close(code=1008, reason="Utilisateur invalide ou inactif")
        return
    
    await websocket_manager.connect(websocket)
    try:
        while True:
            data = await websocket.receive_text()
            if data == "ping":
                await websocket.send_text("pong")
             
    except WebSocketDisconnect:
        await websocket_manager.disconnect(websocket)

@router.get("/daily-stats", summary="Statistiques journalières des alertes (jour local du site)")
def get_daily_stats(
    date_value: Optional[str] = Query(None, alias="date"),
    db: Session = Depends(get_db),
    current_user: User = Depends(require_permission("alerts.view")),
) -> Dict[str, Any]:
    """Compteurs du jour local (bornes [00:00, 24:00) dans le fuseau du site).

    Définitions (D4) : critical = critique/tres_critique/critical/high ;
    blocked = is_blocked ; pending (à traiter) = non bloquée et non validée.
    """
    bounds = _resolve_period_or_400(db, date_value, None, None, None, default_today=True)
    tz = get_zone(bounds.timezone)
    rows = (
        db.query(
            Alert.timestamp,
            Alert.severity,
            Alert.is_blocked,
            Alert.validated_by_admin,
            Alert.source_ip,
            Alert.protocol,
            Alert.alert_type,
        )
        .filter(Alert.timestamp >= bounds.start_utc, Alert.timestamp < bounds.end_utc)
        .all()
    )
    total = critical = blocked = pending = 0
    sources: set[str] = set()
    by_severity: Dict[str, int] = {}
    by_protocol: Dict[str, int] = {}
    by_type: Dict[str, int] = {}
    by_hour = {
        h: {"hour": f"{h:02d}:00", "hour_index": h, "total": 0, "critical": 0, "blocked": 0}
        for h in range(24)
    }
    for ts, sev, is_blocked, validated, src, proto, atype in rows:
        sev_key = (sev or "normal").strip().lower()
        is_crit = sev_key in _CRITICAL_SEVERITIES
        total += 1
        if is_crit:
            critical += 1
        if is_blocked:
            blocked += 1
        if (not is_blocked) and (not validated):
            pending += 1
        if src:
            sources.add(src)
        by_severity[sev_key] = by_severity.get(sev_key, 0) + 1
        proto_key = (proto or "UNKNOWN").upper()
        by_protocol[proto_key] = by_protocol.get(proto_key, 0) + 1
        type_key = atype or "Inconnu"
        by_type[type_key] = by_type.get(type_key, 0) + 1
        if ts is not None:
            aware = ts.replace(tzinfo=timezone.utc) if ts.tzinfo is None else ts.astimezone(timezone.utc)
            bucket = by_hour[aware.astimezone(tz).hour]
            bucket["total"] += 1
            if is_crit:
                bucket["critical"] += 1
            if is_blocked:
                bucket["blocked"] += 1
    return {
        "date": bounds.date_from,
        "timezone": bounds.timezone,
        "period": bounds.to_dict(),
        "total": total,
        "critical": critical,
        "blocked": blocked,
        "pending": pending,
        "unique_sources": len(sources),
        "by_severity": by_severity,
        "by_protocol": [
            {"protocol": key, "count": count}
            for key, count in sorted(by_protocol.items(), key=lambda item: (-item[1], item[0]))
        ],
        "by_type": [
            {"type": key, "count": count}
            for key, count in sorted(by_type.items(), key=lambda item: (-item[1], item[0]))[:10]
        ],
        "by_hour": [by_hour[h] for h in range(24)],
    }


@router.get("/stats/history", summary="Récupérer la moyenne des occurrences d'attaques par minute")
def get_alerts_history(
    date_value: Optional[str] = Query(None, alias="date"),
    period: Optional[str] = Query(None, max_length=20),
    date_from: Optional[str] = Query(None, alias="from"),
    date_to: Optional[str] = Query(None, alias="to"),
    db: Session = Depends(get_db),
):
    """
    Exclut la gravité 'normal/low/info' pour cibler uniquement le trafic hostile,
    puis calcule la moyenne des événements minute par minute.
    Sans paramètre de période : 3 heures glissantes (comportement historique).
    Avec période : bornes locales du site, minute affichée dans le fuseau du site.
    """
    bounds = _resolve_period_or_400(db, date_value, period, date_from, date_to)
    tz_name = bounds.timezone if bounds is not None else site_timezone_name(db)
    tz = get_zone(tz_name)
    if bounds is not None:
        start_utc = bounds.start_utc
        end_utc = bounds.end_utc
    else:
        start_utc = datetime.utcnow() - timedelta(hours=3)
        end_utc = None

    query = db.query(Alert.timestamp, Alert.source_ip).filter(
        Alert.timestamp >= start_utc,
        Alert.severity.isnot(None),
        func.lower(Alert.severity) != "normal",
        func.lower(Alert.severity) != "low",
        func.lower(Alert.severity) != "info",
    )
    if end_utc is not None:
        query = query.filter(Alert.timestamp < end_utc)

    buckets: Dict[str, Dict[str, Any]] = {}
    for ts, src in query.all():
        if ts is None:
            continue
        aware = ts.replace(tzinfo=timezone.utc) if ts.tzinfo is None else ts.astimezone(timezone.utc)
        minute = aware.astimezone(tz).strftime("%H:%M")
        entry = buckets.setdefault(minute, {"total": 0, "attackers": set()})
        entry["total"] += 1
        if src:
            entry["attackers"].add(src)

    history = []
    for minute_block in sorted(buckets):
        entry = buckets[minute_block]
        unique_attackers = len(entry["attackers"])
        moyenne = round(entry["total"] / unique_attackers, 2) if unique_attackers > 0 else entry["total"]
        history.append({"time": minute_block, "Moyenne d'Attaques": moyenne})
    return history


# ---------------------------------------------------------------------------
# Recherche et groupement d'alertes (Backend V2) - ajouts rétro-compatibles
# ---------------------------------------------------------------------------

_ALLOWED_PROTOCOLS = {"TCP", "UDP", "ICMP", "UNKNOWN"}
_ALLOWED_SEVERITIES = {"normal", "warning", "critique", "tres_critique"}
_ALLOWED_STATUSES = {"blocked", "pending", "unblocked"}
_ALLOWED_GROUP_BY = {"ip", "protocol", "severity", "type"}
_SEVERITY_RANK = {"normal": 1, "warning": 2, "critique": 3, "tres_critique": 4}
_RANK_SEVERITY = {v: k for k, v in _SEVERITY_RANK.items()}


def _parse_iso_dt(value: str, field_name: str) -> datetime:
    """Parse une date ISO et la ramène en UTC naïf (format stocké en base)."""
    try:
        raw = value.strip()
        if raw.endswith("Z"):
            raw = raw[:-1] + "+00:00"
        dt = datetime.fromisoformat(raw)
    except ValueError:
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
            detail=f"Paramètre '{field_name}' invalide (format ISO 8601 attendu).",
        )
    if dt.tzinfo is not None:
        dt = dt.astimezone(timezone.utc).replace(tzinfo=None)
    return dt


def _build_alert_filters(
    ip: Optional[str],
    protocol: Optional[str],
    severity: Optional[str],
    status_filter: Optional[str],
    alert_type: Optional[str],
    since: Optional[str],
    until: Optional[str],
    q: Optional[str],
    period_bounds: Optional[PeriodBounds] = None,
) -> list:
    """Valide les filtres (énumérations strictes) et retourne les conditions SQL."""
    conditions = []
    if ip is not None:
        ip = ip.strip()
        if not ip or len(ip) > 45:
            raise HTTPException(status_code=400, detail="Paramètre 'ip' invalide.")
        conditions.append(Alert.source_ip == ip)
    if protocol is not None:
        proto = protocol.strip().upper()
        if proto not in _ALLOWED_PROTOCOLS:
            raise HTTPException(
                status_code=400,
                detail=f"Paramètre 'protocol' invalide (valeurs: {sorted(_ALLOWED_PROTOCOLS)}).",
            )
        conditions.append(Alert.protocol == proto)
    if severity is not None:
        sev = severity.strip().lower()
        if sev not in _ALLOWED_SEVERITIES:
            raise HTTPException(
                status_code=400,
                detail=f"Paramètre 'severity' invalide (valeurs: {sorted(_ALLOWED_SEVERITIES)}).",
            )
        conditions.append(Alert.severity == sev)
    if status_filter is not None:
        st = status_filter.strip().lower()
        if st not in _ALLOWED_STATUSES:
            raise HTTPException(
                status_code=400,
                detail=f"Paramètre 'status' invalide (valeurs: {sorted(_ALLOWED_STATUSES)}).",
            )
        if st == "blocked":
            conditions.append(Alert.is_blocked == True)  # noqa: E712
        elif st == "pending":
            conditions.append(Alert.is_blocked == False)  # noqa: E712
            conditions.append(Alert.decision == "pending")
        else:  # unblocked
            conditions.append(Alert.is_blocked == False)  # noqa: E712
            conditions.append(or_(Alert.decision.is_(None), Alert.decision != "pending"))
    if alert_type is not None:
        at = alert_type.strip()
        if not at or len(at) > 100:
            raise HTTPException(status_code=400, detail="Paramètre 'alert_type' invalide.")
        conditions.append(Alert.alert_type == at)
    if since is not None:
        conditions.append(Alert.timestamp >= _parse_iso_dt(since, "since"))
    if until is not None:
        conditions.append(Alert.timestamp <= _parse_iso_dt(until, "until"))
    if q is not None:
        term = q.strip()
        if len(term) > 200:
            raise HTTPException(status_code=400, detail="Paramètre 'q' trop long (200 max).")
        if term:
            like = f"%{term}%"
            conditions.append(or_(
                Alert.description.ilike(like),
                Alert.source_ip.ilike(like),
                Alert.destination_ip.ilike(like),
                Alert.alert_type.ilike(like),
            ))
    if period_bounds is not None:
        conditions.append(Alert.timestamp >= period_bounds.start_utc)
        conditions.append(Alert.timestamp < period_bounds.end_utc)
    return conditions


def _alert_to_history_dict(alert: Alert) -> Dict[str, Any]:
    """Même forme que /alerts/history."""
    if alert.timestamp:
        if isinstance(alert.timestamp, str):
            formatted_timestamp = alert.timestamp.replace(" ", "T")
        else:
            formatted_timestamp = alert.timestamp.isoformat()
    else:
        formatted_timestamp = None
    return {
        "id": alert.id,
        "source_ip": alert.source_ip,
        "destination_ip": alert.destination_ip,
        "source_port": alert.source_port,
        "destination_port": alert.destination_port,
        "protocol": alert.protocol,
        "alert_type": alert.alert_type,
        "description": alert.description,
        "is_blocked": alert.is_blocked,
        "is_manual_block": alert.is_manual_block,
        "validated_by_admin": alert.validated_by_admin,
        "severity": alert.severity,
        "event_count": alert.event_count if hasattr(alert, "event_count") else 1,
        "timestamp": formatted_timestamp,
    }


def _iso(value: Any) -> Optional[str]:
    if value is None:
        return None
    if isinstance(value, str):
        return value.replace(" ", "T")
    try:
        return value.isoformat()
    except Exception:
        return str(value)


@router.get("/search", summary="Recherche filtrée et paginée des alertes")
def search_alerts(
    limit: int = Query(50, ge=1, le=500),
    offset: int = Query(0, ge=0),
    ip: Optional[str] = Query(None, max_length=45),
    protocol: Optional[str] = Query(None, max_length=10),
    severity: Optional[str] = Query(None, max_length=20),
    status: Optional[str] = Query(None, max_length=20),
    alert_type: Optional[str] = Query(None, max_length=100),
    since: Optional[str] = Query(None),
    until: Optional[str] = Query(None),
    q: Optional[str] = Query(None, max_length=200),
    date_value: Optional[str] = Query(None, alias="date"),
    period: Optional[str] = Query(None, max_length=20),
    date_from: Optional[str] = Query(None, alias="from"),
    date_to: Optional[str] = Query(None, alias="to"),
    db: Session = Depends(get_db),
    current_user: User = Depends(require_permission("alerts.view")),
) -> Dict[str, Any]:
    """Retourne {items, total, limit, offset}. Filtres validés, SQL paramétré."""
    bounds = _resolve_period_or_400(db, date_value, period, date_from, date_to)
    conditions = _build_alert_filters(
        ip, protocol, severity, status, alert_type, since, until, q, bounds
    )
    try:
        base = db.query(Alert)
        if conditions:
            base = base.filter(*conditions)
        total = base.order_by(None).count()
        rows = (
            base.order_by(Alert.timestamp.desc(), Alert.id.desc())
            .offset(offset)
            .limit(limit)
            .all()
        )
        return {
            "items": [_alert_to_history_dict(a) for a in rows],
            "total": int(total),
            "limit": limit,
            "offset": offset,
            "period": bounds.to_dict() if bounds is not None else None,
        }
    except HTTPException:
        raise
    except Exception as exc:
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail=f"Erreur lors de la recherche des alertes : {exc}",
        )


@router.get("/grouped", summary="Alertes groupées par IP, protocole, sévérité ou type")
def grouped_alerts(
    by: str = Query("ip"),
    limit: int = Query(50, ge=1, le=500),
    offset: int = Query(0, ge=0),
    ip: Optional[str] = Query(None, max_length=45),
    protocol: Optional[str] = Query(None, max_length=10),
    severity: Optional[str] = Query(None, max_length=20),
    status: Optional[str] = Query(None, max_length=20),
    alert_type: Optional[str] = Query(None, max_length=100),
    since: Optional[str] = Query(None),
    until: Optional[str] = Query(None),
    q: Optional[str] = Query(None, max_length=200),
    date_value: Optional[str] = Query(None, alias="date"),
    period: Optional[str] = Query(None, max_length=20),
    date_from: Optional[str] = Query(None, alias="from"),
    date_to: Optional[str] = Query(None, alias="to"),
    db: Session = Depends(get_db),
    current_user: User = Depends(require_permission("alerts.view")),
) -> Dict[str, Any]:
    """Retourne {groups, total_groups, total_alerts} via un seul GROUP BY SQL."""
    by_key = by.strip().lower()
    if by_key not in _ALLOWED_GROUP_BY:
        raise HTTPException(
            status_code=400,
            detail=f"Paramètre 'by' invalide (valeurs: {sorted(_ALLOWED_GROUP_BY)}).",
        )
    bounds = _resolve_period_or_400(db, date_value, period, date_from, date_to)
    conditions = _build_alert_filters(
        ip, protocol, severity, status, alert_type, since, until, q, bounds
    )
    sev_rank = case(
        (Alert.severity == "tres_critique", 4),
        (Alert.severity == "critique", 3),
        (Alert.severity == "warning", 2),
        (Alert.severity == "normal", 1),
        else_=0,
    )
    try:
        if by_key == "ip":
            # GROUP BY (source_ip, protocol) : un seul SELECT, agrégation finale en Python.
            qy = db.query(
                Alert.source_ip.label("source_ip"),
                Alert.protocol.label("protocol"),
                func.count(Alert.id).label("cnt"),
                func.min(Alert.timestamp).label("first_seen"),
                func.max(Alert.timestamp).label("last_seen"),
                func.max(sev_rank).label("max_rank"),
                func.sum(case((Alert.is_blocked == True, 1), else_=0)).label("blocked_cnt"),  # noqa: E712
                func.sum(case(
                    ((Alert.is_blocked == False) & (Alert.decision == "pending"), 1),  # noqa: E712
                    else_=0,
                )).label("pending_cnt"),
            )
            if conditions:
                qy = qy.filter(*conditions)
            rows = qy.group_by(Alert.source_ip, Alert.protocol).all()

            merged: Dict[str, Dict[str, Any]] = {}
            for r in rows:
                g = merged.get(r.source_ip)
                if g is None:
                    g = {
                        "source_ip": r.source_ip,
                        "count": 0,
                        "protocols": {},
                        "max_severity": "normal",
                        "max_rank": 0,
                        "first_seen": r.first_seen,
                        "last_seen": r.last_seen,
                        "blocked": False,
                        "pending": False,
                    }
                    merged[r.source_ip] = g
                g["count"] += int(r.cnt)
                g["protocols"][r.protocol] = int(r.cnt)
                if (r.max_rank or 0) > g["max_rank"]:
                    g["max_rank"] = int(r.max_rank or 0)
                if r.first_seen is not None and (g["first_seen"] is None or r.first_seen < g["first_seen"]):
                    g["first_seen"] = r.first_seen
                if r.last_seen is not None and (g["last_seen"] is None or r.last_seen > g["last_seen"]):
                    g["last_seen"] = r.last_seen
                if int(r.blocked_cnt or 0) > 0:
                    g["blocked"] = True
                if int(r.pending_cnt or 0) > 0:
                    g["pending"] = True

            groups = []
            for g in merged.values():
                g["max_severity"] = _RANK_SEVERITY.get(g.pop("max_rank"), "normal")
                g["first_seen"] = _iso(g["first_seen"])
                g["last_seen"] = _iso(g["last_seen"])
                groups.append(g)
            total_alerts = sum(g["count"] for g in groups)
            total_groups = len(groups)
            groups.sort(key=lambda g: (-g["count"], g["source_ip"]))
            return {
                "groups": groups[offset: offset + limit],
                "total_groups": total_groups,
                "total_alerts": total_alerts,
            }

        key_col = {
            "protocol": Alert.protocol,
            "severity": Alert.severity,
            "type": Alert.alert_type,
        }[by_key]
        qy = db.query(
            key_col.label("key"),
            func.count(Alert.id).label("cnt"),
            func.min(Alert.timestamp).label("first_seen"),
            func.max(Alert.timestamp).label("last_seen"),
            func.max(sev_rank).label("max_rank"),
        )
        if conditions:
            qy = qy.filter(*conditions)
        rows = qy.group_by(key_col).all()
        groups = [
            {
                "key": r.key,
                "count": int(r.cnt),
                "max_severity": _RANK_SEVERITY.get(int(r.max_rank or 0), "normal"),
                "first_seen": _iso(r.first_seen),
                "last_seen": _iso(r.last_seen),
            }
            for r in rows
        ]
        total_alerts = sum(g["count"] for g in groups)
        total_groups = len(groups)
        groups.sort(key=lambda g: (-g["count"], str(g["key"])))
        return {
            "groups": groups[offset: offset + limit],
            "total_groups": total_groups,
            "total_alerts": total_alerts,
        }
    except HTTPException:
        raise
    except Exception as exc:
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail=f"Erreur lors du groupement des alertes : {exc}",
        )
