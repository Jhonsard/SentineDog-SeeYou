from fastapi import APIRouter, Depends, HTTPException, status, WebSocket, WebSocketDisconnect, Query
from sqlalchemy.orm import Session
from sqlalchemy import func, case, or_
from typing import Dict, Any, List, Optional
from datetime import datetime, timedelta, timezone

from app.core.dependencies import get_db
from app.core.permissions import require_permission
from app.db.models import Alert, User, BlockedRule
from app.engine.firewall import firewall_manager
from app.services.websocket_manager import websocket_manager
from app.services.threat_detector import threat_detector
from app.core.auth_utils import authenticate_websocket, get_user_from_ws_token, validate_websocket_origin
from app.core.jwt_manager import jwt_key_manager

router = APIRouter(prefix="/alerts", tags=["Alertes & Pare-feu"])

@router.get("/banned-hosts", summary="Récupérer la liste des hôtes actuellement bloqués (toutes sources)")
async def get_banned_hosts(
    db: Session = Depends(get_db),
    current_user: User = Depends(require_permission("alerts.view"))
) -> List[Dict[str, Any]]:
    try:
        result = []

        # 1. Récupérer les alertes bloquées (source: MANUAL / AI / AUTO_SCORE via Alert)
        banned_alerts = db.query(Alert).filter(Alert.is_blocked == True).order_by(Alert.timestamp.desc()).all()
        for alert in banned_alerts:
            result.append({
                "id": alert.id,
                "source_ip": alert.source_ip,
                "alert_type": alert.alert_type,
                "timestamp_block": alert.timestamp.isoformat() if alert.timestamp else None,
                "reason": f"Bloqué via Console (ID #{alert.id})",
                "source": "ALERT"
            })

        # 2. Récupérer les règles de blocage actives (source: AUTO_SCORE, AI, MANUAL, MCP via MitigationService)
        blocked_rules = db.query(BlockedRule).filter(BlockedRule.status == "ACTIVE").order_by(BlockedRule.created_at.desc()).all()
        for rule in blocked_rules:
            # Éviter les doublons si l'IP est déjà dans les alertes
            if not any(r["source_ip"] == rule.ip_address for r in result):
                result.append({
                    "id": rule.id,
                    "source_ip": rule.ip_address,
                    "alert_type": rule.reason or "Règle de blocage",
                    "timestamp_block": rule.created_at.isoformat() if rule.created_at else None,
                    "reason": f"{rule.source} - {rule.reason or 'Sans motif'}",
                    "source": rule.source
                })

        # Trier par timestamp décroissant
        result.sort(key=lambda x: x["timestamp_block"] or "", reverse=True)
        return result
    except Exception as e:
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail=f"Erreur lors de la récupération des hôtes bannis: {str(e)}"
        )

@router.get("/history", summary="Récupérer l'historique global des alertes")
async def get_alerts_log_history(
    limit: int = 100,
    db: Session = Depends(get_db),
    current_user: User = Depends(require_permission("alerts.view"))
) -> List[Dict[str, Any]]:
    """
    Extrait l'historique permanent et formate le timestamp pour éviter le bug Invalid Date sur le client.
    """
    try:
        history = db.query(Alert).order_by(Alert.timestamp.desc()).limit(limit).all()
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
        return result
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

@router.get("/stats/history", summary="Récupérer la moyenne des occurrences d'attaques par minute")
def get_alerts_history(db: Session = Depends(get_db)):
    """
    Exclut la gravité 'normal/low/info' pour cibler uniquement le trafic hostile, 
    puis calcule la moyenne des événements minute par minute.
    """
    time_limit = datetime.utcnow() - timedelta(hours=3)
    
    results = (
        db.query(
            func.strftime("%H:%M", Alert.timestamp, "localtime").label("minute_block"),
            func.count(Alert.id).label("total_alerts"),
            func.count(func.distinct(Alert.source_ip)).label("unique_attackers")
        )
        .filter(Alert.timestamp >= time_limit)
        .filter(
            Alert.severity.isnot(None),
            func.lower(Alert.severity) != "normal",
            func.lower(Alert.severity) != "low",
            func.lower(Alert.severity) != "info"
        )
        .group_by("minute_block")
        .order_by("minute_block")
        .all()
    )
    
    history = []
    for minute_block, total_alerts, unique_attackers in results:
        # Calcul de la moyenne des occurrences par minute d'attaque
        moyenne = round(total_alerts / unique_attackers, 2) if unique_attackers > 0 else total_alerts
        history.append({
            "time": minute_block,
            "Moyenne d'Attaques": moyenne
        })
        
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
    db: Session = Depends(get_db),
    current_user: User = Depends(require_permission("alerts.view")),
) -> Dict[str, Any]:
    """Retourne {items, total, limit, offset}. Filtres validés, SQL paramétré."""
    conditions = _build_alert_filters(ip, protocol, severity, status, alert_type, since, until, q)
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
    conditions = _build_alert_filters(ip, protocol, severity, status, alert_type, since, until, q)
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
