from datetime import datetime, timezone
from typing import Optional, List, Dict, Any
from fastapi import APIRouter, Depends, HTTPException, status, Query

from app.core.dependencies import get_db
from app.core.permissions import require_permission
from app.db.models import User
from app.services.mitigation_service import (
    mitigation_service,
    MitigationError,
    SOURCE_AUTO_SCORE,
    SOURCE_AI,
    SOURCE_MANUAL,
    SOURCE_MCP,
    STATUS_ACTIVE,
    STATUS_A_REVOIR,
    STATUS_CONFIRMED,
    STATUS_DEBLOQUE,
)
from app.core.engine_state import engine_state
from app.services.websocket_manager import websocket_manager

router = APIRouter(prefix="/mitigations", tags=["Mitigations"])


@router.get("", summary="Lister les règles de mitigation (filtre optionnel ?status=pending)")
async def list_mitigations(
    status: Optional[str] = Query(None, description="Filtrer par statut (PENDING, ACTIVE, CANCELLED, EXPIRED)"),
    current_user: User = Depends(require_permission("blocks.manage")),
) -> List[Dict[str, Any]]:
    return await mitigation_service.list_rules(status=status)


@router.post("/request", summary="Demander un blocage d'IP")
async def request_block(
    ip: str,
    source: str,
    reason: str,
    score: Optional[int] = None,
    alert_id: Optional[int] = None,
    current_user: User = Depends(require_permission("blocks.manage")),
) -> Dict[str, Any]:
    actor = current_user.username
    try:
        rule = await mitigation_service.request_block(
            ip=ip, source=source, reason=reason, score=score, alert_id=alert_id, actor=actor
        )
    except (ValueError, MitigationError) as exc:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(exc))
    if rule["status"] == "PENDING":
        await websocket_manager.broadcast({
            "type": "mitigation_pending",
            "rule": rule,
            "actor": actor,
        })
    else:
        await websocket_manager.broadcast({
            "type": "mitigation_updated",
            "rule": rule,
            "actor": actor,
        })
    return rule


@router.post("/{rule_id}/validate", summary="Valider une règle PENDING (passe en ACTIVE)")
async def validate_mitigation(
    rule_id: int,
    current_user: User = Depends(require_permission("blocks.manage")),
) -> Dict[str, Any]:
    actor = current_user.username
    try:
        rule = await mitigation_service.validate(rule_id=rule_id, actor=actor)
    except (ValueError, MitigationError) as exc:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(exc))
    await websocket_manager.broadcast({
        "type": "mitigation_updated",
        "rule": rule,
        "actor": actor,
    })
    return rule


@router.post("/{rule_id}/cancel", summary="Annuler une règle (passe en CANCELLED et lève le blocage)")
async def cancel_mitigation(
    rule_id: int,
    current_user: User = Depends(require_permission("blocks.manage")),
) -> Dict[str, Any]:
    actor = current_user.username
    try:
        rule = await mitigation_service.cancel(rule_id=rule_id, actor=actor)
    except (ValueError, MitigationError) as exc:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(exc))
    await websocket_manager.broadcast({
        "type": "mitigation_updated",
        "rule": rule,
        "actor": actor,
    })
    return rule


@router.get("/status", summary="État du moteur (EngineState)")
async def mitigation_status(
    current_user: User = Depends(require_permission("blocks.manage")),
) -> Dict[str, Any]:
    return engine_state.snapshot()


@router.get("/review/pending", summary="Lister les règles en attente de revue (A_REVOIR)")
async def list_review_pending(
    current_user: User = Depends(require_permission("blocks.manage")),
) -> List[Dict[str, Any]]:
    """Lister les règles de blocage automatiques en attente de revue humaine."""
    rules = await mitigation_service.list_rules(status=STATUS_ACTIVE)
    # Filtrer celles avec review_status A_REVOIR
    pending = [r for r in rules if r.get("review_status") == STATUS_A_REVOIR]
    return pending


@router.post("/review/confirm/{rule_id}", summary="Confirmer une règle A_REVOIR")
async def confirm_review(
    rule_id: int,
    current_user: User = Depends(require_permission("blocks.manage")),
) -> Dict[str, Any]:
    """Confirmer une règle qui était en A_REVOIR : elle devient CONFIRME et reste ACTIVE."""
    try:
        rule = await mitigation_service.confirm_review(rule_id=rule_id, actor=current_user.username)
        await websocket_manager.broadcast({
            "type": "mitigation_updated",
            "rule": rule,
            "actor": current_user.username,
        })
        return rule
    except (ValueError, MitigationError) as exc:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(exc))


@router.post("/review/deblock/{rule_id}", summary="Débloquer une règle A_REVOIR")
async def deblock_review(
    rule_id: int,
    current_user: User = Depends(require_permission("blocks.manage")),
) -> Dict[str, Any]:
    """Débloquer une règle A_REVOIR : elle passe en DEBLOQUE et le blocage iptables est levé."""
    try:
        # cancel() lève le blocage iptables et passe review_status A_REVOIR -> DEBLOQUE.
        rule = await mitigation_service.cancel(rule_id=rule_id, actor=current_user.username)
        await websocket_manager.broadcast({
            "type": "mitigation_updated",
            "rule": rule,
            "actor": current_user.username,
        })
        return rule
    except (ValueError, MitigationError) as exc:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(exc))
