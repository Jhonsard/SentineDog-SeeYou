"""Endpoints de pilotage du moteur d'acquisition réseau (sniffer + processeur)."""
from typing import Optional

from fastapi import APIRouter, Depends, HTTPException, Request, status
from sqlalchemy.orm import Session

from app.core.config import settings
from app.core.dependencies import get_current_admin_user, get_db
from app.core.network_iface import validate_iface
from app.db.models import Site, User
from app.engine.controller import EngineController

router = APIRouter(prefix="/engine", tags=["Moteur de capture"])


def _get_engine(request: Request) -> EngineController:
    engine = getattr(request.app.state, "engine", None)
    if engine is None:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="Le moteur de capture n'est pas initialisé.",
        )
    return engine


def _selected_interface(db: Session) -> Optional[str]:
    """Interface choisie explicitement par l'administrateur (table sites)."""
    site = db.query(Site).order_by(Site.id.asc()).first()
    if site is None or not (site.network_interface or "").strip():
        return None
    return site.network_interface.strip()


@router.get("/status", summary="État du moteur de capture réseau")
async def engine_status(
    request: Request,
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_admin_user),
) -> dict:
    engine = _get_engine(request)
    result = engine.status()
    selected = _selected_interface(db)
    result["selected_interface"] = selected
    result["interface_ready"] = bool(selected and validate_iface(selected))
    return result


@router.post("/sniffer/start", summary="Armer la capture réseau (démarre le sniffer)")
async def start_sniffer(
    request: Request,
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_admin_user),
) -> dict:
    selected = _selected_interface(db)
    if not selected:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="Aucune interface réseau sélectionnée par l'administrateur. Sélectionnez une interface via POST /api/v1/interface/select.",
        )
    if not validate_iface(selected):
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail=f"L'interface sélectionnée ({selected}) n'est pas détectée ou n'est pas active.",
        )
    settings.NETWORK_INTERFACE = selected
    result = await _get_engine(request).start_sniffer()
    if not result.get("started"):
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail=f"Impossible d'armer la capture sur l'interface {selected}.",
        )
    return result


@router.post("/sniffer/stop", summary="Désarmer la capture réseau")
async def stop_sniffer(
    request: Request,
    current_user: User = Depends(get_current_admin_user),
) -> dict:
    result = await _get_engine(request).stop_sniffer()
    # L'agent IA ne peut pas rester actif sans moteur de capture.
    try:
        from app.api.endpoints.ai import _ai_service
        if getattr(_ai_service, "ai_mode_enabled", False):
            _ai_service.set_mode(ai_mode_enabled=False)
    except Exception:
        pass
    return result
