"""Endpoints de sélection dynamique de l'interface réseau."""
from fastapi import APIRouter, Depends, HTTPException, status
from pydantic import BaseModel

from app.core.dependencies import get_current_admin_user, get_current_active_user
from app.db.models import User
from app.core.network_iface import detect_interfaces, validate_iface
from app.core.config import settings
from app.services.audit_service import record_audit

logger = __import__("logging").getLogger("ids_ips.interface")

router = APIRouter(prefix="/interface", tags=["Interface réseau"])


class IfaceSelection(BaseModel):
    name: str


@router.get("/list", summary="Liste des interfaces détectées (lecture)")
async def list_interfaces(
    current_user: User = Depends(get_current_active_user),
) -> dict:
    """Retourne les interfaces réseau détectées et l'interface configurée."""
    ifaces = []
    for info in detect_interfaces():
        ifaces.append({
            "name": info.name,
            "operstate": info.operstate,
            "mac": info.mac,
            "ipv4": info.ipv4,
        })

    return {
        "interfaces": ifaces,
        "current": settings.NETWORK_INTERFACE,
    }


@router.post("/select", summary="Sélectionne l'interface réseau active (admin)")
async def select_interface(
    payload: IfaceSelection,
    current_user: User = Depends(get_current_admin_user),
) -> dict:
    """
    Change l'interface de capture.

    Le changement est appliqué immédiatement et centralisé.
    """
    # 1. Détection + validation
    available = detect_interfaces()
    names = {info.name for info in available}

    if payload.name not in names:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=f"L'interface {payload.name} n'est pas détectée.",
        )

    target = None
    for info in available:
        if info.name == payload.name:
            target = info
            break

    if target is None or target.operstate.lower() in ("down",):
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=f"L'interface {payload.name} est indisponible.",
        )

    # 2. Mise à jour immédiate
    old_iface = settings.NETWORK_INTERFACE

    if not validate_iface(payload.name):
        logger.error(
            "Validation échouée pour l'interface %s.",
            payload.name,
        )
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=f"L'interface {payload.name} n'est pas utilisable.",
        )

    settings.NETWORK_INTERFACE = payload.name

    # Enregistrement dans le journal d'audit
    await record_audit(
        "interface",
        f"Changement d'interface : {old_iface} → {payload.name}",
        current_user.username,
    )

    return {
        "changed": True,
        "old": old_iface,
        "new": payload.name,
        "validated": True,
    }
