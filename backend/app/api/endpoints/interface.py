"""Endpoints de sélection dynamique de l'interface réseau.

Source de vérité : `settings.NETWORK_INTERFACE` (mémoire) + table `sites.network_interface`
(persistance). Le moteur de capture est le seul consommateur de l'interface :
tout changement est propagé réellement au sniffer, et la confirmation renvoyée
au frontend porte l'interface effectivement en cours d'utilisation.
"""
import asyncio
import logging
from typing import Optional

from fastapi import APIRouter, Depends, HTTPException, Request, status
from pydantic import BaseModel
from sqlalchemy.orm import Session

from app.core.dependencies import get_current_admin_user, get_current_active_user, get_db
from app.db.models import User, Site
from app.core.network_iface import detect_interfaces, validate_iface
from app.core.config import settings
from app.services.audit_service import record_audit

logger = logging.getLogger("ids_ips.interface")

router = APIRouter(prefix="/interface", tags=["Interface réseau"])


class IfaceSelection(BaseModel):
    name: str


def _persist_iface(db: Session, iface: str) -> None:
    """Enregistre l'interface dans la table `sites` (premier site du déploiement)."""
    site = db.query(Site).order_by(Site.id.asc()).first()
    if site is not None:
        site.network_interface = iface
        db.commit()


def _live_interface(request) -> Optional[str]:
    """Interface réellement utilisée par le moteur de capture en ce moment."""
    engine_ctl = getattr(request.app.state, "engine", None)
    sniffer = getattr(engine_ctl, "sniffer", None) if engine_ctl else None
    return getattr(sniffer, "interface", None)


@router.get("/list", summary="Liste des interfaces détectées (lecture)")
async def list_interfaces(
    request: Request,
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_active_user),
) -> dict:
    """Retourne les interfaces détectées, la valeur configurée et celle réelle du moteur."""
    ifaces = []
    for info in detect_interfaces():
        ifaces.append({
            "name": info.name,
            "operstate": info.operstate,
            "mac": info.mac,
            "ipv4": info.ipv4,
        })

    live = _live_interface(request)
    return {
        "interfaces": ifaces,
        "configured": settings.NETWORK_INTERFACE,
        "current": live or settings.NETWORK_INTERFACE,
        "engine_running": bool(getattr(request.app.state, "engine", None)),
    }


@router.post("/select", summary="Sélectionne l'interface réseau active (admin)")
async def select_interface(
    payload: IfaceSelection,
    request: Request,
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_admin_user),
) -> dict:
    """
    Change l'interface de capture de bout en bout :
    validation → configuration → persistance → propagation au moteur → confirmation réelle.
    """
    # 1. Détection + validation stricte
    available = detect_interfaces()
    target = next((info for info in available if info.name == payload.name), None)
    if target is None:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=f"L'interface {payload.name} n'est pas détectée.",
        )
    if target.operstate.lower() == "down" or not validate_iface(payload.name):
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=f"L'interface {payload.name} est indisponible ou non utilisable.",
        )

    old_iface = settings.NETWORK_INTERFACE
    if old_iface == payload.name:
        # Selection explicite par l'admin : on persiste pour que le moteur
        # sache que cette interface a bien ete choisie (meme si deja configuree).
        try:
            _persist_iface(db, payload.name)
        except Exception as exc:
            logger.warning("Persistance de l'interface impossible : %s", exc)
        record_audit(
            db,
            current_user.username,
            "interface_changed",
            target=payload.name,
            detail=f"Selection de l'interface : {payload.name} (confirmee)",
            ip_address=request.client.host if request.client else None,
        )
        return {"changed": False, "interface": payload.name, "confirmed": True}

    # 2. Mise à jour de la configuration mémoire
    settings.NETWORK_INTERFACE = payload.name

    # 3. Persistance (redémarrage)
    try:
        _persist_iface(db, payload.name)
    except Exception as exc:
        logger.warning("Persistance de l'interface impossible : %s", exc)

    # 4. Propagation réelle au moteur de capture
    result: dict = {"changed": True, "old": old_iface, "new": payload.name}
    try:
        engine_ctl = getattr(request.app.state, "engine", None)
        if engine_ctl is not None:
            switch = await engine_ctl.switch_interface(payload.name)
            confirmed = bool(switch.get("switched"))
            # L'interface effective après commutation : le moteur peut conserver
            # l'ancienne interface si la nouvelle est rejetée (droits, état).
            effective = switch.get("interface") or payload.name
            if not confirmed:
                # Cohérence mémoire + persistance : on reste sur l'interface réelle du moteur.
                settings.NETWORK_INTERFACE = effective
                try:
                    _persist_iface(db, effective)
                except Exception:
                    logger.warning("Restauration de la persistance interface impossible.", exc_info=True)
            elif effective != settings.NETWORK_INTERFACE:
                settings.NETWORK_INTERFACE = effective
            result.update({
                "confirmed": confirmed,
                "interface": effective,
                "sniffer_running": switch.get("sniffer_running", False),
            })
        else:
            result.update({"confirmed": True, "interface": payload.name, "sniffer_running": False})
    except Exception as exc:
        logger.warning("Propagation du changement d'interface au moteur impossible : %s", exc)
        result.update({"confirmed": False, "interface": old_iface, "sniffer_running": False})
        # Échec total : on restaure l'ancienne valeur (mémoire + persistance).
        settings.NETWORK_INTERFACE = old_iface
        try:
            _persist_iface(db, old_iface)
        except Exception:
            logger.warning("Restauration de la persistance interface impossible.", exc_info=True)

    # 5. Journalisation
    record_audit(
        db,
        current_user.username,
        "interface_changed",
        target=payload.name,
        detail=f"Changement d'interface : {old_iface} → {payload.name} (confirmé={result.get('confirmed')})",
        ip_address=request.client.host if request.client else None,
    )

    return result
