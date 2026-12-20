"""Identité centralisée du site : lecture publique, lecture connectée, renommage.

D10 : seul l'administrateur principal peut modifier le nom du site.
"""
from __future__ import annotations

from typing import Any, Dict, Optional

from fastapi import APIRouter, Depends, HTTPException, Request, status
from pydantic import BaseModel
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from app.core.config import settings
from app.core.dependencies import get_current_active_user, get_current_primary_admin, get_db
from app.core.permissions import normalize_role
from app.core.site_utils import (
    SITE_NAME_MAX,
    SiteNameError,
    clean_site_name,
    normalize_site_name,
    rename_site,
    site_to_dict,
)
from app.db.models import Site, User
from app.services.audit_service import record_audit

router = APIRouter(prefix="/site", tags=["Site"])


class SiteUpdateRequest(BaseModel):
    name: str


def _client_ip(request: Request) -> str:
    return request.client.host if request.client else "unknown"


def get_or_create_default_site(db: Session) -> Site:
    """Retourne le site unique ; le crée avec les valeurs par défaut s'il manque."""
    site = db.query(Site).order_by(Site.id.asc()).first()
    if site is not None:
        return site
    default_name = clean_site_name("Site principal")
    site = Site(
        name=default_name,
        name_normalized=normalize_site_name(default_name),
        timezone=getattr(settings, "SITE_TIMEZONE", "Africa/Lubumbashi") or "Africa/Lubumbashi",
    )
    db.add(site)
    try:
        db.commit()
    except IntegrityError:
        db.rollback()
        site = db.query(Site).order_by(Site.id.asc()).first()
        if site is None:
            raise HTTPException(
                status_code=status.HTTP_409_CONFLICT,
                detail="Impossible d'initialiser le site.",
            )
        return site
    db.refresh(site)
    return site


@router.get("/public", summary="Nom public du site (page de connexion)")
def get_public_site(db: Session = Depends(get_db)) -> Dict[str, Any]:
    site = get_or_create_default_site(db)
    return {"name": site.name, "timezone": site.timezone or "Africa/Lubumbashi"}


@router.get("", summary="Informations du site de l'utilisateur connecté")
def get_site(
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_active_user),
) -> Dict[str, Any]:
    site: Optional[Site] = None
    if getattr(current_user, "site_id", None):
        site = db.get(Site, current_user.site_id)
    if site is None:
        site = get_or_create_default_site(db)
    is_primary = (
        normalize_role(getattr(current_user, "role", None)) == "admin"
        and bool(getattr(current_user, "is_primary", False))
    )
    return site_to_dict(site, is_primary_admin=is_primary)


@router.put("", summary="Renommer le site (administrateur principal uniquement)")
def update_site(
    payload: SiteUpdateRequest,
    request: Request,
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_primary_admin),
) -> Dict[str, Any]:
    site: Optional[Site] = None
    if getattr(current_user, "site_id", None):
        site = db.get(Site, current_user.site_id)
    if site is None:
        site = get_or_create_default_site(db)
    previous_name = site.name
    try:
        rename_site(db, site, payload.name)
    except SiteNameError as exc:
        raise HTTPException(status_code=exc.status_code, detail=str(exc))
    db.commit()
    db.refresh(site)
    record_audit(
        db,
        current_user.username,
        "site_renamed",
        target=previous_name,
        detail=f"Nouveau nom : {site.name}",
        ip_address=_client_ip(request),
        site_id=site.id,
    )
    return site_to_dict(site, is_primary_admin=True)
