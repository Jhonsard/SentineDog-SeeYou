"""Utilitaires d'identité de site : normalisation, sérialisation, renommage."""
from __future__ import annotations

import unicodedata
from typing import Any, Dict, Optional

from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

SITE_NAME_MIN = 2
SITE_NAME_MAX = 120


class SiteNameError(ValueError):
    """Erreur de nom de site, convertible en HTTPException."""

    def __init__(self, message: str, status_code: int = 400) -> None:
        super().__init__(message)
        self.status_code = status_code


def normalize_site_name(name: Optional[str]) -> str:
    """Forme canonique : NFKC, accents retirés, espaces réduits, casse pliée."""
    text = unicodedata.normalize("NFKC", name or "")
    text = "".join(
        ch for ch in unicodedata.normalize("NFKD", text) if not unicodedata.combining(ch)
    )
    text = " ".join(text.strip().split())
    return text.casefold()


def clean_site_name(name: Optional[str]) -> str:
    """Nom affiché : NFKC, espaces réduits, sans changer la casse ni les accents."""
    text = unicodedata.normalize("NFKC", name or "")
    text = " ".join(text.strip().split())
    if len(text) < SITE_NAME_MIN or len(text) > SITE_NAME_MAX:
        raise SiteNameError(
            f"Le nom du site doit contenir entre {SITE_NAME_MIN} et {SITE_NAME_MAX} caractères.",
            422,
        )
    return text


def site_to_dict(site, is_primary_admin: Optional[bool] = None) -> Dict[str, Any]:
    data: Dict[str, Any] = {
        "id": site.id,
        "name": site.name,
        "timezone": site.timezone or "Africa/Lubumbashi",
        "created_at": site.created_at.isoformat() if getattr(site, "created_at", None) else None,
        "updated_at": site.updated_at.isoformat() if getattr(site, "updated_at", None) else None,
    }
    if is_primary_admin is not None:
        data["is_primary_admin"] = bool(is_primary_admin)
    return data


def rename_site(db: Session, site, raw_name: Optional[str]) -> Any:
    """Valide et applique un nouveau nom de site (unicité normalisée).

    Met aussi à jour le miroir ``users.nom_site`` pour tous les comptes du site.
    Lève ``SiteNameError`` (409 en cas de doublon). Ne commit pas.
    """
    from app.db.models import Site, User

    new_name = clean_site_name(raw_name)
    normalized = normalize_site_name(new_name)
    if not normalized:
        raise SiteNameError("Le nom du site est invalide.", 422)
    conflict = (
        db.query(Site)
        .filter(Site.name_normalized == normalized, Site.id != site.id)
        .first()
    )
    if conflict is not None:
        raise SiteNameError("Ce nom de site est déjà utilisé.", 409)
    site.name = new_name
    site.name_normalized = normalized
    try:
        db.flush()
    except IntegrityError:
        db.rollback()
        raise SiteNameError("Ce nom de site est déjà utilisé.", 409)
    db.query(User).filter(User.site_id == site.id).update(
        {User.nom_site: new_name}, synchronize_session=False
    )
    return site
