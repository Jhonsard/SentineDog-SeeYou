"""Gestion des administrateurs délégués (administrateur principal uniquement).

Un administrateur délégué est un compte ``role='admin'`` avec ``is_primary=False``,
rattaché au site de l'administrateur principal, doté de capacités explicites
(``permissions`` JSON, vide par défaut) et d'une date d'expiration optionnelle.
"""
from __future__ import annotations

import json
import logging
import unicodedata
from datetime import datetime, timedelta, timezone
from typing import Any, Optional

from fastapi import APIRouter, Depends, HTTPException, Request, status
from pydantic import BaseModel, EmailStr, Field
from sqlalchemy import func
from sqlalchemy.orm import Session

from app.core.auth_utils import generate_temp_password, get_password_hash
from app.core.config import settings
from app.core.dependencies import get_current_primary_admin, get_db
from app.core.permissions import (
    ADMIN_CAPABILITIES,
    normalize_role,
    parse_admin_capabilities,
    sanitize_admin_capabilities,
)
from app.db.models import PasswordResetToken, Site, User
from app.services.audit_service import record_audit
from app.services.email_service import email_service

logger = logging.getLogger("ids_ips.admins")

router = APIRouter(prefix="/admins", tags=["Administrateurs délégués"])

CAPABILITY_LABELS: dict[str, str] = {
    "admin.engine_control": "Pilotage du moteur (sniffer)",
    "admin.ai_control": "Contrôle de l'IA",
    "admin.keys_manage": "Clés JWT",
    "admin.email_configure": "Configuration e-mail",
    "admin.nodes_manage": "Gestion des nœuds",
    "admin.manage_analysts": "Gestion des analystes",
    "admin.access_requests": "Demandes d'accès",
    "admin.audit_view": "Journal d'audit",
}


class AdminDelegateCreate(BaseModel):
    full_name: str = Field(..., min_length=2, max_length=120)
    email: EmailStr
    telephone: Optional[str] = Field(default=None, max_length=30)
    capabilities: list[str] = Field(default_factory=list)
    access_expires_at: Optional[datetime] = None


class AdminDelegateUpdate(BaseModel):
    full_name: Optional[str] = Field(default=None, min_length=2, max_length=120)
    email: Optional[EmailStr] = None
    telephone: Optional[str] = Field(default=None, max_length=30)
    capabilities: Optional[list[str]] = None
    access_expires_at: Optional[datetime] = None


class AdminActiveUpdate(BaseModel):
    is_active: bool


def _now_utc() -> datetime:
    return datetime.now(timezone.utc)


def _as_utc(value: Optional[datetime]) -> Optional[datetime]:
    if value is None:
        return None
    if value.tzinfo is None:
        return value.replace(tzinfo=timezone.utc)
    return value.astimezone(timezone.utc)


def _iso(value: Optional[datetime]) -> Optional[str]:
    if value is None:
        return None
    return _as_utc(value).isoformat()


def _client_ip(request: Request) -> str:
    return request.client.host if request.client else "unknown"


def _audit(
    db: Session,
    actor: str,
    action: str,
    target: Optional[str] = None,
    detail: Optional[str] = None,
    ip_address: Optional[str] = None,
    site_id: Optional[int] = None,
) -> None:
    record_audit(
        db, actor, action, target=target, detail=detail, ip_address=ip_address, site_id=site_id
    )


def _resolve_site_id(db: Session, current_user: User) -> Optional[int]:
    if getattr(current_user, "site_id", None):
        return int(current_user.site_id)
    site = db.query(Site).order_by(Site.id.asc()).first()
    return int(site.id) if site is not None else None


def _site_name(db: Session, site_id: Optional[int]) -> Optional[str]:
    if not site_id:
        return None
    site = db.get(Site, site_id)
    return site.name if site is not None else None


def _status_of(user: User) -> str:
    if not user.is_active:
        return "disabled"
    locked_until = _as_utc(getattr(user, "locked_until", None))
    if locked_until is not None and locked_until > _now_utc():
        return "locked"
    expires_at = _as_utc(getattr(user, "access_expires_at", None))
    if expires_at is not None and expires_at <= _now_utc():
        return "expired"
    if getattr(user, "must_change_password", False):
        return "pending_password"
    return "active"


def _serialize_admin(user: User) -> dict[str, Any]:
    is_primary = bool(getattr(user, "is_primary", False))
    capabilities = (
        list(ADMIN_CAPABILITIES)
        if is_primary
        else parse_admin_capabilities(getattr(user, "permissions", None))
    )
    return {
        "id": user.id,
        "username": user.username,
        "full_name": user.full_name,
        "email": user.email,
        "telephone": getattr(user, "telephone", None),
        "role": normalize_role(user.role),
        "is_primary": is_primary,
        "site_id": getattr(user, "site_id", None),
        "is_active": bool(user.is_active),
        "status": _status_of(user),
        "capabilities": capabilities,
        "must_change_password": bool(getattr(user, "must_change_password", False)),
        "last_login": _iso(getattr(user, "last_login", None)),
        "created_at": _iso(getattr(user, "created_at", None)),
        "access_expires_at": _iso(getattr(user, "access_expires_at", None)),
    }


def _make_username(db: Session, full_name: str) -> str:
    normalized = (
        unicodedata.normalize("NFKD", full_name)
        .encode("ascii", "ignore")
        .decode("ascii")
        .lower()
    )
    parts = [
        part
        for part in "".join(ch if ch.isalnum() else " " for ch in normalized).split()
        if part
    ]
    base = ".".join(parts) or "admin"
    base = base[:40].strip(".")
    if len(base) < 3:
        base = f"{base or 'admin'}.user"
    candidate = base
    suffix = 2
    while db.query(User).filter(func.lower(User.username) == candidate.lower()).first():
        candidate = f"{base}{suffix}"
        suffix += 1
    return candidate


def _check_email_unique(db: Session, email_value: str, exclude_id: Optional[int] = None) -> None:
    query = db.query(User).filter(func.lower(User.email) == email_value.lower())
    if exclude_id is not None:
        query = query.filter(User.id != exclude_id)
    if query.first() is not None:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="Cet e-mail est déjà enregistré.",
        )


def _get_delegate_or_refuse(db: Session, admin_id: int, site_id: Optional[int]) -> User:
    user = db.get(User, admin_id)
    if user is None or normalize_role(user.role) != "admin":
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Administrateur délégué introuvable.",
        )
    if bool(getattr(user, "is_primary", False)):
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="L'administrateur principal ne peut pas être modifié depuis cette page.",
        )
    if site_id is not None and getattr(user, "site_id", None) != site_id:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Administrateur délégué introuvable.",
        )
    return user


def _validate_expiry(value: Optional[datetime]) -> Optional[datetime]:
    if value is None:
        return None
    expires = _as_utc(value)
    if expires is not None and expires <= _now_utc():
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
            detail="La date d'expiration doit être dans le futur.",
        )
    return expires


def _send_credentials(
    *,
    email: str,
    username: str,
    temp_password: str,
    full_name: Optional[str],
) -> bool:
    try:
        return bool(
            email_service.send_account_credentials_email(
                to_email=email,
                username=username,
                temp_password=temp_password,
                full_name=full_name,
                role_label="administrateur délégué",
                expires_hours=int(settings.TEMP_PASSWORD_VALIDITY_HOURS),
            )
        )
    except Exception as exc:  # pragma: no cover - dépend de SMTP
        logger.warning("Envoi des identifiants impossible : %s", exc.__class__.__name__)
        return False


@router.get("", summary="Lister les administrateurs délégués et les capacités disponibles")
def list_admins(
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_primary_admin),
) -> dict[str, Any]:
    site_id = _resolve_site_id(db, current_user)
    query = db.query(User).filter(User.role == "admin")
    if site_id is not None:
        query = query.filter(User.site_id == site_id)
    admins = query.order_by(User.id.asc()).all()
    primary = next((u for u in admins if bool(getattr(u, "is_primary", False))), None)
    delegates = [u for u in admins if not bool(getattr(u, "is_primary", False))]
    return {
        "primary": _serialize_admin(primary) if primary is not None else _serialize_admin(current_user),
        "items": [_serialize_admin(u) for u in delegates],
        "total": len(delegates),
        "capabilities": [
            {"key": key, "label": CAPABILITY_LABELS.get(key, key)} for key in ADMIN_CAPABILITIES
        ],
        "site_id": site_id,
    }


@router.post("", status_code=status.HTTP_201_CREATED, summary="Créer un administrateur délégué")
def create_admin_delegate(
    payload: AdminDelegateCreate,
    request: Request,
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_primary_admin),
) -> dict[str, Any]:
    site_id = _resolve_site_id(db, current_user)
    email_value = str(payload.email).strip().lower()
    _check_email_unique(db, email_value)
    expires_at = _validate_expiry(payload.access_expires_at)
    capabilities = sanitize_admin_capabilities(payload.capabilities)
    username = _make_username(db, payload.full_name)
    temp_password = generate_temp_password()
    user = User(
        username=username,
        full_name=payload.full_name.strip(),
        email=email_value,
        telephone=(payload.telephone or "").strip() or None,
        nom_site=_site_name(db, site_id),
        site_id=site_id,
        is_primary=False,
        hashed_password=get_password_hash(temp_password),
        role="admin",
        is_active=True,
        permissions=json.dumps(capabilities),
        must_change_password=True,
        password_expires_at=_now_utc() + timedelta(hours=int(settings.TEMP_PASSWORD_VALIDITY_HOURS)),
        access_expires_at=expires_at,
        failed_login_attempts=0,
        token_version=0,
    )
    db.add(user)
    db.commit()
    db.refresh(user)
    _audit(
        db,
        current_user.username,
        "admin_delegate_created",
        target=user.username,
        detail=f"Capacités : {', '.join(capabilities) or 'aucune'}",
        ip_address=_client_ip(request),
        site_id=site_id,
    )
    email_sent = _send_credentials(
        email=email_value,
        username=user.username,
        temp_password=temp_password,
        full_name=user.full_name,
    )
    return {
        "admin": _serialize_admin(user),
        "username": user.username,
        "initial_password": temp_password,
        "email_sent": email_sent,
    }


@router.put("/{admin_id}", summary="Modifier un administrateur délégué")
def update_admin_delegate(
    admin_id: int,
    payload: AdminDelegateUpdate,
    request: Request,
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_primary_admin),
) -> dict[str, Any]:
    site_id = _resolve_site_id(db, current_user)
    user = _get_delegate_or_refuse(db, admin_id, site_id)
    if payload.email is not None:
        email_value = str(payload.email).strip().lower()
        _check_email_unique(db, email_value, exclude_id=user.id)
        user.email = email_value
    if payload.full_name is not None:
        user.full_name = payload.full_name.strip()
    if payload.telephone is not None:
        user.telephone = payload.telephone.strip() or None
    if payload.capabilities is not None:
        user.permissions = json.dumps(sanitize_admin_capabilities(payload.capabilities))
    if "access_expires_at" in payload.model_fields_set:
        user.access_expires_at = _validate_expiry(payload.access_expires_at)
    db.commit()
    db.refresh(user)
    _audit(
        db,
        current_user.username,
        "admin_delegate_updated",
        target=user.username,
        ip_address=_client_ip(request),
        site_id=site_id,
    )
    return {"admin": _serialize_admin(user)}


@router.patch("/{admin_id}/active", summary="Activer ou désactiver un administrateur délégué")
def set_admin_delegate_active(
    admin_id: int,
    payload: AdminActiveUpdate,
    request: Request,
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_primary_admin),
) -> dict[str, Any]:
    site_id = _resolve_site_id(db, current_user)
    user = _get_delegate_or_refuse(db, admin_id, site_id)
    user.is_active = bool(payload.is_active)
    if not user.is_active:
        user.token_version = int(getattr(user, "token_version", 0) or 0) + 1
    db.commit()
    db.refresh(user)
    _audit(
        db,
        current_user.username,
        "admin_delegate_activated" if user.is_active else "admin_delegate_deactivated",
        target=user.username,
        ip_address=_client_ip(request),
        site_id=site_id,
    )
    return {"admin": _serialize_admin(user)}


@router.post("/{admin_id}/reset-password", summary="Réinitialiser le mot de passe d'un administrateur délégué")
def reset_admin_delegate_password(
    admin_id: int,
    request: Request,
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_primary_admin),
) -> dict[str, Any]:
    site_id = _resolve_site_id(db, current_user)
    user = _get_delegate_or_refuse(db, admin_id, site_id)
    temp_password = generate_temp_password()
    user.hashed_password = get_password_hash(temp_password)
    user.must_change_password = True
    user.password_expires_at = _now_utc() + timedelta(hours=int(settings.TEMP_PASSWORD_VALIDITY_HOURS))
    user.token_version = int(getattr(user, "token_version", 0) or 0) + 1
    user.failed_login_attempts = 0
    user.locked_until = None
    db.commit()
    db.refresh(user)
    _audit(
        db,
        current_user.username,
        "admin_delegate_password_reset",
        target=user.username,
        ip_address=_client_ip(request),
        site_id=site_id,
    )
    email_sent = _send_credentials(
        email=user.email,
        username=user.username,
        temp_password=temp_password,
        full_name=user.full_name,
    )
    return {
        "username": user.username,
        "initial_password": temp_password,
        "email_sent": email_sent,
    }


@router.delete("/{admin_id}", summary="Supprimer un administrateur délégué")
def delete_admin_delegate(
    admin_id: int,
    request: Request,
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_primary_admin),
) -> dict[str, Any]:
    site_id = _resolve_site_id(db, current_user)
    user = _get_delegate_or_refuse(db, admin_id, site_id)
    username = user.username
    db.query(PasswordResetToken).filter(PasswordResetToken.user_id == user.id).delete()
    db.delete(user)
    db.commit()
    _audit(
        db,
        current_user.username,
        "admin_delegate_deleted",
        target=username,
        ip_address=_client_ip(request),
        site_id=site_id,
    )
    return {"message": f"Le compte administrateur délégué « {username} » a été supprimé."}
