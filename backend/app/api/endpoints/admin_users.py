"""Gestion des analystes, demandes d'accès et journal d'audit (administrateur)."""
from __future__ import annotations

import csv
import io
import json
import logging
import threading
import time
import unicodedata
from datetime import datetime, timedelta, timezone
from typing import Any, Optional

from fastapi import APIRouter, Depends, HTTPException, Query, Request, status
from fastapi.responses import Response
from pydantic import BaseModel, EmailStr, Field
from sqlalchemy import func, or_
from sqlalchemy.orm import Session

from app.core.auth_utils import (
    generate_temp_password,
    get_password_hash,
    validate_password_policy,
)
from app.core.config import settings
from app.core.dependencies import get_db
from app.core.permissions import (
    ANALYST_ALLOWED_PERMISSIONS,
    ANALYST_DEFAULT_PERMISSIONS,
    normalize_role,
    parse_permissions,
    require_admin_capability,
    sanitize_permissions,
)
from app.db.models import AccessRequest, AuditLog, PasswordResetToken, Site, User
from app.services.audit_service import record_audit
from app.services.email_service import email_service

logger = logging.getLogger("ids_ips.admin_users")

analysts_router = APIRouter(prefix="/analysts", tags=["Gestion des analystes"])
access_router = APIRouter(prefix="/access-requests", tags=["Demandes d'accès"])
audit_router = APIRouter(prefix="/audit-logs", tags=["Journal d'audit"])


# --------------------------------------------------------------------------
# Schémas de requête
# --------------------------------------------------------------------------
class AnalystCreate(BaseModel):
    full_name: str = Field(..., min_length=2, max_length=120)
    email: EmailStr
    telephone: str = Field(..., min_length=3, max_length=30)


class AnalystUpdate(BaseModel):
    full_name: Optional[str] = Field(default=None, min_length=2, max_length=120)
    email: Optional[EmailStr] = None
    telephone: Optional[str] = Field(default=None, min_length=3, max_length=30)


class AnalystActiveUpdate(BaseModel):
    is_active: bool


class AnalystBulkUpdate(BaseModel):
    ids: list[int] = Field(..., min_length=1, max_length=200)
    is_active: bool


class AnalystPermissionsUpdate(BaseModel):
    permissions: list[str] = Field(default_factory=list)


class AccessRequestCreate(BaseModel):
    full_name: str = Field(..., min_length=2, max_length=120)
    email: EmailStr
    telephone: str = Field(..., min_length=3, max_length=30)
    reason: Optional[str] = Field(default=None, max_length=1000)


class AccessRequestDecision(BaseModel):
    reason: Optional[str] = Field(default=None, max_length=300)


# --------------------------------------------------------------------------
# Utilitaires
# --------------------------------------------------------------------------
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


def _site_id_of(db: Session, current_user: User) -> Optional[int]:
    """Site de l'administrateur courant (isolation par site, D1)."""
    if getattr(current_user, "site_id", None):
        return int(current_user.site_id)
    site = db.query(Site).order_by(Site.id.asc()).first()
    return int(site.id) if site is not None else None


def _site_name_of(db: Session, site_id: Optional[int]) -> Optional[str]:
    if not site_id:
        return None
    site = db.get(Site, site_id)
    return site.name if site is not None else None


def _audit(
    db: Session,
    actor: str,
    action: str,
    target: Optional[str] = None,
    detail: Optional[str] = None,
    ip_address: Optional[str] = None,
) -> None:
    record_audit(db, actor, action, target=target, detail=detail, ip_address=ip_address)


def _make_username(db: Session, full_name: str) -> str:
    normalized = (
        unicodedata.normalize("NFKD", full_name)
        .encode("ascii", "ignore")
        .decode("ascii")
        .lower()
    )
    parts = [part for part in "".join(
        ch if ch.isalnum() else " " for ch in normalized
    ).split() if part]
    base = ".".join(parts) or "analyst"
    base = base[:40].strip(".")
    if len(base) < 3:
        base = f"{base or 'analyst'}.user"
    candidate = base
    suffix = 2
    while db.query(User).filter(func.lower(User.username) == candidate.lower()).first():
        candidate = f"{base}{suffix}"
        suffix += 1
    return candidate


def _status_of(user: User) -> str:
    if not user.is_active:
        return "disabled"
    locked_until = _as_utc(getattr(user, "locked_until", None))
    if locked_until is not None and locked_until > _now_utc():
        return "locked"
    if getattr(user, "must_change_password", False):
        return "pending_password"
    return "active"


def _serialize_analyst(user: User) -> dict[str, Any]:
    return {
        "id": user.id,
        "username": user.username,
        "full_name": user.full_name,
        "email": user.email,
        "telephone": getattr(user, "telephone", None),
        "nom_site": getattr(user, "nom_site", None),
        "site_id": getattr(user, "site_id", None),
        "role": normalize_role(user.role),
        "is_active": bool(user.is_active),
        "status": _status_of(user),
        "permissions": parse_permissions(getattr(user, "permissions", None)),
        "must_change_password": bool(getattr(user, "must_change_password", False)),
        "last_login": _iso(getattr(user, "last_login", None)),
        "created_at": _iso(getattr(user, "created_at", None)),
        "password_expires_at": _iso(getattr(user, "password_expires_at", None)),
        "locked_until": _iso(getattr(user, "locked_until", None)),
    }


def _get_analyst_or_refuse(db: Session, analyst_id: int, site_id: Optional[int] = None) -> User:
    user = db.get(User, analyst_id)
    if user is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Analyste introuvable.")
    if site_id is not None and getattr(user, "site_id", None) != site_id:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Analyste introuvable.")
    role = normalize_role(user.role)
    if role == "admin":
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Impossible de modifier un compte administrateur depuis cette page.",
        )
    if role != "analyst":
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Ce compte n'est pas un compte analyste.",
        )
    return user


def _send_credentials(
    *,
    email: str,
    username: str,
    temp_password: str,
    full_name: Optional[str],
) -> bool:
    """Tentative d'envoi non bloquante des identifiants. Un échec n'empêche rien."""
    try:
        return bool(
            email_service.send_account_credentials_email(
                to_email=email,
                username=username,
                temp_password=temp_password,
                full_name=full_name,
                role_label="analyste",
                expires_hours=int(settings.TEMP_PASSWORD_VALIDITY_HOURS),
            )
        )
    except Exception as exc:  # pragma: no cover - dépend de SMTP
        logger.warning("Envoi des identifiants impossible : %s", exc.__class__.__name__)
        return False


def _check_email_unique(db: Session, email_value: str, exclude_id: Optional[int] = None) -> None:
    query = db.query(User).filter(func.lower(User.email) == email_value.lower())
    if exclude_id is not None:
        query = query.filter(User.id != exclude_id)
    if query.first() is not None:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="Cet e-mail est déjà enregistré.",
        )


# --------------------------------------------------------------------------
# Analystes
# --------------------------------------------------------------------------
@analysts_router.get("", summary="Lister les analystes (paginé, recherche, filtre, tri)")
def list_analysts(
    search: Optional[str] = Query(default=None, max_length=120),
    status_filter: Optional[str] = Query(default=None, alias="status", pattern="^(active|disabled|locked|pending_password)$"),
    sort: str = Query(default="created_at", pattern="^(full_name|username|email|created_at|last_login|is_active)$"),
    order: str = Query(default="desc", pattern="^(asc|desc)$"),
    limit: int = Query(default=20, ge=1, le=100),
    offset: int = Query(default=0, ge=0),
    db: Session = Depends(get_db),
    current_user: User = Depends(require_admin_capability("admin.manage_analysts")),
) -> dict[str, Any]:
    site_id = _site_id_of(db, current_user)
    base = db.query(User).filter(~User.role.in_(["admin"]))
    if site_id is not None:
        base = base.filter(User.site_id == site_id)
    if search and search.strip():
        term = f"%{search.strip()}%"
        base = base.filter(
            or_(
                User.full_name.ilike(term),
                User.username.ilike(term),
                User.email.ilike(term),
            )
        )
    rows = base.all()
    serialized = [_serialize_analyst(user) for user in rows]
    if status_filter:
        serialized = [item for item in serialized if item["status"] == status_filter]

    reverse = order == "desc"

    def sort_key(item: dict[str, Any]):
        value = item.get(sort)
        if sort == "is_active":
            return (1 if item["is_active"] else 0, item["id"])
        if value is None:
            return (0, "" if sort != "last_login" else "")
        return (1, str(value))

    serialized.sort(key=sort_key, reverse=reverse)
    total = len(serialized)
    return {
        "items": serialized[offset: offset + limit],
        "total": total,
        "limit": limit,
        "offset": offset,
    }


@analysts_router.get("/export", summary="Exporter la liste des analystes (CSV ou JSON, sans champ sensible)")
def export_analysts(
    format: str = Query(default="csv", pattern="^(csv|json)$"),
    db: Session = Depends(get_db),
    current_user: User = Depends(require_admin_capability("admin.manage_analysts")),
) -> Response:
    site_id = _site_id_of(db, current_user)
    base = db.query(User).filter(~User.role.in_(["admin"]))
    if site_id is not None:
        base = base.filter(User.site_id == site_id)
    rows = base.order_by(User.username.asc()).all()
    allowed_fields = (
        "username",
        "full_name",
        "email",
        "telephone",
        "role",
        "status",
        "is_active",
        "created_at",
        "last_login",
    )
    items = []
    for user in rows:
        full = _serialize_analyst(user)
        items.append({field: full.get(field) for field in allowed_fields})

    if format == "json":
        payload = json.dumps(
            {"metadata": {"generated_at": _now_utc().isoformat(), "generated_by": current_user.username, "format_version": "1.0"}, "analysts": items},
            ensure_ascii=False,
            indent=2,
        )
        return Response(
            content=payload,
            media_type="application/json; charset=utf-8",
            headers={"Content-Disposition": 'attachment; filename="analystes.json"'},
        )

    buffer = io.StringIO()
    writer = csv.writer(buffer, delimiter=";")
    writer.writerow(list(allowed_fields))
    for item in items:
        writer.writerow(["" if item.get(field) is None else item.get(field) for field in allowed_fields])
    return Response(
        content="\ufeff" + buffer.getvalue(),
        media_type="text/csv; charset=utf-8",
        headers={"Content-Disposition": 'attachment; filename="analystes.csv"'},
    )


@analysts_router.post("", status_code=status.HTTP_201_CREATED, summary="Créer un analyste (identifiants générés)")
def create_analyst(
    payload: AnalystCreate,
    request: Request,
    db: Session = Depends(get_db),
    current_user: User = Depends(require_admin_capability("admin.manage_analysts")),
) -> dict[str, Any]:
    email_value = str(payload.email).strip().lower()
    _check_email_unique(db, email_value)
    site_id = _site_id_of(db, current_user)
    username = _make_username(db, payload.full_name)
    temp_password = generate_temp_password()
    user = User(
        username=username,
        full_name=payload.full_name.strip(),
        email=email_value,
        telephone=payload.telephone.strip(),
        site_id=site_id,
        nom_site=_site_name_of(db, site_id),
        hashed_password=get_password_hash(temp_password),
        role="analyst",
        is_active=True,
        permissions=json.dumps(list(ANALYST_DEFAULT_PERMISSIONS)),
        must_change_password=True,
        password_expires_at=_now_utc() + timedelta(hours=int(settings.TEMP_PASSWORD_VALIDITY_HOURS)),
        failed_login_attempts=0,
        token_version=0,
    )
    db.add(user)
    db.commit()
    db.refresh(user)
    _audit(
        db,
        current_user.username,
        "analyst_created",
        target=user.username,
        detail=f"Compte analyste cree pour {email_value}",
        ip_address=_client_ip(request),
    )
    email_sent = _send_credentials(
        email=email_value,
        username=user.username,
        temp_password=temp_password,
        full_name=user.full_name,
    )
    return {
        "analyst": _serialize_analyst(user),
        "username": user.username,
        "initial_password": temp_password,
        "email_sent": email_sent,
    }


@analysts_router.post("/bulk", summary="Activer ou désactiver plusieurs analystes")
def bulk_update_analysts(
    payload: AnalystBulkUpdate,
    request: Request,
    db: Session = Depends(get_db),
    current_user: User = Depends(require_admin_capability("admin.manage_analysts")),
) -> dict[str, Any]:
    updated = 0
    skipped = 0
    site_id = _site_id_of(db, current_user)
    for analyst_id in payload.ids:
        user = db.get(User, analyst_id)
        if user is None or normalize_role(user.role) != "analyst":
            skipped += 1
            continue
        if site_id is not None and getattr(user, "site_id", None) != site_id:
            skipped += 1
            continue
        user.is_active = bool(payload.is_active)
        if not payload.is_active:
            user.token_version = int(getattr(user, "token_version", 0) or 0) + 1
        updated += 1
    db.commit()
    _audit(
        db,
        current_user.username,
        "analysts_bulk_updated",
        target=",".join(str(i) for i in payload.ids),
        detail=f"is_active={payload.is_active}, maj={updated}, ignores={skipped}",
        ip_address=_client_ip(request),
    )
    return {"updated": updated, "skipped": skipped}


@analysts_router.get("/{analyst_id}", summary="Fiche détaillée d'un analyste et actions récentes")
def get_analyst(
    analyst_id: int,
    db: Session = Depends(get_db),
    current_user: User = Depends(require_admin_capability("admin.manage_analysts")),
) -> dict[str, Any]:
    site_id = _site_id_of(db, current_user)
    user = _get_analyst_or_refuse(db, analyst_id, site_id)
    username = user.username
    actions_query = db.query(AuditLog).filter(
        or_(AuditLog.target == username, AuditLog.actor == username)
    )
    if site_id is not None:
        actions_query = actions_query.filter(AuditLog.site_id == site_id)
    actions = actions_query.order_by(AuditLog.timestamp.desc()).limit(30).all()
    return {
        "analyst": _serialize_analyst(user),
        "permissions": parse_permissions(getattr(user, "permissions", None)),
        "available_permissions": list(ANALYST_ALLOWED_PERMISSIONS),
        "default_permissions": list(ANALYST_DEFAULT_PERMISSIONS),
        "recent_actions": [
            {
                "id": action.id,
                "timestamp": _iso(action.timestamp),
                "actor": action.actor,
                "action": action.action,
                "target": action.target,
                "detail": action.detail,
                "ip_address": getattr(action, "ip_address", None),
            }
            for action in actions
        ],
    }


@analysts_router.put("/{analyst_id}", summary="Modifier les informations d'un analyste")
def update_analyst(
    analyst_id: int,
    payload: AnalystUpdate,
    request: Request,
    db: Session = Depends(get_db),
    current_user: User = Depends(require_admin_capability("admin.manage_analysts")),
) -> dict[str, Any]:
    site_id = _site_id_of(db, current_user)
    user = _get_analyst_or_refuse(db, analyst_id, site_id)
    if payload.email is not None:
        email_value = str(payload.email).strip().lower()
        _check_email_unique(db, email_value, exclude_id=user.id)
        user.email = email_value
    if payload.full_name is not None:
        user.full_name = payload.full_name.strip()
    if payload.telephone is not None:
        user.telephone = payload.telephone.strip()
    db.commit()
    db.refresh(user)
    _audit(db, current_user.username, "analyst_updated", target=user.username, ip_address=_client_ip(request))
    return {"analyst": _serialize_analyst(user)}


@analysts_router.patch("/{analyst_id}/active", summary="Activer ou désactiver un analyste")
def set_analyst_active(
    analyst_id: int,
    payload: AnalystActiveUpdate,
    request: Request,
    db: Session = Depends(get_db),
    current_user: User = Depends(require_admin_capability("admin.manage_analysts")),
) -> dict[str, Any]:
    site_id = _site_id_of(db, current_user)
    user = _get_analyst_or_refuse(db, analyst_id, site_id)
    user.is_active = bool(payload.is_active)
    if not user.is_active:
        # Déconnexion immédiate : les jetons en cours deviennent invalides.
        user.token_version = int(getattr(user, "token_version", 0) or 0) + 1
    db.commit()
    db.refresh(user)
    _audit(
        db,
        current_user.username,
        "analyst_activated" if user.is_active else "analyst_deactivated",
        target=user.username,
        ip_address=_client_ip(request),
    )
    return {"analyst": _serialize_analyst(user)}


@analysts_router.delete("/{analyst_id}", summary="Supprimer un compte analyste")
def delete_analyst(
    analyst_id: int,
    request: Request,
    db: Session = Depends(get_db),
    current_user: User = Depends(require_admin_capability("admin.manage_analysts")),
) -> dict[str, Any]:
    site_id = _site_id_of(db, current_user)
    user = _get_analyst_or_refuse(db, analyst_id, site_id)
    username = user.username
    db.query(PasswordResetToken).filter(PasswordResetToken.user_id == user.id).delete()
    db.delete(user)
    db.commit()
    _audit(db, current_user.username, "analyst_deleted", target=username, ip_address=_client_ip(request))
    return {"message": f"Le compte analyste « {username} » a été supprimé."}


@analysts_router.post("/{analyst_id}/reset-password", summary="Réinitialiser le mot de passe d'un analyste")
def reset_analyst_password(
    analyst_id: int,
    request: Request,
    db: Session = Depends(get_db),
    current_user: User = Depends(require_admin_capability("admin.manage_analysts")),
) -> dict[str, Any]:
    site_id = _site_id_of(db, current_user)
    user = _get_analyst_or_refuse(db, analyst_id, site_id)
    temp_password = generate_temp_password()
    user.hashed_password = get_password_hash(temp_password)
    user.must_change_password = True
    user.password_expires_at = _now_utc() + timedelta(hours=int(settings.TEMP_PASSWORD_VALIDITY_HOURS))
    user.token_version = int(getattr(user, "token_version", 0) or 0) + 1
    user.failed_login_attempts = 0
    user.locked_until = None
    db.commit()
    db.refresh(user)
    _audit(db, current_user.username, "analyst_password_reset", target=user.username, ip_address=_client_ip(request))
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


@analysts_router.post("/{analyst_id}/revoke-sessions", summary="Révoquer les sessions d'un analyste")
def revoke_analyst_sessions(
    analyst_id: int,
    request: Request,
    db: Session = Depends(get_db),
    current_user: User = Depends(require_admin_capability("admin.manage_analysts")),
) -> dict[str, Any]:
    site_id = _site_id_of(db, current_user)
    user = _get_analyst_or_refuse(db, analyst_id, site_id)
    user.token_version = int(getattr(user, "token_version", 0) or 0) + 1
    db.commit()
    _audit(db, current_user.username, "analyst_sessions_revoked", target=user.username, ip_address=_client_ip(request))
    return {"message": "Les sessions actives de cet analyste ont été révoquées."}


@analysts_router.post("/{analyst_id}/unlock", summary="Déverrouiller un analyste")
def unlock_analyst(
    analyst_id: int,
    request: Request,
    db: Session = Depends(get_db),
    current_user: User = Depends(require_admin_capability("admin.manage_analysts")),
) -> dict[str, Any]:
    site_id = _site_id_of(db, current_user)
    user = _get_analyst_or_refuse(db, analyst_id, site_id)
    user.failed_login_attempts = 0
    user.locked_until = None
    db.commit()
    db.refresh(user)
    _audit(db, current_user.username, "analyst_unlocked", target=user.username, ip_address=_client_ip(request))
    return {"analyst": _serialize_analyst(user)}


@analysts_router.patch("/{analyst_id}/permissions", summary="Modifier les permissions fines d'un analyste")
def update_analyst_permissions(
    analyst_id: int,
    payload: AnalystPermissionsUpdate,
    request: Request,
    db: Session = Depends(get_db),
    current_user: User = Depends(require_admin_capability("admin.manage_analysts")),
) -> dict[str, Any]:
    site_id = _site_id_of(db, current_user)
    user = _get_analyst_or_refuse(db, analyst_id, site_id)
    cleaned = sanitize_permissions(payload.permissions)
    user.permissions = json.dumps(cleaned)
    db.commit()
    db.refresh(user)
    _audit(
        db,
        current_user.username,
        "analyst_permissions_updated",
        target=user.username,
        detail=",".join(cleaned) or "aucune",
        ip_address=_client_ip(request),
    )
    return {"analyst": _serialize_analyst(user), "permissions": cleaned}


# --------------------------------------------------------------------------
# Demandes d'accès
# --------------------------------------------------------------------------
_rate_lock = threading.Lock()
_rate_buckets: dict[str, list[float]] = {}
_ACCESS_RATE_WINDOW_SECONDS = 600
_ACCESS_RATE_MAX = 5


def _check_access_rate(ip_address: str) -> None:
    now = time.time()
    with _rate_lock:
        bucket = [stamp for stamp in _rate_buckets.get(ip_address, []) if now - stamp < _ACCESS_RATE_WINDOW_SECONDS]
        if len(bucket) >= _ACCESS_RATE_MAX:
            raise HTTPException(
                status_code=status.HTTP_429_TOO_MANY_REQUESTS,
                detail="Trop de demandes. Réessayez dans quelques minutes.",
            )
        bucket.append(now)
        _rate_buckets[ip_address] = bucket


@access_router.post("", status_code=status.HTTP_202_ACCEPTED, summary="Soumettre une demande d'accès analyste (public)")
def submit_access_request(
    payload: AccessRequestCreate,
    request: Request,
    db: Session = Depends(get_db),
) -> dict[str, str]:
    """Enregistre une demande d'accès. Ne crée JAMAIS de compte."""
    client_ip = _client_ip(request)
    _check_access_rate(client_ip)

    email_value = str(payload.email).strip().lower()
    default_site = db.query(Site).order_by(Site.id.asc()).first()
    row = AccessRequest(
        full_name=payload.full_name.strip(),
        email=email_value,
        phone=payload.telephone.strip(),
        reason=(payload.reason or "").strip() or None,
        status="pending",
        site_id=default_site.id if default_site is not None else None,
    )
    db.add(row)
    db.commit()
    db.refresh(row)
    _audit(db, email_value, "access_request_submitted", target=f"request#{row.id}", ip_address=client_ip)

    # Notification unique et non bloquante (SMTP peut être indisponible).
    try:
        email_service.send_access_request_notification(
            payload.full_name.strip(),
            email_value,
            payload.telephone.strip(),
            row.reason,
        )
    except Exception:
        pass

    # Réponse identique que l'e-mail corresponde ou non à un compte existant.
    return {"message": "Votre demande d'accès a été transmise à l'administrateur."}


@access_router.get("", summary="Lister les demandes d'accès")
def list_access_requests(
    status_filter: Optional[str] = Query(default=None, alias="status", pattern="^(pending|accepted|rejected)$"),
    limit: int = Query(default=50, ge=1, le=200),
    offset: int = Query(default=0, ge=0),
    db: Session = Depends(get_db),
    current_user: User = Depends(require_admin_capability("admin.access_requests")),
) -> dict[str, Any]:
    site_id = _site_id_of(db, current_user)
    query = db.query(AccessRequest)
    if site_id is not None:
        query = query.filter(AccessRequest.site_id == site_id)
    if status_filter:
        query = query.filter(AccessRequest.status == status_filter)
    total = query.count()
    rows = (
        query.order_by(AccessRequest.created_at.desc())
        .offset(offset)
        .limit(limit)
        .all()
    )
    return {
        "items": [
            {
                "id": row.id,
                "full_name": row.full_name,
                "email": row.email,
                "phone": row.phone,
                "reason": row.reason,
                "status": row.status,
                "created_at": _iso(row.created_at),
                "decided_by": row.decided_by,
                "decided_at": _iso(row.decided_at),
                "decision_reason": row.decision_reason,
            }
            for row in rows
        ],
        "total": total,
        "limit": limit,
        "offset": offset,
    }


def _decide_access_request(
    db: Session,
    request: Request,
    request_id: int,
    new_status: str,
    reason: Optional[str],
    admin: User,
) -> dict[str, Any]:
    row = db.get(AccessRequest, request_id)
    if row is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Demande d'accès introuvable.")
    site_id = _site_id_of(db, admin)
    if site_id is not None and getattr(row, "site_id", None) != site_id:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Demande d'accès introuvable.")
    row.status = new_status
    row.decided_by = admin.username
    row.decided_at = _now_utc()
    row.decision_reason = (reason or "").strip() or None
    db.commit()
    db.refresh(row)
    _audit(
        db,
        admin.username,
        "access_request_accepted" if new_status == "accepted" else "access_request_rejected",
        target=f"request#{row.id}",
        detail=row.decision_reason,
        ip_address=_client_ip(request),
    )
    return {
        "id": row.id,
        "status": row.status,
        "decided_by": row.decided_by,
        "decided_at": _iso(row.decided_at),
    }


@access_router.post("/{request_id}/accept", summary="Accepter une demande d'accès")
def accept_access_request(
    request_id: int,
    request: Request,
    payload: Optional[AccessRequestDecision] = None,
    db: Session = Depends(get_db),
    current_user: User = Depends(require_admin_capability("admin.access_requests")),
) -> dict[str, Any]:
    return _decide_access_request(db, request, request_id, "accepted", payload.reason if payload else None, current_user)


@access_router.post("/{request_id}/reject", summary="Refuser une demande d'accès")
def reject_access_request(
    request_id: int,
    request: Request,
    payload: Optional[AccessRequestDecision] = None,
    db: Session = Depends(get_db),
    current_user: User = Depends(require_admin_capability("admin.access_requests")),
) -> dict[str, Any]:
    return _decide_access_request(db, request, request_id, "rejected", payload.reason if payload else None, current_user)


# --------------------------------------------------------------------------
# Journal d'audit
# --------------------------------------------------------------------------
@audit_router.get("", summary="Consulter le journal d'audit (filtrable)")
def list_audit_logs(
    actor: Optional[str] = Query(default=None, max_length=100),
    action: Optional[str] = Query(default=None, max_length=120),
    since: Optional[str] = Query(default=None),
    until: Optional[str] = Query(default=None),
    limit: int = Query(default=50, ge=1, le=200),
    offset: int = Query(default=0, ge=0),
    db: Session = Depends(get_db),
    current_user: User = Depends(require_admin_capability("admin.audit_view")),
) -> dict[str, Any]:
    site_id = _site_id_of(db, current_user)
    query = db.query(AuditLog)
    if site_id is not None:
        query = query.filter(AuditLog.site_id == site_id)
    if actor and actor.strip():
        query = query.filter(AuditLog.actor.ilike(f"%{actor.strip()}%"))
    if action and action.strip():
        query = query.filter(AuditLog.action.ilike(f"%{action.strip()}%"))

    def parse_dt(value: str, name: str) -> datetime:
        try:
            raw = value.strip().replace("Z", "+00:00")
            parsed = datetime.fromisoformat(raw)
        except ValueError:
            raise HTTPException(status_code=422, detail=f"Paramètre '{name}' invalide.")
        if parsed.tzinfo is not None:
            parsed = parsed.astimezone(timezone.utc).replace(tzinfo=None)
        return parsed

    if since:
        query = query.filter(AuditLog.timestamp >= parse_dt(since, "since"))
    if until:
        query = query.filter(AuditLog.timestamp <= parse_dt(until, "until"))

    total = query.count()
    rows = (
        query.order_by(AuditLog.timestamp.desc(), AuditLog.id.desc())
        .offset(offset)
        .limit(limit)
        .all()
    )
    return {
        "items": [
            {
                "id": row.id,
                "timestamp": _iso(row.timestamp),
                "actor": row.actor,
                "action": row.action,
                "target": row.target,
                "detail": row.detail,
                "ip_address": getattr(row, "ip_address", None),
            }
            for row in rows
        ],
        "total": total,
        "limit": limit,
        "offset": offset,
    }
