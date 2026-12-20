"""Catalogue et contrôle des permissions applicatives (rôles admin / analyste)."""
from __future__ import annotations

import json
from typing import Callable, Iterable, Optional

from fastapi import Depends, HTTPException, status
from sqlalchemy.orm import Session

from app.core.dependencies import get_current_active_user

# Capacités délégables à un administrateur délégué (rôle admin, is_primary=False).
ADMIN_CAPABILITIES: tuple[str, ...] = (
    "admin.engine_control",
    "admin.ai_control",
    "admin.keys_manage",
    "admin.email_configure",
    "admin.nodes_manage",
    "admin.manage_analysts",
    "admin.access_requests",
    "admin.audit_view",
)

# Catalogue fin des permissions accordables à un analyste.
ANALYST_DEFAULT_PERMISSIONS: tuple[str, ...] = (
    "alerts.view",
    "traffic.view",
    "history.view",
    "blocks.manage",
    "reports.generate",
    "reports.export_json",
    "ui.customize",
)
ANALYST_ALLOWED_PERMISSIONS: tuple[str, ...] = ANALYST_DEFAULT_PERMISSIONS
# Jamais accordables à un analyste : moteur, comptes, administration.
ANALYST_FORBIDDEN_PERMISSIONS: tuple[str, ...] = (
    "engine.control",
    "users.manage",
    "ai.manage",
    "keys.manage",
    "email.configure",
    "nodes.manage",
)


def normalize_role(role: Optional[str]) -> str:
    """Les anciens comptes 'user' sont traités comme analystes."""
    value = (role or "").strip().lower()
    if value == "admin":
        return "admin"
    if value in ("analyst", "user"):
        return "analyst"
    return value or "analyst"


def parse_permissions(raw: Optional[str]) -> list[str]:
    if not raw:
        return list(ANALYST_DEFAULT_PERMISSIONS)
    try:
        parsed = json.loads(raw)
        if isinstance(parsed, list):
            cleaned = [str(item) for item in parsed if str(item) in ANALYST_ALLOWED_PERMISSIONS]
            # Les permissions non accordables ne sont jamais prises en compte.
            return cleaned
    except (ValueError, TypeError):
        pass
    return list(ANALYST_DEFAULT_PERMISSIONS)


def sanitize_permissions(permissions: Iterable[str]) -> list[str]:
    result: list[str] = []
    for item in permissions:
        value = str(item).strip()
        if value in ANALYST_ALLOWED_PERMISSIONS and value not in result:
            result.append(value)
    return result


def parse_admin_capabilities(raw: Optional[str]) -> list[str]:
    """Capacités d'un administrateur délégué (aucune par défaut)."""
    if not raw:
        return []
    try:
        parsed = json.loads(raw)
        if isinstance(parsed, list):
            result: list[str] = []
            for item in parsed:
                value = str(item).strip()
                if value in ADMIN_CAPABILITIES and value not in result:
                    result.append(value)
            return result
    except (ValueError, TypeError):
        pass
    return []


def sanitize_admin_capabilities(capabilities: Iterable[str]) -> list[str]:
    result: list[str] = []
    for item in capabilities:
        value = str(item).strip()
        if value in ADMIN_CAPABILITIES and value not in result:
            result.append(value)
    return result


def is_primary_admin(user) -> bool:
    return (
        normalize_role(getattr(user, "role", None)) == "admin"
        and bool(getattr(user, "is_primary", False))
    )


def effective_permissions(user) -> set[str]:
    if normalize_role(getattr(user, "role", None)) == "admin":
        base = set(ANALYST_DEFAULT_PERMISSIONS) | set(ANALYST_FORBIDDEN_PERMISSIONS)
        if is_primary_admin(user):
            return base | set(ADMIN_CAPABILITIES)
        return base | set(parse_admin_capabilities(getattr(user, "permissions", None)))
    return set(parse_permissions(getattr(user, "permissions", None)))


def require_permission(permission: str) -> Callable:
    """Dépendance FastAPI : admin autorisé, analyste si la permission est accordée."""

    async def dependency(current_user=Depends(get_current_active_user)):
        role = normalize_role(getattr(current_user, "role", None))
        if role == "admin":
            return current_user
        if role == "analyst" and permission in effective_permissions(current_user):
            return current_user
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Permission insuffisante pour exécuter cette action.",
        )

    return dependency


def require_admin_capability(capability: str) -> Callable:
    """Dépendance FastAPI : admin principal (toutes capacités) ou délégué doté de la capacité."""

    async def dependency(current_user=Depends(get_current_active_user)):
        role = normalize_role(getattr(current_user, "role", None))
        if role != "admin":
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="Privilèges d'administration requis pour exécuter cette action.",
            )
        if is_primary_admin(current_user):
            return current_user
        if capability in parse_admin_capabilities(getattr(current_user, "permissions", None)):
            return current_user
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Capacité d'administration insuffisante pour exécuter cette action.",
        )

    return dependency
