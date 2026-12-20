import hmac
import logging
import re
import secrets
from datetime import datetime, timedelta, timezone
from typing import Optional

from fastapi import APIRouter, Depends, HTTPException, Query, Request, status
from fastapi.security import OAuth2PasswordRequestForm
from sqlalchemy import func
from sqlalchemy.orm import Session

from app.core.auth_utils import (
    create_access_token,
    generate_temp_password,
    get_password_hash,
    hash_reset_token,
    validate_password_policy,
    verify_password,
)
from app.core.config import settings
from app.core.jwt_manager import jwt_key_manager
from app.core.permissions import normalize_role, parse_permissions
from app.core.rate_limiter import limiter
from app.db.models import PasswordResetToken, Site, User as UserModel
from app.core.site_utils import (
    SiteNameError,
    clean_site_name,
    normalize_site_name,
    rename_site,
)
from app.api.schemas import (
    BootstrapStatus,
    ChangePasswordRequest,
    ForgotPasswordRequest,
    InitAdminRequest,
    ProfileUpdateRequest,
    ResetPasswordRequest,
    Token,
    User,
    UserCreate,
)
from app.core.dependencies import get_db, get_current_active_user
from app.services.audit_service import record_audit
from app.services.email_service import email_service
from app.services.threat_detector import threat_detector

logger = logging.getLogger("ids_ips.auth")

router = APIRouter(prefix="/auth", tags=["Authentification"])

GENERIC_LOGIN_ERROR = "Identifiant ou mot de passe incorrect"
USERNAME_PATTERN = re.compile(r"^[A-Za-z0-9._-]{3,50}$")


def _now_utc() -> datetime:
    return datetime.now(timezone.utc)


def _as_utc(value: Optional[datetime]) -> Optional[datetime]:
    if value is None:
        return None
    if value.tzinfo is None:
        return value.replace(tzinfo=timezone.utc)
    return value.astimezone(timezone.utc)


def _client_ip(request: Request) -> str:
    return request.client.host if request.client else "unknown"


def _audit(
    db: Session,
    actor: str,
    action: str,
    target: Optional[str] = None,
    detail: Optional[str] = None,
    ip_address: Optional[str] = None,
) -> None:
    record_audit(db, actor, action, target=target, detail=detail, ip_address=ip_address)


def _issue_access_token(user: UserModel, db: Session) -> str:
    active_secret = jwt_key_manager.get_active_key(db)
    return create_access_token(
        data={
            "sub": user.username,
            "role": normalize_role(user.role),
            "tv": int(getattr(user, "token_version", 0) or 0),
            "mcp": bool(getattr(user, "must_change_password", False)),
        },
        expires_delta=timedelta(minutes=int(settings.ACCESS_TOKEN_EXPIRE_MINUTES)),
        secret_key=active_secret,
    )


def _profile_complete(user: UserModel) -> bool:
    return bool(
        (user.full_name or "").strip()
        and (getattr(user, "telephone", None) or "").strip()
        and (getattr(user, "nom_site", None) or "").strip()
    )


def _login_failure(
    db: Session,
    username: Optional[str],
    client_ip: str,
    user: Optional[UserModel] = None,
    locked: bool = False,
) -> HTTPException:
    threat_detector.analyze_login_attempt(
        username=username or "",
        ip_address=client_ip,
        timestamp=_now_utc().isoformat(),
        location=None,
        is_new_location=False,
        failed_attempts=int(getattr(user, "failed_login_attempts", 0) or 0) if user else 0,
        is_success=False,
    )
    if user is not None:
        try:
            target = user.username
            if locked:
                _audit(
                    db,
                    target,
                    "account_locked",
                    target=target,
                    detail="Verrouillage automatique apres echecs consecutifs",
                    ip_address=client_ip,
                )
            elif user.is_active:
                _audit(
                    db,
                    target,
                    "login_failed",
                    target=target,
                    ip_address=client_ip,
                )
        except Exception:
            pass
    return HTTPException(
        status_code=status.HTTP_401_UNAUTHORIZED,
        detail=GENERIC_LOGIN_ERROR,
        headers={"WWW-Authenticate": "Bearer"},
    )


@router.post("/token", response_model=Token, summary="Authentification utilisateur et obtention de token JWT")
@limiter.limit(f"{settings.RATE_LIMIT_AUTH_REQUESTS}/{settings.RATE_LIMIT_AUTH_WINDOW_SECONDS}seconds")
async def login_for_access_token(
    request: Request,
    form_data: OAuth2PasswordRequestForm = Depends(),
    space: Optional[str] = Query(default=None, pattern="^(admin|analyst)$"),
    db: Session = Depends(get_db),
) -> dict:
    """
    Échange d'identifiants contre un jeton JWT signé.

    - Rétro-compatible sans `space` : recherche par nom d'utilisateur puis e-mail.
    - `space=admin` : l'administrateur s'identifie par e-mail, rôle admin exigé.
    - `space=analyst` : l'analyste s'identifie par nom d'utilisateur, rôle analyste exigé.
    - Erreurs génériques (pas d'énumération de comptes), verrouillage après N échecs.
    """
    client_ip = _client_ip(request)
    identifier = (form_data.username or "").strip()
    scope = (space or "").strip().lower() or None

    if not identifier or not form_data.password:
        raise _login_failure(db, identifier, client_ip)

    user: Optional[UserModel]
    if scope == "admin":
        user = (
            db.query(UserModel)
            .filter(func.lower(UserModel.email) == identifier.lower())
            .first()
        )
    elif scope == "analyst":
        user = db.query(UserModel).filter(UserModel.username == identifier).first()
    else:
        user = db.query(UserModel).filter(UserModel.username == identifier).first()
        if user is None:
            user = (
                db.query(UserModel)
                .filter(func.lower(UserModel.email) == identifier.lower())
                .first()
            )

    if user is None:
        raise _login_failure(db, identifier, client_ip)

    role = normalize_role(user.role)
    if scope == "admin" and role != "admin":
        raise _login_failure(db, identifier, client_ip)
    if scope == "analyst" and role != "analyst":
        raise _login_failure(db, identifier, client_ip)
    if scope is None and role not in ("admin", "analyst"):
        raise _login_failure(db, identifier, client_ip)

    locked_until = _as_utc(user.locked_until)
    if locked_until is not None and locked_until > _now_utc():
        raise _login_failure(db, identifier, client_ip, user=user)

    if not verify_password(form_data.password, user.hashed_password):
        attempts = int(getattr(user, "failed_login_attempts", 0) or 0) + 1
        user.failed_login_attempts = attempts
        newly_locked = False
        if attempts >= int(settings.AUTH_MAX_FAILED_ATTEMPTS):
            user.locked_until = _now_utc() + timedelta(minutes=int(settings.AUTH_LOCKOUT_MINUTES))
            user.failed_login_attempts = 0
            newly_locked = True
        db.commit()
        raise _login_failure(db, identifier, client_ip, user=user, locked=newly_locked)

    if not user.is_active:
        threat_detector.analyze_login_attempt(
            username=user.username,
            ip_address=client_ip,
            timestamp=_now_utc().isoformat(),
            location=None,
            is_new_location=False,
            failed_attempts=0,
            is_success=False,
        )
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Compte utilisateur désactivé ou banni du système.",
            headers={"WWW-Authenticate": "Bearer"},
        )

    must_change = bool(getattr(user, "must_change_password", False))
    expires_at = _as_utc(getattr(user, "password_expires_at", None))
    if must_change and expires_at is not None and expires_at < _now_utc():
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Mot de passe temporaire expiré. Contactez l'administrateur.",
        )

    user.failed_login_attempts = 0
    user.locked_until = None
    user.last_login = _now_utc()
    db.commit()

    access_token = _issue_access_token(user, db)

    threat_detector.analyze_login_attempt(
        username=user.username,
        ip_address=client_ip,
        timestamp=_now_utc().isoformat(),
        location=None,
        is_new_location=False,
        failed_attempts=0,
        is_success=True,
    )
    _audit(db, user.username, "login_success", target=user.username, ip_address=client_ip)

    return {
        "access_token": access_token,
        "token_type": "bearer",
        "must_change_password": must_change,
        "role": role,
        "username": user.username,
        "profile_complete": _profile_complete(user),
    }


@router.post("/register", response_model=User, status_code=status.HTTP_403_FORBIDDEN, summary="Inscription publique désactivée")
async def register_user(
    request: Request,
    user_data: UserCreate,
    db: Session = Depends(get_db),
) -> User:
    """L'auto-inscription est désactivée : seul l'administrateur crée les comptes."""
    raise HTTPException(
        status_code=status.HTTP_403_FORBIDDEN,
        detail="L'inscription publique est désactivée. Soumettez une demande d'accès ou contactez l'administrateur.",
    )


@router.get("/bootstrap-status", response_model=BootstrapStatus, summary="État d'initialisation du premier administrateur")
async def bootstrap_status(db: Session = Depends(get_db)) -> BootstrapStatus:
    admin_exists = db.query(UserModel).filter(UserModel.role == "admin").first() is not None
    return BootstrapStatus(
        needs_initialization=not admin_exists,
        secret_required=bool(settings.INSTALL_SECRET),
    )


@router.post("/initialize-admin", response_model=dict, status_code=status.HTTP_201_CREATED, summary="Créer le premier compte administrateur")
@limiter.limit(f"{settings.RATE_LIMIT_AUTH_REQUESTS}/{settings.RATE_LIMIT_AUTH_WINDOW_SECONDS}seconds")
async def initialize_admin(
    request: Request,
    payload: InitAdminRequest,
    db: Session = Depends(get_db),
) -> dict:
    """
    Crée le tout premier administrateur. Désactivé définitivement dès qu'un
    administrateur existe. Protégé par INSTALL_SECRET, sinon réservé à localhost.
    Le mot de passe initial est généré, stocké haché, et affiché une seule fois.
    """
    existing_admin = db.query(UserModel).filter(UserModel.role == "admin").first()
    if existing_admin is not None:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="L'application est déjà initialisée : un administrateur existe.",
        )

    client_ip = _client_ip(request)
    if settings.INSTALL_SECRET:
        if not payload.secret or not hmac.compare_digest(payload.secret, settings.INSTALL_SECRET):
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="Secret d'installation invalide.",
            )
    else:
        if client_ip not in ("127.0.0.1", "::1", "localhost", "testclient"):
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="Initialisation autorisée uniquement depuis le serveur local.",
            )

    username = payload.username.strip()
    email_value = str(payload.email).strip().lower()
    if not USERNAME_PATTERN.match(username):
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
            detail="Nom d'utilisateur invalide (3 à 50 caractères : lettres, chiffres, . _ -).",
        )
    if db.query(UserModel).filter(func.lower(UserModel.username) == username.lower()).first():
        raise HTTPException(status_code=status.HTTP_409_CONFLICT, detail="Ce nom d'utilisateur existe déjà.")
    if db.query(UserModel).filter(func.lower(UserModel.email) == email_value).first():
        raise HTTPException(status_code=status.HTTP_409_CONFLICT, detail="Cet e-mail est déjà enregistré.")

    # Identité du site : créée (ou renseignée) lors de l'initialisation.
    try:
        site_name = clean_site_name(payload.site)
    except SiteNameError as exc:
        raise HTTPException(status_code=exc.status_code, detail=str(exc))
    site = db.query(Site).order_by(Site.id.asc()).first()
    if site is None:
        site = Site(
            name=site_name,
            name_normalized=normalize_site_name(site_name),
            timezone=settings.SITE_TIMEZONE or "Africa/Lubumbashi",
        )
        db.add(site)
        try:
            db.flush()
        except Exception:
            db.rollback()
            raise HTTPException(status_code=status.HTTP_409_CONFLICT, detail="Ce nom de site est déjà utilisé.")
    else:
        try:
            rename_site(db, site, site_name)
        except SiteNameError as exc:
            db.rollback()
            raise HTTPException(status_code=exc.status_code, detail=str(exc))

    initial_password = generate_temp_password()
    admin_user = UserModel(
        username=username,
        full_name=payload.full_name.strip(),
        email=email_value,
        telephone=payload.telephone.strip(),
        nom_site=site.name,
        site_id=site.id,
        is_primary=True,
        hashed_password=get_password_hash(initial_password),
        role="admin",
        is_active=True,
        must_change_password=True,
        token_version=0,
    )
    db.add(admin_user)
    db.commit()
    db.refresh(admin_user)
    _audit(
        db,
        username,
        "admin_initialized",
        target=username,
        detail="Creation du premier administrateur",
        ip_address=client_ip,
    )
    # Le mot de passe en clair est renvoyé UNE seule fois, jamais journalisé.
    return {
        "message": "Compte administrateur créé. Conservez ce mot de passe : il ne sera plus affiché.",
        "username": username,
        "email": email_value,
        "initial_password": initial_password,
        "must_change_password": True,
    }


@router.put("/me/profile", response_model=User, summary="Mettre à jour son propre profil (nom, téléphone)")
async def update_my_profile(
    payload: ProfileUpdateRequest,
    db: Session = Depends(get_db),
    current_user: UserModel = Depends(get_current_active_user),
) -> User:
    current_user.full_name = payload.full_name.strip()
    current_user.telephone = payload.telephone.strip()
    # Le nom du site est une identité centralisée : seul l'administrateur
    # principal peut le renommer (D10). Pour les autres, une valeur identique
    # au site courant est acceptée sans effet, toute autre valeur est refusée.
    if payload.site is not None and payload.site.strip():
        site = db.get(Site, current_user.site_id) if getattr(current_user, "site_id", None) else None
        if site is None:
            site = db.query(Site).order_by(Site.id.asc()).first()
        current_name = site.name if site is not None else (current_user.nom_site or "")
        if normalize_site_name(payload.site) != normalize_site_name(current_name):
            is_primary = (
                normalize_role(current_user.role) == "admin"
                and bool(getattr(current_user, "is_primary", False))
            )
            if not is_primary or site is None:
                raise HTTPException(
                    status_code=status.HTTP_403_FORBIDDEN,
                    detail="Seul l'administrateur principal peut modifier le nom du site.",
                )
            try:
                rename_site(db, site, payload.site)
            except SiteNameError as exc:
                raise HTTPException(status_code=exc.status_code, detail=str(exc))
    db.commit()
    db.refresh(current_user)
    _audit(db, current_user.username, "profile_updated", target=current_user.username)
    return current_user


@router.post("/change-password", response_model=Token, summary="Changer son mot de passe (utilisateur authentifié)")
@limiter.limit(f"{settings.RATE_LIMIT_AUTH_REQUESTS}/{settings.RATE_LIMIT_AUTH_WINDOW_SECONDS}seconds")
async def change_password(
    request: Request,
    payload: ChangePasswordRequest,
    db: Session = Depends(get_db),
    current_user: UserModel = Depends(get_current_active_user),
) -> dict:
    client_ip = _client_ip(request)
    if payload.confirm_password is not None and payload.confirm_password != payload.new_password:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="Les deux mots de passe ne correspondent pas.")
    if not verify_password(payload.current_password, current_user.hashed_password):
        _audit(db, current_user.username, "password_change_failed", target=current_user.username, ip_address=client_ip)
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="Mot de passe actuel incorrect.")
    if verify_password(payload.new_password, current_user.hashed_password):
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="Le nouveau mot de passe doit être différent de l'actuel.")
    ok, message = validate_password_policy(payload.new_password)
    if not ok:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=message)

    current_user.hashed_password = get_password_hash(payload.new_password)
    current_user.must_change_password = False
    current_user.password_expires_at = None
    current_user.token_version = int(getattr(current_user, "token_version", 0) or 0) + 1
    db.commit()
    db.refresh(current_user)
    _audit(db, current_user.username, "password_changed", target=current_user.username, ip_address=client_ip)

    new_token = _issue_access_token(current_user, db)
    return {
        "access_token": new_token,
        "token_type": "bearer",
        "must_change_password": False,
        "role": normalize_role(current_user.role),
        "username": current_user.username,
        "profile_complete": _profile_complete(current_user),
    }


@router.post(
    "/forgot-password",
    status_code=status.HTTP_202_ACCEPTED,
    summary="Demande de réinitialisation du mot de passe administrateur",
)
@limiter.limit(f"{settings.RATE_LIMIT_AUTH_REQUESTS}/{settings.RATE_LIMIT_AUTH_WINDOW_SECONDS}seconds")
async def forgot_password(
    request: Request,
    payload: ForgotPasswordRequest,
    db: Session = Depends(get_db),
) -> dict[str, str]:
    """
    Envoie un lien de réinitialisation (jeton aléatoire à usage unique, stocké
    haché, 15 minutes) uniquement pour un compte administrateur actif.
    La réponse est toujours identique pour empêcher l'énumération des comptes.
    """
    generic_response = {
        "message": "Si un compte administrateur existe avec cet e-mail, un lien de réinitialisation a été envoyé."
    }
    email_value = str(payload.email).strip().lower()
    user = (
        db.query(UserModel)
        .filter(func.lower(UserModel.email) == email_value, UserModel.role == "admin")
        .first()
    )
    if not user or not user.is_active:
        return generic_response

    raw_token = secrets.token_urlsafe(32)
    db.add(
        PasswordResetToken(
            user_id=user.id,
            token_hash=hash_reset_token(raw_token),
            expires_at=_now_utc() + timedelta(minutes=int(settings.PASSWORD_RESET_EXPIRE_MINUTES)),
        )
    )
    db.commit()
    reset_url = f"{settings.FRONTEND_URL.rstrip('/')}/reset-password?token={raw_token}"
    email_service.send_password_reset_email(
        user.email,
        reset_url,
        user.username,
        settings.PASSWORD_RESET_EXPIRE_MINUTES,
    )
    _audit(db, user.username, "password_reset_requested", target=user.username, ip_address=_client_ip(request))

    # En développement uniquement : le lien est renvoyé pour tester sans SMTP.
    if settings.CORS_ENVIRONMENT == "dev":
        generic_response["reset_url"] = reset_url
    return generic_response


@router.post(
    "/reset-password",
    summary="Réinitialisation du mot de passe avec un jeton à usage unique",
)
@limiter.limit(f"{settings.RATE_LIMIT_AUTH_REQUESTS}/{settings.RATE_LIMIT_AUTH_WINDOW_SECONDS}seconds")
async def reset_password(
    request: Request,
    payload: ResetPasswordRequest,
    db: Session = Depends(get_db),
) -> dict[str, str]:
    invalid = HTTPException(
        status_code=status.HTTP_400_BAD_REQUEST,
        detail="Lien de réinitialisation invalide ou expiré.",
    )
    ok, message = validate_password_policy(payload.new_password)
    if not ok:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=message)

    token_row = (
        db.query(PasswordResetToken)
        .filter(PasswordResetToken.token_hash == hash_reset_token(payload.token))
        .first()
    )
    if token_row is None or token_row.used_at is not None:
        raise invalid
    expires_at = _as_utc(token_row.expires_at)
    if expires_at is not None and expires_at < _now_utc():
        raise invalid

    user = db.query(UserModel).filter(UserModel.id == token_row.user_id).first()
    if not user or not user.is_active:
        raise invalid

    user.hashed_password = get_password_hash(payload.new_password)
    user.must_change_password = False
    user.password_expires_at = None
    user.token_version = int(getattr(user, "token_version", 0) or 0) + 1
    token_row.used_at = _now_utc()
    db.commit()
    _audit(db, user.username, "password_reset_completed", target=user.username, ip_address=_client_ip(request))
    return {"message": "Mot de passe mis à jour. Vous pouvez vous connecter."}


@router.get("/me", response_model=User, summary="Profil de l'utilisateur authentifié (Identity Monitoring)")
@limiter.limit(f"{settings.RATE_LIMIT_AUTH_REQUESTS}/{settings.RATE_LIMIT_AUTH_WINDOW_SECONDS}seconds")
async def read_current_user(
    request: Request,
    current_user: UserModel = Depends(get_current_active_user),
) -> User:
    """
    Renvoie le profil de l'utilisateur courant à partir du jeton JWT (Identity Monitoring).
    """
    return current_user
