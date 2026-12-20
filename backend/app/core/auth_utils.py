from __future__ import annotations

import logging
import hashlib
import secrets
import string
import uuid
import json
import asyncio
from datetime import datetime, timedelta, timezone
from typing import Optional, Dict, Any
from jose import JWTError, jwt
import bcrypt  # Utilisation directe du module natif sans passlib
from fastapi import WebSocket
from app.core.config import settings
from app.api.schemas import TokenData
logger = logging.getLogger("ids_ips.auth_utils")


def validate_websocket_origin(websocket: WebSocket) -> bool:
    """
    Valide l'en-tête Origin pour les connexions WebSocket.
    Retourne True si l'origine est autorisée, False sinon.
    En mode dev, autorise localhost:3000, localhost:5173, localhost:8080, 127.0.0.1 variants.
    """
    # Récupérer l'en-tête Origin
    origin_header = None
    for header_name, header_value in websocket.headers.items():
        if header_name.lower() == "origin":
            origin_header = header_value
            break
    
    # Si pas d'Origin (ex: client non-navigateur), autoriser
    if not origin_header:
        return True
    
    # En mode dev, autoriser les origines locales communes
    if settings.CORS_ENVIRONMENT == "dev":
        allowed_dev_origins = [
            "http://localhost:3000",
            "http://127.0.0.1:3000",
            "http://localhost:5173",
            "http://127.0.0.1:5173",
            "http://localhost:8080",
            "http://127.0.0.1:8080",
        ]
        if origin_header in allowed_dev_origins:
            return True
    
    # En prod, vérifier contre CORS_ALLOWED_ORIGINS
    if origin_header in settings.CORS_ALLOWED_ORIGINS:
        return True
    
    logger.warning(f"WebSocket origin non autorisée: {origin_header}")
    return False


def verify_password(plain_password: str, hashed_password: str) -> bool:
    """
    Vérifie la correspondance entre un mot de passe en clair et son empreinte hachée.
    Sécurisé contre les attaques par timing.
    """
    try:
        # bcrypt requiert des chaînes d'octets (bytes)
        return bcrypt.checkpw(plain_password.encode('utf-8'), hashed_password.encode('utf-8'))
    except Exception as e:
        logger.error(f"Erreur lors de la vérification cryptographique du mot de passe: {str(e)}")
        return False

def get_password_hash(password: str) -> str:
    """
    Génère un sel unique et applique l'algorithme Bcrypt pour hacher le mot de passe.
    Retourne une chaîne de caractères (str) prête pour le stockage SQL.
    """
    try:
        # Génération du sel et hachage
        salt = bcrypt.gensalt()
        hashed_bytes = bcrypt.hashpw(password.encode('utf-8'), salt)
        return hashed_bytes.decode('utf-8')
    except Exception as e:
        logger.error(f"Erreur lors du hachage du mot de passe: {str(e)}")
        raise

# Caractères non ambigus pour les mots de passe générés (pas de 0/O, 1/l/I).
_PWD_LOWER = "abcdefghijkmnopqrstuvwxyz"
_PWD_UPPER = "ABCDEFGHJKLMNPQRSTUVWXYZ"
_PWD_DIGITS = "23456789"
_PWD_SYMBOLS = "!@#$%+=?"


def generate_temp_password(length: int = 14) -> str:
    """Génère un mot de passe temporaire robuste avec secrets (≥14 caractères)."""
    length = max(14, length)
    alphabet = _PWD_LOWER + _PWD_UPPER + _PWD_DIGITS + _PWD_SYMBOLS
    chars = [
        secrets.choice(_PWD_LOWER),
        secrets.choice(_PWD_UPPER),
        secrets.choice(_PWD_DIGITS),
        secrets.choice(_PWD_SYMBOLS),
    ]
    chars.extend(secrets.choice(alphabet) for _ in range(length - len(chars)))
    # Mélange aléatoire (Fisher-Yates avec secrets).
    for index in range(len(chars) - 1, 0, -1):
        swap = secrets.randbelow(index + 1)
        chars[index], chars[swap] = chars[swap], chars[index]
    return "".join(chars)


def validate_password_policy(password: str) -> tuple[bool, str]:
    """Politique serveur : longueur minimale, majuscule, minuscule, chiffre."""
    minimum = int(settings.PASSWORD_MIN_LENGTH)
    if not password or len(password) < minimum:
        return False, f"Le mot de passe doit contenir au moins {minimum} caractères."
    if len(password) > 128:
        return False, "Le mot de passe ne doit pas dépasser 128 caractères."
    if not any(ch.islower() for ch in password):
        return False, "Le mot de passe doit contenir au moins une minuscule."
    if not any(ch.isupper() for ch in password):
        return False, "Le mot de passe doit contenir au moins une majuscule."
    if not any(ch.isdigit() for ch in password):
        return False, "Le mot de passe doit contenir au moins un chiffre."
    return True, ""


def hash_reset_token(token: str) -> str:
    """Empreinte SHA-256 d'un jeton de réinitialisation (stocké haché)."""
    return hashlib.sha256(token.encode("utf-8")).hexdigest()


def create_access_token(data: Dict[str, Any], expires_delta: Optional[timedelta] = None, secret_key: Optional[str] = None) -> str:
    """
    Génère un jeton d'authentification JWT signé de manière unifiée en UTC.
    Ajoute un identifiant unique `jti` pour permettre la révocation future.
    """
    to_encode = data.copy()
    now = datetime.now(timezone.utc)
    
    if expires_delta:
        expire = now + expires_delta
    else:
        expire = now + timedelta(minutes=int(settings.ACCESS_TOKEN_EXPIRE_MINUTES))
        
    to_encode.update({
        "exp": int(expire.timestamp()),
        "iat": int(now.timestamp()),
        "nbf": int(now.timestamp()),
        "jti": str(uuid.uuid4()),
    })
    
    signing_key = secret_key or settings.SECRET_KEY
    try:
        encoded_jwt = jwt.encode(to_encode, signing_key, algorithm=settings.ALGORITHM)
        return encoded_jwt
    except JWTError as e:
        logger.critical(f"Échec critique de signature cryptographique du token: {str(e)}")
        raise

def decode_access_token(token: str, secret_key: Optional[str] = None) -> Optional[TokenData]:
    """
    Décode, vérifie l'intégrité de la signature et valide la date d'expiration d'un JWT.
    """
    signing_key = secret_key or settings.SECRET_KEY
    try:
        payload = jwt.decode(token, signing_key, algorithms=[settings.ALGORITHM])
        username: Optional[str] = payload.get("sub")
        jti: Optional[str] = payload.get("jti")
        if username is None:
            return None
        token_version_raw = payload.get("tv", 0)
        try:
            token_version = int(token_version_raw or 0)
        except (TypeError, ValueError):
            token_version = 0
        return TokenData(
            username=username,
            jti=jti,
            role=payload.get("role"),
            token_version=token_version,
            must_change_password=bool(payload.get("mcp", False)),
        )
    except JWTError:
        return None
    except Exception as e:
        logger.error(f"Erreur d'extraction ou de parsing du payload JWT: {str(e)}")
        return None

PASSWORD_RESET_PURPOSE = "password_reset"


def create_password_reset_token(
    username: str,
    secret_key: str,
    expires_minutes: int = 15,
) -> str:
    """
    Génère un JWT court, signé, réservé à la réinitialisation du mot de passe.
    Le claim `purpose` empêche de réutiliser un jeton d'accès comme jeton de reset.
    """
    now = datetime.now(timezone.utc)
    payload = {
        "sub": username,
        "purpose": PASSWORD_RESET_PURPOSE,
        "exp": int((now + timedelta(minutes=expires_minutes)).timestamp()),
        "iat": int(now.timestamp()),
        "nbf": int(now.timestamp()),
        "jti": str(uuid.uuid4()),
    }
    return jwt.encode(payload, secret_key, algorithm=settings.ALGORITHM)


def decode_password_reset_token(token: str, secret_key: str) -> Optional[str]:
    """
    Vérifie un jeton de réinitialisation (signature, expiration, `purpose`)
    et renvoie le nom d'utilisateur associé, ou None si le jeton est invalide.
    """
    try:
        payload = jwt.decode(token, secret_key, algorithms=[settings.ALGORITHM])
    except JWTError:
        return None
    except Exception as exc:
        logger.error("Erreur de décodage du jeton de réinitialisation: %s", exc)
        return None

    if payload.get("purpose") != PASSWORD_RESET_PURPOSE:
        return None

    username = payload.get("sub")
    return username if isinstance(username, str) else None


async def authenticate_websocket(websocket: WebSocket, timeout: int = 10, secret_key: Optional[str] = None) -> Optional[TokenData]:
    """
    Authentifie une connexion WebSocket via un token JWT transmis dans le premier message.
    Attend un JSON de la forme {"token": "..."}.
    """
    try:
        raw = await asyncio.wait_for(websocket.receive_text(), timeout=timeout)
    except asyncio.TimeoutError:
        await websocket.close(code=1008, reason="Timeout : token d'authentification requis")
        return None
    except Exception:
        await websocket.close(code=1008, reason="Erreur lors de la réception du token")
        return None
    
    try:
        data = json.loads(raw) if raw else {}
    except Exception:
        await websocket.close(code=1008, reason="Format JSON invalide pour le token")
        return None
    
    token = data.get("token")
    if not token:
        await websocket.close(code=1008, reason="Token d'authentification manquant")
        return None
    
    token_data = decode_access_token(token, secret_key=secret_key)
    if token_data is None:
        await websocket.close(code=1008, reason="Token d'authentification invalide ou expiré")
        return None
    
    return token_data

async def get_user_from_ws_token(token_data: Optional[TokenData]) -> Optional[User]:
    """Charge et valide l'utilisateur associé à un token WebSocket."""
    if token_data is None or token_data.username is None:
        return None
    from app.core.dependencies import SessionLocal
    from app.db.models import User
    db = SessionLocal()
    try:
        user = db.query(User).filter(User.username == token_data.username).first()
        return user
    finally:
        db.close()
