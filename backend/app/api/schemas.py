import json
from datetime import datetime
from typing import Optional
from pydantic import BaseModel, ConfigDict, EmailStr, Field, field_validator, model_validator

# SCHÉMAS LIÉS AUX ALERTES 
class AlertCreate(BaseModel):
    """Schéma de validation pour l'injection d'une nouvelle alerte réseau."""
    source_ip: str = Field(..., examples=["192.168.1.50"])
    destination_ip: str = Field(..., examples=["10.0.0.1"])
    source_port: Optional[int] = Field(None, ge=0, le=65535)
    destination_port: Optional[int] = Field(None, ge=0, le=65535)
    protocol: str = Field(..., examples=["TCP", "UDP", "ICMP"])
    alert_type: str = Field(..., examples=["Scan ICMP (Ping Sweep)"])  # Alignera l'une de 100 attaques definies
    description: str = Field(..., examples=["Balayage ICMP glissant détecté"])
    is_blocked: bool = False
    is_manual_block: bool = False
    validated_by_admin: bool = False
    severity: str = Field("normal", examples=["normal", "warning", "critique", "tres_critique"])
    event_count: int = Field(1, description="Nombre d'itérations ou paquets suspectés pour cette IP")

class Alert(AlertCreate):
    """Schéma de sérialisation pour la lecture des alertes depuis l'API."""
    id: int
    timestamp: datetime

    model_config = ConfigDict(from_attributes=True)

# SCHÉMAS LIÉS AUX UTILISATEURS

class UserCreate(BaseModel):
    """Schéma d'inscription : le mot de passe en clair est requis ici."""
    username: str = Field(..., min_length=3, max_length=50)
    full_name: Optional[str] = Field(None, max_length=100)
    email: EmailStr
    password: str = Field(..., min_length=8)
    role: str = "user"

class User(BaseModel):
    """Schéma de sortie sécurisé : aucune trace du mot de passe (hashed ou non)."""
    id: int
    username: str
    full_name: Optional[str] = None
    email: EmailStr
    role: str
    is_active: bool
    telephone: Optional[str] = None
    nom_site: Optional[str] = None
    site_id: Optional[int] = None
    is_primary: bool = False
    access_expires_at: Optional[datetime] = None
    permissions: list[str] = Field(default_factory=list)
    must_change_password: bool = False
    last_login: Optional[datetime] = None
    created_at: Optional[datetime] = None
    profile_complete: bool = False

    model_config = ConfigDict(from_attributes=True)

    @field_validator("permissions", mode="before")
    @classmethod
    def _parse_permissions(cls, value):
        if value is None or value == "":
            return []
        if isinstance(value, str):
            try:
                parsed = json.loads(value)
                return parsed if isinstance(parsed, list) else []
            except (ValueError, TypeError):
                return []
        return value

    @field_validator("must_change_password", "is_primary", mode="before")
    @classmethod
    def _bool_default(cls, value):
        return bool(value) if value is not None else False

    @model_validator(mode="after")
    def _profile_complete(self):
        self.profile_complete = bool(
            (self.full_name or "").strip()
            and (self.telephone or "").strip()
            and (self.nom_site or "").strip()
        )
        return self

class ForgotPasswordRequest(BaseModel):
    """Demande de réinitialisation : seul l'e-mail est fourni."""
    email: EmailStr

class ResetPasswordRequest(BaseModel):
    """Réinitialisation effective : jeton à usage unique et nouveau mot de passe."""
    token: str = Field(..., min_length=10)
    new_password: str = Field(..., min_length=8)

class ChangePasswordRequest(BaseModel):
    """Changement de mot de passe par un utilisateur authentifié."""
    current_password: str = Field(..., min_length=1)
    new_password: str = Field(..., min_length=8)
    confirm_password: Optional[str] = None

class InitAdminRequest(BaseModel):
    """Création du premier administrateur (uniquement si aucun admin n'existe)."""
    full_name: str = Field(..., min_length=2, max_length=120)
    username: str = Field(..., min_length=3, max_length=50)
    email: EmailStr
    telephone: str = Field(..., min_length=3, max_length=30)
    site: str = Field(..., min_length=2, max_length=120)
    secret: Optional[str] = None

class BootstrapStatus(BaseModel):
    needs_initialization: bool
    secret_required: bool = False

class ProfileUpdateRequest(BaseModel):
    """Mise à jour de son propre profil (complément du profil administrateur).

    ``site`` reste accepté pour la rétro-compatibilité ; le nom du site n'est
    modifiable que par l'administrateur principal (D10).
    """
    full_name: str = Field(..., min_length=2, max_length=120)
    telephone: str = Field(..., min_length=3, max_length=30)
    site: Optional[str] = Field(None, min_length=2, max_length=120)

class MessageResponse(BaseModel):
    """Réponse texte générique (réinitialisation, etc.)."""
    message: str

# SCHÉMAS LIÉS AUX JETONS DE SÉCURITÉ (AUTH)

class Token(BaseModel):
    """Conteneur du jeton d'accès OAuth2 renvoyé au client."""
    access_token: str
    token_type: str
    must_change_password: bool = False
    role: Optional[str] = None
    username: Optional[str] = None
    profile_complete: bool = True

class TokenData(BaseModel):
    """Structure de transport de la charge utile (payload) extraite du JWT."""
    username: Optional[str] = None
    jti: Optional[str] = None
    role: Optional[str] = None
    token_version: int = 0
    must_change_password: bool = False
