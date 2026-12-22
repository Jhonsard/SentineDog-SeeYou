from fastapi import APIRouter, Depends, HTTPException, Request, status
from pydantic import BaseModel, EmailStr
from typing import Optional
from sqlalchemy import func
from sqlalchemy.orm import Session

from app.core.admin_email import get_admin_user, resolve_admin_email, sync_admin_email
from app.core.dependencies import get_db, get_current_admin_user
from app.db.models import User
from app.services.email_service import email_service
from app.services.smtp_client import get_smtp_status
from app.services.audit_service import record_audit
from app.core.config import settings

router = APIRouter(prefix="/email", tags=["Configuration Email"])

class EmailConfig(BaseModel):
    """Schéma de configuration email."""
    smtp_server: str
    smtp_port: int = 587
    smtp_username: str
    smtp_password: str
    smtp_sender_email: EmailStr
    admin_email: EmailStr

class EmailTestRequest(BaseModel):
    """Schéma de test email."""
    test_recipient: Optional[EmailStr] = None

@router.get("/config", summary="Récupérer la configuration email actuelle")
async def get_email_config(
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_admin_user),
) -> dict:
    """
    Récupère la configuration email actuelle (masque les mots de passe).
    L'Admin Email est synchronisé avec le compte administrateur principal (table `users`).
    """
    admin_email = resolve_admin_email(db) or settings.ADMIN_EMAIL
    return {
        "smtp_server": settings.SMTP_SERVER,
        "smtp_port": settings.SMTP_PORT,
        "smtp_username": settings.SMTP_USERNAME,
        "smtp_sender_email": settings.SMTP_SENDER_EMAIL,
        "admin_email": admin_email,
        "is_configured": email_service.is_configured()
    }

@router.post("/config", summary="Mettre à jour la configuration email")
async def update_email_config(
    config: EmailConfig,
    request: Request,
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_admin_user),
) -> dict:
    """
    Met à jour la configuration email.
    L'Admin Email est synchronisé avec la colonne `email` du compte administrateur
    principal dans la table `users` (persiste donc sans toucher au .env).
    """
    try:
        # Mettre à jour les settings (en mémoire uniquement)
        settings.SMTP_SERVER = config.smtp_server
        settings.SMTP_PORT = config.smtp_port
        settings.SMTP_USERNAME = config.smtp_username
        settings.SMTP_PASSWORD = config.smtp_password
        settings.SMTP_SENDER_EMAIL = config.smtp_sender_email

        # Synchronisation de l'Admin Email avec la table des utilisateurs.
        email_value = str(config.admin_email).strip().lower()
        target_admin = get_admin_user(db)
        # Un e-mail déjà porté par un autre compte est refusé (contrainte unique).
        if target_admin is not None:
            duplicate = db.query(User).filter(
                func.lower(User.email) == email_value,
                User.id != target_admin.id,
            ).first()
            if duplicate is not None:
                raise HTTPException(
                    status_code=status.HTTP_409_CONFLICT,
                    detail="Cette adresse e-mail est déjà utilisée par un autre compte.",
                )
        sync_admin_email(db, email_value)
        settings.ADMIN_EMAIL = email_value

        # Recréer l'instance du service email avec la nouvelle configuration
        email_service.smtp_server = config.smtp_server
        email_service.smtp_port = config.smtp_port
        email_service.smtp_username = config.smtp_username
        email_service.smtp_password = config.smtp_password
        email_service.sender_email = config.smtp_sender_email
        email_service.admin_email = email_value

        db.commit()
        record_audit(
            db,
            current_user.username,
            "email_config_updated",
            target="admin_email",
            detail=f"Admin Email synchronisé : {email_value}",
            ip_address=request.client.host if request.client else None,
        )
        return {
            "status": "success",
            "message": "Configuration email mise à jour avec succès",
            "is_configured": email_service.is_configured()
        }
    except HTTPException:
        raise
    except Exception as e:
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail=f"Erreur lors de la mise à jour de la configuration: {str(e)}"
        )

@router.post("/test", summary="Tester l'envoi d'email")
async def test_email(
    request: EmailTestRequest,
    current_user: User = Depends(get_current_admin_user)
) -> dict:
    """
    Envoie un email de test pour vérifier la configuration SMTP.
    """
    if not email_service.is_configured():
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Le service email n'est pas configuré. Veuillez configurer les paramètres SMTP d'abord."
        )
    
    recipient = request.test_recipient or email_service.admin_email
    
    subject = "Test de configuration email - IDS-IPS ULPGL"
    body = """
Ceci est un email de test envoyé par le système IDS-IPS ULPGL.

Si vous recevez cet email, cela signifie que la configuration SMTP est correcte
et que le service d'envoi d'emails fonctionne normalement.

Détails de la configuration:
- Serveur SMTP: {smtp_server}
- Port: {smtp_port}
- Utilisateur: {smtp_username}
- Expéditeur: {sender_email}
- Destinataire: {recipient}

---
IDS-IPS ULPGL - Système de Détection et Prévention d'Intrusion
""".format(
        smtp_server=email_service.smtp_server,
        smtp_port=email_service.smtp_port,
        smtp_username=email_service.smtp_username,
        sender_email=email_service.sender_email,
        recipient=recipient
    )
    
    success = email_service.send_email(subject, body)
    
    if success:
        return {
            "status": "success",
            "message": f"Email de test envoyé avec succès à {recipient}"
        }
    else:
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail="Échec de l'envoi de l'email de test. Vérifiez votre configuration SMTP."
        )

@router.get("/status", summary="Vérifier le statut du service email")
async def get_email_status(
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_admin_user)
) -> dict:
    """
    Retourne le statut actuel du service email.
    """
    smtp_status = get_smtp_status()
    return {
        "is_configured": email_service.is_configured(),
        "smtp_server": settings.SMTP_SERVER,
        "smtp_port": settings.SMTP_PORT,
        "smtp_username": settings.SMTP_USERNAME,
        "sender_email": settings.SMTP_SENDER_EMAIL,
        "admin_email": resolve_admin_email(db) or settings.ADMIN_EMAIL,
        "last_error_stage": smtp_status.get("last_error_stage"),
        "last_error_at": smtp_status.get("last_error_at"),
        "last_success_at": smtp_status.get("last_success_at"),
    }


@router.post("/test-incident", summary="Tester le notifier d'incident critique (IP fictive 203.0.113.10)")
async def test_incident_notification(
    current_user: User = Depends(get_current_admin_user),
) -> dict:
    """Simule un CriticalEvent (IP de documentation 203.0.113.10), sans créer de règle.

    Chaque appel crée un incident de test distinct (préfixe sujet [TEST]).
    Retourne le statut d'envoi, l'étape SMTP et l'éventuelle erreur.
    """
    from app.services.incident_notifier import incident_notifier
    try:
        result = await incident_notifier.send_test_incident()
        return {
            "status": result.get("status"),
            "stage": result.get("stage"),
            "error": result.get("error"),
            "incident_id": result.get("incident_id"),
            "attempts": result.get("attempts"),
        }
    except Exception as exc:
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail=f"Échec du test d'incident : {exc.__class__.__name__}",
        )
