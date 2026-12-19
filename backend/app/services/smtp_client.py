"""Client SMTP unique et diagnosticable (Backend V2).

Étapes nommées : CONNECT | EHLO | STARTTLS | LOGIN | SEND.
- Pas de repli automatique entre ports.
- SMTP_USE_SSL=auto : SSL si port 465, sinon STARTTLS.
- ehlo() avant et après starttls().
- Les échecs sont journalisés avec l'étape et la classe d'exception.
  Jamais le mot de passe, jamais de trace SMTP brute (pas de set_debuglevel).
- last_error_stage, last_error_at, last_success_at conservés en mémoire.
"""
from __future__ import annotations

import logging
import smtplib
import ssl
import threading
import time
from dataclasses import dataclass
from typing import Any, Dict, Optional

from app.core.config import settings

logger = logging.getLogger("ids_ips.smtp")

_STAGES = ("CONNECT", "EHLO", "STARTTLS", "LOGIN", "SEND")

_LOGIN_HINT = (
    "authentification refusée ou connexion coupée par le serveur : "
    "vérifier `SMTP_USERNAME` (adresse complète) et le mot de passe "
    "d'application (16 caractères, sans espaces)"
)

_status_lock = threading.Lock()
_status: Dict[str, Any] = {
    "last_error_stage": None,
    "last_error_at": None,
    "last_success_at": None,
}


@dataclass
class SmtpResult:
    ok: bool
    stage: str
    error_class: Optional[str] = None
    error_detail: Optional[str] = None


def get_smtp_status() -> Dict[str, Any]:
    with _status_lock:
        return dict(_status)


def _record_error(stage: str, detail: Optional[str]) -> None:
    with _status_lock:
        _status["last_error_stage"] = stage
        _status["last_error_at"] = time.time()


def _record_success() -> None:
    with _status_lock:
        _status["last_success_at"] = time.time()


def _sanitize(exc: Exception) -> str:
    """Détail d'erreur court, sans mot de passe."""
    text = f"{exc.__class__.__name__}: {exc}"
    pwd = getattr(settings, "SMTP_PASSWORD", None)
    if pwd:
        text = text.replace(str(pwd), "***")
    return text[:300]


def _use_ssl() -> bool:
    raw = getattr(settings, "SMTP_USE_SSL", "auto")
    if isinstance(raw, bool):
        return raw
    value = str(raw or "auto").strip().lower()
    if value in ("1", "true", "yes", "on", "ssl"):
        return True
    if value in ("0", "false", "no", "off", "starttls"):
        return False
    return int(getattr(settings, "SMTP_PORT", 587)) == 465


def send_message(msg, to: str) -> SmtpResult:
    """Envoie `msg` à `to` étape par étape et retourne un SmtpResult."""
    server_host = settings.SMTP_SERVER
    port = int(settings.SMTP_PORT)
    username = settings.SMTP_USERNAME
    password = settings.SMTP_PASSWORD
    sender = settings.SMTP_SENDER_EMAIL
    recipient = to or settings.ADMIN_EMAIL

    if not all([server_host, port, username, password, sender, recipient]):
        logger.warning("SMTP inactif : paramètres manquants (serveur/port/identifiants/expéditeur/destinataire).")
        _record_error("CONNECT", "configuration incomplète")
        return SmtpResult(False, "CONNECT", "ConfigError", "configuration SMTP incomplète")

    timeout = int(getattr(settings, "SMTP_TIMEOUT_SECONDS", 15) or 15)
    context = ssl.create_default_context()
    use_ssl = _use_ssl()
    stage = "CONNECT"
    server: Optional[smtplib.SMTP] = None
    try:
        if use_ssl:
            server = smtplib.SMTP_SSL(server_host, port, context=context, timeout=timeout)
        else:
            server = smtplib.SMTP(server_host, port, timeout=timeout)

        if use_ssl:
            stage = "EHLO"
            server.ehlo()
        else:
            stage = "EHLO"
            server.ehlo()
            stage = "STARTTLS"
            server.starttls(context=context)
            stage = "EHLO"
            server.ehlo()

        stage = "LOGIN"
        server.login(username, password)

        stage = "SEND"
        server.send_message(msg)

        _record_success()
        logger.info("Email expédié avec succès à %s", recipient)
        return SmtpResult(True, "SEND")
    except Exception as exc:
        error_class = exc.__class__.__name__
        detail = _sanitize(exc)
        _record_error(stage, detail)
        if stage == "LOGIN":
            logger.error(
                "Échec SMTP à l'étape %s (%s) : %s",
                stage, error_class, _LOGIN_HINT,
            )
        else:
            logger.error(
                "Échec SMTP à l'étape %s (%s) : %s",
                stage, error_class, detail,
            )
        return SmtpResult(False, stage, error_class, detail)
    finally:
        if server is not None:
            try:
                server.quit()
            except Exception:
                try:
                    server.close()
                except Exception:
                    pass


__all__ = ["SmtpResult", "send_message", "get_smtp_status"]
