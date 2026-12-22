import smtplib
import ssl
import asyncio
import logging
import threading
import time
from collections import deque
from email.mime.text import MIMEText
from email.mime.multipart import MIMEMultipart
from typing import Dict, Any, Callable
from sqlalchemy.orm import Session
from app.core.config import settings
from app.core.dependencies import SessionLocal
from app.db.models import Alert
from app.services import smtp_client
from app.services.websocket_manager import websocket_manager

logger = logging.getLogger("ids_ips.alerts")

class AlertManager:
    def __init__(self, db_session_factory: Callable[[], Session]) -> None:
        self.db_session_factory: Callable[[], Session] = db_session_factory
        # Limiteur : au plus 1 e-mail par IP et par incident (fenêtre de silence).
        self._email_limit_lock = threading.Lock()
        self._email_last_sent: Dict[str, float] = {}

    def _sync_send_email_alert(self, alert_data: Dict[str, Any]) -> None:
        """
        Envoi d'email HTML/Texte avec gestion dynamique SSL/TLS.

        Limité : au plus 1 e-mail par IP et par incident (EMAIL_INCIDENT_SILENCE_SECONDS),
        sinon journalisé 'skipped'. Les e-mails d'authentification ne passent pas ici.
        """
        source_ip = str(alert_data.get("source_ip") or "unknown")
        if not getattr(settings, "EMAIL_NOTIFICATIONS_ENABLED", True):
            logger.info("Alerte e-mail ignorée (notifications désactivées): ip=%s", source_ip)
            return
        silence = int(getattr(settings, "EMAIL_INCIDENT_SILENCE_SECONDS", 1800))
        now = time.time()
        with self._email_limit_lock:
            last = self._email_last_sent.get(source_ip)
            if last is not None and (now - last) <= silence:
                logger.info("Alerte e-mail ignorée (skipped, 1 mail par IP et par incident): ip=%s", source_ip)
                return
        # L'Admin Email est synchronisé avec la table `users` : résolution à
        # l'envoi pour qu'un changement via l'interface soit effectif.
        from app.core.admin_email import current_admin_email
        admin_email = current_admin_email()
        required_configs = [
            settings.SMTP_SERVER, settings.SMTP_PORT,
            settings.SMTP_USERNAME, settings.SMTP_PASSWORD,
            admin_email, settings.SMTP_SENDER_EMAIL
        ]
        if not all(required_configs):
            logger.warning("Sous-système SMTP inactif: paramètres manquants.")
            return

        message = MIMEMultipart("alternative")
        message["Subject"] = f"[IDS/IPS CRITICAL] {alert_data.get('alert_type', 'Anomalie')}"
        message["From"] = settings.SMTP_SENDER_EMAIL
        message["To"] = admin_email

        # --- Génération du contenu Texte et HTML (Issu du Script 8) ---
        text_content = "Une alerte de sécurité a été détectée :\n\n"
        html_content = "<html><body style='font-family: Arial, sans-serif;'><h2 style='color: #d9534f;'>⚠ Alerte Réseau</h2><ul style='background-color: #f9f9f9; padding: 15px; border-left: 4px solid #d9534f; list-style-type: none;'>"
        
        for key, value in alert_data.items():
            text_content += f"{key.replace('_', ' ').title()}: {value}\n"
            html_content += f"<li style='margin-bottom: 8px;'><b>{key.replace('_', ' ').title()}</b>: {value}</li>"
        
        html_content += "</ul></body></html>"

        message.attach(MIMEText(text_content, "plain", "utf-8"))
        message.attach(MIMEText(html_content, "html", "utf-8"))

        result = smtp_client.send_message(message, admin_email)
        if result.ok:
            with self._email_limit_lock:
                self._email_last_sent[source_ip] = time.time()
        else:
            logger.error(
                "Échec de l'envoi SMTP à l'étape %s (%s)",
                result.stage, result.error_class,
            )

    async def _save_to_database(self, alert_data: Dict[str, Any]) -> None:
        """
        Écriture DB isolée dans un thread pour ne JAMAIS bloquer l'Event Loop.
        """
        def _write() -> None:
            with self.db_session_factory() as db:
                # Ne jamais transmettre 'id' : la base génère l'identifiant.
                # Un dict réutilisé (coalescence) peut déjà porter l'id d'une
                # alerte existante ; le réutiliser provoque un UNIQUE constraint failed.
                model_fields = {
                    k: v for k, v in alert_data.items()
                    if k != "id" and hasattr(Alert, k) and not isinstance(v, (set, deque))
                }
                db_alert = Alert(**model_fields)
                db.add(db_alert)
                db.commit()
                alert_data["id"] = db_alert.id

        await asyncio.to_thread(_write)

    # Types d'evenements internes du backend qui ne sont PAS du trafic reseau.
    # Ils sont refuses pour que la base, l'interface et le modele ne recoivent
    # que des alertes issues de paquets capturse.
    _NON_TRAFFIC_ALERT_TYPES = {
        "protected_ip_block_refused",
        "firewall_block_failure",
    }

    @classmethod
    def _is_network_traffic_alert(cls, alert_data: Dict[str, Any]) -> bool:
        """Vrai seulement pour une alerte issue du trafic reseau capturse."""
        source_ip = str(alert_data.get("source_ip") or "").strip()
        alert_type = str(alert_data.get("alert_type") or "").strip().lower()
        if not source_ip or not alert_type:
            return False
        if alert_type in cls._NON_TRAFFIC_ALERT_TYPES:
            return False
        return True

    async def process_new_alert(self, alert_data: Dict[str, Any]) -> None:
        """Orchestration asynchrone et parallele des notifications."""
        if not self._is_network_traffic_alert(alert_data):
            logger.warning(
                "Alerte ignoree (pas du trafic reseau): type=%s source_ip=%s",
                alert_data.get("alert_type"), alert_data.get("source_ip"),
            )
            return
        logger.info(f"Prise en charge de l'alerte: {alert_data.get('alert_type')}")
        
        try:
            await self._save_to_database(alert_data)
            # Plus d'e-mail par alerte : les e-mails critiques passent par
            # l'IncidentNotifier (abonné au bus critical_events, 2 mails max).
            await asyncio.gather(
                websocket_manager.broadcast(alert_data),
                return_exceptions=True,
            )
        except Exception as e:
            logger.critical(f"Defaillance de l'orchestrateur d'alertes: {str(e)}")

    def get_global_stats(self) -> Dict[str, Any]:
        """
        Calcule les statistiques globales depuis la base de donnees.
        Utilise par l'outil MCP get_security_stats_and_alerts.
        """
        db_session = self.db_session_factory()
        try:
            total_alerts = db_session.query(Alert).count()
            high_severity_alerts = db_session.query(Alert).filter(
                Alert.severity.in_(("critique", "tres_critique", "eleve"))
            ).count()
            anomaly_rate = round(high_severity_alerts / total_alerts, 4) if total_alerts > 0 else 0.0
            return {
                "total_alerts": total_alerts,
                "anomaly_rate": anomaly_rate,
                "high_severity_count": high_severity_alerts,
            }
        finally:
            db_session.close()


alert_manager = AlertManager(db_session_factory=SessionLocal)
