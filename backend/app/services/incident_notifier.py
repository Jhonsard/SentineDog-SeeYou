"""Notifier d'incidents critiques (Backend V2, chantier C/B4).

Abonné au bus critical_events, il envoie AU PLUS 2 e-mails par incident :
- mail n°1 (initial) à la réception d'un CriticalEvent pour une IP sans incident ouvert ;
- mail n°2 (rappel) après EMAIL_REMINDER_DELAY_SECONDS, seulement si la règle est
  encore PENDING ou ACTIVE avec review_status == "A_REVOIR" (état relu en base) ;
- ensuite silence pendant EMAIL_INCIDENT_SILENCE_SECONDS sans nouvel événement critique.

Contraintes : contrainte d'unicité (incident_id, kind) en base, envoi hors de
la boucle de paquets (tâche + asyncio.to_thread + timeout), un seul envoi à la
fois (sémaphore de 1), retries bornés, disjoncteur 5 min après 3 échecs suivis.
Aucune exception ne remonte au critical_trigger ni au traitement des paquets.
"""
from __future__ import annotations

import asyncio
import html as html_lib
import logging
import time
import uuid
from datetime import datetime, timezone
from email.mime.multipart import MIMEMultipart
from email.mime.text import MIMEText
from typing import Any, Callable, Dict, Optional

from sqlalchemy.orm import Session

from app.core.admin_email import current_admin_email
from app.core.config import settings
from app.core.dependencies import SessionLocal
from app.db.models import Alert, BlockedRule, IncidentNotification
from app.services import smtp_client
from app.services.critical_trigger import CriticalEvent, critical_trigger

logger = logging.getLogger("ids_ips.incident_notifier")


def _utc_now_naive() -> datetime:
    return datetime.now(timezone.utc).replace(tzinfo=None)


def _iso_utc(ts: float) -> str:
    return datetime.fromtimestamp(ts, tz=timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")


class IncidentNotifier:
    def __init__(self, db_session_factory: Optional[Callable[[], Session]] = None) -> None:
        self.db_session_factory = db_session_factory or SessionLocal
        self._sem = asyncio.Semaphore(1)
        self._tasks: set = set()
        self._state: Dict[str, Dict[str, Any]] = {}
        self._lock: Optional[asyncio.Lock] = None
        self._consecutive_failures = 0
        self._circuit_open_until = 0.0
        self._started = False

    def _ensure_lock(self) -> asyncio.Lock:
        if self._lock is None:
            self._lock = asyncio.Lock()
        return self._lock

    # ------------------------------------------------------------------ cycle de vie
    def start(self) -> None:
        if self._started:
            return
        critical_trigger.events.subscribe(self.handle_event)
        self._started = True
        logger.info("IncidentNotifier démarré")
        try:
            self._spawn(self._reload_recent())
        except Exception as exc:
            logger.warning("IncidentNotifier: rechargement initial impossible: %s", exc)

    async def stop(self) -> None:
        if self._started:
            try:
                critical_trigger.events.unsubscribe(self.handle_event)
            except Exception:
                pass
        self._started = False
        tasks = list(self._tasks)
        for task in tasks:
            task.cancel()
        for task in tasks:
            try:
                await task
            except (asyncio.CancelledError, Exception):
                pass
        self._tasks.clear()
        logger.info("IncidentNotifier arrêté")

    def _spawn(self, coro) -> None:
        task = asyncio.get_running_loop().create_task(coro)
        self._tasks.add(task)
        task.add_done_callback(self._tasks.discard)

    async def _reload_recent(self) -> None:
        """Recharge les incidents récents depuis la base (après redémarrage)."""
        silence = int(getattr(settings, "EMAIL_INCIDENT_SILENCE_SECONDS", 1800))
        since = _utc_now_naive().timestamp() - silence

        def _read():
            with self.db_session_factory() as db:
                rows = (
                    db.query(IncidentNotification)
                    .filter(IncidentNotification.kind == "initial")
                    .order_by(IncidentNotification.created_at.desc())
                    .limit(500)
                    .all()
                )
                out = []
                for r in rows:
                    created = r.created_at
                    if created is None:
                        continue
                    ts = created.timestamp() if hasattr(created, "timestamp") else float(created)
                    if ts >= since:
                        out.append((r.source_ip, r.incident_id, ts))
                return out

        try:
            recent = await asyncio.to_thread(_read)
        except Exception as exc:
            logger.warning("IncidentNotifier: rechargement des incidents impossible: %s", exc)
            return
        async with self._ensure_lock():
            for ip, incident_id, ts in recent:
                prev = self._state.get(ip)
                if prev is None or ts > prev["last_event_ts"]:
                    self._state[ip] = {
                        "incident_id": incident_id,
                        "last_event_ts": ts,
                        "reminder_scheduled": True,
                    }
        logger.info("IncidentNotifier: %d incident(s) récent(s) rechargé(s)", len(recent))

    # ------------------------------------------------------------------ bus
    async def handle_event(self, event: CriticalEvent) -> None:
        try:
            self._spawn(self._process_event(event))
        except Exception as exc:
            logger.error("IncidentNotifier: planification impossible: %s", exc)

    async def _process_event(self, event: CriticalEvent) -> None:
        try:
            if not getattr(settings, "EMAIL_NOTIFICATIONS_ENABLED", True):
                return
            now = time.time()
            silence = int(getattr(settings, "EMAIL_INCIDENT_SILENCE_SECONDS", 1800))
            ip = event.ip

            async with self._ensure_lock():
                st = self._state.get(ip)
                if st is not None and (now - st["last_event_ts"]) <= silence:
                    # Même incident : pas de nouveau mail (max 2 par incident).
                    st["last_event_ts"] = now
                    return
                incident_id = str(uuid.uuid4())
                self._state[ip] = {
                    "incident_id": incident_id,
                    "last_event_ts": now,
                    "reminder_scheduled": False,
                }

            await self._send_incident_mail(ip, event, incident_id, kind="initial")

            delay = int(getattr(settings, "EMAIL_REMINDER_DELAY_SECONDS", 300))
            async with self._ensure_lock():
                st = self._state.get(ip)
                if st and st["incident_id"] == incident_id:
                    st["reminder_scheduled"] = True
            self._spawn(self._reminder_loop(ip, incident_id, event, max(0, delay)))
        except Exception as exc:
            logger.error("IncidentNotifier: traitement événement impossible: %s", exc)

    async def _reminder_loop(self, ip: str, incident_id: str, event: CriticalEvent, delay: int) -> None:
        try:
            await asyncio.sleep(delay)
            await self._maybe_send_reminder(ip, incident_id, event)
        except asyncio.CancelledError:
            raise
        except Exception as exc:
            logger.error("IncidentNotifier: rappel impossible pour %s: %s", ip, exc)

    async def _maybe_send_reminder(self, ip: str, incident_id: str, event: CriticalEvent) -> None:
        async with self._ensure_lock():
            st = self._state.get(ip)
            if st is None or st["incident_id"] != incident_id:
                return
        if not getattr(settings, "EMAIL_NOTIFICATIONS_ENABLED", True):
            self._record_skipped(ip, incident_id, "reminder", event, "notifications_désactivées")
            return

        def _read_rule():
            if event.rule_id is None:
                return None
            with self.db_session_factory() as db:
                rule = db.get(BlockedRule, event.rule_id)
                if rule is None:
                    return None
                return rule.status, rule.review_status

        try:
            rule_state = await asyncio.to_thread(_read_rule)
        except Exception as exc:
            logger.warning("IncidentNotifier: lecture règle %s impossible: %s", event.rule_id, exc)
            self._record_skipped(ip, incident_id, "reminder", event, f"lecture_règle_impossible:{exc.__class__.__name__}")
            return

        if rule_state is None:
            self._record_skipped(ip, incident_id, "reminder", event, "aucune_règle")
            return
        rule_status, review_status = rule_state
        still_relevant = (
            rule_status == "PENDING"
            or (rule_status == "ACTIVE" and review_status == "A_REVOIR")
        )
        if not still_relevant:
            self._record_skipped(
                ip, incident_id, "reminder", event,
                f"règle hors condition ({rule_status}/{review_status})",
            )
            return

        action = self._action_label(rule_status, event.rule_id)
        await self._send_incident_mail(
            ip, event, incident_id, kind="reminder", action_override=action
        )

    # ------------------------------------------------------------------ base
    def _insert_notification(
        self, ip: str, incident_id: str, kind: str, event: CriticalEvent
    ) -> Optional[int]:
        """Insère la ligne (statut provisoire) ; retourne None si doublon (unicité)."""
        def _write():
            with self.db_session_factory() as db:
                row = IncidentNotification(
                    source_ip=ip,
                    incident_id=incident_id,
                    kind=kind,
                    status="failed",
                    attempts=0,
                    rule_id=event.rule_id,
                    alert_id=event.alert_id,
                    score=event.score,
                    error="envoi_en_cours",
                )
                db.add(row)
                db.commit()
                db.refresh(row)
                return row.id

        return _write()

    def _update_notification(
        self, row_id: int, status: str, attempts: int, error: Optional[str], sent: bool = False
    ) -> None:
        def _write():
            with self.db_session_factory() as db:
                row = db.get(IncidentNotification, row_id)
                if row is None:
                    return
                row.status = status
                row.attempts = attempts
                row.error = error
                if sent:
                    row.sent_at = _utc_now_naive()
                db.commit()

        _write()

    def _record_skipped(
        self, ip: str, incident_id: str, kind: str, event: CriticalEvent, reason: str
    ) -> None:
        try:
            row_id = self._insert_notification(ip, incident_id, kind, event)
            if row_id is not None:
                self._update_notification(row_id, "skipped", 0, reason[:500])
        except Exception:
            # Doublon (déjà notifié) ou erreur base : jamais fatal
            pass
        logger.info("IncidentNotifier: %s ignoré ip=%s incident=%s raison=%s", kind, ip, incident_id, reason)

    # ------------------------------------------------------------------ contenu et envoi
    @staticmethod
    def _action_label(rule_status: str, rule_id: Optional[int]) -> str:
        if rule_status == "ACTIVE":
            return f"bloquée (règle #{rule_id})" if rule_id is not None else "bloquée"
        return "en attente de validation"

    def _build_mail(
        self,
        ip: str,
        event: CriticalEvent,
        kind: str,
        subject_prefix: str,
        action: str,
    ):
        score_txt = str(event.score) if event.score is not None else "n/d"
        protos_txt = ", ".join(f"{k}: {v}" for k, v in (event.protocols or {}).items()) or "n/d"
        when = _iso_utc(event.ts or time.time())
        signal_txt = f"{event.signal}={event.value}/{event.window_s}s"
        title = "Rappel" if kind == "reminder" else "Attaque critique"
        if kind == "reminder":
            subject = f"{subject_prefix}[SentineDog] Rappel : attaque critique depuis {ip} ({action})"
        else:
            subject = f"{subject_prefix}[SentineDog] Attaque critique depuis {ip} ({action})"

        sender = settings.SMTP_SENDER_EMAIL or "noreply@localhost"
        # L'Admin Email est synchronisé avec la table `users` : on le résout
        # à l'envoi pour qu'un changement via l'interface soit effectif.
        recipient = current_admin_email() or ""
        msg = MIMEMultipart("alternative")
        msg["Subject"] = subject
        msg["From"] = sender
        msg["To"] = recipient

        lines = [
            f"{title} depuis {ip}",
            "",
            f"IP source : {ip}",
            f"Protocoles : {protos_txt}",
            f"Nombre d'événements : {event.event_count}",
            "Sévérité : tres_critique",
            f"Score : {score_txt}",
            f"Action : {action}",
            f"Signal déclencheur : {signal_txt}",
            f"Heure (UTC) : {when}",
        ]
        body = "\n".join(lines) + "\n"
        e = html_lib.escape
        rows = [
            ("IP source", ip),
            ("Protocoles", protos_txt),
            ("Nombre d'événements", str(event.event_count)),
            ("Sévérité", "tres_critique"),
            ("Score", score_txt),
            ("Action", action),
            ("Signal déclencheur", signal_txt),
            ("Heure (UTC)", when),
        ]
        html_body = (
            "<html><body style='font-family: Arial, sans-serif;'>"
            f"<h2 style='color:#d9534f;'>{e(title)}</h2><ul>"
            + "".join(f"<li><b>{e(k)}</b> : {e(v)}</li>" for k, v in rows)
            + "</ul></body></html>"
        )
        msg.attach(MIMEText(body, "plain", "utf-8"))
        msg.attach(MIMEText(html_body, "html", "utf-8"))
        return msg, recipient

    async def _send_incident_mail(
        self,
        ip: str,
        event: CriticalEvent,
        incident_id: str,
        kind: str,
        prefix: str = "",
        action_override: Optional[str] = None,
    ) -> Dict[str, Any]:
        action = action_override or self._action_label(event.rule_status, event.rule_id)
        try:
            row_id = await asyncio.to_thread(
                self._insert_notification, ip, incident_id, kind, event
            )
        except Exception as exc:
            logger.info(
                "IncidentNotifier: %s déjà traité ou insertion impossible (ip=%s incident=%s): %s",
                kind, ip, incident_id, exc.__class__.__name__,
            )
            return {"status": "skipped", "stage": None, "error": "déjà notifié", "incident_id": incident_id, "kind": kind, "attempts": 0}
        if row_id is None:
            return {"status": "skipped", "stage": None, "error": "déjà notifié", "incident_id": incident_id, "kind": kind, "attempts": 0}

        if not getattr(settings, "EMAIL_NOTIFICATIONS_ENABLED", True):
            await asyncio.to_thread(self._update_notification, row_id, "skipped", 0, "notifications_désactivées")
            return {"status": "skipped", "stage": None, "error": "notifications_désactivées", "incident_id": incident_id, "kind": kind, "attempts": 0}

        if time.time() < self._circuit_open_until:
            await asyncio.to_thread(self._update_notification, row_id, "skipped", 0, "circuit_ouvert_pause_5min")
            return {"status": "skipped", "stage": None, "error": "circuit_ouvert_pause_5min", "incident_id": incident_id, "kind": kind, "attempts": 0}

        msg, recipient = self._build_mail(ip, event, kind, prefix, action)
        max_attempts = max(1, int(getattr(settings, "EMAIL_MAX_RETRIES", 3) or 3))
        backoff = max(0, int(getattr(settings, "EMAIL_RETRY_BACKOFF_SECONDS", 30) or 0))
        timeout = int(getattr(settings, "SMTP_TIMEOUT_SECONDS", 15) or 15) + 10

        result = None
        attempts = 0
        async with self._sem:
            for attempt in range(1, max_attempts + 1):
                attempts = attempt
                try:
                    result = await asyncio.wait_for(
                        asyncio.to_thread(smtp_client.send_message, msg, recipient),
                        timeout=timeout,
                    )
                except Exception as exc:
                    result = smtp_client.SmtpResult(False, "SEND", exc.__class__.__name__, str(exc)[:300])
                if result.ok:
                    break
                if attempt < max_attempts and backoff > 0:
                    await asyncio.sleep(backoff * attempt)

        if result is not None and result.ok:
            self._consecutive_failures = 0
            await asyncio.to_thread(self._update_notification, row_id, "sent", attempts, None, True)
            logger.info("IncidentNotifier: %s envoyé ip=%s incident=%s", kind, ip, incident_id)
            return {"status": "sent", "stage": result.stage, "error": None, "incident_id": incident_id, "kind": kind, "attempts": attempts}

        stage = result.stage if result is not None else "CONNECT"
        err = f"{stage}: {result.error_class if result else 'Error'} {result.error_detail if result else ''}".strip()[:500]
        self._consecutive_failures += 1
        if self._consecutive_failures >= 3 and time.time() >= self._circuit_open_until:
            self._circuit_open_until = time.time() + 300
            logger.warning("IncidentNotifier: disjoncteur ouvert 5 min après 3 échecs consécutifs")
        await asyncio.to_thread(self._update_notification, row_id, "failed", attempts, err)
        logger.error("IncidentNotifier: %s échoué ip=%s incident=%s (%s)", kind, ip, incident_id, err)
        return {"status": "failed", "stage": stage, "error": err, "incident_id": incident_id, "kind": kind, "attempts": attempts}

    # ------------------------------------------------------------------ test
    async def send_test_incident(self) -> Dict[str, Any]:
        """Simule un CriticalEvent (IP de documentation 203.0.113.10), sans règle."""
        event = CriticalEvent(
            ip="203.0.113.10",
            signal="distinct_ports",
            value=45,
            window_s=5,
            protocols={"TCP": 45, "UDP": 2},
            event_count=47,
            score=100,
            rule_id=None,
            rule_status="PENDING",
            alert_id=None,
            outcome="pending_manual_mode",
            ts=time.time(),
        )
        incident_id = f"test-{uuid.uuid4()}"
        return await self._send_incident_mail(
            "203.0.113.10", event, incident_id, kind="initial",
            prefix="[TEST] ", action_override="en attente de validation",
        )


incident_notifier = IncidentNotifier()
