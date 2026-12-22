"""
Critical Trigger Service - Détection de seuils critiques par IP source.

Surveille les métriques suivantes par IP source sur une fenêtre glissante :
- Nombre de SYN purs
- Nombre de ports de destination distincts (TCP/UDP)
- Nombre total de paquets (paquets/s moyen)
- Nombre de paquets ICMP

Émet un événement CriticalEvent quand un seuil est franchi.
"""
from __future__ import annotations

import asyncio
import time
import logging
from collections import defaultdict, deque
from dataclasses import dataclass, field
from typing import Dict, Callable, Awaitable, Optional, Set
from threading import Lock

from app.core.config import settings
from app.engine.firewall import firewall_manager
from app.services.mitigation_service import mitigation_service, SOURCE_AUTO_SCORE
from app.core.engine_state import engine_state, EngineMode
from app.core.thread_pools import get_firewall_threadpool
from app.services.flow_aggregator import flow_aggregator
from app.services.decision_engine import AGENT_BLOCK
from app.ml.tree_runtime import tree_runtime

logger = logging.getLogger("ids_ips.critical_trigger")


@dataclass
class CriticalEvent:
    """Événement émis quand un seuil critique est franchi."""
    ip: str
    signal: str  # "syn", "distinct_ports", "pps", "icmp"
    value: int
    window_s: int
    protocols: Dict[str, int]
    event_count: int
    score: Optional[int]
    rule_id: Optional[int]
    rule_status: str  # "ACTIVE" | "PENDING"
    alert_id: Optional[int]
    outcome: str = "unknown"  # blocked_new|promoted_pending|reapplied_missing|already_active|pending_manual_mode|protected_refused|failed
    ts: float = field(default_factory=time.time)


class CriticalEventBus:
    """Bus d'événements simple pour CriticalEvent.

    - subscribe(async_callback) : ajoute un abonné
    - emit(event) : appelle tous les abonnés ; exceptions isolées et loggées
    """

    def __init__(self) -> None:
        self._subscribers: list[Callable[[CriticalEvent], Awaitable[None]]] = []
        self._lock = Lock()

    def subscribe(self, callback: Callable[[CriticalEvent], Awaitable[None]]) -> None:
        with self._lock:
            self._subscribers.append(callback)

    def unsubscribe(self, callback: Callable[[CriticalEvent], Awaitable[None]]) -> None:
        with self._lock:
            if callback in self._subscribers:
                self._subscribers.remove(callback)

    async def emit(self, event: CriticalEvent) -> None:
        with self._lock:
            subscribers = list(self._subscribers)

        for cb in subscribers:
            try:
                await cb(event)
            except Exception as e:
                logger.error(f"CriticalEvent subscriber failed: {e}", exc_info=True)


class SlidingWindowCounter:
    """Compteur à fenêtre glissante O(1) amorti pour une métrique par IP."""

    def __init__(self, window_seconds: int) -> None:
        self.window_seconds = window_seconds
        self._timestamps: Dict[str, deque] = defaultdict(deque)
        self._lock = Lock()

    def add(self, ip: str, timestamp: float = None) -> int:
        """Ajoute un événement et retourne le compteur actuel dans la fenêtre."""
        if timestamp is None:
            timestamp = time.time()

        with self._lock:
            q = self._timestamps[ip]
            q.append(timestamp)
            cutoff = timestamp - self.window_seconds
            while q and q[0] <= cutoff:
                q.popleft()
            return len(q)

    def get(self, ip: str, timestamp: float = None) -> int:
        """Retourne le compteur actuel sans ajouter d'événement."""
        if timestamp is None:
            timestamp = time.time()

        with self._lock:
            q = self._timestamps.get(ip, deque())
            cutoff = timestamp - self.window_seconds
            while q and q[0] <= cutoff:
                q.popleft()
            return len(q)

    def cleanup(self, max_age_seconds: float = 300.0, now: float = None) -> None:
        """Nettoie les entrées inactives."""
        if now is None:
            now = time.time()
        with self._lock:
            to_delete = [
                ip for ip, q in self._timestamps.items()
                if not q or (now - q[-1]) > max_age_seconds
            ]
            for ip in to_delete:
                del self._timestamps[ip]


class DistinctPortTracker:
    """Suit les ports de destination distincts par IP source sur une fenêtre glissante."""

    def __init__(self, window_seconds: int) -> None:
        self.window_seconds = window_seconds
        # ip -> {port: timestamp}
        self._ports: Dict[str, Dict[int, float]] = defaultdict(dict)
        self._lock = Lock()

    def add(self, ip: str, port: int, timestamp: float = None) -> int:
        """Ajoute un port et retourne le nombre de ports distincts dans la fenêtre."""
        if timestamp is None:
            timestamp = time.time()

        with self._lock:
            ports = self._ports[ip]
            ports[port] = timestamp
            cutoff = timestamp - self.window_seconds
            to_delete = [p for p, ts in ports.items() if ts <= cutoff]
            for p in to_delete:
                del ports[p]
            return len(ports)

    def get(self, ip: str, timestamp: float = None) -> int:
        """Retourne le nombre de ports distincts sans ajouter."""
        if timestamp is None:
            timestamp = time.time()

        with self._lock:
            ports = self._ports.get(ip, {})
            cutoff = timestamp - self.window_seconds
            return sum(1 for ts in ports.values() if ts > cutoff)

    def cleanup(self, max_age_seconds: float = 300.0, now: float = None) -> None:
        """Nettoie les entrées inactives."""
        if now is None:
            now = time.time()
        with self._lock:
            to_delete = []
            for ip, ports in self._ports.items():
                if not ports:
                    to_delete.append(ip)
                    continue
                active = {p: ts for p, ts in ports.items() if ts >= now - max_age_seconds}
                if not active:
                    to_delete.append(ip)
                else:
                    self._ports[ip] = active
            for ip in to_delete:
                del self._ports[ip]


class CriticalTrigger:
    """Détecteur de seuils critiques avec cooldown par IP."""

    def __init__(self) -> None:
        # Configuration depuis settings
        self.enabled = getattr(settings, "CRITICAL_TRIGGER_ENABLED", True)
        self.window_seconds = getattr(settings, "CRITICAL_WINDOW_SECONDS", 5)
        self.syn_threshold = getattr(settings, "CRITICAL_SYN_COUNT", 150)
        self.distinct_ports_threshold = getattr(settings, "CRITICAL_DISTINCT_PORTS", 40)
        self.pps_threshold = getattr(settings, "CRITICAL_PACKETS_PER_SECOND", 300)
        self.icmp_threshold = getattr(settings, "CRITICAL_ICMP_COUNT", 200)
        self.cooldown_seconds = getattr(settings, "CRITICAL_COOLDOWN_SECONDS", 300)

        # Trackers par signal
        self._syn_tracker = SlidingWindowCounter(self.window_seconds)
        self._port_tracker = DistinctPortTracker(self.window_seconds)
        self._pps_tracker = SlidingWindowCounter(self.window_seconds)
        self._icmp_tracker = SlidingWindowCounter(self.window_seconds)

        # Cooldown par IP (IP -> timestamp de fin de cooldown)
        self._cooldown: Dict[str, float] = {}
        self._cooldown_lock = Lock()

        # Bus d'événements
        self.events = CriticalEventBus()

        # Protocoles comptés pour l'événement
        self._protocol_counts: Dict[str, Dict[str, int]] = defaultdict(lambda: defaultdict(int))
        self._protocol_lock = Lock()

        # Tâche de nettoyage périodique
        self._cleanup_task: Optional[asyncio.Task] = None
        self._running = False

    def start(self) -> None:
        """Démarre la tâche de nettoyage périodique."""
        if self._running:
            return
        self._running = True
        self._cleanup_task = asyncio.create_task(self._cleanup_loop())
        logger.info("CriticalTrigger démarré (fenêtre=%ds, seuils: SYN=%d, ports=%d, pps=%d, ICMP=%d, cooldown=%ds)",
                    self.window_seconds, self.syn_threshold, self.distinct_ports_threshold,
                    self.pps_threshold, self.icmp_threshold, self.cooldown_seconds)

    async def stop(self) -> None:
        """Arrête la tâche de nettoyage."""
        self._running = False
        if self._cleanup_task and not self._cleanup_task.done():
            self._cleanup_task.cancel()
            try:
                await self._cleanup_task
            except asyncio.CancelledError:
                pass

    async def _cleanup_loop(self) -> None:
        """Nettoie périodiquement les trackers et les cooldowns expirés."""
        while self._running:
            try:
                await asyncio.sleep(60)  # Nettoyage toutes les minutes
                now = time.time()

                # Nettoyer trackers
                self._syn_tracker.cleanup(300)
                self._port_tracker.cleanup(300)
                self._pps_tracker.cleanup(300)
                self._icmp_tracker.cleanup(300)

                # Nettoyer cooldowns expirés
                with self._cooldown_lock:
                    expired = [ip for ip, exp in self._cooldown.items() if exp < now]
                    for ip in expired:
                        del self._cooldown[ip]

                # Nettoyer comptages de protocoles
                with self._protocol_lock:
                    to_delete = []
                    for ip, protos in self._protocol_counts.items():
                        if not protos:
                            to_delete.append(ip)
                    for ip in to_delete:
                        del self._protocol_counts[ip]

            except asyncio.CancelledError:
                break
            except Exception as e:
                logger.error(f"Erreur dans CriticalTrigger cleanup: {e}")

    def _is_in_cooldown(self, ip: str) -> bool:
        """Vérifie si l'IP est en cooldown."""
        with self._cooldown_lock:
            exp = self._cooldown.get(ip, 0)
            return exp > time.time()

    def _set_cooldown(self, ip: str) -> None:
        """Met l'IP en cooldown."""
        with self._cooldown_lock:
            self._cooldown[ip] = time.time() + self.cooldown_seconds

    def _add_protocol(self, ip: str, protocol: str) -> None:
        """Incrémente le compteur de protocole pour l'IP."""
        with self._protocol_lock:
            self._protocol_counts[ip][protocol] += 1

    def _get_protocols(self, ip: str) -> Dict[str, int]:
        """Retourne les compteurs de protocoles pour l'IP."""
        with self._protocol_lock:
            return dict(self._protocol_counts.get(ip, {}))

    def _clear_protocols(self, ip: str) -> None:
        """Efface les compteurs de protocoles pour l'IP."""
        with self._protocol_lock:
            if ip in self._protocol_counts:
                del self._protocol_counts[ip]

    def _agent_decision_for(self, src_ip: str) -> tuple[str, Optional[str]]:
        """Demande à l'agent IA (Decision Tree) son action sur les features réelles.

        Aucun blocage automatique sans avis de l'agent : sans flux réel ou si le
        modèle est dégradé, l'action vaut "unavailable" et le système n'alerte
        que (pas de règle de blocage).
        """
        try:
            row, dst_port = flow_aggregator.get_features_and_port_for_ip(src_ip)
            if row is None:
                return "unavailable", "aucun flux reel pour cette IP"
            res = tree_runtime.predict(row, destination_port=dst_port)
            if res.degraded:
                return "unavailable", res.reason
            return res.action, None
        except Exception as exc:
            return "unavailable", str(exc)

    async def process_packet(self, features: Dict[str, Any]) -> Optional[CriticalEvent]:
        """
        Traite un paquet et vérifie les seuils critiques.
        Retourne un CriticalEvent si un seuil est franchi, None sinon.
        """
        if not self.enabled:
            return None

        src_ip = features.get("source_ip")
        if not src_ip:
            return None

        # Ignorer les IPs protégées
        if firewall_manager.is_protected(src_ip):
            return None

        # Vérifier cooldown
        if self._is_in_cooldown(src_ip):
            return None

        protocol = features.get("protocol", "UNKNOWN")
        dst_port = features.get("destination_port")
        flags = features.get("flags_int", 0)
        timestamp = features.get("timestamp", time.time())

        # Compter le protocole
        self._add_protocol(src_ip, protocol)

        triggered_signal = None
        triggered_value = 0

        # 1. SYN purs (TCP flags SYN sans ACK)
        is_syn_pure = (flags & 0x02) and not (flags & 0x10)
        if is_syn_pure and self.syn_threshold > 0:
            count = self._syn_tracker.add(src_ip, timestamp)
            if count >= self.syn_threshold:
                triggered_signal = "syn"
                triggered_value = count

        # 2. Ports distincts
        if dst_port is not None and self.distinct_ports_threshold > 0:
            count = self._port_tracker.add(src_ip, dst_port, timestamp)
            if count >= self.distinct_ports_threshold:
                triggered_signal = "distinct_ports"
                triggered_value = count

        # 3. Paquets par seconde (tous protocoles)
        if self.pps_threshold > 0:
            count = self._pps_tracker.add(src_ip, timestamp)
            # Calculer le taux moyen sur la fenêtre
            rate = count / self.window_seconds
            if rate >= self.pps_threshold:
                triggered_signal = "pps"
                triggered_value = int(rate)

        # 4. ICMP
        if protocol == "ICMP" and self.icmp_threshold > 0:
            count = self._icmp_tracker.add(src_ip, timestamp)
            if count >= self.icmp_threshold:
                triggered_signal = "icmp"
                triggered_value = count

        if triggered_signal is None:
            return None

        # Seuil franchi - déclencher
        logger.warning(f"CRITICAL TRIGGER: {src_ip} - {triggered_signal}={triggered_value} (fenêtre={self.window_seconds}s)")

        # Mettre en cooldown
        self._set_cooldown(src_ip)

        # Récupérer les protocoles pour l'événement
        protocols = self._get_protocols(src_ip)
        self._clear_protocols(src_ip)

        # Total événements dans la fenêtre (approximatif via pps_tracker)
        event_count = self._pps_tracker.get(src_ip, timestamp)

        # L'agent IA doit décider le blocage (seuil dépassé et action "block").
        # Sinon le système alerte seulement et laisse le trafic passer.
        agent_action, agent_note = self._agent_decision_for(src_ip)
        agent_blocks = agent_action == AGENT_BLOCK
        logger.info(
            "critical_trigger_agent ip=%s action=%s note=%s", src_ip, agent_action, agent_note
        )

        # Déterminer action de mitigation
        rule_id = None
        rule_status = "NONE"
        alert_id = None
        score = 100  # Score max pour seuil critique
        outcome = "failed"

        try:
            # Vérifier si une règle existe déjà pour cette IP
            existing_rule = await mitigation_service.find_rule(ip=src_ip)

            if existing_rule and existing_rule.status == "PENDING":
                rule_id = existing_rule.id
                rule_status = existing_rule.status
                if not agent_blocks:
                    outcome = "pending_agent_refused"
                elif engine_state.is_manual:
                    outcome = "pending_manual_mode"
                else:
                    # Promouvoir en ACTIVE
                    promoted = await mitigation_service.promote_pending_to_active(
                        existing_rule.id, actor="critical_trigger"
                    )
                    rule_id = promoted["id"]
                    rule_status = promoted["status"]
                    outcome = "promoted_pending"
            elif existing_rule and existing_rule.status == "ACTIVE":
                rule_id = existing_rule.id
                rule_status = existing_rule.status
                # Vérifier la présence réelle dans iptables et réappliquer si absente
                loop = asyncio.get_running_loop()
                exists_in_fw = await loop.run_in_executor(
                    get_firewall_threadpool(), firewall_manager.rule_exists, src_ip
                )
                if exists_in_fw:
                    outcome = "already_active"
                else:
                    applied = await mitigation_service._apply_firewall(existing_rule, active=True)
                    outcome = "reapplied_missing" if applied else "failed"
            elif not agent_blocks:
                # Seuil franchi mais l'agent ne demande pas le blocage : alerte seule.
                outcome = f"no_block_agent_{agent_action}"
            else:
                # Créer nouvelle règle (en mode manuel, force_pending=True)
                force_pending = engine_state.is_manual
                rule = await mitigation_service.request_block(
                    ip=src_ip,
                    source=SOURCE_AUTO_SCORE,
                    reason=(
                        f"seuil critique: {triggered_signal}={triggered_value}/{self.window_seconds}s"
                        f" (agent={agent_action})"
                    ),
                    score=score,
                    actor="critical_trigger",
                    force_pending=force_pending,
                )
                rule_id = rule["id"]
                rule_status = rule["status"]

                if rule_status == "PENDING" and not engine_state.is_manual:
                    promoted = await mitigation_service.promote_pending_to_active(
                        rule_id, actor="critical_trigger"
                    )
                    rule_id = promoted["id"]
                    rule_status = promoted["status"]
                outcome = "pending_manual_mode" if rule_status == "PENDING" else "blocked_new"

        except Exception as e:
            outcome = "protected_refused" if firewall_manager.is_protected(src_ip) else "failed"
            logger.error(f"Erreur mitigation pour {src_ip}: {e}")
            # L'événement est émis quand même pour notification

        logger.info(
            "critical_trigger_outcome ip=%s outcome=%s rule_id=%s rule_status=%s",
            src_ip, outcome, rule_id, rule_status,
        )

        # Alerte 'seuil_critique' en base (sans e-mail direct : le notifier
        # d'incidents est abonné au bus critical_events).
        try:
            from app.services.alert_manager import alert_manager
            alert_data = {
                "source_ip": src_ip,
                "destination_ip": features.get("destination_ip") or "unknown",
                "source_port": features.get("source_port"),
                "destination_port": features.get("destination_port"),
                "protocol": features.get("protocol") or "UNKNOWN",
                "alert_type": "seuil_critique",
                "description": (
                    f"Seuil critique franchi: {triggered_signal}={triggered_value}/"
                    f"{self.window_seconds}s (agent={agent_action}, outcome={outcome})"
                ),
                "severity": "tres_critique",
                "is_blocked": rule_status == "ACTIVE",
                "is_manual_block": False,
                "validated_by_admin": False,
                "event_count": max(1, int(event_count or 1)),
                "risk_score": score,
                "decision": (
                    "auto" if rule_status == "ACTIVE"
                    else "pending" if rule_status == "PENDING"
                    else "none"
                ),
            }
            await alert_manager.process_new_alert(alert_data)
            alert_id = alert_data.get("id")
        except Exception as exc:
            logger.error("CriticalTrigger: création alerte seuil_critique impossible: %s", exc)

        # Créer l'événement
        event = CriticalEvent(
            ip=src_ip,
            signal=triggered_signal,
            value=triggered_value,
            window_s=self.window_seconds,
            protocols=protocols,
            event_count=event_count,
            score=score,
            rule_id=rule_id,
            rule_status=rule_status,
            alert_id=alert_id,
            outcome=outcome,
            ts=timestamp,
        )

        # Émettre l'événement (async, non-bloquant)
        asyncio.create_task(self.events.emit(event))

        return event


# Instance singleton
critical_trigger = CriticalTrigger()
# Alias public du bus d'événements critiques
critical_events = critical_trigger.events