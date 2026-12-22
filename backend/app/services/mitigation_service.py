"""
Service unique de mitigation (blocage/déblocage d'IP).

SEUL module autorisé à appeler FirewallManager.block_ip / unblock_ip.
Tous les autres modules (alert.py, mcp/tools.py, ai_decision_service.py)
doivent passer par ce service.

Cycle de vie d'une règle : PENDING -> ACTIVE -> CANCELLED | EXPIRED.
"""
import asyncio
import time
import logging
from datetime import datetime, timezone
from typing import Dict, List, Optional, Callable
from sqlalchemy.orm import Session

from app.core.config import settings
from app.core.engine_state import engine_state
from app.engine.firewall import firewall_manager, ProtectedIPError
from app.core.dependencies import SessionLocal
from app.core.thread_pools import get_firewall_threadpool
from app.db.models import BlockedRule, Alert
from app.services.alert_manager import alert_manager

logger = logging.getLogger("ids_ips.mitigation")

SOURCE_AUTO_SCORE = "AUTO_SCORE"
SOURCE_AI = "AI"
SOURCE_MANUAL = "MANUAL"
SOURCE_MCP = "MCP"
VALID_SOURCES = {SOURCE_AUTO_SCORE, SOURCE_AI, SOURCE_MANUAL, SOURCE_MCP}

STATUS_PENDING = "PENDING"
STATUS_ACTIVE = "ACTIVE"
STATUS_CANCELLED = "CANCELLED"
STATUS_EXPIRED = "EXPIRED"

STATUS_A_REVOIR = "A_REVOIR"
STATUS_CONFIRMED = "CONFIRMED"
STATUS_DEBLOQUE = "DEBLOQUE"

VALID_STATUSES = {STATUS_PENDING, STATUS_ACTIVE, STATUS_CANCELLED, STATUS_EXPIRED, STATUS_A_REVOIR, STATUS_CONFIRMED, STATUS_DEBLOQUE}

DEFAULT_TTL_SECONDS = 3600  # 1 heure


class MitigationError(Exception):
    """Erreur métier du service de mitigation."""


class MitigationService:
    def __init__(
        self,
        db_session_factory: Optional[Callable[[], Session]] = None,
        fw=None,
    ) -> None:
        self.db_session_factory = db_session_factory or SessionLocal
        self.fw = fw or firewall_manager
        self._lock = asyncio.Lock()
        self._ip_locks: Dict[str, asyncio.Lock] = {}
        self._rules: Dict[str, BlockedRule] = {}  # ip_address -> règle en mémoire
        # IP ayant une règle ACTIVE (accès O(1) pour le silence des IP bloquées).
        # Une IP protégée n'entre jamais dans cet ensemble.
        self._active_blocked_ips: set = set()
        self._audit_log: List[dict] = []
        # Phase 4 : initialization des règles auto avec review_status A_REVOIR
        # (lazy loading depuis DB se fait dans _load_from_db)

    # ------------------------------------------------------------------ internes

    async def _ip_lock(self, ip: str) -> asyncio.Lock:
        async with self._lock:
            lock = self._ip_locks.get(ip)
            if lock is None:
                lock = asyncio.Lock()
                self._ip_locks[ip] = lock
            return lock

    def is_ip_blocked(self, ip: str) -> bool:
        """Vrai si l'IP possède une règle ACTIVE (accès O(1), sans await)."""
        return ip in self._active_blocked_ips

    def get_active_blocked_ips(self) -> set:
        """Copie de l'ensemble des IP bloquées ACTIVE."""
        return set(self._active_blocked_ips)

    def _sync_active_set_entry(self, ip: str, status: str) -> None:
        if status == STATUS_ACTIVE and not self.fw.is_protected(ip):
            self._active_blocked_ips.add(ip)
        else:
            self._active_blocked_ips.discard(ip)

    async def _audit(self, actor: str, action: str, ip: str, reason: str, detail: dict = None) -> None:
        entry = {
            "actor": actor,
            "action": action,
            "ip": ip,
            "reason": reason,
            "timestamp": time.time(),
        }
        if detail:
            entry["detail"] = detail
        async with self._lock:
            self._audit_log.append(entry)
        logger.info("AUDIT mitigation actor=%s action=%s ip=%s reason=%s", actor, action, ip, reason)

    async def _alert_protected(self, ip: str, reason: str, actor: str) -> None:
        """Trace un refus de blocage sur IP protégée sans créer d'alerte.

        Les alertes sont réservées au trafic réseau capturé ; ce refus est un
        évènement interne du backend, journalisé seulement.
        """
        logger.warning(
            "Blocage refusé sur IP protégée %s par %s: %s", ip, actor, reason
        )

    async def _load_from_db(self) -> None:
        def _read() -> Dict[str, BlockedRule]:
            with self.db_session_factory() as db:
                rows = db.query(BlockedRule).all()
                return {r.ip_address: r for r in rows}
        try:
            rules = await asyncio.to_thread(_read)
        except Exception:
            rules = {}
        async with self._lock:
            self._rules = rules
            self._active_blocked_ips = {
                r.ip_address for r in rules.values()
                if r.status == STATUS_ACTIVE and not self.fw.is_protected(r.ip_address)
            }

    async def _save_rule(self, rule: BlockedRule) -> BlockedRule:
        def _write():
            with self.db_session_factory() as db:
                db.add(rule)
                db.commit()
                db.refresh(rule)
            return rule
        rule = await asyncio.to_thread(_write)
        async with self._lock:
            self._rules[rule.ip_address] = rule
            self._sync_active_set_entry(rule.ip_address, rule.status)
        return rule

    async def _update_rule_status(self, rule: BlockedRule, status: str, actor: Optional[str] = None,
                            validated_by: Optional[str] = None, review_status: Optional[str] = None) -> BlockedRule:
        rule.status = status
        if validated_by is not None:
            rule.validated_by = validated_by
            rule.validated_at = datetime.now(timezone.utc)
        if review_status is not None:
            rule.review_status = review_status
            rule.reviewed_by = actor or "system"
            rule.reviewed_at = datetime.now(timezone.utc)
        def _write():
            with self.db_session_factory() as db:
                db.add(rule)
                db.commit()
                db.refresh(rule)
            return rule
        rule = await asyncio.to_thread(_write)
        async with self._lock:
            self._rules[rule.ip_address] = rule
            self._sync_active_set_entry(rule.ip_address, rule.status)
        return rule

    async def _apply_firewall(self, rule: BlockedRule, active: bool) -> bool:
        """Applique ou retire la règle iptables via FirewallManager (unique point d'appel)."""
        if active:
            try:
                return await self.fw.block_ip(rule.ip_address, reason=rule.reason or "Mitigation")
            except ProtectedIPError:
                return False
        else:
            return await self.fw.unblock_ip(rule.ip_address, admin_username=rule.validated_by or "system")

    async def _sync_active_rules_from_db(self) -> None:
        """
        Au démarrage : resynchronise les règles ACTIVE de la base avec iptables.
        Réapplique celles qui manquent. En dry-run, journalise seulement.

        FirewallManager.rule_exists est SYNCHRONE : appel dans le pool
        ids-firewall (pas de await direct). Une règle absente lors du contrôle
        -C n'est pas une erreur (log DEBUG côté firewall).
        """
        def _read():
            with self.db_session_factory() as db:
                return db.query(BlockedRule).filter(BlockedRule.status == STATUS_ACTIVE).all()

        try:
            active_rules = await asyncio.to_thread(_read)
        except Exception as exc:
            logger.warning("Resync : lecture des règles ACTIVE impossible: %s", exc)
            return

        # Recharge l'ensemble en mémoire des IP bloquées (hors IP protégées).
        async with self._lock:
            self._active_blocked_ips = {
                r.ip_address for r in active_rules
                if not self.fw.is_protected(r.ip_address)
            }

        if not active_rules:
            return

        logger.info("Resynchronisation de %d règle(s) ACTIVE depuis la base...", len(active_rules))
        loop = asyncio.get_running_loop()
        firewall_pool = get_firewall_threadpool()

        for rule in active_rules:
            ip = rule.ip_address
            if self.fw.is_protected(ip):
                logger.warning("Resync : IP protégée %s ignorée (jamais réappliquée)", ip)
                continue
            try:
                async with await self._ip_lock(ip):
                    # rule_exists est synchrone -> pool dédié, sans await.
                    exists_in_fw = await loop.run_in_executor(firewall_pool, self.fw.rule_exists, ip)

                    if not exists_in_fw:
                        logger.debug("Resync : règle ACTIVE absente du pare-feu pour %s", ip)
                        if self.fw.dry_run:
                            logger.info("[DRY-RUN] Resync : règle ACTIVE pour %s serait réappliquée (absente du pare-feu)", ip)
                            self.fw.blocked_ips[ip] = {
                                "blocked_at": time.time(),
                                "reason": rule.reason or "Resync",
                                "dry_run": True,
                                "chain": self.fw.chain,
                            }
                        else:
                            logger.warning("Resync : réapplication de la règle ACTIVE pour %s (absente du pare-feu)", ip)
                            success = await self.fw.block_ip(ip, reason=rule.reason or "Resync")
                            if not success:
                                logger.warning("Resync : impossible de réappliquer la règle pour %s", ip)
                                await self._audit("system", "resync_failed", ip, "Réapplication échouée", {"rule_id": rule.id})
                    else:
                        logger.debug("Resync : règle pour %s déjà présente dans le pare-feu", ip)
            except Exception as exc:
                logger.warning("Resync : échec pour %s sans interrompre les autres règles: %s", ip, exc)

    async def confirm_review(self, rule_id: int, actor: str) -> dict:
        """Confirme une règle ACTIVE en attente de revue (A_REVOIR -> CONFIRMED)."""
        async with self._lock:
            rule = self._get_rule_by_id(rule_id)
        if rule is None:
            raise MitigationError(f"Règle introuvable: {rule_id}")
        if rule.status != STATUS_ACTIVE:
            raise MitigationError(f"Règle {rule_id} n'est pas ACTIVE (status={rule.status})")
        rule = await self._update_rule_status(
            rule, STATUS_ACTIVE, validated_by=actor, review_status=STATUS_CONFIRMED
        )
        await self._audit(
            actor, "confirm_review", rule.ip_address, f"confirmation de la règle {rule_id}",
            {"rule_id": rule_id, "status": STATUS_ACTIVE, "review_status": STATUS_CONFIRMED},
        )
        return self._rule_dict(rule)

    # ------------------------------------------------------------------ API publique

    async def request_block(
        self,
        ip: str,
        source: str,
        reason: str,
        score: Optional[int] = None,
        alert_id: Optional[int] = None,
        actor: str = "system",
        force_pending: bool = False,
    ) -> dict:
        """
        Demande un blocage d'IP.

        Règles :
        - IP protégée -> refus + alerte, aucune règle créée.
        - Idempotente : IP déjà ACTIVE ou PENDING -> retourne la règle existante.
        - mode manual + source automatique (AUTO_SCORE/AI) -> PENDING (pas de blocage effectif).
        - mode assisted + source automatique -> ACTIVE avec review_status A_REVOIR (pas d'expiration).
        - source MANUAL/MCP -> précondition moteur/agent démarré (EngineState), puis ACTIVE.
        - force_pending -> statut initial PENDING quel que soit le mode (désaccord agent/score).
        - D3 : blocage automatique ttl=0, review_status=A_REVOIR, pas d'expiration automatique.
        """
        if source not in VALID_SOURCES:
            raise MitigationError(f"Source invalide: {source}")

        ip_lock = await self._ip_lock(ip)
        async with ip_lock:
            existing = self._rules.get(ip)
            if existing is None:
                if not self._rules:
                    await self._load_from_db()
                existing = self._rules.get(ip)

            if existing is not None and existing.status in (STATUS_ACTIVE, STATUS_PENDING):
                await self._audit(actor, "request_block_ignored_idempotent", ip, reason,
                            {"status": existing.status, "source": existing.source})
                return self._rule_dict(existing)

            if self.fw.is_protected(ip):
                await self._alert_protected(ip, reason, actor)
                await self._audit(actor, "request_block_rejected_protected", ip, reason)
                raise MitigationError(f"IP protégée, blocage refusé: {ip}")

            if source in (SOURCE_MANUAL, SOURCE_MCP):
                if not engine_state.engine_or_agent_started():
                    await self._audit(actor, "request_block_rejected_precondition", ip, reason)
                    raise MitigationError("Moteur ou agent non démarré: blocage manuel interdit")

            is_auto = source in (SOURCE_AUTO_SCORE, SOURCE_AI)
            # Initialize review_status to avoid UnboundLocalError
            review_status = None
            if force_pending or (engine_state.is_manual and is_auto):
                status = STATUS_PENDING
                apply_firewall = False
                # In manual mode, auto blocks get PENDING with A_REVOIR review status
                if is_auto:
                    review_status = STATUS_A_REVOIR
            else:
                # Phase 4 D1/D2/D3 :
                # - Assisted mode (default): score+arbre -> ACTIVE + review_status A_REVOIR
                # - Auto block: ttl=0, no expiration, review A_REVOIR
                # - Manual: remains PENDING (reviewed by human later)
                status = STATUS_ACTIVE
                apply_firewall = True
                # Review status: auto blocks are A_REVOIR and never expire (D3)
                if is_auto:
                    review_status = STATUS_A_REVOIR

            ttl = int(getattr(settings, "IPTABLES_DEFAULT_TTL_SECONDS", DEFAULT_TTL_SECONDS))
            if is_auto:
                # Décision D3 : un blocage automatique n'expire pas tout seul ;
                # seule une revue humaine (cancel/validate) le lève.
                # ttl=0 signifie "pas d'expiration" dans le cycle de vie.
                ttl = 0

            rule = BlockedRule(
                ip_address=ip,
                source=source,
                score=score,
                alert_id=alert_id,
                ttl=ttl,
                status=status,
                reason=reason,
                chain=self.fw.chain,
                review_status=review_status,
            )
            rule = await self._save_rule(rule)

            if apply_firewall:
                success = await self._apply_firewall(rule, active=True)
                if not success:
                    rule.status = STATUS_PENDING
                    rule = await self._update_rule_status(rule, STATUS_PENDING)
                    await self._audit(actor, "request_block_firewall_failed_pending", ip, reason,
                                {"source": source})
                else:
                    # Phase 4 D1: if ACTIVE and conditions met, rule is applied
                    # and marked A_REVOIR for human review
                    if is_auto and review_status == STATUS_A_REVOIR:
                        rule = await self._update_rule_status(rule, STATUS_ACTIVE, review_status=STATUS_A_REVOIR)
                    await self._audit(actor, "request_block_activated", ip, reason,
                                {"source": source, "ttl": ttl, "review_status": review_status})
            else:
                await self._audit(actor, "request_block_pending_manual_mode", ip, reason,
                            {"source": source, "status": status, "review_status": review_status})

            return self._rule_dict(rule)

    async def validate(self, rule_id: int, actor: str) -> dict:
        """
        Passe une règle PENDING en ACTIVE (validation humaine) et applique le blocage.

        Phase 4 : si la règle a review_status=A_REVOIR (blocage auto),
        la confirmation humaine la fait passer à CONFIRME.
        """
        async with self._lock:
            rule = self._get_rule_by_id(rule_id)
        if rule is None:
            await self._load_from_db()
            async with self._lock:
                rule = self._get_rule_by_id(rule_id)
        if rule is None:
            raise MitigationError(f"Règle introuvable: {rule_id}")
        if rule.status != STATUS_PENDING:
            raise MitigationError(f"Règle {rule_id} n'est pas PENDING (status={rule.status})")

        ip = rule.ip_address
        ip_lock = await self._ip_lock(ip)
        async with ip_lock:
            success = await self._apply_firewall(rule, active=True)
            if not success:
                raise MitigationError(f"Échec application firewall pour {ip}")

            # Phase 4 : si la règle était A_REVOIR, la confirmation passe à CONFIRME
            review_status = None
            if rule.review_status == STATUS_A_REVOIR:
                review_status = STATUS_CONFIRMED

            rule = await self._update_rule_status(rule, STATUS_ACTIVE, validated_by=actor, review_status=review_status)
            await self._audit(actor, "validate", ip, f"validation de la règle {rule_id}",
                        {"rule_id": rule_id, "status": STATUS_ACTIVE, "review_status": review_status})
            return self._rule_dict(rule)

    async def cancel(self, rule_id: int, actor: str) -> dict:
        """
        Annule une règle (PENDING -> CANCELLED ou ACTIVE -> CANCELLED) et lève le blocage.

        Phase 4 : si la règle a review_status=A_REVOIR, elle passe à DEBLOQUE
        (débloquée par humain).
        """
        async with self._lock:
            rule = self._get_rule_by_id(rule_id)
        if rule is None:
            await self._load_from_db()
            async with self._lock:
                rule = self._get_rule_by_id(rule_id)
        if rule is None:
            raise MitigationError(f"Règle introuvable: {rule_id}")
        if rule.status in (STATUS_CANCELLED, STATUS_EXPIRED):
            return self._rule_dict(rule)

        ip = rule.ip_address
        ip_lock = await self._ip_lock(ip)
        async with ip_lock:
            firewall_success = True
            if rule.status == STATUS_ACTIVE:
                firewall_success = await self._apply_firewall(rule, active=False)
                if not firewall_success:
                    await self._audit(actor, "cancel_firewall_failed", ip, "Échec déblocage firewall",
                                {"rule_id": rule_id})
                    raise MitigationError(f"Échec déblocage firewall pour {ip}, règle maintenue ACTIVE")

            # Phase 4 : si la règle était A_REVOIR, l'annulation passe à DEBLOQUE
            review_status = None
            if rule.review_status == STATUS_A_REVOIR:
                review_status = STATUS_DEBLOQUE

            rule = await self._update_rule_status(rule, STATUS_CANCELLED, review_status=review_status)
            await self._audit(actor, "cancel", ip, f"annulation de la règle {rule_id}",
                        {"rule_id": rule_id, "status": STATUS_CANCELLED, "review_status": review_status})
            return self._rule_dict(rule)

    async def expire(self) -> List[dict]:
        """
        Expire les règles ACTIVE dont le TTL est dépassé (ttl>0).
        Doit être appelée périodiquement.

        D3 : les règles automatiques (AUTO_SCORE, AI) ont ttl=0 et
        n'expirent jamais automatiquement — elles restent A_REVOIR
        pour une revue humaine.
        """
        expired: List[dict] = []
        now = time.time()
        async with self._lock:
            rules = list(self._rules.values())
        for rule in rules:
            if rule.status != STATUS_ACTIVE:
                continue
            # D3 : ttl=0 signifie pas d'expiration automatique
            if rule.ttl is None or rule.ttl <= 0:
                continue
            created = rule.created_at
            if created is None:
                continue
            created_ts = created.timestamp() if hasattr(created, "timestamp") else float(created)
            if now - created_ts > rule.ttl:
                ip_lock = await self._ip_lock(rule.ip_address)
                async with ip_lock:
                    firewall_success = await self._apply_firewall(rule, active=False)
                    if not firewall_success:
                        await self._audit("system", "expire_firewall_failed", rule.ip_address, "Échec déblocage firewall",
                                    {"rule_id": rule.id})
                        logger.error("Expire ÉCHEC : impossible de lever le blocage pour %s", rule.ip_address)
                        continue
                    rule = await self._update_rule_status(rule, STATUS_EXPIRED)
                    expired.append(self._rule_dict(rule))
                    await self._audit("system", "expire", rule.ip_address, "TTL dépassé",
                                {"rule_id": rule.id, "status": STATUS_EXPIRED})
        return expired

    async def promote_pending_to_active(self, rule_id: int, actor: str) -> dict:
        """
        Promote a PENDING rule to ACTIVE when D1 conditions are met.
        Used when tree votes block and score >= threshold for a previously pending rule.

        Phase 3 fix (b): if a PENDING rule exists and conditions become true,
        it should be promoted to ACTIVE (with audit log).
        """
        async with self._lock:
            rule = self._get_rule_by_id(rule_id)
        if rule is None:
            await self._load_from_db()
            async with self._lock:
                rule = self._get_rule_by_id(rule_id)
        if rule is None:
            raise MitigationError(f"Règle introuvable: {rule_id}")
        if rule.status != STATUS_PENDING:
            raise MitigationError(f"Règle {rule_id} n'est pas PENDING (status={rule.status})")

        ip = rule.ip_address
        ip_lock = await self._ip_lock(ip)
        async with ip_lock:
            success = await self._apply_firewall(rule, active=True)
            if not success:
                raise MitigationError(f"Échec application firewall pour {ip}")

            # Phase 3/4: promote PENDING to ACTIVE with review_status A_REVOIR if auto
            is_auto = rule.source in (SOURCE_AUTO_SCORE, SOURCE_AI)
            review_status = STATUS_A_REVOIR if is_auto else None

            rule = await self._update_rule_status(rule, STATUS_ACTIVE, validated_by=actor, review_status=review_status)
            await self._audit(actor, "promote_pending_to_active", ip, f"promotion PENDING->ACTIVE {rule_id}",
                        {"rule_id": rule_id, "status": STATUS_ACTIVE, "review_status": review_status})
            return self._rule_dict(rule)

    async def list_rules(self, status: Optional[str] = None) -> List[dict]:
        async with self._lock:
            rules = list(self._rules.values())
        if status:
            rules = [r for r in rules if r.status == status]
        return [self._rule_dict(r) for r in rules]

    async def get_rule(self, rule_id: int) -> Optional[dict]:
        async with self._lock:
            rule = self._get_rule_by_id(rule_id)
        return self._rule_dict(rule) if rule else None

    def _get_rule_by_id(self, rule_id: int) -> Optional[BlockedRule]:
        for rule in self._rules.values():
            if rule.id == rule_id:
                return rule
        return None

    async def find_rule(self, alert_id: Optional[int] = None, ip: Optional[str] = None) -> Optional[BlockedRule]:
        async with self._lock:
            for rule in self._rules.values():
                if alert_id is not None and rule.alert_id == alert_id:
                    return rule
                if ip is not None and rule.ip_address == ip:
                    return rule
        return None

    def _rule_dict(self, rule: BlockedRule) -> dict:
        created = rule.created_at
        created_iso = created.isoformat() if hasattr(created, "isoformat") else str(created)
        validated_at = rule.validated_at
        validated_at_iso = validated_at.isoformat() if hasattr(validated_at, "isoformat") else (
            str(validated_at) if validated_at else None
        )
        return {
            "id": rule.id,
            "ip_address": rule.ip_address,
            "source": rule.source,
            "score": rule.score,
            "alert_id": rule.alert_id,
            "ttl": rule.ttl,
            "status": rule.status,
            "review_status": rule.review_status,
            "reason": rule.reason,
            "chain": rule.chain,
            "validated_by": rule.validated_by,
            "validated_at": validated_at_iso,
            "created_at": created_iso,
            "dry_run": rule.dry_run,
        }

    async def get_audit_log(self) -> List[dict]:
        async with self._lock:
            return list(self._audit_log)


mitigation_service = MitigationService()
