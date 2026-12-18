"""
DecisionEngine : decide du sort d'une alerte a partir du score de risque.

Matrice de decision (seuils config : block=85, review=60) :
- score >= 85  et agent bloquer, mode assisted                -> request_block(AUTO_SCORE) [ACTIVE + review A_REVOIR]
- score >= 85  et agent autoriser/alerter/indisponible         -> PENDING (validation humaine)
- 60 <= score < 85 et agent bloquer                            -> PENDING ; sinon alerte seule
- score < 60                                                   -> journal \"surveille\" ; si agent bloquer : alerte + trace desaccord
Mode manual : tout blocage devient PENDING.

Blocage manuel (actor humain ou MCP) : passer `manual=True`. La matrice
automatique n'est alors pas appliquee (aucun score ni arbre requis), et
`None` est transmis comme score a MitigationService pour ne rien inventer.

La decision retournee reflete toujours le statut reel de la regle :
ACTIVE -> auto, PENDING -> pending. Un refus (IP protegee, moteur arrete)
donne \"none\" avec un mitigation_id nul.

Nouveau (Phase 4) :
- score >= 85 + arbre block -> ACTIVE mais review_status A_REVOIR
- Seul un blocage ACTIVE avec review_status A_REVOIR ou CONFIRME est affiche.
- Blocages auto (AUTO_SCORE/AI) ont ttl=0 et n'expirent pas tout seuls.
"""
from __future__ import annotations

import logging
from typing import Optional, Dict, Any

from app.core.config import settings
from app.core.engine_state import engine_state, EngineMode
from app.services.risk_scorer import RiskScore
from app.services.mitigation_service import (
    mitigation_service,
    SOURCE_AUTO_SCORE,
    STATUS_ACTIVE,
    MitigationError,
    SOURCE_AI,
    SOURCE_MANUAL,
    SOURCE_MCP,
    STATUS_PENDING,
)

logger = logging.getLogger("ids_ips.decision_engine")

DECISION_AUTO = "auto"
DECISION_PENDING = "pending"
DECISION_NONE = "none"

AGENT_BLOCK = "block"
AGENT_ALLOW = "allow"
AGENT_ALERT = "alert"
AGENT_UNAVAILABLE = "unavailable"

# Mapping score -> severite (coherence avec alert_manager.severity_from_score).
_SEVERITY_THRESHOLDS = [(90, "tres_critique"), (75, "critique"), (60, "warning"), (0, "normal")]


def _severity_from_score(score: Optional[int]) -> str:
    if score is None:
        return "normal"
    for threshold, severity in _SEVERITY_THRESHOLDS:
        if score >= threshold:
            return severity
    return "normal"


class DecisionEngine:
    def __init__(self) -> None:
        self.block_threshold = int(getattr(settings, "RISK_BLOCK_THRESHOLD", 85))
        self.review_threshold = int(getattr(settings, "RISK_REVIEW_THRESHOLD", 60))

    async def evaluate(
        self,
        ip: str,
        score_result: RiskScore,
        agent_action: str = AGENT_UNAVAILABLE,
        dest_ip: Optional[str] = None,
        dest_port: Optional[int] = None,
        alert_id: Optional[int] = None,
        actor: str = "system",
        reason: str = "score_de_risque",
        source: str = SOURCE_AUTO_SCORE,
        manual: bool = False,
    ) -> Dict[str, Any]:
        """
        Retourne {decision, score, mitigation_id, explanation, agent_action}.
        decision in {auto, pending, none}.
        """
        score = score_result.score
        mode = engine_state.mode
        explanation_parts: list[str] = [
            f"score={score}",
            f"seuil_block={self.block_threshold}",
            f"seuil_review={self.review_threshold}",
            f"mode={mode.value}",
            f"agent={agent_action}",
        ]

        decision = DECISION_NONE
        mitigation_id: Optional[int] = None
        rule_status: Optional[str] = None

        async def _request(force_pending: bool) -> dict:
            # Aucun score n'est invente : sans source de score, la regle porte NULL.
            rule_score = score if score_result.sources_available > 0 else None
            return await mitigation_service.request_block(
                ip=ip, source=source, reason=reason, score=rule_score,
                alert_id=alert_id, actor=actor, force_pending=force_pending,
            )

        async def _promote_existing_pending() -> Optional[dict]:
            """Promote existing PENDING rule to ACTIVE if D1 conditions now met."""
            existing = mitigation_service.find_rule(alert_id=alert_id, ip=ip)
            if existing and existing.status == STATUS_PENDING:
                try:
                    return await mitigation_service.promote_pending_to_active(existing.id, actor)
                except MitigationError:
                    return None
            return None

        def _apply_rule(rule: dict) -> None:
            nonlocal decision, mitigation_id, rule_status
            mitigation_id = rule["id"]
            rule_status = rule["status"]
            decision = DECISION_AUTO if rule_status == STATUS_ACTIVE else DECISION_PENDING

        # --- Blocage manuel : hors matrice automatique ---
        if manual:
            try:
                rule = await _request(force_pending=engine_state.is_manual)
                _apply_rule(rule)
                explanation_parts.append(f"manual => {rule_status}")
            except MitigationError as exc:
                explanation_parts.append(f"manual_refuse:{exc}")
            return self._result(score, decision, mitigation_id, rule_status,
                                explanation_parts, agent_action, score_result)

        # --- Mode manual : tout blocage devient PENDING ---
        if mode == EngineMode.MANUAL:
            if score >= self.block_threshold:
                try:
                    rule = await _request(force_pending=True)
                    _apply_rule(rule)
                    explanation_parts.append("manual_mode=>PENDING")
                except MitigationError as exc:
                    explanation_parts.append(f"echec_manual_pending:{exc}")
            else:
                explanation_parts.append("score_inferieur_seuil_block_surveille")
            return self._result(score, decision, mitigation_id, rule_status,
                                explanation_parts, agent_action, score_result)

        # --- Mode assisted ---
        if score >= self.block_threshold:
            if agent_action == AGENT_BLOCK:
                # Blocage direct : le score ET l'arbre demandent le blocage
                try:
                    rule = await _request(force_pending=False)
                    _apply_rule(rule)
                    explanation_parts.append(f"score>=block & agent=block => {rule_status}")
                except MitigationError as exc:
                    explanation_parts.append(f"echec_auto:{exc}")
                # Phase 3 fix (b): if a PENDING rule exists for this IP/alert,
                # promote it to ACTIVE now that conditions are met
                if mitigation_id is None:
                    promoted = await _promote_existing_pending()
                    if promoted:
                        _apply_rule(promoted)
                        explanation_parts.append(f"promoted_pending_to_active")
            else:
                # agent = allow, alert ou unavailable => PENDING (validation humaine)
                try:
                    rule = await _request(force_pending=True)
                    _apply_rule(rule)
                    explanation_parts.append(
                        "score>=block & agent!=block => PENDING (desaccord ou agent indisponible)"
                    )
                except MitigationError as exc:
                    explanation_parts.append(f"echec_desaccord_pending:{exc}")

        elif score >= self.review_threshold:
            if agent_action == AGENT_BLOCK:
                try:
                    rule = await _request(force_pending=True)
                    _apply_rule(rule)
                    explanation_parts.append("review<=score<block & agent=block => PENDING")
                except MitigationError as exc:
                    explanation_parts.append(f"echec_review_pending:{exc}")
            else:
                explanation_parts.append("review<=score<block & agent!=block => alerte_seule")

        else:  # score < 60
            if agent_action == AGENT_BLOCK:
                explanation_parts.append("score<review & agent=block => alerte + trace_desaccord")
            else:
                explanation_parts.append("score<review => surveille")

        return self._result(score, decision, mitigation_id, rule_status,
                            explanation_parts, agent_action, score_result)

    @staticmethod
    def _result(score, decision, mitigation_id, rule_status, explanation_parts,
                agent_action, score_result) -> Dict[str, Any]:
        return {
            "decision": decision,
            "score": score,
            "mitigation_id": mitigation_id,
            "rule_status": rule_status,
            "explanation": "; ".join(explanation_parts),
            "severity": _severity_from_score(score),
            "agent_action": agent_action,
            "contributions": score_result.contributions,
        }

    def decide_sync(
        self,
        score_result: RiskScore,
        agent_action: str = AGENT_UNAVAILABLE,
        mode: Optional[EngineMode] = None,
    ) -> str:
        """
        Version synchrone pour tests unitaires sans appel a MitigationService.
        Retourne la decision attendue (auto|pending|none).
        Doit rester le miroir exact de evaluate().
        """
        score = score_result.score
        m = mode or engine_state.mode

        if m == EngineMode.MANUAL:
            return DECISION_PENDING if score >= self.block_threshold else DECISION_NONE

        if score >= self.block_threshold:
            if agent_action == AGENT_BLOCK:
                return DECISION_AUTO
            return DECISION_PENDING

        if score >= self.review_threshold:
            if agent_action == AGENT_BLOCK:
                return DECISION_PENDING
            return DECISION_NONE

        return DECISION_NONE
