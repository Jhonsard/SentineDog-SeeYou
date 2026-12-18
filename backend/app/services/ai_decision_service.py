import ipaddress
import logging
import time
from collections import defaultdict, deque
from typing import Any, Dict, Optional

from app.core import runtime_ai
from app.core.config import settings
from app.ml.tree_runtime import tree_runtime
from app.services.flow_aggregator import flow_aggregator

logger = logging.getLogger(__name__)


class AIDecisionService:
    """Orchestrateur des decisions IA : Decision Tree -> allow / alert / block."""
    ACTION_ALLOW = 0
    ACTION_ALERT = 1
    ACTION_BLOCK = 2
    ACTION_MANUAL = 3

    ACTION_MAP = {0: "allow", 1: "alert", 2: "block", 3: "manual"}

    def __init__(self):
        self.tree = tree_runtime
        self.config = settings
        rt = runtime_ai.get_state()
        self.ai_mode_enabled = rt["ai_mode_enabled"]
        self.rl_manual_mode = rt["rl_manual_mode"]          # = mode manuel (nom conserve)
        self.rl_manual_mode_learning_enabled = False         # plus d'apprentissage
        self._decision_history: Dict[str, deque] = defaultdict(lambda: deque(maxlen=100))

    def set_mode(self, ai_mode_enabled: Optional[bool] = None,
                 rl_manual_mode: Optional[bool] = None,
                 rl_manual_mode_learning_enabled: Optional[bool] = None) -> Dict[str, Any]:
        updated = runtime_ai.set_state(
            ai_mode_enabled=ai_mode_enabled if ai_mode_enabled is not None else self.ai_mode_enabled,
            rl_manual_mode=rl_manual_mode if rl_manual_mode is not None else self.rl_manual_mode,
            rl_manual_mode_learning_enabled=False,
        )
        self.ai_mode_enabled = updated["ai_mode_enabled"]
        self.rl_manual_mode = updated["rl_manual_mode"]
        return updated

    def _result(self, ip, action, confidence, reason, features=None) -> Dict[str, Any]:
        result = {
            "ip": ip, "action": action, "confidence": confidence, "reason": reason,
            "model_version": self.tree.model_version,
            "features_used": features or {},
            "fallback_count": self.tree.fallback_count,
        }
        self._record_decision(ip, result)
        return result

    async def evaluate_ip(self, ip: str, context: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
        try:
            parsed = ipaddress.ip_address(ip)
        except ValueError:
            return self._result(ip, "manual", 0.0, "invalid_ip")
        # Les adresses privees (LAN) sont decidees normalement ; seules les
        # adresses sans sens pour un attaquant sont refusees.
        if parsed.is_multicast or parsed.is_unspecified:
            return self._result(ip, "manual", 0.0, "address_not_decidable")

        if self.rl_manual_mode:
            return self._result(ip, "manual", 0.0, "manual_mode_enabled")
        if not self.ai_mode_enabled:
            return self._result(ip, "manual", 0.0, "ai_mode_disabled")

        row, dst_port = flow_aggregator.get_features_and_port_for_ip(ip)
        if row is None:
            return self._result(ip, "manual", 0.0, "no_real_flow_for_ip")

        res = self.tree.predict(row, destination_port=dst_port)
        if res.degraded:
            return self._result(ip, "manual", 0.0, f"tree_degraded: {res.reason}")

        decision = res.action
        confidence = float(res.p_attack or 0.0)

        # D1 : l'arbre seul ne bloque pas. Ce point d'entree ne calcule aucun
        # score de risque ; il propose donc l'action. Le blocage effectif passe
        # par /ai/decision ou par le processeur (score >= seuil ET arbre=block).
        if decision == "block":
            logger.info("AI BLOCK PROPOSE (aucun score calcule, pas de blocage): ip=%s p=%.3f",
                        ip, confidence)
        elif decision == "alert":
            logger.info("AI ALERT: ip=%s p=%.3f", ip, confidence)

        return self._result(ip, decision, confidence, "model_decision", features=row)

    def _record_decision(self, ip: str, result: Dict[str, Any]) -> None:
        label = result.get("action", "manual")
        code = next((k for k, v in self.ACTION_MAP.items() if v == label), 3)
        self._decision_history[ip].append({
            "timestamp": time.time(), "decision_code": code, "decision_label": label,
            "confidence": result.get("confidence", 0.0),
            "features": result.get("features_used", {}),
            "reason": result.get("reason", ""),
            "model_version": result.get("model_version"),
        })

    def get_latest_decision_for_ip(self, ip_address: str) -> Optional[Dict[str, Any]]:
        history = self._decision_history.get(ip_address)
        return dict(history[-1]) if history else None