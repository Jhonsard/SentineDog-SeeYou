#!/usr/bin/env python3
"""Couche 3 — Safety Guard deterministe (fail-safe / hard thresholding).

NE MODIFIE PAS le back-end. Ce module implemente une règle de sécurité
prioritaire qui s'applique APRES la décision du DQN : si la pression
volumétrique dépasse un seuil critique (débit paquets/s, SYN/s, connexions
semi-ouvertes, ratio SYN), l'action est forcée à "bloquer", indépendamment du
DQN. C'est le filet de sécurité contre les faux négatifs DoS.

L'override est traçable : chaque décision renvoie si un override a eu lieu et
quel seuil a déclenché.

Usage :
    from scripts.safety_guard import SafetyGuard
    from scripts.dos_state_augmentation import PressureMonitor

    guard = SafetyGuard()
    decision = guard.evaluate(
        dqn_action="autoriser",         # sortie brute du DQN
        pressure=mon.snapshot(),        # PressureVector
        p_attaque=0.001,                # observateur (optionnel)
    )
    # decision.action == "bloquer"  -> override
    # decision.overridden == True, decision.trigger == "SYN_RATIO"
"""
from __future__ import annotations

import logging
import sys
from dataclasses import dataclass
from pathlib import Path
from typing import Any

sys.path.insert(0, str(Path(__file__).resolve().parent))
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from scripts.dos_state_augmentation import PressureVector

logger = logging.getLogger("dos.safety_guard")

ACTIONS: tuple[str, str, str] = ("autoriser", "alerter", "bloquer")
ACTION_INDEX = {a: i for i, a in enumerate(ACTIONS)}


@dataclass
class GuardThresholds:
    """Seuils declencheurs de l'override 'bloquer'."""
    # Debit global de paquets (paquets/s) au-dela duquel on bloque.
    packets_per_s_critical: float = 10_000.0
    # Debit de SYN (SYN/s) : signature d'un SYN flood.
    syn_per_s_critical: float = 1_000.0
    # Ratio SYN / total : un flood SYN a ratio proche de 1.
    syn_ratio_critical: float = 0.80
    # Connexions semi-ouvertes (SYN sans ACK) simultanees.
    half_open_critical: int = 500
    # Nombre de sources distinctes (flood distribue -> beaucoup de sources).
    distinct_sources_critical: int = 2_000


@dataclass
class GuardDecision:
    """Resultat de l'evaluation de la Safety Guard."""
    action: str                 # action finale ("bloquer" si override)
    overridden: bool            # True si le DQN a ete remplace
    trigger: str                # seuil declencheur ("" si aucun)
    original_action: str        # action DQN avant override
    q_values: list[float] | None = None
    reason: str = ""

    def to_dict(self) -> dict[str, Any]:
        return {
            "action": self.action,
            "overridden": self.overridden,
            "trigger": self.trigger,
            "original_action": self.original_action,
            "q_values": self.q_values,
            "reason": self.reason,
        }


class SafetyGuard:
    """Filet de sécurité déterministe contre les faux négatifs DoS.

    S'applique APRES le DQN. Si un seuil critique est franchi, force "bloquer".
    Ne modifie pas le modèle ; ne fait que transformer la décision.
    """

    def __init__(self, thresholds: GuardThresholds | None = None, enabled: bool = True):
        self.thresholds = thresholds or GuardThresholds()
        self.enabled = enabled

    def evaluate(
        self,
        dqn_action: str,
        pressure: PressureVector,
        p_attaque: float | None = None,
        q_values: list[float] | None = None,
    ) -> GuardDecision:
        """Evalue la décision DQN et applique l'override si nécessaire.

        Args:
            dqn_action: Action brute du DQN ∈ {autoriser, alerter, bloquer}.
            pressure: Vecteur de pression courant (PressureVector).
            p_attaque: Probabilité observateur (optionnel, pour traçage).
            q_values: Q-values DQN (optionnel, pour traçage).

        Returns:
            GuardDecision (action finale + traçabilité de l'override).
        """
        if not self.enabled:
            return GuardDecision(
                action=dqn_action,
                overridden=False,
                trigger="",
                original_action=dqn_action,
                q_values=q_values,
                reason="guard desactive",
            )

        trigger = self._critical_trigger(pressure)
        if trigger is None:
            return GuardDecision(
                action=dqn_action,
                overridden=False,
                trigger="",
                original_action=dqn_action,
                q_values=q_values,
                reason="sous les seuils",
            )

        # Override prioritaire : on bloque quelle que soit la décision DQN.
        logger.warning(
            "SafetyGuard OVERRIDE -> bloquer (trigger=%s, pressure=%s, p_attaque=%s)",
            trigger, pressure.as_dict(), p_attaque,
        )
        return GuardDecision(
            action="bloquer",
            overridden=True,
            trigger=trigger,
            original_action=dqn_action,
            q_values=q_values,
            reason=f"seuil critique depasse: {trigger}",
        )

    def _critical_trigger(self, p: PressureVector) -> str | None:
        """Retourne le nom du premier seuil critique franchi, sinon None."""
        t = self.thresholds
        if p.packets_per_s >= t.packets_per_s_critical:
            return "PACKETS_PER_S"
        if p.syn_per_s >= t.syn_per_s_critical:
            return "SYN_PER_S"
        if p.syn_ratio >= t.syn_ratio_critical and p.packets_per_s > 0:
            return "SYN_RATIO"
        if p.half_open >= t.half_open_critical:
            return "HALF_OPEN"
        if p.distinct_sources >= t.distinct_sources_critical:
            return "DISTINCT_SOURCES"
        return None


if __name__ == "__main__":
    # Auto-demo : un flux normal passe, un SYN flood est bloque.
    import json
    from scripts.dos_state_augmentation import PressureMonitor

    guard = SafetyGuard()
    mon = PressureMonitor(window_s=2.0)

    # normal
    v = PressureVector(packets_per_s=50.0, syn_per_s=1.0, syn_ratio=0.02,
                       distinct_sources=1, flows_active=1, half_open=0, src_entropy=0.0)
    d = guard.evaluate("autoriser", v, p_attaque=0.01)
    print("NORMAL   :", json.dumps(d.to_dict()))

    # SYN flood
    v2 = PressureVector(packets_per_s=50_000.0, syn_per_s=50_000.0, syn_ratio=0.99,
                        distinct_sources=1, flows_active=1, half_open=1, src_entropy=0.0)
    d2 = guard.evaluate("autoriser", v2, p_attaque=0.0)
    print("SYN FLOOD:", json.dumps(d2.to_dict()))