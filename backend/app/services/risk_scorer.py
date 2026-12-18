"""
RiskScorer : aggregation pondere des signaux de risque en un score 0-100.

score = clip( sum(w_i * s_i) / sum(w_i_disponibles) * 100 )
- Signal indisponible : renormalise sur les signaux presentes.
- Si moins de deux sources indépendantes disponibles : plafonne le score a 84.
Retourne score + contributions, stockes dans l'alerte.
"""
from __future__ import annotations

import logging
from dataclasses import dataclass, field
from typing import Dict, List, Optional

from app.core.config import settings
from app.services.risk_signals import RiskSignal

logger = logging.getLogger("ids_ips.risk_scorer")

# Poids par defaut (somme = 100) surconfigurables via settings.
DEFAULT_WEIGHTS: Dict[str, int] = {
    "heuristiques": int(getattr(settings, "RISK_WEIGHT_HEURISTICS", 30)),
    "baseline": int(getattr(settings, "RISK_WEIGHT_BASELINE", 20)),
    "classifieur": int(getattr(settings, "RISK_WEIGHT_CLASSIFIER", 25)),
    "lexical": int(getattr(settings, "RISK_WEIGHT_LEXICAL", 10)),
    "contexte": int(getattr(settings, "RISK_WEIGHT_CONTEXT", 15)),
    "ja3": int(getattr(settings, "RISK_WEIGHT_JA3", 10)),
}


@dataclass
class RiskScore:
    score: int  # 0 - 100
    contributions: Dict[str, float] = field(default_factory=dict)  # nom_signal -> points apportes
    sources_available: int = 0
    explanation: str = ""

    def as_dict(self) -> dict:
        return {
            "score": self.score,
            "contributions": self.contributions,
            "sources_available": self.sources_available,
            "explanation": self.explanation,
        }


class RiskScorer:
    def __init__(self, weights: Optional[Dict[str, int]] = None) -> None:
        self.weights: Dict[str, int] = dict(weights or DEFAULT_WEIGHTS)

    def score(self, signals: Dict[str, RiskSignal]) -> RiskScore:
        """
        Aggregation ponderee des signaux disponibles.
        """
        available = {name: sig for name, sig in signals.items() if sig.available}
        n_available = len(available)

        weight_total = 0
        weighted_sum = 0.0
        contributions: Dict[str, float] = {}

        for name, sig in available.items():
            w = self.weights.get(name, 0)
            weight_total += w
            points = w * sig.clamped()  # points bruts sur 100 max
            contributions[name] = round(points, 2)
            weighted_sum += points

        if weight_total > 0:
            score_raw = (weighted_sum / weight_total) * 100.0
        else:
            score_raw = 0.0

        score = int(max(0, min(100, round(score_raw))))

        # Plafond a 84 si moins de deux sources independantes disponibles.
        if n_available < int(getattr(settings, "RISK_MIN_INDEPENDENT_SOURCES", 2)):
            score = min(score, int(getattr(settings, "RISK_MAX_SCORE_FEW_SOURCES", 84)))

        explanation = "; ".join(
            f"{name}={contributions[name]:.0f}pts" for name in sorted(contributions)
        ) or "aucun_signal_disponible"

        return RiskScore(
            score=score,
            contributions=contributions,
            sources_available=n_available,
            explanation=explanation,
        )