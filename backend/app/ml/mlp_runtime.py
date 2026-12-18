"""
Runtime MLP legacy (stub de collecte).

Ce fichier est fourni uniquement pour que la suite de tests parvienne à
collecter `tests/test_funnel_regression.py` (importer `app.ml.mlp_runtime`).
Il ne réentraîne aucun modèle et ne modifie aucune décision de production.

Le chemin de production réel utilise app/ml/tree_runtime (DecisionTree) ;
ce stub sert uniquement de coquille importable pour les tests de non-régression
qui monkeypatchent `mlp_runtime.predict` ensuite.
"""

from __future__ import annotations

import logging
from typing import Any, Dict

import numpy as np

logger = logging.getLogger("ids_ips.mlp_runtime")


class MlpRuntime:
    """Conteneur minimal de compatibilité pour les tests de non-régression.

    predict(raw_features) -> dict avec 'action' et 'p_attack' ; cette
    implémentation ne charge aucun modèle .keras ici.
    """

    model_version: str = "legacy_stub"

    def predict(self, features: Dict[str, Any]) -> Dict[str, Any]:
        """Retourne une décision stub (allow) pour les tests de collecte."""
        return {
            "action": "allow",
            "p_attack": 0.0,
            "degraded": False,
            "reason": None,
        }


mlp_runtime = MlpRuntime()
