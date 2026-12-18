"""Agent unique : Decision Tree (CICIDS2017, 70 caracteristiques).

Entree  : dict des 70 caracteristiques du back-end (flow_aggregator).
Sortie  : TreeResult(action in allow/alert/block, p_attack, ...).
Les 70 colonnes sont choisies PAR NOM dans l'ordre de features.json.
Le scaler est utilise en transform uniquement (jamais fit).
"""
from __future__ import annotations

import json
import logging
import threading
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Dict, List, Optional

import numpy as np

from app.services.decision_engine import AGENT_ALLOW, AGENT_ALERT, AGENT_BLOCK

logger = logging.getLogger("ids_ips.tree_runtime")

MODEL_DIR = Path(__file__).resolve().parents[2] / "ml_model" / "models" / "tree"


@dataclass
class TreeResult:
    action: str
    p_attack: Optional[float]
    threshold: float
    degraded: bool = False
    reason: str = ""

    @property
    def is_attack(self) -> bool:
        return self.action == AGENT_BLOCK


def _frame(model: Any, arr: np.ndarray):
    """DataFrame nomme si le modele a ete ajuste avec des noms, sinon ndarray."""
    names = getattr(model, "feature_names_in_", None)
    if names is None:
        return arr
    import pandas as pd
    return pd.DataFrame(arr, columns=list(names))


class TreeRuntime:
    def __init__(self, model_dir: Path = MODEL_DIR):
        self.model_dir = Path(model_dir)
        self.alert_threshold = 0.20   # provisoire : a calibrer
        self.block_threshold = 0.50   # provisoire : a calibrer
        self.features: List[str] = []
        self.scaler = None
        self.tree = None
        self.model_version = "decision_tree-v1"
        self.loaded = False
        self.degrade_reason = "non charge"
        self.fallback_count = 0
        self.total_predictions = 0
        self.nan_filled_total = 0
        self._pos = 1
        self._tried = False
        self._lock = threading.Lock()

    # ---------- chargement ----------
    def _load(self) -> None:
        import joblib
        d = self.model_dir
        for name in ("decision_tree.joblib", "scaler.joblib", "features.json"):
            if not (d / name).is_file():
                raise FileNotFoundError(f"artefact absent : {d / name}")
        features = json.loads((d / "features.json").read_text())
        if len(features) != 70 or len(set(features)) != 70:
            raise ValueError(f"features.json invalide : {len(features)} noms (attendu 70)")
        scaler = joblib.load(d / "scaler.joblib")
        tree = joblib.load(d / "decision_tree.joblib")
        if getattr(scaler, "n_features_in_", 70) != 70:
            raise ValueError(f"scaler attend {scaler.n_features_in_} colonnes, pas 70")
        s_names = getattr(scaler, "feature_names_in_", None)
        if s_names is not None and list(s_names) != features:
            raise ValueError("noms/ordre du scaler differents de features.json")
        if getattr(tree, "n_features_in_", 70) != 70:
            raise ValueError("l'arbre n'attend pas 70 colonnes")
        classes = list(getattr(tree, "classes_", []))
        if 1 not in classes:
            raise ValueError(f"etiquette 1 absente des classes : {classes}")
        self._pos = classes.index(1)
        th = d / "thresholds.json"
        if th.is_file():
            t = json.loads(th.read_text())
            self.alert_threshold = float(t.get("alert", self.alert_threshold))
            self.block_threshold = float(t.get("block", self.block_threshold))
        self.features, self.scaler, self.tree = features, scaler, tree
        self.loaded, self.degrade_reason = True, ""
        logger.info("Decision Tree charge (%d caracteristiques, seuils alert=%.2f block=%.2f).",
                    len(features), self.alert_threshold, self.block_threshold)

    def _ensure_loaded(self) -> bool:
        if self.loaded:
            return True
        with self._lock:
            if not self._tried:
                self._tried = True
                try:
                    self._load()
                except Exception as exc:
                    self.loaded = False
                    self.degrade_reason = str(exc)
                    logger.error("Decision Tree indisponible : %s", exc)
        return self.loaded

    def reload(self) -> bool:
        with self._lock:
            self._tried = False
            self.loaded = False
        return self._ensure_loaded()

    # ---------- alignement ----------
    def missing_features(self, backend_columns: List[str]) -> List[str]:
        if not self._ensure_loaded():
            return []
        have = set(backend_columns)
        return [f for f in self.features if f not in have]

    # ---------- inference ----------
    def predict(self, row: Dict[str, Any],
                destination_port: Optional[float] = None) -> TreeResult:
        # destination_port n'est pas dans les 78 colonnes du back-end :
        # il vient de la cle du flux (flow.key.dst_port).
        if destination_port is not None:
            row = {**row, "destination_port": float(destination_port)}
        if not self._ensure_loaded():
            self.fallback_count += 1
            return TreeResult(AGENT_ALLOW, None, self.block_threshold, True, self.degrade_reason)
        missing = [n for n in self.features if n not in row]
        if missing:
            self.fallback_count += 1
            return TreeResult(AGENT_ALLOW, None, self.block_threshold, True,
                              f"caracteristiques absentes du back-end : {missing[:5]}")
        try:
            x = np.array([[float(row[n]) for n in self.features]], dtype=np.float64)
            bad = ~np.isfinite(x)
            if bad.any():
                self.nan_filled_total += int(bad.sum())
                x[bad] = 0.0
            xs = self.scaler.transform(_frame(self.scaler, x))
            p = float(self.tree.predict_proba(_frame(self.tree, xs))[0, self._pos])
        except Exception as exc:
            self.fallback_count += 1
            return TreeResult(AGENT_ALLOW, None, self.block_threshold, True, f"inference: {exc}")
        self.total_predictions += 1
        if p >= self.block_threshold:
            action = AGENT_BLOCK
        elif p >= self.alert_threshold:
            action = AGENT_ALERT
        else:
            action = AGENT_ALLOW
        return TreeResult(action, p, self.block_threshold)

    def get_stats(self) -> Dict[str, Any]:
        self._ensure_loaded()
        return {
            "model_loaded": self.loaded,
            "degraded": not self.loaded,
            "degrade_reason": self.degrade_reason,
            "model_path": str(self.model_dir / "decision_tree.joblib"),
            "model_version": self.model_version,
            "feature_count": len(self.features),
            "threshold": self.block_threshold,
            "alert_threshold": self.alert_threshold,
            "fallback_count": self.fallback_count,
            "total_predictions": self.total_predictions,
            "nan_filled_total": self.nan_filled_total,
        }


tree_runtime = TreeRuntime()
