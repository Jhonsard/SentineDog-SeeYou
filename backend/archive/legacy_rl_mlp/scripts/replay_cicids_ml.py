#!/usr/bin/env python3
"""Replay CIC-IDS2017 à travers les MODÈLES ML réels (observateur + DQN).

Contrairement à replay_cicids.py (qui mesure le RiskScorer heuristique),
ce script évalue la chaîne de décision IA complète :
    CSV row (78 features) -> preprocessor.build_state() -> observer (p_attaque)
    -> state79 -> dqn_online (Q-values) -> action ∈ {autoriser, alerter, bloquer}

Produit pour chaque niveau de décision :
  - matrice de confusion (TP/TN/FP/FN), FPR, TPR (recall), précision, F1 ;
  - latences p50/p95/p99 de la chaîne ML complète.

Usage (depuis backend/) :
    python scripts/replay_cicids_ml.py --csv data/cicids2017_sample.csv
    python scripts/replay_cicids_ml.py --max-rows 5000 --json logs/replay_ml.json
"""
from __future__ import annotations

import argparse
import csv
import json
import sys
import time
from pathlib import Path
from typing import Any

import numpy as np

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from app.ml.preprocessing import preprocessor  # chaîne réelle du backend

ACTIONS: tuple[str, str, str] = ("autoriser", "alerter", "bloquer")
OBSERVER_THRESHOLD = 0.5  # seuil binaire pour l'observateur seul (ajustable)


def _label_is_attack(label: str | None) -> bool:
    """True si le label CIC-IDS2017 désigne une attaque."""
    return label is not None and str(label).strip().upper() != "BENIGN"


def _confusion(y_true: list[int], y_pred: list[int]) -> dict[str, Any]:
    """Calcule TP/TN/FP/FN + métriques dérivées."""
    tp = sum(1 for t, p in zip(y_true, y_pred) if t == 1 and p == 1)
    tn = sum(1 for t, p in zip(y_true, y_pred) if t == 0 and p == 0)
    fp = sum(1 for t, p in zip(y_true, y_pred) if t == 0 and p == 1)
    fn = sum(1 for t, p in zip(y_true, y_pred) if t == 1 and p == 0)
    fpr = fp / (fp + tn) if (fp + tn) else 0.0
    tpr = tp / (tp + fn) if (tp + fn) else 0.0
    precision = tp / (tp + fp) if (tp + fp) else 0.0
    f1 = (2 * precision * tpr / (precision + tpr)) if (precision + tpr) else 0.0
    return {
        "TP": tp, "TN": tn, "FP": fp, "FN": fn,
        "fpr": round(fpr, 4), "tpr": round(tpr, 4),
        "precision": round(precision, 4), "f1": round(f1, 4),
    }


def _percentiles(values: list[float]) -> dict[str, float]:
    """p50/p95/p99 d'une liste de latences (ms)."""
    if not values:
        return {"p50": 0.0, "p95": 0.0, "p99": 0.0}
    arr = np.sort(np.asarray(values))
    n = len(arr)
    return {
        "p50": round(float(arr[n // 2]), 3),
        "p95": round(float(arr[int(n * 0.95)]), 3),
        "p99": round(float(arr[min(int(n * 0.99), n - 1)]), 3),
    }


def replay_ml(csv_path: str, max_rows: int | None) -> dict[str, Any]:
    """Rejoue le CSV à travers observateur + DQN et agrège les métriques.

    Args:
        csv_path: Chemin du CSV CIC-IDS2017 (colonne 'Label' attendue).
        max_rows: Nombre maximal de lignes traitées (None = tout).

    Returns:
        Rapport complet (métriques par niveau de décision + latences).

    Raises:
        FileNotFoundError: CSV absent.
        RuntimeError: Préprocesseur dégradé ou CSV sans features exploitables.
    """
    if preprocessor.degraded:
        raise RuntimeError(f"Préprocesseur dégradé: {preprocessor.degrade_reason}")

    y_true: list[int] = []
    y_pred_observer: list[int] = []      # observateur seul (seuil 0.5)
    y_pred_dqn_block: list[int] = []     # DQN: bloquer => détecté
    y_pred_dqn_blocked_or_alert: list[int] = []  # DQN: alerter OU bloquer
    latencies: list[float] = []
    action_counts = {a: 0 for a in ACTIONS}
    label_counts: dict[str, int] = {}
    p_values: list[float] = []

    rows_iter = _iter_rows(csv_path)
    for i, row in enumerate(rows_iter):
        if max_rows is not None and i >= max_rows:
            break

        label = (row.get("Label") or "").strip()
        label_counts[label] = label_counts.get(label, 0) + 1
        y_true.append(1 if _label_is_attack(label) else 0)

        # --- Features brutes : uniquement les 78 colonnes attendues -----------
        raw = {
            name: row[name]
            for name in preprocessor.feature_columns
            if row.get(name) not in (None, "")
        }
        if len(raw) < 10:
            continue  # ligne inexploitable (CSV d'un autre format ?)

        # --- Chaîne ML complète -----------------------------------------------
        t0 = time.perf_counter()
        result = preprocessor.build_state(raw)
        if result.degraded or result.p_attaque is None:
            continue
        model = preprocessor.dqn_model
        if model is None:
            raise RuntimeError("DQN indisponible alors que le préprocesseur est sain")
        q = np.asarray(model(result.state79[None, :], training=False)).reshape(-1)
        latency_ms = (time.perf_counter() - t0) * 1000.0
        latencies.append(latency_ms)

        p = float(result.p_attaque)
        # Dans replay_ml, après le calcul de p
        if i < 5 or (label == "DDoS" and i % 100 == 0):
            print(f"DEBUG: Label={label}, p_attaque={p:.4f}, q_values={q.tolist()}")
        p_values.append(p)
        action_idx = int(np.argmax(q))
        action = ACTIONS[action_idx]
        action_counts[action] += 1

        y_pred_observer.append(1 if p >= OBSERVER_THRESHOLD else 0)
        y_pred_dqn_block.append(1 if action == "bloquer" else 0)
        y_pred_dqn_blocked_or_alert.append(1 if action in ("bloquer", "alerter") else 0)

    if not y_true:
        raise RuntimeError("Aucune ligne exploitable — vérifie le format du CSV")

    report = {
        "rows_total": len(y_true),
        "label_counts": label_counts,
        "action_counts_dqn": action_counts,
        "p_attaque": {
            "mean": round(float(np.mean(p_values)), 4),
            "p50": round(float(np.percentile(p_values, 50)), 4),
            "p95": round(float(np.percentile(p_values, 95)), 4),
        },
        "observateur_seuil_0.5": _confusion(y_true, y_pred_observer),
        "dqn_action_bloquer": _confusion(y_true, y_pred_dqn_block),
        "dqn_bloquer_ou_alerter": _confusion(y_true, y_pred_dqn_blocked_or_alert),
        "latence_chaine_ml_ms": _percentiles(latencies),
    }
    return report


def _iter_rows(csv_path: str):
    """Itère sur les lignes du CSV (DictReader)."""
    with open(csv_path, "r", encoding="utf-8", errors="replace") as fh:
        yield from csv.DictReader(fh)


def _print_report(report: dict[str, Any]) -> None:
    """Affiche le rapport de façon lisible."""
    print("\n" + "=" * 70)
    print("REPLAY ML — observateur + DQN sur CIC-IDS2017")
    print("=" * 70)
    print(f"Lignes: {report['rows_total']} | Labels: {report['label_counts']}")
    print(f"Actions DQN: {report['action_counts_dqn']}")
    print(f"p_attaque: {report['p_attaque']}")
    for level in ("observateur_seuil_0.5", "dqn_action_bloquer", "dqn_bloquer_ou_alerter"):
        m = report[level]
        print(f"\n--- {level} ---")
        print(f"  TP={m['TP']} TN={m['TN']} FP={m['FP']} FN={m['FN']}")
        print(f"  FPR={m['fpr']}  TPR/recall={m['tpr']}  precision={m['precision']}  F1={m['f1']}")
    lat = report["latence_chaine_ml_ms"]
    print(f"\nLatence chaîne ML: p50={lat['p50']} ms | p95={lat['p95']} ms | p99={lat['p99']} ms")
    print("=" * 70)


def main() -> int:
    parser = argparse.ArgumentParser(description="Replay ML (observateur + DQN)")
    parser.add_argument("--csv", default="data/cicids2017_sample.csv")
    parser.add_argument("--max-rows", type=int, default=None)
    parser.add_argument("--json", default=None)
    args = parser.parse_args()

    try:
        report = replay_ml(args.csv, args.max_rows)
    except FileNotFoundError as exc:
        print(f"ERREUR: {exc}")
        sys.exit(1)
    except RuntimeError as exc:
        print(f"ERREUR: {exc}")
        sys.exit(2)

    _print_report(report)
    if args.json:
        Path(args.json).write_text(
            json.dumps(report, indent=2, ensure_ascii=False), encoding="utf-8"
        )
        print(f"\nRapport écrit dans {args.json}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
