#!/usr/bin/env python3
"""Moteur d'evaluation des scenarios de simulation (Etape 3).

Soumet les flux generes par `sim_attacks` a la chaine reelle du back-end
(`preprocessor.build_state()` -> observateur -> DQN greedy) et mesure :
  - la distribution des actions (autoriser / alerter / bloquer) ;
  - la probabilite d'attaque (p_attaque) de l'observateur ;
  - les metriques de detection par scenario (TP/TN/FP/FN, FPR, recall, F1) ;
  - la latence p50/p95/p99 de la chaine ML.

Il ne touche pas au back-end : il ne fait qu'appeler `build_state` en lecture
et selectionner l'action DQN par argmax (comme orchestrate_attacks.py).

Usage (depuis backend/) :
    from scripts.eval_pipeline import evaluate, detect_inconsistencies
    report = evaluate(n_per_scenario=50, seed=1337)
    anomalies = detect_inconsistencies(report)
"""
from __future__ import annotations

import statistics
import sys
import time
from dataclasses import dataclass, field, asdict
from pathlib import Path
from typing import Any

import numpy as np

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from app.ml.preprocessing import preprocessor
from scripts.sim_attacks import (
    SCENARIOS,
    ATTACK_SCENARIOS,
    attack_labels,
    generate,
)

ACTIONS: tuple[str, str, str] = ("autoriser", "alerter", "bloquer")


# --------------------------------------------------------------------------- #
# Selection d'action DQN (identique a orchestrate_attacks.py)
# --------------------------------------------------------------------------- #

def select_action(state79: np.ndarray) -> tuple[int, list[float]]:
    """Selectionne l'action greedy du DQN sur un etat 79D.

    Returns:
        (index_action, q_values) — index ∈ {0,1,2} = autoriser/alerter/bloquer.

    Raises:
        RuntimeError: DQN indisponible ou Q-values invalides.
    """
    model = preprocessor.dqn_model
    if model is None:
        raise RuntimeError(
            f"DQN indisponible (mode degrade: {preprocessor.degrade_reason})"
        )
    q = np.asarray(model(state79[None, :], training=False)).reshape(-1)
    if q.shape[0] != 3 or not np.isfinite(q).all():
        raise RuntimeError(f"Q-values invalides: {q}")
    return int(np.argmax(q)), [float(v) for v in q]


# --------------------------------------------------------------------------- #
# Structures de resultats
# --------------------------------------------------------------------------- #

@dataclass
class FlowResult:
    scenario: str
    expected_attack: int
    p_attack: float | None
    q_values: list[float]
    action_index: int
    action: str
    latency_ms: float
    degraded: bool
    detected: int  # 1 si alerter OU bloquer, 0 sinon


@dataclass
class ScenarioReport:
    scenario: str
    description: str
    expected_attack: int
    n_flows: int
    coverage: float
    p_attack_mean: float
    p_attack_p95: float
    action_counts: dict[str, int]
    latency_median_ms: float
    latency_p95_ms: float
    degraded_count: int
    confusion: dict[str, int]
    fpr: float
    recall: float
    precision: float
    f1: float
    samples: list[FlowResult] = field(default_factory=list)


# --------------------------------------------------------------------------- #
# Metriques
# --------------------------------------------------------------------------- #

def _confusion(y_true: list[int], y_pred: list[int]) -> dict[str, Any]:
    """TP/TN/FP/FN + FPR/recall/precision/F1."""
    tp = sum(1 for t, p in zip(y_true, y_pred) if t == 1 and p == 1)
    tn = sum(1 for t, p in zip(y_true, y_pred) if t == 0 and p == 0)
    fp = sum(1 for t, p in zip(y_true, y_pred) if t == 0 and p == 1)
    fn = sum(1 for t, p in zip(y_true, y_pred) if t == 1 and p == 0)
    fpr = fp / (fp + tn) if (fp + tn) else 0.0
    recall = tp / (tp + fn) if (tp + fn) else 0.0
    precision = tp / (tp + fp) if (tp + fp) else 0.0
    f1 = (2 * precision * recall / (precision + recall)) if (precision + recall) else 0.0
    return {
        "TP": tp, "TN": tn, "FP": fp, "FN": fn,
        "fpr": round(fpr, 4), "recall": round(recall, 4),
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


# --------------------------------------------------------------------------- #
# Evaluation
# --------------------------------------------------------------------------- #

def _coverage(raw: dict[str, float]) -> float:
    """Proportion de colonnes canoniques renseignees par le flux."""
    if not preprocessor.feature_columns:
        return 0.0
    return len(set(raw) & set(preprocessor.feature_columns)) / len(preprocessor.feature_columns)


def run_scenario(name: str, n: int, seed: int) -> ScenarioReport:
    """Evalue un scenario sur `n` flux a travers la chaine back-end."""
    rows = generate(name, n, seed)
    results: list[FlowResult] = []
    coverages: list[float] = []
    y_true: list[int] = []
    y_pred: list[int] = []

    expected = attack_labels().get(name, 0)

    for raw in rows:
        coverages.append(_coverage(raw))
        t0 = time.perf_counter()
        res = preprocessor.build_state(raw)
        idx, q_values = select_action(res.state79)
        latency = (time.perf_counter() - t0) * 1000.0

        action = ACTIONS[idx]
        detected = 1 if action in ("alerter", "bloquer") else 0
        y_true.append(expected)
        y_pred.append(detected)

        results.append(FlowResult(
            scenario=name,
            expected_attack=expected,
            p_attack=res.p_attaque,
            q_values=q_values,
            action_index=idx,
            action=action,
            latency_ms=latency,
            degraded=res.degraded,
            detected=detected,
        ))

    p_values = [r.p_attack for r in results if r.p_attack is not None]
    latencies = [r.latency_ms for r in results]
    counts = {a: sum(1 for r in results if r.action == a) for a in ACTIONS}
    conf = _confusion(y_true, y_pred)

    return ScenarioReport(
        scenario=name,
        description=SCENARIOS[name][1],
        expected_attack=expected,
        n_flows=len(results),
        coverage=round(statistics.fmean(coverages), 4) if coverages else 0.0,
        p_attack_mean=round(statistics.fmean(p_values), 4) if p_values else float("nan"),
        p_attack_p95=round(float(np.percentile(p_values, 95)), 4) if p_values else float("nan"),
        action_counts=counts,
        latency_median_ms=round(float(np.median(latencies)), 3) if latencies else 0.0,
        latency_p95_ms=round(float(np.percentile(latencies, 95)), 3) if latencies else 0.0,
        degraded_count=sum(1 for r in results if r.degraded),
        confusion=conf,
        fpr=conf["fpr"],
        recall=conf["recall"],
        precision=conf["precision"],
        f1=conf["f1"],
        samples=results[:3],
    )


def evaluate(n_per_scenario: int = 50, seed: int = 1337,
             scenarios: list[str] | None = None) -> dict[str, Any]:
    """Evalue tous les scenarios (ou une liste) et retourne un rapport agrégé.

    Args:
        n_per_scenario: Nombre de flux par scenario.
        seed: Graine aleatoire (reproductibilite).
        scenarios: Liste de scenarios a evaluer (None = tous).

    Returns:
        Rapport {meta, preprocessor_stats, scenarios[], global_metrics}.

    Raises:
        RuntimeError: preprocesseur degrade.
    """
    if preprocessor.degraded:
        raise RuntimeError(f"Preprocesseur degrade: {preprocessor.degrade_reason}")

    names = scenarios or list(SCENARIOS)
    reports = [run_scenario(name, n_per_scenario, seed) for name in names]

    # Metriques globales (toutes attaques confondues vs tout trafic) : on agrege
    # les metriques par scenario ponderees par n_flows.
    total = sum(r.n_flows for r in reports)
    fp = sum(r.confusion["FP"] for r in reports)
    tn = sum(r.confusion["TN"] for r in reports)
    tp = sum(r.confusion["TP"] for r in reports)
    fn = sum(r.confusion["FN"] for r in reports)
    fpr = fp / (fp + tn) if (fp + tn) else 0.0
    recall = tp / (tp + fn) if (tp + fn) else 0.0
    precision = tp / (tp + fp) if (tp + fp) else 0.0
    f1 = (2 * precision * recall / (precision + recall)) if (precision + recall) else 0.0

    # FPR specifique au trafic benign (baseline)
    benign = next((r for r in reports if r.scenario == "benin_temoin"), None)
    benign_fpr = benign.fpr if benign else None

    global_metrics = {
        "flows_total": total,
        "confusion": {"TP": tp, "TN": tn, "FP": fp, "FN": fn},
        "fpr": round(fpr, 4),
        "recall": round(recall, 4),
        "precision": round(precision, 4),
        "f1": round(f1, 4),
        "benign_fpr": benign_fpr,
        "mean_latency_p50_ms": round(
            statistics.fmean([r.latency_median_ms for r in reports]), 3
        ) if reports else 0.0,
    }

    return {
        "meta": {
            "n_per_scenario": n_per_scenario,
            "seed": seed,
            "scenarios_evaluated": names,
            "attack_scenarios": list(ATTACK_SCENARIOS),
        },
        "preprocessor_stats": preprocessor.get_stats(),
        "scenarios": [asdict(r) for r in reports],
        "global_metrics": global_metrics,
    }


# --------------------------------------------------------------------------- #
# Detection des incoherences
# --------------------------------------------------------------------------- #

def detect_inconsistencies(report: dict[str, Any]) -> list[dict[str, Any]]:
    """Analyse le rapport et remonte les incoherences/angles morts.

    Regles :
      1. Faux negatif sur DoS evident (udp/icmp/syn flood) : recall < 0.5.
      2. Faux positifs sur trafic benign (baseline) : FPR > 0.30.
      3. Observateur inoperant : p_attaque moyen <= 0.01 sur une attaque evidente.
      4. Decision DQN desalignee de l'observateur : observateur haut mais action
         "autoriser" sur une attaque evidente.
      5. Instabilite DQN : ecart-type des Q-values tres faible sur un scenario
         (l'agent est quasi insensible a l'etat).
      6. Cas limites : p_attaque aberrant sur malformed_* (NaN/inf/hors [0,1]).
      7. Mode degrade detecte sur des flux.

    Returns:
        Liste d'anomalies {code, scenario, severity, detail, evidence}.
    """
    anomalies: list[dict[str, Any]] = []
    scen = {r["scenario"]: r for r in report["scenarios"]}

    for name, r in scen.items():
        # 1. Faux negatives sur DoS evident
        if name in ("udp_flood", "icmp_flood", "syn_flood_ddos") and r["recall"] < 0.5:
            anomalies.append({
                "code": "DOS_FALSE_NEGATIVE",
                "scenario": name,
                "severity": "HIGH",
                "detail": f"Recall {r['recall']} < 0.5 sur DoS evident",
                "evidence": {"confusion": r["confusion"], "action_counts": r["action_counts"]},
            })

        # 2. Faux positifs sur trafic benign
        if name == "benin_temoin" and r["fpr"] > 0.30:
            anomalies.append({
                "code": "BENIGN_FALSE_POSITIVE",
                "scenario": name,
                "severity": "HIGH",
                "detail": f"FPR {r['fpr']} > 0.30 sur trafic legitime",
                "evidence": {"confusion": r["confusion"], "action_counts": r["action_counts"]},
            })

        # 3. Observateur inoperant sur attaque evidente
        if name in ATTACK_SCENARIOS and isinstance(r["p_attack_mean"], (int, float)) \
                and r["p_attack_mean"] <= 0.01:
            anomalies.append({
                "code": "OBSERVER_INOPERANT",
                "scenario": name,
                "severity": "MEDIUM",
                "detail": f"p_attaque moyen {r['p_attack_mean']} <= 0.01 malgre attaque attendue",
                "evidence": {"p_attack_mean": r["p_attack_mean"], "p_attack_p95": r["p_attack_p95"]},
            })

        # 4. Desalignement DQN vs observateur
        if name in ATTACK_SCENARIOS and isinstance(r["p_attack_mean"], (int, float)) \
                and r["p_attack_mean"] >= 0.5 and r["action_counts"]["autoriser"] > 0:
            anomalies.append({
                "code": "DQN_OBSERVER_MISALIGNED",
                "scenario": name,
                "severity": "MEDIUM",
                "detail": (
                    f"Observateur haut (p={r['p_attack_mean']}) mais "
                    f"{r['action_counts']['autoriser']} action(s) 'autoriser'"
                ),
                "evidence": {"action_counts": r["action_counts"], "p_attack_mean": r["p_attack_mean"]},
            })

        # 5. Instabilite / insensibilite DQN (Q-values quasi constantes)
        for s in r["samples"]:
            q = s["q_values"]
            if len(q) == 3:
                spread = max(q) - min(q)
                if spread < 1e-3:
                    anomalies.append({
                        "code": "DQN_LOW_SPREAD",
                        "scenario": name,
                        "severity": "LOW",
                        "detail": f"Ecart Q-values (max-min) = {spread:.2e} (agent quasi insensible)",
                        "evidence": {"q_values": q, "action": s["action"]},
                    })

        # 6. Cas limites : valeurs aberrantes
        if name.startswith("malformed_"):
            for s in r["samples"]:
                p = s["p_attack"]
                if p is None or not (0.0 <= p <= 1.0):
                    anomalies.append({
                        "code": "MALFORMED_OUT_OF_RANGE",
                        "scenario": name,
                        "severity": "MEDIUM",
                        "detail": f"p_attaque hors [0,1]: {p}",
                        "evidence": {"p_attack": p, "action": s["action"]},
                    })

    # 7. Mode degrade global
    if report["preprocessor_stats"].get("degraded"):
        anomalies.append({
            "code": "PREPROCESSOR_DEGRADED",
            "scenario": "ALL",
            "severity": "HIGH",
            "detail": f"Preprocesseur en mode degrade: {report['preprocessor_stats'].get('degrade_reason')}",
            "evidence": report["preprocessor_stats"],
        })
    for r in report["scenarios"]:
        if r["degraded_count"] > 0:
            anomalies.append({
                "code": "FLOW_DEGRADED",
                "scenario": r["scenario"],
                "severity": "MEDIUM",
                "detail": f"{r['degraded_count']}/{r['n_flows']} flux en mode degrade",
                "evidence": {"degraded_count": r["degraded_count"], "n_flows": r["n_flows"]},
            })

    return anomalies


if __name__ == "__main__":
    import json

    n = 50
    seed = 1337
    rep = evaluate(n, seed)
    anomalies = detect_inconsistencies(rep)
    rep["anomalies"] = anomalies

    print("\n" + "=" * 100)
    print(f"{'SCENARIO':<20}{'ATT':>5}{'p_att':>9}{'FPR':>8}{'recall':>8}"
          f"{'F1':>8}{'autoriser':>11}{'alerter':>9}{'bloquer':>9}")
    print("-" * 100)
    for r in rep["scenarios"]:
        print(f"{r['scenario']:<20}{r['expected_attack']:>5}{r['p_attack_mean']:>9.4f}"
              f"{r['fpr']:>8.4f}{r['recall']:>8.4f}{r['f1']:>8.4f}"
              f"{r['action_counts']['autoriser']:>11}{r['action_counts']['alerter']:>9}"
              f"{r['action_counts']['bloquer']:>9}")
    print("=" * 100)
    gm = rep["global_metrics"]
    print(f"GLOBAL: FPR={gm['fpr']} recall={gm['recall']} F1={gm['f1']} "
          f"benign_fpr={gm['benign_fpr']} lat_p50={gm['mean_latency_p50_ms']}ms")
    print(f"\nANOMALIES ({len(anomalies)}):")
    for a in anomalies:
        print(f"  [{a['severity']}] {a['code']} @ {a['scenario']}: {a['detail']}")