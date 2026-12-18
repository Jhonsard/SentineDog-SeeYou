#!/usr/bin/env python3
"""Couche 2 — Orchestrateur de decision resiliente (assemble les 3 couches).

NE MODIFIE PAS le back-end. Ce module combine :
  - la chaine reelle du back-end : preprocessor.build_state() -> DQN 79D -> action ;
  - Couche 1 (PressureMonitor) : agregats de pression volumétrique ;
  - Couche 3 (SafetyGuard)   : override deterministe "bloquer" si DoS critique.

Il expose une fonction `decide(flow, ...)` qui retourne la decision finale
(DQN + override) et permet de rejouer les scenarios de `sim_attacks` pour
mesurer l'impact de la correction (taux de detection DoS, FPR benin).

Usage (depuis backend/) :
    python scripts/resilient_pipeline.py --n 50 --seed 1337 --json logs/resilient.json
    python scripts/resilient_pipeline.py --baseline     # sans guard, pour comparaison
"""
from __future__ import annotations

import argparse
import json
import logging
import sys
import time
from dataclasses import dataclass, field, asdict
from pathlib import Path
from typing import Any

import numpy as np

sys.path.insert(0, str(Path(__file__).resolve().parent))
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from app.ml.preprocessing import preprocessor
from scripts.dos_state_augmentation import PressureMonitor, PressureVector
from scripts.safety_guard import SafetyGuard, GuardDecision, GuardThresholds
from scripts.sim_attacks import SCENARIOS, ATTACK_SCENARIOS, attack_labels, generate

logging.basicConfig(level=logging.INFO, format="%(levelname)s | %(message)s")
logger = logging.getLogger("dos.pipeline")

ACTIONS: tuple[str, str, str] = ("autoriser", "alerter", "bloquer")
ACTION_INDEX = {a: i for i, a in enumerate(ACTIONS)}


# --------------------------------------------------------------------------- #
# Branchement pression <-> flux simules
# --------------------------------------------------------------------------- #

# Table de correspondance "feature canonique" -> (is_syn, is_ack, n_packets)
# pour reconstruire une pression realiste a partir d'un flux simule.
def _pressure_from_flow(flow: dict[str, float], mon: PressureMonitor,
                        src_ip: str, timestamp: float) -> None:
    """Observe un flux (simule) dans le PressureMonitor.

    On approxime le nombre de paquets SYN/ACK a partir des flags du flux et on
    utilise la fenetre glissante pour calculer les debits.
    """
    is_tcp = flow.get("protocol", 0.0) == 6.0
    syn = float(flow.get("syn_flag_count", 0.0))
    ack = float(flow.get("ack_flag_count", 0.0))
    n_fwd = float(flow.get("total_fwd_packets", 0.0))

    if is_tcp and syn > 0:
        # SYN flood : beaucoup de SYN, pas/peu d'ACK
        n_syn_events = int(max(1, min(syn, 500)))
        for _ in range(n_syn_events):
            mon.observe(src_ip, is_syn=True, is_ack=False, timestamp=timestamp)
        # quelques ACK si le flux en contient
        n_ack_events = int(max(0, min(ack, 50)))
        for _ in range(n_ack_events):
            mon.observe(src_ip, is_ack=True, timestamp=timestamp)
    elif is_tcp and n_fwd > 0:
        mon.observe(src_ip, is_syn=False, is_ack=True,
                    n_packets=int(max(1, n_fwd)), timestamp=timestamp)
    else:
        mon.observe(src_ip, is_syn=False, is_ack=False,
                    n_packets=int(max(1, n_fwd)), timestamp=timestamp)


# --------------------------------------------------------------------------- #
# Decision unitaire
# --------------------------------------------------------------------------- #

@dataclass
class Decision:
    scenario: str
    expected_attack: int
    p_attack: float | None
    dqn_action: str
    final_action: str
    overridden: bool
    trigger: str
    pressure: dict[str, float]
    q_values: list[float]
    latency_ms: float
    degraded: bool

    @property
    def detected(self) -> int:
        return 1 if self.final_action in ("alerter", "bloquer") else 0


def decide(flow: dict[str, float], scenario: str, expected: int,
           mon: PressureMonitor, guard: SafetyGuard, src_ip: str) -> Decision:
    """Decision unitaire : DQN (back-end) + SafetyGuard (couche 3)."""
    # 1) Pression : on observe le flux dans la fenetre glissante
    t0 = time.perf_counter()
    now = time.time()
    _pressure_from_flow(flow, mon, src_ip, now)
    pressure: PressureVector = mon.snapshot(now)

    # 2) Chaine reelle du back-end : build_state -> DQN
    prep = preprocessor.build_state(flow)
    q = np.asarray(preprocessor.dqn_model(prep.state79[None, :], training=False)).reshape(-1)
    q_list = [float(v) for v in q]
    dqn_idx = int(np.argmax(q_list))
    dqn_action = ACTIONS[dqn_idx]
    latency = (time.perf_counter() - t0) * 1000.0

    # 3) SafetyGuard (couche 3) : override si DoS critique
    gd: GuardDecision = guard.evaluate(
        dqn_action=dqn_action, pressure=pressure,
        p_attaque=prep.p_attaque, q_values=q_list,
    )

    return Decision(
        scenario=scenario,
        expected_attack=expected,
        p_attack=prep.p_attaque,
        dqn_action=dqn_action,
        final_action=gd.action,
        overridden=gd.overridden,
        trigger=gd.trigger,
        pressure=pressure.as_dict(),
        q_values=q_list,
        latency_ms=latency,
        degraded=prep.degraded,
    )


# --------------------------------------------------------------------------- #
# Rejeu par scenario + metriques
# --------------------------------------------------------------------------- #

def _confusion(decisions: list[Decision]) -> dict[str, Any]:
    y_true = [d.expected_attack for d in decisions]
    y_pred = [d.detected for d in decisions]
    tp = sum(1 for t, p in zip(y_true, y_pred) if t == 1 and p == 1)
    tn = sum(1 for t, p in zip(y_true, y_pred) if t == 0 and p == 0)
    fp = sum(1 for t, p in zip(y_true, y_pred) if t == 0 and p == 1)
    fn = sum(1 for t, p in zip(y_true, y_pred) if t == 1 and p == 0)
    fpr = fp / (fp + tn) if (fp + tn) else 0.0
    recall = tp / (tp + fn) if (tp + fn) else 0.0
    precision = tp / (tp + fp) if (tp + fp) else 0.0
    f1 = (2 * precision * recall / (precision + recall)) if (precision + recall) else 0.0
    return {"TP": tp, "TN": tn, "FP": fp, "FN": fn,
            "fpr": round(fpr, 4), "recall": round(recall, 4),
            "precision": round(precision, 4), "f1": round(f1, 4)}


def run(n_per_scenario: int, seed: int, use_guard: bool) -> dict[str, Any]:
    """Rejoue tous les scenarios a travers le pipeline (avec ou sans guard)."""
    guard = SafetyGuard(enabled=use_guard)
    labels = attack_labels()
    per_scenario: list[dict[str, Any]] = []
    all_decisions: list[Decision] = []

    for name in SCENARIOS:
        mon = PressureMonitor(window_s=5.0)
        rows = generate(name, n_per_scenario, seed)
        decisions = [
            decide(row, name, labels[name], mon, guard, src_ip=f"10.0.0.{i % 250 + 1}")
            for i, row in enumerate(rows)
        ]
        all_decisions.extend(decisions)
        conf = _confusion(decisions)
        overrides = sum(1 for d in decisions if d.overridden)
        per_scenario.append({
            "scenario": name,
            "description": SCENARIOS[name][1],
            "expected_attack": labels[name],
            "n_flows": len(decisions),
            "confusion": conf,
            "fpr": conf["fpr"],
            "recall": conf["recall"],
            "f1": conf["f1"],
            "dqn_action_counts": {
                a: sum(1 for d in decisions if d.dqn_action == a) for a in ACTIONS
            },
            "final_action_counts": {
                a: sum(1 for d in decisions if d.final_action == a) for a in ACTIONS
            },
            "overrides": overrides,
            "mean_pressure": {
                k: round(float(np.mean([d.pressure[k] for d in decisions])), 3)
                for k in ("packets_per_s", "syn_per_s", "syn_ratio", "half_open")
            },
        })

    global_conf = _confusion(all_decisions)
    benign = next((p for p in per_scenario if p["scenario"] == "benin_temoin"), None)
    return {
        "config": {"n_per_scenario": n_per_scenario, "seed": seed, "use_guard": use_guard},
        "preprocessor_stats": preprocessor.get_stats(),
        "per_scenario": per_scenario,
        "global": {
            "confusion": global_conf,
            "fpr": global_conf["fpr"],
            "recall": global_conf["recall"],
            "f1": global_conf["f1"],
            "benign_fpr": benign["fpr"] if benign else None,
            "total_overrides": sum(p["overrides"] for p in per_scenario),
        },
    }


def _print(report: dict[str, Any]) -> None:
    print("\n" + "=" * 108)
    print(f"{'SCENARIO':<20}{'ATT':>5}{'recall':>9}{'FPR':>8}{'F1':>8}"
          f"{'over':>7}{'mean_pkts/s':>14}{'mean_syn/s':>14}{'mean_syn_r':>12}")
    print("-" * 108)
    for p in report["per_scenario"]:
        m = p["mean_pressure"]
        print(f"{p['scenario']:<20}{p['expected_attack']:>5}{p['recall']:>9.4f}"
              f"{p['fpr']:>8.4f}{p['f1']:>8.4f}{p['overrides']:>7}"
              f"{m['packets_per_s']:>14.1f}{m['syn_per_s']:>14.1f}{m['syn_ratio']:>12.4f}")
    print("=" * 108)
    g = report["global"]
    print(f"GLOBAL: FPR={g['fpr']} recall={g['recall']} F1={g['f1']} "
          f"benign_fpr={g['benign_fpr']} overrides={g['total_overrides']}")


def main() -> int:
    parser = argparse.ArgumentParser(description="Pipeline de decision resiliente (couche 2)")
    parser.add_argument("--n", type=int, default=50)
    parser.add_argument("--seed", type=int, default=1337)
    parser.add_argument("--json", type=Path, default=None)
    parser.add_argument("--baseline", action="store_true",
                        help="Desactive la SafetyGuard (decision DQN seule)")
    args = parser.parse_args()

    if preprocessor.degraded:
        logger.error("Preprocesseur degrade: %s", preprocessor.degrade_reason)
        return 2

    report = run(args.n, args.seed, use_guard=not args.baseline)
    report["config"]["mode"] = "baseline" if args.baseline else "resilient"
    _print(report)

    if args.json:
        args.json.parent.mkdir(parents=True, exist_ok=True)
        args.json.write_text(json.dumps(report, indent=2, ensure_ascii=False), encoding="utf-8")
        logger.info("Rapport ecrit: %s", args.json)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())