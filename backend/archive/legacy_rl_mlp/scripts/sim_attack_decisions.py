#!/usr/bin/env python3
"""Simulation d'attaques + decision du modele, flux par flux.

Pour chaque scenario de `sim_attacks.py`, genere N flux, les soumet a la chaine
reelle du back-end (preprocessor.build_state -> observateur -> DQN) et affiche,
FLUX PAR FLUX, la decision du modele (autoriser / alerter / bloquer).

Sert a visualiser ce que le modele bloque et ce qu'il ne bloque pas, et le cas
echeant a identifier les angles morts.

Usage (depuis backend/) :
    ../.venv/bin/python scripts/sim_attack_decisions.py                 # tous scenarios
    ../.venv/bin/python scripts/sim_attack_decisions.py --scenario syn_flood_ddos
    ../.venv/bin/python scripts/sim_attack_decisions.py --n 10 --json logs/decisions.json

Sortie :
  - Tableau recapitulatif par scenario (bloque / alerte / laisse).
  - Detail flux par flux (features cles + p_attaque + Q-values + action).
  - Liste des "faux negatives" (attaques laissees passer) pour analyse.
"""
from __future__ import annotations

import argparse
import json
import sys
import time
from dataclasses import dataclass, asdict
from pathlib import Path

import numpy as np

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from app.ml.preprocessing import preprocessor
from scripts.sim_attacks import SCENARIOS, ATTACK_SCENARIOS, attack_labels, generate

ACTIONS = ("autoriser", "alerter", "bloquer")

# Features les plus parlantes a afficher par flux (noms canoniques).
KEY_FEATURES = [
    "protocol",
    "flow_duration",
    "total_fwd_packets",
    "total_backward_packets",
    "flow_packets_s",
    "flow_bytes_s",
    "fwd_packet_length_mean",
    "bwd_packet_length_mean",
    "syn_flag_count",
    "ack_flag_count",
    "down_up_ratio",
]


@dataclass
class FlowDecision:
    scenario: str
    idx: int
    expected_attack: int
    p_attaque: float | None
    q_values: list[float]
    action_index: int
    action: str
    blocked: int           # 1 si bloquer
    alerted: int           # 1 si alerter
    passed: int            # 1 si autoriser (donc non bloque)
    is_false_negative: int  # 1 si attaque non bloquee
    features: dict[str, float]


def _select_action(state79: np.ndarray) -> tuple[int, list[float]]:
    """Selectionne l'action greedy du DQN (argmax des Q-values)."""
    model = preprocessor.dqn_model
    if model is None:
        raise RuntimeError(f"DQN indisponible (degrade: {preprocessor.degrade_reason})")
    q = np.asarray(model(state79[None, :], training=False)).reshape(-1)
    if q.shape[0] != 3 or not np.isfinite(q).all():
        raise RuntimeError(f"Q-values invalides: {q}")
    return int(np.argmax(q)), [float(v) for v in q]


def simulate(scenario: str, n: int, seed: int, verbose: bool = True) -> list[FlowDecision]:
    """Simule `n` flux d'un scenario et retourne les decisions."""
    rows = generate(scenario, n, seed)
    expected = attack_labels().get(scenario, 0)
    decisions: list[FlowDecision] = []

    if verbose:
        print(f"\n{'='*110}")
        print(f"SCENARIO: {scenario}  |  {SCENARIOS[scenario][1]}  |  attaque={expected}")
        print(f"{'='*110}")
        header = (f"{'#':>3} {'proto':>5} {'dur_us':>10} {'fwd':>5} {'bwd':>5} "
                  f"{'pkt/s':>10} {'SYN':>5} {'p_att':>7} "
                  f"{'Q(allow/alert/block)':>28} {'action':>9} {'nix':>3}")
        print(header)
        print("-" * 110)

    for i, raw in enumerate(rows):
        res = preprocessor.build_state(raw)
        idx, q = _select_action(res.state79)
        action = ACTIONS[idx]

        blocked = int(action == "bloquer")
        alerted = int(action == "alerter")
        passed = int(action == "autoriser")
        is_fn = int(expected == 1 and passed == 1)  # attaque non bloquee

        feats = {k: float(raw.get(k, 0.0)) for k in KEY_FEATURES}
        d = FlowDecision(
            scenario=scenario, idx=i, expected_attack=expected,
            p_attaque=res.p_attaque, q_values=q, action_index=idx, action=action,
            blocked=blocked, alerted=alerted, passed=passed,
            is_false_negative=is_fn, features=feats,
        )
        decisions.append(d)

        if verbose:
            p = f"{res.p_attaque:.4f}" if res.p_attaque is not None else "  n/a "
            q_str = f"[{q[0]:7.1f} {q[1]:7.1f} {q[2]:7.1f}]"
            nix = "FN" if is_fn else ("  " if not (blocked or alerted) else "")
            print(f"{i:>3} {int(feats['protocol']):>5} {feats['flow_duration']:>10.0f} "
                  f"{int(feats['total_fwd_packets']):>5} {int(feats['total_backward_packets']):>5} "
                  f"{feats['flow_packets_s']:>10.1f} {int(feats['syn_flag_count']):>5} "
                  f"{p:>7} {q_str:>28} {action:>9} {nix:>3}")

    if verbose:
        n_block = sum(d.blocked for d in decisions)
        n_alert = sum(d.alerted for d in decisions)
        n_pass = sum(d.passed for d in decisions)
        n_fn = sum(d.is_false_negative for d in decisions)
        print("-" * 110)
        print(f"BLOQUE={n_block}  ALERTE={n_alert}  LAISSE={n_pass}  "
              f"| FAUX NEGATIFS={n_fn}  (sur {n} flux)")
    return decisions


def print_summary(all_decisions: list[FlowDecision]) -> None:
    """Tableau recapitulatif tous scenarios confondus."""
    print(f"\n{'='*90}")
    print("RECAPITULATIF GLOBAL")
    print(f"{'='*90}")
    print(f"{'SCENARIO':<20}{'ATT':>5}{'bloque':>8}{'alerte':>8}{'laisse':>8}"
          f"{'faux_neg':>10}{'p_att_moy':>11}")
    print("-" * 90)
    by_scen: dict[str, list[FlowDecision]] = {}
    for d in all_decisions:
        by_scen.setdefault(d.scenario, []).append(d)
    for name, ds in by_scen.items():
        n = len(ds)
        b = sum(d.blocked for d in ds)
        a = sum(d.alerted for d in ds)
        p = sum(d.passed for d in ds)
        fn = sum(d.is_false_negative for d in ds)
        ps = [d.p_attaque for d in ds if d.p_attaque is not None]
        pmoy = f"{np.mean(ps):.4f}" if ps else "n/a"
        print(f"{name:<20}{ds[0].expected_attack:>5}{b:>8}{a:>8}{p:>8}{fn:>10}{pmoy:>11}")
    print("=" * 90)


def main() -> int:
    parser = argparse.ArgumentParser(description="Simulation d'attaques + decisions du modele")
    parser.add_argument("--n", type=int, default=5, help="Flux par scenario")
    parser.add_argument("--seed", type=int, default=1337)
    parser.add_argument("--scenario", default=None,
                        help="Un seul scenario (defaut: tous)")
    parser.add_argument("--json", type=Path, default=None,
                        help="Ecrire les decisions detaillees en JSON")
    args = parser.parse_args()

    if preprocessor.degraded:
        print(f"ERREUR: preprocesseur degrade: {preprocessor.degrade_reason}")
        return 2

    scenarios = [args.scenario] if args.scenario else list(SCENARIOS)
    all_decisions: list[FlowDecision] = []
    for name in scenarios:
        if name not in SCENARIOS:
            print(f"ERREUR: scenario inconnu: {name}")
            return 1
        all_decisions.extend(simulate(name, args.n, args.seed, verbose=True))

    print_summary(all_decisions)

    if args.json:
        args.json.parent.mkdir(parents=True, exist_ok=True)
        payload = {
            "seed": args.seed,
            "n_per_scenario": args.n,
            "scenarios": scenarios,
            "decisions": [asdict(d) for d in all_decisions],
            "false_negatives": [
                asdict(d) for d in all_decisions if d.is_false_negative
            ],
        }
        args.json.write_text(json.dumps(payload, indent=2, ensure_ascii=False), encoding="utf-8")
        print(f"\nRapport ecrit: {args.json}")

    return 0


if __name__ == "__main__":
    raise SystemExit(main())