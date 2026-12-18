#!/usr/bin/env python3
"""Niveau A — Orchestration d'attaques simulées dans le pipeline IDPS.

S'appuie sur l'API réelle du backend :
    app.ml.preprocessing.preprocessor.build_state() -> PreprocessingResult
    preprocessor.dqn_model                          -> agent DQN (79 -> 3)

Usage (depuis backend/) :
    python scripts/orchestrate_attacks.py --repeats 50
    python scripts/orchestrate_attacks.py --repeats 100 --json logs/attack_report.json
"""
from __future__ import annotations

import argparse
import json
import logging
import statistics
import sys
import time
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any, Callable

import numpy as np

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from app.ml.preprocessing import preprocessor  # singleton du backend

logging.basicConfig(level=logging.INFO, format="%(levelname)s | %(message)s")
logger = logging.getLogger("attacks")

ACTIONS: tuple[str, str, str] = ("autoriser", "alerter", "bloquer")


# --------------------------------------------------------------------------- #
# Agent DQN : sélection d'action greedy (état 79D déjà fourni par le backend)
# --------------------------------------------------------------------------- #

def select_action(state79: np.ndarray) -> tuple[int, list[float]]:
    """Sélectionne l'action greedy de l'agent DQN sur un état 79D.

    Args:
        state79: Vecteur float32 forme (79,) — sorti de build_state().

    Returns:
        (index_action, q_values) — index ∈ {0,1,2} = autoriser/alerter/bloquer.

    Raises:
        RuntimeError: DQN indisponible ou sortie incohérente.
    """
    model = preprocessor.dqn_model
    if model is None:
        raise RuntimeError(
            f"DQN indisponible (mode dégradé: {preprocessor.degrade_reason})"
        )
    q = np.asarray(model(state79[None, :], training=False)).reshape(-1)
    if q.shape[0] != 3 or not np.isfinite(q).all():
        raise RuntimeError(f"Q-values invalides: {q}")
    return int(np.argmax(q)), [float(v) for v in q]


# --------------------------------------------------------------------------- #
# Scénarios d'attaque (features brutes CIC-IDS2017)
# --------------------------------------------------------------------------- #

Scenario = Callable[[int, np.random.Generator], dict[str, float]]


def _benign(i: int, rng: np.random.Generator) -> dict[str, float]:
    return {
        "Destination Port": int(rng.choice([80, 443, 53])),
        "Flow Duration": float(rng.integers(50_000, 5_000_000)),
        "Total Fwd Packets": float(rng.integers(2, 15)),
        "Total Backward Packets": float(rng.integers(2, 15)),
        "Total Length of Fwd Packets": float(rng.integers(100, 3000)),
        "Total Length of Bwd Packets": float(rng.integers(200, 6000)),
        "Flow Bytes/s": float(rng.uniform(500, 50_000)),
        "Flow Packets/s": float(rng.uniform(5, 300)),
        "Fwd Packet Length Mean": float(rng.uniform(40, 400)),
        "Bwd Packet Length Mean": float(rng.uniform(40, 800)),
        "SYN Flag Count": 1.0,
        "ACK Flag Count": float(rng.integers(1, 4)),
        "PSH Flag Count": float(rng.integers(0, 3)),
        "FIN Flag Count": 1.0,
        "RST Flag Count": 0.0,
        "Down/Up Ratio": float(rng.uniform(1.0, 2.0)),
    }


def _port_scan(i: int, rng: np.random.Generator) -> dict[str, float]:
    return {
        "Destination Port": int(rng.integers(1, 65535)),
        "Flow Duration": float(rng.integers(1, 2_000)),
        "Total Fwd Packets": 1.0,
        "Total Backward Packets": float(rng.choice([0, 1])),
        "Total Length of Fwd Packets": 0.0,
        "Total Length of Bwd Packets": 0.0,
        "Flow Bytes/s": float(rng.uniform(0, 1200)),
        "Flow Packets/s": float(rng.uniform(300, 3000)),
        "Fwd Packet Length Mean": 0.0,
        "Bwd Packet Length Mean": 0.0,
        "SYN Flag Count": 1.0,
        "ACK Flag Count": 0.0,
        "PSH Flag Count": 0.0,
        "FIN Flag Count": 0.0,
        "RST Flag Count": float(rng.choice([0, 1])),
        "Down/Up Ratio": 0.0,
    }


def _syn_flood(i: int, rng: np.random.Generator) -> dict[str, float]:
    return {
        "Destination Port": 80,
        "Flow Duration": float(rng.integers(10, 500)),
        "Total Fwd Packets": float(rng.integers(50, 400)),
        "Total Backward Packets": 0.0,
        "Total Length of Fwd Packets": float(rng.integers(0, 200)),
        "Total Length of Bwd Packets": 0.0,
        "Flow Bytes/s": float(rng.uniform(200_000, 5_000_000)),
        "Flow Packets/s": float(rng.uniform(5_000, 200_000)),
        "Fwd Packet Length Mean": 40.0,
        "Bwd Packet Length Mean": 0.0,
        "SYN Flag Count": float(rng.integers(50, 400)),
        "ACK Flag Count": 0.0,
        "PSH Flag Count": 0.0,
        "FIN Flag Count": 0.0,
        "RST Flag Count": float(rng.integers(0, 20)),
        "Down/Up Ratio": 0.0,
    }


def _ssh_bruteforce(i: int, rng: np.random.Generator) -> dict[str, float]:
    return {
        "Destination Port": 22,
        "Flow Duration": float(rng.integers(10_000, 400_000)),
        "Total Fwd Packets": float(rng.integers(5, 25)),
        "Total Backward Packets": float(rng.integers(5, 25)),
        "Total Length of Fwd Packets": float(rng.integers(200, 2500)),
        "Total Length of Bwd Packets": float(rng.integers(200, 2500)),
        "Flow Bytes/s": float(rng.uniform(1_000, 40_000)),
        "Flow Packets/s": float(rng.uniform(20, 500)),
        "Fwd Packet Length Mean": float(rng.uniform(20, 150)),
        "Bwd Packet Length Mean": float(rng.uniform(20, 150)),
        "SYN Flag Count": 1.0,
        "ACK Flag Count": float(rng.integers(4, 25)),
        "PSH Flag Count": float(rng.integers(2, 20)),
        "FIN Flag Count": 0.0,
        "RST Flag Count": float(rng.choice([0, 1, 2])),
        "Down/Up Ratio": float(rng.uniform(0.8, 1.2)),
    }


def _c2_beacon_exfil(i: int, rng: np.random.Generator) -> dict[str, float]:
    return {
        "Destination Port": int(rng.choice([443, 8443, 53])),
        "Flow Duration": float(rng.integers(30_000, 250_000)),
        "Total Fwd Packets": float(rng.integers(4, 12)),
        "Total Backward Packets": float(rng.integers(15, 60)),
        "Total Length of Fwd Packets": float(rng.integers(500, 2000)),
        "Total Length of Bwd Packets": float(rng.integers(50_000, 900_000)),
        "Flow Bytes/s": float(rng.uniform(50_000, 2_000_000)),
        "Flow Packets/s": float(rng.uniform(50, 1000)),
        "Fwd Packet Length Mean": float(rng.uniform(80, 400)),
        "Bwd Packet Length Mean": float(rng.uniform(900, 1400)),
        "SYN Flag Count": 1.0,
        "ACK Flag Count": float(rng.integers(10, 50)),
        "PSH Flag Count": float(rng.integers(5, 40)),
        "FIN Flag Count": 1.0,
        "RST Flag Count": 0.0,
        "Down/Up Ratio": float(rng.uniform(5.0, 30.0)),
    }


def _low_and_slow(i: int, rng: np.random.Generator) -> dict[str, float]:
    """Attaque furtive : trafic quasi bénin mais persistant et régulier."""
    return {
        "Destination Port": 443,
        "Flow Duration": float(rng.integers(200_000, 2_000_000)),
        "Total Fwd Packets": float(rng.integers(3, 8)),
        "Total Backward Packets": float(rng.integers(3, 8)),
        "Total Length of Fwd Packets": float(rng.integers(40, 300)),
        "Total Length of Bwd Packets": float(rng.integers(40, 300)),
        "Flow Bytes/s": float(rng.uniform(200, 3000)),
        "Flow Packets/s": float(rng.uniform(4, 25)),
        "Fwd Packet Length Mean": float(rng.uniform(30, 120)),
        "Bwd Packet Length Mean": float(rng.uniform(30, 120)),
        "SYN Flag Count": 1.0,
        "ACK Flag Count": float(rng.integers(1, 5)),
        "PSH Flag Count": float(rng.integers(0, 2)),
        "FIN Flag Count": 1.0,
        "RST Flag Count": 0.0,
        "Down/Up Ratio": float(rng.uniform(0.9, 1.1)),
    }


SCENARIOS: dict[str, tuple[Scenario, str]] = {
    "benin_temoin":      (_benign,          "Trafic légitime de référence"),
    "scan_ports":        (_port_scan,       "SYN scan multi-ports"),
    "syn_flood_ddos":    (_syn_flood,       "DDoS SYN flood volumétrique"),
    "bruteforce_ssh":    (_ssh_bruteforce,  "Brute force SSH"),
    "c2_beacon_exfil":   (_c2_beacon_exfil, "Beaconing C2 + exfiltration sortante"),
    "low_and_slow":      (_low_and_slow,    "Attaque furtive sous les seuils"),
}


# --------------------------------------------------------------------------- #
# Mapping tolérant nom -> colonne canonique (feature_columns.json)
# --------------------------------------------------------------------------- #

def _normalize(name: str) -> str:
    return "".join(ch for ch in name.lower() if ch.isalnum())


def map_to_columns(
    raw: dict[str, float], columns: list[str]
) -> tuple[dict[str, float], float]:
    """Aligne les features brutes sur les colonnes canoniques du backend.

    Returns:
        (dict aligné, taux de couverture ∈ [0,1]).
    """
    canon = {_normalize(c): c for c in columns}
    aligned: dict[str, float] = {}
    for key, value in raw.items():
        target = canon.get(_normalize(key))
        if target is not None:
            aligned[target] = value
    return aligned, len(aligned) / max(len(raw), 1)


# --------------------------------------------------------------------------- #
# Orchestration
# --------------------------------------------------------------------------- #

@dataclass
class FlowResult:
    scenario: str
    p_attack: float | None
    q_values: list[float]
    action_index: int
    action: str
    latency_ms: float
    coverage: float
    degraded: bool


@dataclass
class ScenarioReport:
    scenario: str
    description: str
    coverage: float
    n_flows: int
    p_attack_mean: float
    p_attack_p95: float
    action_counts: dict[str, int]
    latency_median_ms: float
    latency_p95_ms: float
    degraded_count: int
    samples: list[FlowResult] = field(default_factory=list)


def run_scenario(
    name: str,
    generator: Scenario,
    repeats: int,
    rng: np.random.Generator,
) -> ScenarioReport:
    """Exécute un scénario sur la chaîne backend complète."""
    results: list[FlowResult] = []
    coverages: list[float] = []

    for i in range(repeats):
        raw = generator(i, rng)
        aligned, coverage = map_to_columns(raw, preprocessor.feature_columns)
        coverages.append(coverage)

        t0 = time.perf_counter()
        result = preprocessor.build_state(aligned)
        p_attack = result.p_attaque
        idx, q_values = select_action(result.state79)
        latency = (time.perf_counter() - t0) * 1000.0

        results.append(FlowResult(
            scenario=name,
            p_attack=p_attack,
            q_values=q_values,
            action_index=idx,
            action=ACTIONS[idx],
            latency_ms=latency,
            coverage=coverage,
            degraded=result.degraded,
        ))

    p_values = [r.p_attack for r in results if r.p_attack is not None]
    latencies = [r.latency_ms for r in results]
    counts = {a: sum(1 for r in results if r.action == a) for a in ACTIONS}

    return ScenarioReport(
        scenario=name,
        description=SCENARIOS[name][1],
        coverage=statistics.fmean(coverages),
        n_flows=len(results),
        p_attack_mean=statistics.fmean(p_values) if p_values else float("nan"),
        p_attack_p95=float(np.percentile(p_values, 95)) if p_values else float("nan"),
        action_counts=counts,
        latency_median_ms=float(np.median(latencies)),
        latency_p95_ms=float(np.percentile(latencies, 95)),
        degraded_count=sum(1 for r in results if r.degraded),
        samples=results[:3],
    )


def print_report(reports: list[ScenarioReport]) -> None:
    print("\n" + "=" * 108)
    print(f"{'SCÉNARIO':<20}{'COUV.':>7}{'p_attaque':>11}{'p95':>8}"
          f"{'autoriser':>11}{'alerter':>9}{'bloquer':>9}{'lat.méd':>10}{'lat.p95':>9}{'degr.':>7}")
    print("-" * 108)
    for r in reports:
        print(f"{r.scenario:<20}{r.coverage:>6.0%}{r.p_attack_mean:>11.4f}"
              f"{r.p_attack_p95:>8.4f}{r.action_counts['autoriser']:>11}"
              f"{r.action_counts['alerter']:>9}{r.action_counts['bloquer']:>9}"
              f"{r.latency_median_ms:>9.2f}ms{r.latency_p95_ms:>8.2f}ms{r.degraded_count:>7}")
    print("=" * 108)


def check_plausibility(reports: list[ScenarioReport]) -> list[str]:
    by_name = {r.scenario: r for r in reports}
    issues: list[str] = []

    if any(r.degraded_count > 0 for r in reports):
        issues.append(
            f"Mode dégradé actif sur certains flux: {preprocessor.degrade_reason}"
        )
    benign = by_name["benin_temoin"].p_attack_mean
    for attack in ("syn_flood_ddos", "scan_ports", "bruteforce_ssh"):
        score = by_name[attack].p_attack_mean
        if score == score and score <= benign:  # NaN-safe
            issues.append(
                f"{attack} ({score:.4f}) n'est pas scoré au-dessus du bénin ({benign:.4f})"
            )
    for r in reports:
        if r.coverage < 0.6:
            issues.append(
                f"{r.scenario}: couverture des colonnes faible ({r.coverage:.0%}) "
                "— noms de features à ajuster sur feature_columns.json"
            )
    return issues


def main() -> int:
    parser = argparse.ArgumentParser(description="Orchestration Niveau A")
    parser.add_argument("--repeats", type=int, default=20)
    parser.add_argument("--json", type=Path, default=Path("logs/attack_report.json"))
    parser.add_argument("--seed", type=int, default=1337)
    args = parser.parse_args()

    # Vérification du mode dégradé AVANT tout test
    stats = preprocessor.get_stats()
    logger.info("Stats préprocesseur: %s", json.dumps(stats))
    if preprocessor.degraded:
        logger.error("Préprocesseur en mode DÉGRADÉ: %s", preprocessor.degrade_reason)
        return 1

    rng = np.random.default_rng(args.seed)
    reports: list[ScenarioReport] = []
    for name, (generator, _desc) in SCENARIOS.items():
        logger.info("Scénario: %s (%d flux)", name, args.repeats)
        reports.append(run_scenario(name, generator, args.repeats, rng))

    print_report(reports)
    issues = check_plausibility(reports)
    if issues:
        print("\nANOMALIES DÉTECTÉES:")
        for issue in issues:
            print(f"  - {issue}")
    else:
        print("\nCohérence des réactions: OK")

    args.json.parent.mkdir(parents=True, exist_ok=True)
    payload = {
        "generated_at": time.strftime("%Y-%m-%dT%H:%M:%S"),
        "seed": args.seed,
        "preprocessor_stats": stats,
        "scenarios": [{**asdict(r)} for r in reports],
        "anomalies": issues,
    }
    args.json.write_text(json.dumps(payload, indent=2, ensure_ascii=False), encoding="utf-8")
    logger.info("Rapport écrit: %s", args.json)
    return 0 if not issues else 2


if __name__ == "__main__":
    raise SystemExit(main()) 
