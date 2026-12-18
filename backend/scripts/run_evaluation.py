#!/usr/bin/env python3
"""Journalisation centralisee JSON (Etape 4).

Orchestre l'evaluation complete (sim_attacks + eval_pipeline) et ecrit des
rapports JSON horodates dans le dossier `logs/`. Aucune modification du
back-end : ce module ne fait qu'appeler les modules de simulation/evaluation
en lecture.

Fichiers produits dans logs/ :
  - evaluation_<timestamp>.json   : rapport complet (meta, stats, scenarios, metriques)
  - anomalies_<timestamp>.json    : liste des incoherences detectees (seule)
  - summary_<timestamp>.json      : resume compact (global metrics + codes anomalies)

Usage (depuis backend/) :
    python scripts/run_evaluation.py
    python scripts/run_evaluation.py --n 100 --seed 42 --no-summary
"""
from __future__ import annotations

import argparse
import json
import logging
import sys
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from scripts.eval_pipeline import evaluate, detect_inconsistencies

logging.basicConfig(level=logging.INFO, format="%(levelname)s | %(message)s")
logger = logging.getLogger("evaluation")

DEFAULT_LOG_DIR = Path("logs")
TIMESTAMP_FMT = "%Y-%m-%dT%H-%M-%S"


def _timestamp() -> str:
    """Horodatage triable (UTC, secondes)."""
    return datetime.now(timezone.utc).strftime(TIMESTAMP_FMT)


def _write_json(path: Path, payload: Any) -> None:
    """Ecrit un JSON indenté, UTF-8, en creant le dossier parent si besoin."""
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(
        json.dumps(payload, indent=2, ensure_ascii=False),
        encoding="utf-8",
    )
    logger.info("Ecrit: %s", path)


def run(n: int = 50, seed: int = 1337, log_dir: Path = DEFAULT_LOG_DIR,
        scenarios: list[str] | None = None, write_summary: bool = True) -> dict[str, Any]:
    """Execute l'evaluation et journalise les rapports JSON horodates.

    Args:
        n: Nombre de flux par scenario.
        seed: Graine aleatoire.
        log_dir: Dossier de sortie (logs/).
        scenarios: Liste de scenarios (None = tous).
        write_summary: Ecrit aussi un resume compact.

    Returns:
        Le rapport complet (identique a evaluation_<ts>.json).
    """
    ts = _timestamp()
    logger.info("Evaluation: %d flux/scenario, seed=%d", n, seed)

    report = evaluate(n, seed, scenarios)
    anomalies = detect_inconsistencies(report)
    report["anomalies"] = anomalies
    report["meta"]["timestamp_utc"] = ts

    # 1) Rapport complet
    full_path = log_dir / f"evaluation_{ts}.json"
    _write_json(full_path, report)

    # 2) Anomalies seules
    anomalies_path = log_dir / f"anomalies_{ts}.json"
    _write_json(anomalies_path, {
        "timestamp_utc": ts,
        "n_per_scenario": n,
        "seed": seed,
        "count": len(anomalies),
        "anomalies": anomalies,
    })

    # 3) Resume compact
    if write_summary:
        gm = report["global_metrics"]
        summary_path = log_dir / f"summary_{ts}.json"
        _write_json(summary_path, {
            "timestamp_utc": ts,
            "n_per_scenario": n,
            "seed": seed,
            "global_metrics": gm,
            "anomaly_codes": [a["code"] for a in anomalies],
            "anomaly_count": len(anomalies),
            "per_scenario": [
                {
                    "scenario": r["scenario"],
                    "expected_attack": r["expected_attack"],
                    "p_attack_mean": r["p_attack_mean"],
                    "fpr": r["fpr"],
                    "recall": r["recall"],
                    "f1": r["f1"],
                    "action_counts": r["action_counts"],
                }
                for r in report["scenarios"]
            ],
        })

    logger.info("Termine: %d anomalies detectees", len(anomalies))
    return report


def _print_report(report: dict[str, Any]) -> None:
    """Affiche un resume lisible du rapport."""
    gm = report["global_metrics"]
    print("\n" + "=" * 100)
    print(f"{'SCENARIO':<20}{'ATT':>5}{'p_att':>9}{'FPR':>8}{'recall':>8}"
          f"{'F1':>8}{'autoriser':>11}{'alerter':>9}{'bloquer':>9}")
    print("-" * 100)
    for r in report["scenarios"]:
        print(f"{r['scenario']:<20}{r['expected_attack']:>5}{r['p_attack_mean']:>9.4f}"
              f"{r['fpr']:>8.4f}{r['recall']:>8.4f}{r['f1']:>8.4f}"
              f"{r['action_counts']['autoriser']:>11}{r['action_counts']['alerter']:>9}"
              f"{r['action_counts']['bloquer']:>9}")
    print("=" * 100)
    print(f"GLOBAL: FPR={gm['fpr']} recall={gm['recall']} F1={gm['f1']} "
          f"benign_fpr={gm['benign_fpr']} lat_p50={gm['mean_latency_p50_ms']}ms")

    anomalies = report.get("anomalies", [])
    print(f"\nANOMALIES ({len(anomalies)}):")
    for a in anomalies:
        print(f"  [{a['severity']}] {a['code']} @ {a['scenario']}: {a['detail']}")


def main() -> int:
    parser = argparse.ArgumentParser(description="Journalisation evaluation JSON (Etape 4)")
    parser.add_argument("--n", type=int, default=50, help="Flux par scenario")
    parser.add_argument("--seed", type=int, default=1337, help="Graine aleatoire")
    parser.add_argument("--log-dir", type=Path, default=DEFAULT_LOG_DIR, help="Dossier logs/")
    parser.add_argument("--scenarios", nargs="*", default=None, help="Scenarios a evaluer")
    parser.add_argument("--no-summary", action="store_true", help="Ne pas ecrire le resume")
    args = parser.parse_args()

    try:
        report = run(
            n=args.n,
            seed=args.seed,
            log_dir=args.log_dir,
            scenarios=args.scenarios,
            write_summary=not args.no_summary,
        )
    except RuntimeError as exc:
        logger.error("Echec: %s", exc)
        return 2

    _print_report(report)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())