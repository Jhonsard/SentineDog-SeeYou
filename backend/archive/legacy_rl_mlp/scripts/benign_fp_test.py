#!/usr/bin/env python3
"""Test des faux positifs sur trafic legitime.

Objectif : repondre a "le modele bloque-t-il du trafic legitime ?" en distinguant
DEUX niveaux de faux positif sur le BENIN :
  - BLOQUER : faux positif CRITIQUE (trafic legitime coupe).
  - ALERTER : faux positif SOUPLE (trafic laisse passer mais alerte levee).

Deux sources de trafic :
  1. synthetic (defaut) : scenarios bruts de sim_attacks (unites physiques
     reelles : flow_duration en us, compteurs, etc.). C'est la SEULE source
     compatible avec le scaler de production (StandardScaler fit sur unites brutes).
  2. csv : data/synthetic_cicids.csv -- ATTENTION, ce CSV est PRE-NORMALISE dans
     [0,1] et donc INCOMPATIBLE avec build_state (double normalisation). Le mode
     csv est refuse par un garde-fou : il produirait un FPR bidon (tout bloque).

Usage (depuis backend/) :
    ../.venv/bin/python scripts/benign_fp_test.py                 # 2000 flux benins synthetiques
    ../.venv/bin/python scripts/benign_fp_test.py --n 5000 --seed 42
    ../.venv/bin/python scripts/benign_fp_test.py --source csv    # refuse (donnees normalisees)
    ../.venv/bin/python scripts/benign_fp_test.py --json logs/benign_fp.json
"""
from __future__ import annotations

import argparse
import json
import sys
import time
from dataclasses import asdict, dataclass, field
from pathlib import Path

import numpy as np
import pandas as pd

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from app.ml.preprocessing import preprocessor
from scripts.sim_attacks import generate as gen_scenario

ACTIONS = ("autoriser", "alerter", "bloquer")
DATASET = Path(__file__).resolve().parents[1] / "data" / "synthetic_cicids.csv"
LABEL_COL = "Label"
BENIGN_SCENARIO = "benin_temoin"


@dataclass
class ClassReport:
    label: str
    n: int = 0
    n_autoriser: int = 0
    n_alerter: int = 0
    n_bloquer: int = 0
    fp_bloque: int = 0
    fp_alerte: int = 0
    fp_total: int = 0
    latencies_ms: list[float] = field(default_factory=list)

    def as_dict(self) -> dict:
        d = asdict(self)
        d.pop("latencies_ms")
        d["pct_autoriser"] = round(100.0 * self.n_autoriser / self.n, 2) if self.n else 0.0
        d["pct_alerter"] = round(100.0 * self.n_alerter / self.n, 2) if self.n else 0.0
        d["pct_bloquer"] = round(100.0 * self.n_bloquer / self.n, 2) if self.n else 0.0
        d["fp_taux_bloque"] = round(100.0 * self.fp_bloque / self.n, 2) if self.n else 0.0
        d["fp_taux_alerte"] = round(100.0 * self.fp_alerte / self.n, 2) if self.n else 0.0
        d["fp_taux_total"] = round(100.0 * self.fp_total / self.n, 2) if self.n else 0.0
        lat = self.latencies_ms
        d["latence_median_ms"] = round(float(np.median(lat)), 3) if lat else 0.0
        d["latence_p95_ms"] = round(float(np.percentile(lat, 95)), 3) if lat else 0.0
        return d


def _select_action(state79: np.ndarray) -> int:
    model = preprocessor.dqn_model
    if model is None:
        raise RuntimeError(f"DQN indisponible (degrade: {preprocessor.degrade_reason})")
    q = np.asarray(model(state79[None, :], training=False)).reshape(-1)
    if q.shape[0] != 3 or not np.isfinite(q).all():
        raise RuntimeError(f"Q-values invalides: {q}")
    return int(np.argmax(q))


def _record(rep: ClassReport, label: str, idx: int, latency_ms: float) -> None:
    rep.n += 1
    rep.latencies_ms.append(latency_ms)
    if idx == 0:
        rep.n_autoriser += 1
    elif idx == 1:
        rep.n_alerter += 1
        if label == "BENIGN":
            rep.fp_alerte += 1
            rep.fp_total += 1
    else:
        rep.n_bloquer += 1
        if label == "BENIGN":
            rep.fp_bloque += 1
            rep.fp_total += 1


def _guard_csv_not_normalized(df: pd.DataFrame) -> None:
    """Refuse un CSV (au moins majoritairement) pre-normalise : incompatible avec
    le scaler de production (StandardScaler fit sur unites brutes).

    Un CSV min-max a la plupart de ses colonnes dans [0, 1] ; un CSV brut a des
    unites physiques tres etalees. On refuse si > 50 % des colonnes tiennent
    dans [0, 1.5] (signature d'une normalisation), meme si quelques colonnes
    brutes subsistent (cas hybride de data/synthetic_cicids.csv).
    """
    num = df.drop(columns=[LABEL_COL], errors="ignore")
    arr = num.to_numpy(dtype=float)
    p99 = np.nanpercentile(arr, 99, axis=0)
    frac_normalized = float(np.mean(p99 <= 1.5))
    if frac_normalized > 0.5:
        raise SystemExit(
            f"ERREUR: le CSV est PRE-NORMALISE ({int(frac_normalized * 100)} % des "
            "colonnes dans [0,1]) alors que le scaler de production attend des unites "
            "BRUTES (flow_duration ~ 1e6-1e7 us).\n"
            "        Le double-normalisation rendrait le test invalide (le modele "
            "bloque tout par OOD).\n"
            "        Utilise la source synthetique (defaut) ou fournis un CSV brut."
        )


def run_synthetic(n: int, seed: int) -> dict[str, ClassReport]:
    reports: dict[str, ClassReport] = {}

    # BENIN (unites brutes)
    benign_rows = gen_scenario(BENIGN_SCENARIO, n, seed)
    rep = reports.setdefault("BENIGN", ClassReport(label="BENIGN"))
    for raw in benign_rows:
        t0 = time.perf_counter()
        res = preprocessor.build_state(raw)
        idx = _select_action(res.state79)
        _record(rep, "BENIGN", idx, (time.perf_counter() - t0) * 1000.0)

    # quelques classes d'attaque pour rappel (detection)
    for scen in ("syn_flood_ddos", "udp_flood", "scan_ports"):
        rows = gen_scenario(scen, n, seed)
        lbl = scen.upper()
        rep = reports.setdefault(lbl, ClassReport(label=lbl))
        for raw in rows:
            t0 = time.perf_counter()
            res = preprocessor.build_state(raw)
            idx = _select_action(res.state79)
            _record(rep, lbl, idx, (time.perf_counter() - t0) * 1000.0)
    return reports


def run_csv(limit: int) -> dict[str, ClassReport]:
    df = pd.read_csv(DATASET)
    _guard_csv_not_normalized(df)
    reports: dict[str, ClassReport] = {}
    feature_cols = preprocessor.feature_columns
    missing = [c for c in feature_cols if c not in df.columns]
    if missing:
        raise SystemExit(f"ERREUR: {len(missing)} colonnes canoniques absentes du CSV")
    rows = df.to_dict(orient="records")
    if limit and limit > 0:
        rng = np.random.default_rng(0)
        by_label: dict[str, list] = {}
        for r in rows:
            by_label.setdefault(str(r[LABEL_COL]), []).append(r)
        rows = []
        for lst in by_label.values():
            idx = rng.choice(len(lst), size=min(limit, len(lst)), replace=False)
            rows.extend(lst[i] for i in idx)
    for raw in rows:
        label = str(raw[LABEL_COL])
        rep = reports.setdefault(label, ClassReport(label=label))
        feat = {c: float(raw.get(c, 0.0)) for c in feature_cols}
        t0 = time.perf_counter()
        res = preprocessor.build_state(feat)
        idx = _select_action(res.state79)
        _record(rep, label, idx, (time.perf_counter() - t0) * 1000.0)
    return reports


def main() -> int:
    parser = argparse.ArgumentParser(description="Test des faux positifs sur trafic legitime")
    parser.add_argument("--n", type=int, default=2000,
                        help="Flux par classe (source synthetique)")
    parser.add_argument("--seed", type=int, default=1337)
    parser.add_argument("--source", choices=["synthetic", "csv"], default="synthetic")
    parser.add_argument("--json", type=Path, default=None)
    parser.add_argument("--quiet", action="store_true")
    args = parser.parse_args()

    if preprocessor.degraded:
        print(f"ERREUR: preprocesseur degrade: {preprocessor.degrade_reason}")
        return 2
    if args.source == "csv" and not DATASET.exists():
        print(f"ERREUR: dataset introuvable: {DATASET}")
        return 1

    if args.source == "csv":
        reports = run_csv(args.n)
        source_desc = f"CSV {DATASET.name}"
    else:
        reports = run_synthetic(args.n, args.seed)
        source_desc = f"synthetique (sim_attacks, seed={args.seed})"

    if not args.quiet:
        total = sum(r.n for r in reports.values())
        print(f"Source: {source_desc} | {total} flux | chaine reelle build_state -> DQN")
        print(f"{'Classe':<16}{'n':>7}{'bloque':>9}{'alerte':>9}{'laisse':>9}"
              f"{'FP_blq%':>10}{'FP_alr%':>10}{'FP_tot%':>10}")
        print("-" * 84)
        for label in sorted(reports):
            d = reports[label].as_dict()
            print(f"{label:<16}{d['n']:>7}{d['pct_bloquer']:>8.2f}%{d['pct_alerter']:>8.2f}%"
                  f"{d['pct_autoriser']:>8.2f}%{d['fp_taux_bloque']:>9.2f}%"
                  f"{d['fp_taux_alerte']:>9.2f}%{d['fp_taux_total']:>9.2f}%")

    benign = reports.get("BENIGN")
    print("\n" + "=" * 84)
    print("VERDICT : le modele bloque-t-il du trafic legitime ?")
    print("=" * 84)
    if benign and benign.n:
        d = benign.as_dict()
        print(f"Flux legitimes testes     : {d['n']}")
        print(f"BLOQUES (FP critique)     : {d['fp_bloque']} ({d['fp_taux_bloque']:.2f} %)")
        print(f"ALERTES (FP souple)       : {d['fp_alerte']} ({d['fp_taux_alerte']:.2f} %)")
        print(f"TOTAL faux positifs       : {d['fp_total']} ({d['fp_taux_total']:.2f} %)")
        print(f"Laisse passer (correct)   : {d['n_autoriser']} ({d['pct_autoriser']:.2f} %)")
        print()
        if d["fp_bloque"] == 0:
            print("=> Le modele ne coupe AUCUN trafic legitime (0 blocage).")
        else:
            print(f"=> ATTENTION : {d['fp_bloque']} flux legitimes BLOQUES a tort.")
        if d["fp_taux_alerte"] > 20.0:
            print(f"=> Sur-alerte ({d['fp_taux_alerte']:.1f} % du legitime alerte) :"
                  " charge operateur, a surveiller.")
    print("=" * 84)

    if args.json:
        args.json.parent.mkdir(parents=True, exist_ok=True)
        payload = {
            "source": source_desc,
            "total_flows": sum(r.n for r in reports.values()),
            "classes": {lbl: reports[lbl].as_dict() for lbl in sorted(reports)},
            "benign_verdict": benign.as_dict() if benign else None,
        }
        args.json.write_text(json.dumps(payload, indent=2, ensure_ascii=False), encoding="utf-8")
        print(f"\nRapport ecrit: {args.json}")

    return 0


if __name__ == "__main__":
    raise SystemExit(main())