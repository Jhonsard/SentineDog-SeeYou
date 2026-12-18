#!/usr/bin/env python3
"""Calibration du seuil du MLP sur un corpus de flux captures.

Principe : on garde la regle de l'export (`rappel maximal sous contrainte de
taux de faux positifs <= 1 %`), mais on l'evalue sur un corpus de flux issus de
paquets REELS (`scripts/capture_real_flows.py`) au lieu du split de validation
d'entrainement. On balaie les seuils, on retient le rappel maximal parmi ceux
qui respectent le budget de faux positifs, et on ecrit `threshold.json` avec la
provenance (corpus, taille, FPR/TFP mesures).

Si aucun seuil ne tient le budget, le calibreur conserve le rappel maximal et
minimise le FPR (compromis IDS), puis place le seuil au milieu du plateau de
seuils equivalents pour maximiser la marge des deux cotes.

Usage (depuis backend/) :
    ../.venv/bin/python scripts/calibrate_mlp_threshold.py \
        --corpus logs/calibration_corpus.json
    # puis, pour appliquer :
    ../.venv/bin/python scripts/calibrate_mlp_threshold.py \
        --corpus logs/calibration_corpus.json --write
"""
from __future__ import annotations

import argparse
import json
import shutil
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from app.ml.mlp_runtime import MLP_THRESHOLD_PATH, mlp_runtime  # noqa: E402

GRID_STEP = 0.005


def load_corpus(path: Path) -> tuple[list[dict], list[int], dict]:
    payload = json.loads(path.read_text(encoding="utf-8"))
    flows = payload.get("flows")
    if not isinstance(flows, list):
        raise SystemExit(f"ERREUR: {path} n'a pas de cle 'flows'")
    rows = [f["features"] for f in flows]
    labels = [int(f["label"]) for f in flows]
    return rows, labels, payload.get("meta", {})


def probabilities(rows: list[dict]) -> list[float]:
    probs: list[float] = []
    for i, row in enumerate(rows):
        p = mlp_runtime.predict_proba(row)
        if p is None:
            raise SystemExit(
                f"ERREUR: MLP indisponible ({mlp_runtime.degrade_reason}) a l'indice {i}"
            )
        probs.append(p)
    return probs


def metrics(probs: list[float], labels: list[int], threshold: float) -> dict:
    tp = fp = tn = fn = 0
    for p, y in zip(probs, labels):
        pred = p >= threshold
        if y == 1:
            tp += pred
            fn += not pred
        else:
            fp += pred
            tn += not pred
    n_pos, n_neg = tp + fn, fp + tn
    recall = tp / n_pos if n_pos else 0.0
    fpr = fp / n_neg if n_neg else 0.0
    precision = tp / (tp + fp) if (tp + fp) else 0.0
    f1 = 2 * precision * recall / (precision + recall) if (precision + recall) else 0.0
    return {"tp": tp, "fp": fp, "tn": tn, "fn": fn,
            "recall": recall, "fpr": fpr, "precision": precision, "f1": f1}


def sweep(probs: list[float], labels: list[int], max_fpr: float, step: float) -> dict:
    candidates = []
    n = int(round(1 / step))
    for i in range(1, n):
        t = i * step
        m = metrics(probs, labels, t)
        m["threshold"] = t
        candidates.append(m)

    constrained = True
    admissible = [m for m in candidates if m["fpr"] <= max_fpr]
    if not admissible:
        # Aucun seuil ne tient le budget : on degrade la contrainte dans l'ordre le
        # moins couteux pour un IDS -- garder le rappel maximal, puis minimiser le
        # FPR. Choisir le FPR minimal absolu sacrifierait le rappel.
        constrained = False
        admissible = candidates

    # Rappel maximal, puis FPR minimal : on obtient un plateau de seuils equivalents.
    top_recall = max(m["recall"] for m in admissible)
    plateau = [m for m in admissible if m["recall"] == top_recall]
    min_fpr = min(m["fpr"] for m in plateau)
    plateau = [m for m in plateau if m["fpr"] == min_fpr]

    # Au milieu du plateau : marge maximale a la fois vers les benins et les attaques.
    lo = min(m["threshold"] for m in plateau)
    hi = max(m["threshold"] for m in plateau)
    chosen = round((lo + hi) / 2, 4)

    best = metrics(probs, labels, chosen)
    best["threshold"] = chosen
    best["plateau"] = [lo, hi]
    best["constrained"] = constrained
    return best


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--corpus", type=Path, default=Path("logs/calibration_corpus.json"))
    ap.add_argument("--max-fpr", type=float, default=0.01,
                    help="Budget de faux positifs (fraction des flux benins)")
    ap.add_argument("--step", type=float, default=GRID_STEP)
    ap.add_argument("--write", action="store_true",
                    help="Ecrit le seuil retenu dans threshold.json (sauvegarde .bak)")
    args = ap.parse_args()

    if not args.corpus.exists():
        raise SystemExit(f"ERREUR: corpus introuvable: {args.corpus}")
    if not mlp_runtime.is_available():
        raise SystemExit(f"ERREUR: MLP indisponible: {mlp_runtime.degrade_reason}")

    rows, labels, meta = load_corpus(args.corpus)
    probs = probabilities(rows)
    n_pos, n_neg = sum(labels), len(labels) - sum(labels)
    if not n_pos or not n_neg:
        raise SystemExit("ERREUR: le corpus doit contenir les deux classes")

    current = mlp_runtime.threshold
    cur_m = metrics(probs, labels, current)
    best = sweep(probs, labels, args.max_fpr, args.step)
    new_m = metrics(probs, labels, best["threshold"])

    print(f"Corpus        : {args.corpus} ({len(labels)} flux: {n_neg} benins, {n_pos} attaques)")
    print(f"Regle         : rappel maximal sous TFP <= {args.max_fpr:.2%}")
    print()
    print(f"{'seuil':>7}{'rappel':>9}{'TFP':>9}{'precision':>11}{'F1':>8}")
    print("-" * 44)
    shown = [0.05, 0.1, 0.2, 0.3, 0.4, 0.5, current, best["threshold"], 0.7, 0.8, 0.9]
    for t in sorted({round(t, 4) for t in shown}):
        m = metrics(probs, labels, t)
        print(f"{t:>7.3f}{m['recall']:>8.1%}{m['fpr']:>9.1%}{m['precision']:>10.1%}{m['f1']:>8.3f}")
    print("-" * 44)
    print(f"Seuil actuel  : {current:.4f} -> rappel {cur_m['recall']:.1%}, "
          f"TFP {cur_m['fp']}/{n_neg} ({cur_m['fpr']:.1%}), precision {cur_m['precision']:.1%}")
    print(f"Seuil retenu  : {best['threshold']:.4f} -> rappel {new_m['recall']:.1%}, "
          f"TFP {new_m['fp']}/{n_neg} ({new_m['fpr']:.1%}), precision {new_m['precision']:.1%} "
          f"(plateau {best['plateau'][0]:.3f}-{best['plateau'][1]:.3f})")
    if not best["constrained"]:
        print(f"ATTENTION: aucun seuil ne tient TFP <= {args.max_fpr:.2%}; "
              "compromis retenu = rappel maximal puis FPR minimal.")

    if not args.write:
        print("\n(dry-run) ajouter --write pour appliquer ce seuil.")
        return 0

    path = Path(MLP_THRESHOLD_PATH)
    if path.exists():
        shutil.copyfile(path, path.with_suffix(".json.bak"))
    payload = {
        "seuil": round(best["threshold"], 10),
        "regle": f"rappel maximal sous contrainte TFP <= {args.max_fpr:.2%} sur flux captures",
        "corpus": str(args.corpus),
        "corpus_meta": meta,
        "n_flux": len(labels),
        "n_benins": n_neg,
        "n_attaques": n_pos,
        "tfp_max": args.max_fpr,
        "tfp_mesure": round(new_m["fpr"], 6),
        "rappel_mesure": round(new_m["recall"], 6),
        "precision_mesure": round(new_m["precision"], 6),
        "seuil_precedent": current,
        "date": __import__("datetime").datetime.now().isoformat(timespec="seconds"),
    }
    path.write_text(json.dumps(payload, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    print(f"\nSeuil ecrit dans {path} (sauvegarde: {path.name}.bak).")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
