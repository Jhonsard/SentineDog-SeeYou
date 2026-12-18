#!/usr/bin/env python3
"""
Replay de lignes CIC-IDS2017 dans le pipeline de décision unifié (Phase 3).

Pour chaque ligne du dataset :
1. Extraction des 78 attributs (FlowAggregator ou valeurs par défaut).
2. Calcul du score de risque (RiskScorer) à partir des signaux.
3. Décision (DecisionEngine) -> MitigationService (PENDING/ACTIVE).
4. Comparaison avec le label réel (BENIGN vs attaque).

Sortie : matrice de confusion, taux de faux positifs (FPR), latence p50/p95/p99.

Ce script fonctionne en mode degrade si tensorflow est absente (DQN indisponible).
Il n'appelle jamais iptables (FirewallManager en dry-run).
"""
from __future__ import annotations

import csv
import json
import os
import sys
import time
from datetime import datetime, timezone
from typing import Dict, List, Optional

import numpy as np

# --- Imports backend ---
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from app.services.risk_scorer import RiskScorer
from app.services.risk_signals import (
    RiskSignal, heuristic_signal, baseline_signal, classifier_signal, context_signal,
)
from app.services.decision_engine import DecisionEngine, DECISION_AUTO, DECISION_PENDING, DECISION_NONE
from app.core.engine_state import engine_state, EngineMode
from app.services.flow_aggregator import FlowAggregator
from app.services.mitigation_service import mitigation_service, SOURCE_AUTO_SCORE
from app.services.rl_inference import rl_inference

DEFAULT_CSV = "data/cicids2017_sample.csv"
LABEL_COLUMN = "Label"  # colonne contenant le label réel (BENIGN / attaque)


def _label_is_attack(label: Optional[str]) -> bool:
    if label is None:
        return False
    return str(label).strip().upper() != "BENIGN"


def _extract_features_78(row: Dict[str, str]) -> np.ndarray:
    """Construit un vecteur de 78 features depuis une ligne CSV CIC-IDS2017."""
    features = np.zeros(78, dtype=np.float32)
    try:
        for i, name in enumerate(FlowAggregator().feature_names[:78]):
            val = row.get(name)
            if val is not None and val != "":
                features[i] = float(val)
    except Exception:
        pass
    return features


def _build_signals(row: Dict[str, str], features_78: np.ndarray) -> Dict[str, RiskSignal]:
    src_ip = row.get("Source IP", "0.0.0.0")
    dst_ip = row.get("Destination IP", "0.0.0.0")
    dst_port = row.get("Destination Port")

    # Heuristiques depuis les features disponibles
    syn_count = int(float(row.get("SYN Flag Count", 0) or 0))
    fin_count = int(float(row.get("FIN Flag Count", 0) or 0))
    psh_count = int(float(row.get("PSH Flag Count", 0) or 0))
    rst_count = int(float(row.get("RST Flag Count", 0) or 0))
    urgent = int(float(row.get("URG Flag Count", 0) or 0))

    # Scan de ports approxime par le nombre de destination ports distincts (proxy)
    scanned_ports = 1 if dst_port else 0

    payload_suspicious = bool(
        (syn_count > 0 and fin_count == 0 and psh_count == 0 and rst_count == 0)
        or urgent > 0
    )

    sig_heuristic = heuristic_signal(
        {},
        scanned_ports_count=scanned_ports,
        syn_count=syn_count,
        icmp_count=0,
        payload_suspicious=payload_suspicious,
    )
    sig_baseline = baseline_signal(src_ip)
    sig_classifier = classifier_signal()  # indisponible sans observer.keras + tensorflow
    sig_context = context_signal(src_ip, dest_ip=dst_ip, dest_port=int(dst_port) if dst_port else None)

    return {
        "heuristiques": sig_heuristic,
        "baseline": sig_baseline,
        "classifieur": sig_classifier,
        "contexte": sig_context,
    }


def replay(csv_path: str = DEFAULT_CSV, max_rows: Optional[int] = None) -> Dict:
    if not os.path.exists(csv_path):
        raise FileNotFoundError(f"Fichier CIC-IDS2017 introuvable: {csv_path}")

    engine_state.set_mode(EngineMode.ASSISTED)
    scorer = RiskScorer()
    engine = DecisionEngine()

    y_true: List[int] = []
    y_pred: List[int] = []  # 1 = blocage/pending (attaque detecte), 0 = rien
    latencies: List[float] = []
    decisions: Dict[str, int] = {"auto": 0, "pending": 0, "none": 0}
    mitigations_created = 0

    fa = FlowAggregator()

    with open(csv_path, "r", encoding="utf-8", errors="replace") as f:
        reader = csv.DictReader(f)
        for i, row in enumerate(reader):
            if max_rows is not None and i >= max_rows:
                break

            label_raw = row.get(LABEL_COLUMN)
            is_attack = _label_is_attack(label_raw)
            y_true.append(1 if is_attack else 0)

            features_78 = _extract_features_78(row)
            signals = _build_signals(row, features_78)

            start = time.perf_counter()
            score_result = scorer.score(signals)
            decision = engine.decide_sync(
                score_result,
                agent_action="unavailable",
                mode=EngineMode.ASSISTED,
            )
            elapsed_ms = (time.perf_counter() - start) * 1000.0
            latencies.append(elapsed_ms)

            # Appliquer via MitigationService si blocage/pending (dry-run, pas d'iptables)
            if decision["decision"] in (DECISION_AUTO, DECISION_PENDING):
                ip = src_ip if (src_ip := row.get("Source IP")) else "0.0.0.0"
                try:
                    import asyncio
                    rule = asyncio.run(
                        mitigation_service.request_block(
                            ip=ip, source=SOURCE_AUTO_SCORE, reason="replay_cicids",
                            score=score_result.score, alert_id=None, actor="replay",
                            force_pending=(decision["decision"] == DECISION_PENDING),
                        )
                    )
                    mitigations_created += 1
                except Exception:
                    pass

            pred = 1 if decision["decision"] in (DECISION_AUTO, DECISION_PENDING) else 0
            y_pred.append(pred)
            decisions[decision["decision"]] = decisions.get(decision["decision"], 0) + 1

    # --- Matrice de confusion ---
    tp = sum(1 for t, p in zip(y_true, y_pred) if t == 1 and p == 1)
    tn = sum(1 for t, p in zip(y_true, y_pred) if t == 0 and p == 0)
    fp = sum(1 for t, p in zip(y_true, y_pred) if t == 0 and p == 1)
    fn = sum(1 for t, p in zip(y_true, y_pred) if t == 1 and p == 0)

    total = len(y_true)
    fpr = fp / (fp + tn) if (fp + tn) > 0 else 0.0
    tpr = tp / (tp + fn) if (tp + fn) > 0 else 0.0  # recall
    precision = tp / (tp + fp) if (tp + fp) > 0 else 0.0

    latencies.sort()
    n = len(latencies)
    p50 = latencies[n // 2] if n else 0.0
    p95 = latencies[int(n * 0.95)] if n else 0.0
    p99 = latencies[int(n * 0.99)] if n else 0.0

    result = {
        "rows": total,
        "mitigations_created": mitigations_created,
        "confusion_matrix": {"TP": tp, "TN": tn, "FP": fp, "FN": fn},
        "fpr": round(fpr, 4),
        "tpr": round(tpr, 4),
        "precision": round(precision, 4),
        "decisions": decisions,
        "latency_ms": {"p50": round(p50, 3), "p95": round(p95, 3), "p99": round(p99, 3)},
        "rl_degraded": rl_inference.degraded,
    }
    return result


def main():
    import argparse

    parser = argparse.ArgumentParser(description="Replay CIC-IDS2017 dans le pipeline de decision")
    parser.add_argument("--csv", default=DEFAULT_CSV, help="Chemin du fichier CIC-IDS2017 CSV")
    parser.add_argument("--max-rows", type=int, default=None, help="Nombre maximal de lignes")
    parser.add_argument("--json", default=None, help="Ecrire le resultat JSON dans ce fichier")
    args = parser.parse_args()

    try:
        result = replay(args.csv, max_rows=args.max_rows)
    except FileNotFoundError as exc:
        print(f"ERREUR: {exc}")
        print("Indication: placez un extrait CIC-IDS2017 (CSV avec colonne 'Label') et relancez.")
        sys.exit(1)

    print(json.dumps(result, indent=2, ensure_ascii=False))

    if args.json:
        with open(args.json, "w", encoding="utf-8") as f:
            json.dump(result, f, indent=2, ensure_ascii=False)
        print(f"\nResultat ecrit dans {args.json}")


if __name__ == "__main__":
    main()
