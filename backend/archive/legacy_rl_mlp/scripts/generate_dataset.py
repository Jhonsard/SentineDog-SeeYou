#!/usr/bin/env python3
"""Générateur de dataset synthétique au format CIC-IDS2017 complet (78 features).

Produit un CSV dont les colonnes sont EXACTEMENT celles de
feature_columns.json (lu via le singleton preprocessor du backend),
avec une colonne 'Label' conforme aux conventions CIC-IDS2017.

Classes générées :
    BENIGN, DDoS, PortScan, SSH-Patator, FTP-Patator, Bot

Les valeurs sont générées par famille de feature (IAT, flags, longueurs,
débits, active/idle, fenêtres TCP...) avec des distributions distinctes
par classe, et une cohérence physique intra-flux (ex. SYN flood =>
SYN Flag Count élevé, paquets backward ~0, IAT minuscules).

Usage (depuis backend/) :
    python scripts/generate_dataset.py --per-class 2000
    python scripts/generate_dataset.py --per-class 5000 --out data/synthetic_cicids.csv --seed 42
"""
from __future__ import annotations

import argparse
import csv
import json
import sys
from pathlib import Path
from typing import Callable

import numpy as np

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from app.ml.preprocessing import preprocessor

LabelGen = Callable[[np.random.Generator], dict[str, float]]


# --------------------------------------------------------------------------- #
# Briques de génération par famille de feature
# --------------------------------------------------------------------------- #

def _match(name: str, *keywords: str) -> bool:
    n = name.lower().replace(" ", "_")
    return any(k in n for k in keywords)
def _urange(rng: np.random.Generator, lo: float, hi: float) -> float:
    """rng.uniform avec bornes toujours croissantes (protection anti-inversion)."""
    lo, hi = (lo, hi) if lo < hi else (hi, lo)
    if hi - lo < 1e-9:
        hi = lo + 1e-9
    return float(rng.uniform(lo, hi))

def make_row(cls: str, rng: np.random.Generator, columns: list[str]) -> dict[str, float]:
    """Génère un flux complet (78 features cohérentes) pour une classe.

    Args:
        cls: Nom de la classe (BENIGN, DDoS, PortScan, SSH-Patator,
            FTP-Patator, Bot).
        rng: Générateur aléatoire.
        columns: Colonnes canoniques (78).

    Returns:
        Dictionnaire {colonne: valeur} couvrant les 78 colonnes.
    """
    row: dict[str, float] = {}

    # --- Paramètres physiques du flux, par classe ----------------------------
    if cls == "BENIGN":
        dst_port = float(rng.choice([80, 443, 53, 8080, 993]))
        n_fwd = float(rng.integers(2, 20))
        n_bwd = float(rng.integers(2, 20))
        fwd_len = rng.uniform(8.0 * n_fwd, 8.0 * n_fwd + 3000)   # bornes croissantes garanties
        bwd_len = rng.uniform(12.0 * n_bwd, 12.0 * n_bwd + 6000)
        duration_us = rng.uniform(50_000, 8_000_000)
        syn, ack, fin, psh, rst = 1.0, float(rng.integers(2, 8)), 1.0, float(rng.integers(0, 4)), 0.0
        fwd_mean = fwd_len / n_fwd
        bwd_mean = bwd_len / n_bwd
        iat_mean = duration_us / max(n_fwd + n_bwd - 1, 1)
        iat_std = iat_mean * rng.uniform(0.1, 1.5)
        init_win_fwd, init_win_bwd = rng.choice([8192.0, 29200.0, 65535.0]), rng.choice([16384.0, 64240.0])
        act_mean = rng.uniform(0, iat_mean)
        idle_mean = rng.uniform(0, duration_us * 0.2)

    elif cls == "DDoS":
        dst_port = 80.0
        n_fwd = rng.integers(80, 800)
        n_bwd = float(rng.choice([0, 0, 1]))
        fwd_len = 40.0 * n_fwd * _urange(rng, 0.5, 1.5) # Plus de variabilité
        bwd_len = 0.0
        duration_us = rng.uniform(500, 30_000)
        syn, ack, fin, psh, rst = float(n_fwd), 0.0, 0.0, 0.0, float(rng.integers(0, n_fwd * 0.15 + 1))
        fwd_mean, bwd_mean = 40.0, 0.0
        iat_mean = duration_us / max(n_fwd - 1, 1)
        iat_std = iat_mean * rng.uniform(0.01, 0.15)
        init_win_fwd, init_win_bwd = 1024.0, 0.0
        act_mean = iat_mean
        idle_mean = 0.0
    
    elif cls == "PortScan":
        dst_port = float(rng.integers(1, 65535))
        n_fwd = 1.0
        n_bwd = float(rng.choice([0, 0, 1]))
        fwd_len = 44.0
        bwd_len = 0.0
        duration_us = rng.uniform(10, 3000)
        syn, ack, fin, psh, rst = 1.0, float(rng.choice([0, 0, 1])), 0.0, 0.0, float(rng.choice([0, 0, 1]))
        fwd_mean, bwd_mean = 44.0, 0.0
        iat_mean = duration_us
        iat_std = rng.uniform(0, 50)
        init_win_fwd, init_win_bwd = 1024.0, 0.0
        act_mean = duration_us
        idle_mean = 0.0
    elif cls in ("SSH-Patator", "FTP-Patator"):
        dst_port = 22.0 if cls == "SSH-Patator" else 21.0
        n_fwd = rng.integers(6, 30)
        n_bwd = rng.integers(6, 30)
        fwd_len = rng.uniform(300, 3500) * (n_fwd / 10)
        bwd_len = rng.uniform(300, 3500) * (n_bwd / 10)
        duration_us = rng.uniform(20_000, 500_000)
        syn, ack, fin, psh, rst = 1.0, float(n_bwd), float(rng.integers(0, 4)), float(rng.integers(2, 20)), float(rng.choice([0, 0, 1, 2]))
        fwd_mean = fwd_len / n_fwd
        bwd_mean = bwd_len / n_bwd
        iat_mean = duration_us / max(n_fwd + n_bwd - 1, 1)
        iat_std = iat_mean * rng.uniform(0.2, 1.0)
        init_win_fwd, init_win_bwd = rng.choice([8192.0, 16384.0]), rng.choice([16384.0, 64240.0])
        act_mean = iat_mean * 0.5
        idle_mean = duration_us * rng.uniform(0.05, 0.3)
    else:  # Bot — beaconing régulier + exfiltration
        dst_port = float(rng.choice([443, 8443, 6667]))
        n_fwd = rng.integers(4, 12)
        n_bwd = rng.integers(15, 60)
        fwd_len = rng.uniform(500, 2500)
        bwd_len = rng.uniform(40_000, 900_000)  # exfiltration sortante
        duration_us = rng.uniform(30_000, 300_000)
        syn, ack, fin, psh, rst = 1.0, float(n_bwd), 1.0, float(rng.integers(5, 40)), 0.0
        fwd_mean = fwd_len / n_fwd
        bwd_mean = bwd_len / n_bwd
        iat_mean = duration_us / max(n_fwd + n_bwd - 1, 1)
        iat_std = iat_mean * rng.uniform(0.01, 0.08)  # beaconing = très régulier
        init_win_fwd, init_win_bwd = 29200.0, 16384.0
        act_mean = iat_mean * 0.4
        idle_mean = duration_us * rng.uniform(0.1, 0.5)

    # --- Sous-quantités cohérentes -------------------------------------------
    fwd_max = max(fwd_mean * rng.uniform(1.5, 3.0), 40.0)
    bwd_max = max(bwd_mean * rng.uniform(1.5, 3.0), 0.0)
    flow_bytes_s = (fwd_len + bwd_len) / max(duration_us / 1_000_000, 1e-6)
    flow_pkts_s = (n_fwd + n_bwd) / max(duration_us / 1_000_000, 1e-6)
    down_up = (bwd_len / fwd_len) if fwd_len > 0 else 0.0
    fwd_iat_mean = iat_mean
    bwd_iat_mean = iat_mean * rng.uniform(0.5, 2.0) if n_bwd > 0 else 0.0
    fwd_seg_avg = max(fwd_mean, 0.0)
    bwd_seg_avg = max(bwd_mean, 0.0)

    total_fwd_pkts = n_fwd
    total_bwd_pkts = n_bwd
    subflow_fwd = n_fwd
    subflow_bwd = n_bwd

    # --- Remplissage des 78 colonnes par correspondance de nom ---------------
    for name in columns:
        n = name.lower().replace(" ", "_")

        if _match(name, "destination port"):
            row[name] = dst_port
        elif _match(name, "flow duration"):
            row[name] = duration_us
        elif _match(name, "total fwd packet") or _match(name, "subflow fwd packets"):
            row[name] = total_fwd_pkts
        elif _match(name, "total backward packet") or _match(name, "subflow bwd packets"):
            row[name] = total_bwd_pkts
        elif _match(name, "total length of fwd") or _match(name, "fwd act data pkt"):
            row[name] = fwd_len
        elif _match(name, "total length of bwd"):
            row[name] = bwd_len
        elif _match(name, "fwd packet length mean"):
            row[name] = fwd_mean
        elif _match(name, "fwd packet length max"):
            row[name] = fwd_max
        elif _match(name, "fwd packet length min"):
            row[name] = min(fwd_mean, fwd_max) * rng.uniform(0.2, 0.8)
        elif _match(name, "fwd packet length std"):
            row[name] = (fwd_max - fwd_mean) * rng.uniform(0.2, 0.6)
        elif _match(name, "bwd packet length mean"):
            row[name] = bwd_mean
        elif _match(name, "bwd packet length max"):
            row[name] = bwd_max
        elif _match(name, "bwd packet length min"):
            row[name] = min(bwd_mean, bwd_max) * rng.uniform(0.2, 0.8) if bwd_mean > 0 else 0.0
        elif _match(name, "bwd packet length std"):
            row[name] = (bwd_max - bwd_mean) * rng.uniform(0.2, 0.6) if bwd_mean > 0 else 0.0
        elif _match(name, "flow bytes/s"):
            row[name] = flow_bytes_s
        elif _match(name, "flow packets/s"):
            row[name] = flow_pkts_s
        elif _match(name, "flow iat mean"):
            row[name] = iat_mean
        elif _match(name, "flow iat std"):
            row[name] = iat_std
        elif _match(name, "flow iat max"):
            row[name] = iat_mean + iat_std * rng.uniform(2, 6)
        elif _match(name, "flow iat min"):
            row[name] = max(iat_mean - iat_std, 0.0) * rng.uniform(0, 1)
        elif _match(name, "fwd iat total"):
            row[name] = fwd_iat_mean * max(total_fwd_pkts - 1, 0)
        elif _match(name, "fwd iat mean"):
            row[name] = fwd_iat_mean
        elif _match(name, "fwd iat std"):
            row[name] = iat_std * rng.uniform(0.3, 1.0)
        elif _match(name, "fwd iat max"):
            row[name] = fwd_iat_mean + iat_std * rng.uniform(2, 5)
        elif _match(name, "fwd iat min"):
            row[name] = max(fwd_iat_mean - iat_std, 0.0) * rng.uniform(0, 1)
        elif _match(name, "bwd iat total"):
            row[name] = bwd_iat_mean * max(total_bwd_pkts - 1, 0)
        elif _match(name, "bwd iat mean"):
            row[name] = bwd_iat_mean
        elif _match(name, "bwd iat std"):
            row[name] = iat_std * rng.uniform(0.3, 1.0) if bwd_iat_mean > 0 else 0.0
        elif _match(name, "bwd iat max"):
            row[name] = bwd_iat_mean + iat_std * rng.uniform(2, 5) if bwd_iat_mean > 0 else 0.0
        elif _match(name, "bwd iat min"):
            row[name] = max(bwd_iat_mean - iat_std, 0.0) * rng.uniform(0, 1) if bwd_iat_mean > 0 else 0.0
        elif _match(name, "syn flag"):
            row[name] = syn
        elif _match(name, "ack flag"):
            row[name] = ack
        elif _match(name, "psh flag"):
            row[name] = psh
        elif _match(name, "fin flag"):
            row[name] = fin
        elif _match(name, "rst flag"):
            row[name] = rst
        elif _match(name, "urg flag") or _match(name, "ece flag") or _match(name, "cwe flag") \
                or _match(name, "cwr flag") or _match(name, "ns flag"):
            row[name] = 0.0
        elif _match(name, "down/up ratio"):
            row[name] = down_up
        elif _match(name, "fwd header length") and "bwd" not in n:
            row[name] = 20.0 * total_fwd_pkts
        elif _match(name, "bwd header length"):
            row[name] = 20.0 * total_bwd_pkts
        elif _match(name, "fwd avg bytes/bulk"):
            row[name] = rng.choice([0.0, 0.0, rng.uniform(500, 4000)])
        elif _match(name, "fwd avg pkt/bulk") or _match(name, "fwd avg rate/bulk"):
            row[name] = 0.0
        elif _match(name, "bwd avg bytes/bulk"):
            row[name] = rng.choice([0.0, 0.0, rng.uniform(1000, 6000)])
        elif _match(name, "bwd avg pkt/bulk") or _match(name, "bwd avg rate/bulk"):
            row[name] = 0.0
        elif _match(name, "min packet length"):
            row[name] = min(fwd_mean, bwd_mean) if bwd_mean > 0 else fwd_mean * 0.5
        elif _match(name, "max packet length"):
            row[name] = max(fwd_max, bwd_max)
        elif _match(name, "packet length mean"):
            row[name] = ((fwd_len + bwd_len) / max(n_fwd + n_bwd, 1))
        elif _match(name, "packet length std"):
            row[name] = abs(max(fwd_max, bwd_max) - min(fwd_mean, bwd_mean if bwd_mean else fwd_mean)) * 0.5
        elif _match(name, "packet length variance"):
            std = abs(max(fwd_max, bwd_max) - min(fwd_mean, bwd_mean if bwd_mean else fwd_mean)) * 0.5
            row[name] = std ** 2
        elif _match(name, "fwd segment size avg"):
            row[name] = fwd_seg_avg
        elif _match(name, "bwd segment size avg"):
            row[name] = bwd_seg_avg
        elif _match(name, "fwd bytes/b avg rate"):
            row[name] = fwd_len / max(duration_us / 1_000_000, 1e-6) / 1000.0
        elif _match(name, "bwd bytes/b avg rate"):
            row[name] = bwd_len / max(duration_us / 1_000_000, 1e-6) / 1000.0
        elif _match(name, "subflow fwd bytes"):
            row[name] = fwd_len
        elif _match(name, "subflow bwd bytes"):
            row[name] = bwd_len
        elif _match(name, "init_win_bytes_forward") or _match(name, "init window bytes forward"):
            row[name] = init_win_fwd
        elif _match(name, "init_win_bytes_backward") or _match(name, "init window bytes backward"):
            row[name] = init_win_bwd
        elif _match(name, "act_data_pkt_fwd"):
            row[name] = float(rng.integers(1, max(int(n_fwd), 2)))
        elif _match(name, "min_seg_size_forward") or _match(name, "min segment size forward"):
            row[name] = 20.0
        elif _match(name, "active mean"):
            row[name] = act_mean
        elif _match(name, "active std"):
            row[name] = act_mean * rng.uniform(0.05, 0.5)
        elif _match(name, "active max"):
            row[name] = act_mean * rng.uniform(2, 4)
        elif _match(name, "active min"):
            row[name] = act_mean * rng.uniform(0, 0.5)
        elif _match(name, "idle mean"):
            row[name] = idle_mean
        elif _match(name, "idle std"):
            row[name] = idle_mean * rng.uniform(0.05, 0.5)
        elif _match(name, "idle max"):
            row[name] = idle_mean * rng.uniform(2, 4)
        elif _match(name, "idle min"):
            row[name] = idle_mean * rng.uniform(0, 0.5)
        elif _match(name, "average packet size") or _match(name, "avg packet size"):
            row[name] = (fwd_len + bwd_len) / max(n_fwd + n_bwd, 1)
        elif _match(name, "fwd packets/s"):
            row[name] = n_fwd / max(duration_us / 1_000_000, 1e-6)
        elif _match(name, "bwd packets/s"):
            row[name] = n_bwd / max(duration_us / 1_000_000, 1e-6)
        elif _match(name, "flow id") or _match(name, "source ip") or _match(name, "destination ip") \
                or _match(name, "timestamp") or _match(name, "protocol"):
            row[name] = 0.0  # non numériques -> neutre (le CSV CIC contient aussi ces colonnes)
        else:
            row[name] = float(rng.uniform(0, 1))  # fallback neutre

    return row


# --------------------------------------------------------------------------- #
# Génération du dataset
# --------------------------------------------------------------------------- #

CLASSES: list[str] = ["BENIGN", "DDoS", "PortScan", "SSH-Patator", "FTP-Patator", "Bot"]


def generate(per_class: int, seed: int) -> tuple[list[str], list[dict[str, float]]]:
    """Génère le dataset complet.

    Args:
        per_class: Nombre de flux par classe.
        seed: Graine aléatoire (reproductibilité).

    Returns:
        (colonnes + 'Label', lignes).
    """
    rng = np.random.default_rng(seed)
    columns = list(preprocessor.feature_columns)

    rows: list[dict[str, float]] = []
    for cls in CLASSES:
        for _ in range(per_class):
            row = make_row(cls, rng, columns)
            row["Label"] = cls
            rows.append(row)
    return columns, rows


def main() -> int:
    parser = argparse.ArgumentParser(description="Générateur dataset CIC-IDS2017 synthétique")
    parser.add_argument("--per-class", type=int, default=2000)
    parser.add_argument("--out", type=Path, default=Path("data/synthetic_cicids.csv"))
    parser.add_argument("--seed", type=int, default=42)
    args = parser.parse_args()

    if preprocessor.degraded:
        print(f"ERREUR: préprocesseur dégradé ({preprocessor.degrade_reason})")
        return 1

    columns, rows = generate(args.per_class, args.seed)
    args.out.parent.mkdir(parents=True, exist_ok=True)

    with args.out.open("w", newline="", encoding="utf-8") as fh:
        writer = csv.DictWriter(fh, fieldnames=columns + ["Label"])
        writer.writeheader()
        writer.writerows(rows)

    # Statistiques de contrôle
    labels: dict[str, int] = {}
    for r in rows:
        labels[r["Label"]] = labels.get(r["Label"], 0) + 1
    meta = {
        "file": str(args.out),
        "columns": len(columns),
        "rows": len(rows),
        "labels": labels,
        "seed": args.seed,
    }
    print(json.dumps(meta, indent=2, ensure_ascii=False))
    sidecar = args.out.with_suffix(".meta.json")
    sidecar.write_text(json.dumps(meta, indent=2), encoding="utf-8")
    print(f"Dataset écrit: {args.out} (+ {sidecar})")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
