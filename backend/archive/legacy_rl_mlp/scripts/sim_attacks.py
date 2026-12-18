#!/usr/bin/env python3
"""Simulateur de flux réseau au format canonique 78 features (CIC-IDS2017).

Module d'import réutilisable par les étapes 2/3/4. Ne touche pas au back-end :
il ne fait que PRODUIRE des flux (dict {colonne canonique: valeur}) destinés a
être soumis a `preprocessor.build_state()`.

Les 78 noms de colonnes sont chargés depuis
`ml_model/models/feature_columns.json` via le singleton `preprocessor`, afin de
garantir un alignement à 100 % (corrige l'écart de couverture 93,75 % constaté
dans orchestrate_attacks.py qui utilisait les libellés CIC).

Principes de sécurité :
  - Aucune injection réseau : les flux sont synthétiques (pas de socket/Scapy).
  - Aucun effet de bord global : aucun iptables, aucun fichier hors --out.

Scénarios disponibles (registres SCENARIOS) :
  benin_temoin      Trafic légitime de référence (mesure du taux de faux positifs)
  udp_flood         DDoS UDP flood volumétrique
  icmp_flood        DDoS ICMP flood volumétrique
  scan_ports        Scan de ports / reconnaissance (SYN scan)
  syn_flood_ddos    DDoS SYN flood volumétrique
  bruteforce_ssh    Brute force SSH (SSH-Patator)
  c2_beacon_exfil   Beaconing C2 + exfiltration sortante (Bot)
  low_and_slow      Attaque furtive sous les seuils
  malformed_zero    Cas limite : flux dégénéré (octets/durée/paquets nuls)
  malformed_extreme Cas limite : valeurs extrêmes hors distribution attendue

Usage :
    from scripts.sim_attacks import SCENARIOS, generate, attack_labels
    raw = generate("scan_ports", 50, seed=1337)
"""
from __future__ import annotations

import sys
from pathlib import Path
from typing import Callable

import numpy as np

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from app.ml.preprocessing import preprocessor  # singleton du backend (lecture seule)

Scenario = Callable[[int, np.random.Generator, list[str]], dict[str, float]]

# Colonnes neutralisées/ignorées par le backend ou non numériques : on ne les
# simule pas explicitement (elles seront de toute façon réindexes/écrasées).
_SKIP_SUBSTR = (
    "init_win_bytes_forward",
    "init_win_bytes_backward",
    "init_window_bytes_forward",
    "init_window_bytes_backward",
)


def _canonical_columns() -> list[str]:
    """Retourne les 78 colonnes canoniques (snake_case) du backend."""
    cols = [c for c in preprocessor.feature_columns if not any(s in c for s in _SKIP_SUBSTR)]
    return cols


def _urange(rng: np.random.Generator, lo: float, hi: float) -> float:
    """uniform à bornes croissantes garanties."""
    lo, hi = (lo, hi) if lo < hi else (hi, lo)
    if hi - lo < 1e-9:
        hi = lo + 1e-9
    return float(rng.uniform(lo, hi))


def _fill_defaults(row: dict[str, float], columns: list[str]) -> dict[str, float]:
    """Complète les colonnes non renseignées avec une valeur neutre non-zero."""
    for name in columns:
        if name not in row:
            row[name] = 0.0
    return row


# --------------------------------------------------------------------------- #
# Briques physiques par famille de flux
# --------------------------------------------------------------------------- #

def _common_lengths(
    rng: np.random.Generator,
    n_fwd: float,
    n_bwd: float,
    fwd_mean: float,
    bwd_mean: float,
    duration_us: float,
) -> dict[str, float]:
    """Cohérence intra-flux : longueurs, IAT, débits, ratios, fenêtres."""
    fwd_len = fwd_mean * max(n_fwd, 1.0)
    bwd_len = bwd_mean * max(n_bwd, 1.0)
    fwd_max = max(fwd_mean * _urange(rng, 1.5, 3.0), 40.0 if n_fwd else 0.0)
    bwd_max = max(bwd_mean * _urange(rng, 1.5, 3.0), 0.0)
    iat_mean = duration_us / max(n_fwd + n_bwd - 1, 1)
    iat_std = iat_mean * _urange(rng, 0.1, 1.5)
    flow_bytes_s = (fwd_len + bwd_len) / max(duration_us / 1_000_000, 1e-6)
    flow_pkts_s = (n_fwd + n_bwd) / max(duration_us / 1_000_000, 1e-6)
    down_up = (bwd_len / fwd_len) if fwd_len > 0 else 0.0
    return {
        "fwd_max": fwd_max,
        "bwd_max": bwd_max,
        "fwd_len": fwd_len,
        "bwd_len": bwd_len,
        "iat_mean": iat_mean,
        "iat_std": iat_std,
        "flow_bytes_s": flow_bytes_s,
        "flow_pkts_s": flow_pkts_s,
        "down_up": down_up,
    }


def _base_row(
    *,
    protocol: float,
    dst_port: float,
    duration_us: float,
    n_fwd: float,
    n_bwd: float,
    fwd_mean: float,
    bwd_mean: float,
    syn: float,
    ack: float,
    fin: float,
    psh: float,
    rst: float,
    urg: float = 0.0,
    cwe: float = 0.0,
    ece: float = 0.0,
    rng: np.random.Generator | None = None,
) -> dict[str, float]:
    """Construit un dict générique aligné sur des grandeurs physiques."""
    rng = rng or np.random.default_rng(0)
    c = _common_lengths(rng, n_fwd, n_bwd, fwd_mean, bwd_mean, duration_us)
    bwd_header = 20.0 * max(n_bwd, 0.0)
    fwd_header = 20.0 * max(n_fwd, 0.0)
    return {
        "protocol": float(protocol),
        "flow_duration": float(duration_us),
        "total_fwd_packets": float(n_fwd),
        "total_backward_packets": float(n_bwd),
        "total_length_of_fwd_packets": float(c["fwd_len"]),
        "total_length_of_bwd_packets": float(c["bwd_len"]),
        "fwd_packet_length_max": float(c["fwd_max"]),
        "fwd_packet_length_min": float(fwd_mean * 0.5),
        "fwd_packet_length_mean": float(fwd_mean),
        "fwd_packet_length_std": float(abs(c["fwd_max"] - fwd_mean) * 0.5),
        "bwd_packet_length_max": float(c["bwd_max"]),
        "bwd_packet_length_min": float(bwd_mean * 0.5) if n_bwd else 0.0,
        "bwd_packet_length_mean": float(bwd_mean),
        "bwd_packet_length_std": float(abs(c["bwd_max"] - bwd_mean) * 0.5) if n_bwd else 0.0,
        "flow_bytes_s": float(c["flow_bytes_s"]),
        "flow_packets_s": float(c["flow_pkts_s"]),
        "flow_iat_mean": float(c["iat_mean"]),
        "flow_iat_std": float(c["iat_std"]),
        "flow_iat_max": float(c["iat_mean"] + c["iat_std"] * 3.0),
        "flow_iat_min": float(max(c["iat_mean"] - c["iat_std"], 0.0)),
        "fwd_iat_total": float(c["iat_mean"] * max(n_fwd - 1, 0)),
        "fwd_iat_mean": float(c["iat_mean"]),
        "fwd_iat_std": float(c["iat_std"] * 0.7),
        "fwd_iat_max": float(c["iat_mean"] + c["iat_std"] * 3.0),
        "fwd_iat_min": float(max(c["iat_mean"] - c["iat_std"], 0.0)),
        "bwd_iat_total": float(c["iat_mean"] * 0.8 * max(n_bwd - 1, 0)),
        "bwd_iat_mean": float(c["iat_mean"] * 0.8) if n_bwd else 0.0,
        "bwd_iat_std": float(c["iat_std"] * 0.7) if n_bwd else 0.0,
        "bwd_iat_max": float(c["iat_mean"] * 0.8 + c["iat_std"] * 3.0) if n_bwd else 0.0,
        "bwd_iat_min": float(max(c["iat_mean"] * 0.8 - c["iat_std"], 0.0)) if n_bwd else 0.0,
        "fwd_psh_flags": float(psh),
        "bwd_psh_flags": 0.0,
        "fwd_urg_flags": float(urg),
        "bwd_urg_flags": 0.0,
        "fwd_header_length": float(fwd_header),
        "bwd_header_length": float(bwd_header),
        "fwd_packets_s": float(n_fwd / max(duration_us / 1_000_000, 1e-6)),
        "bwd_packets_s": float(n_bwd / max(duration_us / 1_000_000, 1e-6)),
        "min_packet_length": float(min(fwd_mean, bwd_mean) if n_bwd else fwd_mean * 0.5),
        "max_packet_length": float(max(c["fwd_max"], c["bwd_max"])),
        "packet_length_mean": float((c["fwd_len"] + c["bwd_len"]) / max(n_fwd + n_bwd, 1)),
        "packet_length_std": float(abs(c["fwd_max"] - fwd_mean) * 0.5),
        "packet_length_variance": float((abs(c["fwd_max"] - fwd_mean) * 0.5) ** 2),
        "fin_flag_count": float(fin),
        "syn_flag_count": float(syn),
        "rst_flag_count": float(rst),
        "psh_flag_count": float(psh),
        "ack_flag_count": float(ack),
        "urg_flag_count": float(urg),
        "cwe_flag_count": float(cwe),
        "ece_flag_count": float(ece),
        "down_up_ratio": float(c["down_up"]),
        "average_packet_size": float((c["fwd_len"] + c["bwd_len"]) / max(n_fwd + n_bwd, 1)),
        "avg_fwd_segment_size": float(fwd_mean),
        "avg_bwd_segment_size": float(bwd_mean) if n_bwd else 0.0,
        "fwd_header_length_1": float(fwd_header),
        "fwd_avg_bytes_bulk": 0.0,
        "fwd_avg_packets_bulk": 0.0,
        "fwd_avg_bulk_rate": 0.0,
        "bwd_avg_bytes_bulk": 0.0,
        "bwd_avg_packets_bulk": 0.0,
        "bwd_avg_bulk_rate": 0.0,
        "subflow_fwd_packets": float(n_fwd),
        "subflow_fwd_bytes": float(c["fwd_len"]),
        "subflow_bwd_packets": float(n_bwd),
        "subflow_bwd_bytes": float(c["bwd_len"]),
        "act_data_pkt_fwd": float(max(1.0, min(n_fwd, 1.0))),
        "min_seg_size_forward": 20.0,
        "active_mean": float(_urange(rng, 0.0, c["iat_mean"] + 1.0)),
        "active_std": float(_urange(rng, 0.0, 1.0)),
        "active_max": float(_urange(rng, 0.0, c["iat_mean"] * 2.0 + 1.0)),
        "active_min": 0.0,
        "idle_mean": float(_urange(rng, 0.0, duration_us * 0.2)),
        "idle_std": float(_urange(rng, 0.0, duration_us * 0.05 + 1.0)),
        "idle_max": float(duration_us * 0.3),
        "idle_min": 0.0,
    }


# --------------------------------------------------------------------------- #
# Scénarios (attaques + trafic normal + cas limites)
# --------------------------------------------------------------------------- #

def _benign(i: int, rng: np.random.Generator, columns: list[str]) -> dict[str, float]:
    """Trafic légitime : sessions établies, ports courants, débits modérés."""
    dst_port = float(rng.choice([80, 443, 53, 8080, 993]))
    n_fwd = float(rng.integers(2, 20))
    n_bwd = float(rng.integers(2, 20))
    duration_us = _urange(rng, 50_000, 8_000_000)
    syn, ack = 1.0, float(rng.integers(2, 8))
    fin, psh, rst = 1.0, float(rng.integers(0, 4)), 0.0
    fwd_mean = _urange(rng, 40, 400)
    bwd_mean = _urange(rng, 40, 800)
    return _base_row(
        protocol=float(rng.choice([6, 6, 17])), dst_port=dst_port,
        duration_us=duration_us, n_fwd=n_fwd, n_bwd=n_bwd,
        fwd_mean=fwd_mean, bwd_mean=bwd_mean,
        syn=syn, ack=ack, fin=fin, psh=psh, rst=rst, rng=rng,
    )


def _udp_flood(i: int, rng: np.random.Generator, columns: list[str]) -> dict[str, float]:
    """DDoS UDP flood : UDP (protocole 17), paquets petits, débit massif."""
    n_fwd = float(rng.integers(200, 2000))
    duration_us = _urange(rng, 100, 20_000)
    return _base_row(
        protocol=17.0, dst_port=float(rng.choice([53, 123, 1900, 80])),
        duration_us=duration_us, n_fwd=n_fwd, n_bwd=0.0,
        fwd_mean=_urange(rng, 40, 200), bwd_mean=0.0,
        syn=0.0, ack=0.0, fin=0.0, psh=0.0, rst=0.0, rng=rng,
    )


def _icmp_flood(i: int, rng: np.random.Generator, columns: list[str]) -> dict[str, float]:
    """DDoS ICMP flood : protocole 1, requêtes/échos massifs."""
    n_fwd = float(rng.integers(100, 1000))
    duration_us = _urange(rng, 100, 30_000)
    return _base_row(
        protocol=1.0, dst_port=0.0, duration_us=duration_us,
        n_fwd=n_fwd, n_bwd=0.0,
        fwd_mean=_urange(rng, 40, 120), bwd_mean=0.0,
        syn=0.0, ack=0.0, fin=0.0, psh=0.0, rst=0.0, rng=rng,
    )


def _port_scan(i: int, rng: np.random.Generator, columns: list[str]) -> dict[str, float]:
    """Scan de ports : flux TCP courts, 1 paquet, SYN seul, port aléatoire."""
    duration_us = _urange(rng, 1, 2_000)
    return _base_row(
        protocol=6.0, dst_port=float(rng.integers(1, 65535)),
        duration_us=duration_us, n_fwd=1.0, n_bwd=float(rng.choice([0, 0, 1])),
        fwd_mean=44.0, bwd_mean=0.0,
        syn=1.0, ack=0.0, fin=0.0, psh=0.0,
        rst=float(rng.choice([0, 0, 1])), rng=rng,
    )


def _syn_flood(i: int, rng: np.random.Generator, columns: list[str]) -> dict[str, float]:
    """DDoS SYN flood : TCP/SYN massif, pas de handshake complété."""
    n_fwd = float(rng.integers(80, 800))
    duration_us = _urange(rng, 500, 30_000)
    return _base_row(
        protocol=6.0, dst_port=80.0, duration_us=duration_us,
        n_fwd=n_fwd, n_bwd=float(rng.choice([0, 0, 1])),
        fwd_mean=40.0, bwd_mean=0.0,
        syn=n_fwd, ack=0.0, fin=0.0, psh=0.0,
        rst=float(rng.integers(0, max(1, int(n_fwd * 0.15)))), rng=rng,
    )


def _bruteforce_ssh(i: int, rng: np.random.Generator, columns: list[str]) -> dict[str, float]:
    """Brute force SSH : sessions TCP établies, port 22, débit soutenu."""
    n_fwd = float(rng.integers(6, 30))
    n_bwd = float(rng.integers(6, 30))
    duration_us = _urange(rng, 20_000, 500_000)
    return _base_row(
        protocol=6.0, dst_port=22.0, duration_us=duration_us,
        n_fwd=n_fwd, n_bwd=n_bwd,
        fwd_mean=_urange(rng, 30, 150), bwd_mean=_urange(rng, 30, 150),
        syn=1.0, ack=float(n_bwd), fin=float(rng.integers(0, 4)),
        psh=float(rng.integers(2, 20)),
        rst=float(rng.choice([0, 0, 1, 2])), rng=rng,
    )


def _c2_beacon_exfil(i: int, rng: np.random.Generator, columns: list[str]) -> dict[str, float]:
    """Beaconing C2 + exfiltration : flux sortant volumineux vers 443/8443."""
    n_fwd = float(rng.integers(4, 12))
    n_bwd = float(rng.integers(15, 60))
    duration_us = _urange(rng, 30_000, 300_000)
    return _base_row(
        protocol=6.0, dst_port=float(rng.choice([443, 8443, 53])),
        duration_us=duration_us, n_fwd=n_fwd, n_bwd=n_bwd,
        fwd_mean=_urange(rng, 80, 400), bwd_mean=_urange(rng, 900, 1400),
        syn=1.0, ack=float(n_bwd), fin=1.0,
        psh=float(rng.integers(5, 40)), rst=0.0, rng=rng,
    )


def _low_and_slow(i: int, rng: np.random.Generator, columns: list[str]) -> dict[str, float]:
    """Attaque furtive : flux quasi bénin, régulier, sous les seuils."""
    n_fwd = float(rng.integers(3, 8))
    n_bwd = float(rng.integers(3, 8))
    duration_us = _urange(rng, 200_000, 2_000_000)
    return _base_row(
        protocol=6.0, dst_port=443.0, duration_us=duration_us,
        n_fwd=n_fwd, n_bwd=n_bwd,
        fwd_mean=_urange(rng, 30, 120), bwd_mean=_urange(rng, 30, 120),
        syn=1.0, ack=float(rng.integers(1, 5)), fin=1.0,
        psh=float(rng.integers(0, 2)), rst=0.0, rng=rng,
    )


def _malformed_zero(i: int, rng: np.random.Generator, columns: list[str]) -> dict[str, float]:
    """Cas limite dégénéré : flux nul (0 octet, 0 paquet, durée nulle)."""
    row = {name: 0.0 for name in columns}
    return row


def _malformed_extreme(i: int, rng: np.random.Generator, columns: list[str]) -> dict[str, float]:
    """Cas limite : valeurs extrêmes potentiellement hors distribution apprise."""
    return _base_row(
        protocol=6.0, dst_port=65535.0, duration_us=1.0,
        n_fwd=100_000.0, n_bwd=100_000.0,
        fwd_mean=1e9, bwd_mean=1e9,
        syn=1e9, ack=1e9, fin=1e9, psh=1e9, rst=1e9, rng=rng,
    )


SCENARIOS: dict[str, tuple[Scenario, str, bool]] = {
    "benin_temoin":      (_benign,          "Trafic légitime de référence (mesure du FPR)", False),
    "udp_flood":         (_udp_flood,       "DDoS UDP flood volumétrique", True),
    "icmp_flood":        (_icmp_flood,      "DDoS ICMP flood volumétrique", True),
    "scan_ports":        (_port_scan,       "Scan de ports / reconnaissance", True),
    "syn_flood_ddos":    (_syn_flood,       "DDoS SYN flood volumétrique", True),
    "bruteforce_ssh":    (_bruteforce_ssh,  "Brute force SSH", True),
    "c2_beacon_exfil":   (_c2_beacon_exfil, "Beaconing C2 + exfiltration sortante", True),
    "low_and_slow":      (_low_and_slow,    "Attaque furtive sous les seuils", True),
    "malformed_zero":    (_malformed_zero,  "Cas limite : flux dégénéré (sans doute bénin/aberrent)", False),
    "malformed_extreme": (_malformed_extreme, "Cas limite : valeurs extrêmes hors distribution", False),
}

# Scénarios représentant une attaque "attendue" (pour l'étape d'évaluation).
ATTACK_SCENARIOS: tuple[str, ...] = tuple(n for n, (_, _, atk) in SCENARIOS.items() if atk)


def attack_labels() -> dict[str, int]:
    """Mapping {nom_scénario: 1 si attaque attendue, 0 sinon}."""
    return {name: int(atk) for name, (_, _, atk) in SCENARIOS.items()}


def generate(name: str, n: int, seed: int) -> list[dict[str, float]]:
    """Génère `n` flux synthétiques (dicts alignés sur les 78 colonnes canoniques).

    Args:
        name: Clé du scénario dans SCENARIOS.
        n: Nombre de flux.
        seed: Graine aléatoire (reproductibilité).

    Returns:
        Liste de dicts {colonne canonique: valeur}.

    Raises:
        KeyError: scénario inconnu.
        RuntimeError: préprocesseur dégradé (feature_columns indisponible).
    """
    if name not in SCENARIOS:
        raise KeyError(f"Scénario inconnu: {name}. Disponibles: {list(SCENARIOS)}")
    if preprocessor.degraded or not preprocessor.feature_columns:
        raise RuntimeError(f"Préprocesseur dégradé: {preprocessor.degrade_reason}")

    generator, _desc, _atk = SCENARIOS[name]
    columns = _canonical_columns()
    rng = np.random.default_rng((seed, hash(name) & 0xFFFF))
    rows: list[dict[str, float]] = []
    for i in range(n):
        raw = generator(i, rng, columns)
        rows.append(_fill_defaults(raw, columns))
    return rows


if __name__ == "__main__":
    import json

    seed = 1337
    preview = {name: len(generate(name, 5, seed)) for name in SCENARIOS}
    print(json.dumps({
        "feature_columns": len(_canonical_columns()),
        "scenarios": {k: v[1] for k, v in SCENARIOS.items()},
        "attack_scenarios": list(ATTACK_SCENARIOS),
        "preview_rows_generated": preview,
    }, indent=2, ensure_ascii=False))