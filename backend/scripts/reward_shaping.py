#!/usr/bin/env python3
"""Couche 4 — Reward Shaping pour DoS (module d'extension, sans toucher ids_env.py).

Le back-end (`ml_model/envs/ids_env.py`) applique une matrice de recompense
FIXE : un faux negatif (laisser passer une attaque) coute toujours -20, quel que
soit le type d'attaque. Or un DoS volumétrique qui passe est CATASTROPHIQUE
(saturation, indisponibilité), alors qu'un scan de port isolé est bénin.

Ce module propose une fonction de recompense "shaped" qui :
  - conserve la sémantique de base (allow/alert/block × normal/attaque) ;
  - amplifie la pénalité de faux négatif proportionnellement à la GRAVITÉ du flux
    (débit, SYN/s, ratio SYN) — donc les DoS sont sur-pénalisés quand ils passent ;
  - ajoute un bonus si le DQN bloque un DoS (renforce le bon réflexe).

Il fournit ALSO une surcharge compatible : on peut l'utiliser dans un entraînement
custom SANS modifier ids_env.py (voir `shaped_reward` + `make_reward_fn`).

Usage :
    from scripts.reward_shaping import shaped_reward, DoSRewardConfig

    cfg = DoSRewardConfig()
    r = shaped_reward(
        action=2,                 # ACTION_BLOCK
        is_intrusion=True,
        attack_type="syn_flood",
        pressure=pressure_vector, # PressureVector
        config=cfg,
    )
"""
from __future__ import annotations

import logging
import sys
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import numpy as np

sys.path.insert(0, str(Path(__file__).resolve().parent))
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from scripts.dos_state_augmentation import PressureVector

logger = logging.getLogger("dos.reward_shaping")

# Constantes d'action alignees sur le back-end
ACTION_ALLOW = 0
ACTION_ALERT = 1
ACTION_BLOCK = 2


@dataclass
class DoSRewardConfig:
    """Config de la recompense shapede (surcouche de la matrice ids_env)."""
    # Base (identique a ids_env.py pour coherence)
    reward_correct_allow: float = 1.0
    reward_correct_alert: float = 5.0
    reward_correct_block: float = 10.0
    reward_correct_manual: float = 2.0
    penalty_false_positive: float = -10.0   # bloquer un flux normal
    penalty_false_negative: float = -20.0   # laisser passer une attaque (base)
    penalty_wrong_alert: float = -2.0
    penalty_wrong_manual: float = -1.0

    # --- DoS shaping ---
    # Multiplicateur de pénalité FN pour un DoS (par rapport a la base -20).
    dos_fn_multiplier: float = 5.0          # -> jusqu'a -100 pour un gros DoS
    # Bonus quand on bloque un DoS (au-dela du reward_correct_block).
    dos_block_bonus: float = 15.0
    # Seuil de "gravite" (0..1) au-dela duquel on considere le flux comme DoS.
    dos_severity_threshold: float = 0.5

    # Poids de chaque signal pour calculer la severite (normalises).
    w_packets_per_s: float = 0.35
    w_syn_per_s: float = 0.35
    w_syn_ratio: float = 0.20
    w_half_open: float = 0.10

    # Normalisation (valeurs de reference pour ramener a [0,1])
    ref_packets_per_s: float = 50_000.0
    ref_syn_per_s: float = 10_000.0
    ref_half_open: float = 1_000.0


def dos_severity(pressure: PressureVector | None, config: DoSRewardConfig) -> float:
    """Calcule un score de severite DoS ∈ [0, 1] a partir de la pression.

    Combine débit paquets, débit SYN, ratio SYN et connexions semi-ouvertes,
    chacun normalise sur une valeur de référence puis ecrété dans [0,1].
    """
    if pressure is None:
        return 0.0
    c = config
    s_pkt = min(pressure.packets_per_s / c.ref_packets_per_s, 1.0) if c.ref_packets_per_s > 0 else 0.0
    s_syn = min(pressure.syn_per_s / c.ref_syn_per_s, 1.0) if c.ref_syn_per_s > 0 else 0.0
    s_ratio = min(pressure.syn_ratio, 1.0)
    s_half = min(pressure.half_open / c.ref_half_open, 1.0) if c.ref_half_open > 0 else 0.0
    sev = (
        c.w_packets_per_s * s_pkt
        + c.w_syn_per_s * s_syn
        + c.w_syn_ratio * s_ratio
        + c.w_half_open * s_half
    )
    return float(np.clip(sev, 0.0, 1.0))


def shaped_reward(
    action: int,
    is_intrusion: bool,
    attack_type: str | None = None,
    pressure: PressureVector | None = None,
    config: DoSRewardConfig | None = None,
) -> float:
    """Recompense shapede : amplifie la pénalité FN pour les DoS.

    Args:
        action: Action choisie ∈ {0=allow, 1=alert, 2=block}.
        is_intrusion: True si le flux est une attaque.
        attack_type: Type d'attaque (ex: "syn_flood", "udp_flood", "port_scan").
        pressure: Vecteur de pression (pour la severite DoS).
        config: Configuration (defaut = DoSRewardConfig()).

    Returns:
        Reward (float) — base ids_env modifiée par le shaping DoS.
    """
    cfg = config or DoSRewardConfig()

    # --- Cas trafic normal (identique a ids_env) ---
    if not is_intrusion:
        if action == ACTION_ALLOW:
            return cfg.reward_correct_allow
        if action == ACTION_ALERT:
            return cfg.penalty_wrong_alert
        if action == ACTION_BLOCK:
            return cfg.penalty_false_positive
        return cfg.penalty_wrong_manual

    # --- Cas attaque ---
    # Severite DoS (0 si pas de pression fournie)
    sev = dos_severity(pressure, cfg)
    is_dos = attack_type is not None and any(
        k in attack_type.lower() for k in ("dos", "ddos", "flood")
    )
    # On considere aussi "DoS-like" si la severite est forte, meme sans label.
    dos_like = is_dos or sev >= cfg.dos_severity_threshold

    if action == ACTION_BLOCK:
        base = cfg.reward_correct_block
        if dos_like:
            # Bonus progressif : plus c'est volumineux, plus on renforce.
            return base + cfg.dos_block_bonus * sev
        return base
    if action == ACTION_ALERT:
        base = cfg.reward_correct_alert
        if dos_like:
            # Alerter un DoS est mieux qu'autoriser, mais moins que bloquer.
            return base * (1.0 - 0.5 * sev)
        return base
    if action == ACTION_ALLOW:
        # Faux negatif : pénalité amplifiée par la severite DoS.
        if dos_like:
            return cfg.penalty_false_negative * cfg.dos_fn_multiplier * max(sev, 0.1)
        return cfg.penalty_false_negative
    # action == 3 (manual) : aligne sur ids_env
    return cfg.reward_correct_manual


def make_reward_fn(config: DoSRewardConfig | None = None):
    """Fabrique une fonction de recompense compatible train.py SANS toucher ids_env.

    Retourne une fonction (action, event_type, pressure) -> reward, utilisable
    dans une boucle d'entraînement custom (voir scripts/train_dos_shaped.py).
    """
    cfg = config or DoSRewardConfig()

    def _reward(action: int, event_type: str, pressure: PressureVector | None = None) -> float:
        return shaped_reward(
            action=action,
            is_intrusion=(event_type != "normal"),
            attack_type=event_type,
            pressure=pressure,
            config=cfg,
        )

    return _reward


if __name__ == "__main__":
    import json
    from scripts.dos_state_augmentation import PressureVector

    cfg = DoSRewardConfig()
    normal = PressureVector(50, 1, 0.02, 1, 1, 0, 0.0)
    flood = PressureVector(50_000, 50_000, 0.99, 1, 1, 1, 0.0)

    print("== Severite ==")
    print("normal:", round(dos_severity(normal, cfg), 4))
    print("flood :", round(dos_severity(flood, cfg), 4))

    print("\n== Recompenses (attaque DoS) ==")
    for act, name in [(ACTION_ALLOW, "allow"), (ACTION_ALERT, "alert"), (ACTION_BLOCK, "block")]:
        r = shaped_reward(act, True, "syn_flood", flood, cfg)
        print(f"  {name:<6}: {r:.2f}")

    print("\n== Recompenses (scan de port, non-DoS) ==")
    for act, name in [(ACTION_ALLOW, "allow"), (ACTION_BLOCK, "block")]:
        r = shaped_reward(act, True, "port_scan", normal, cfg)
        print(f"  {name:<6}: {r:.2f}")