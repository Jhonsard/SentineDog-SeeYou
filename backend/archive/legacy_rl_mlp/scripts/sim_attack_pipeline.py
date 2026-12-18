#!/usr/bin/env python3
"""Simule des attaques et observe la chaine backend -> modele -> decision.

Utilise le VRAI moteur du backend en-process :
    PacketProcessor -> FlowAggregator -> preprocessing.build_state -> dqn_runtime.act

Aucun root, aucun serveur, aucune base de donnees requise (le chemin risque est
stubbe : seule la decision du modele importe ici). Pour chaque scenario, on affiche :
    - p_attaque (observateur)
    - action DQN : allow / alert / block
    - verdict : autorise / alerte / bloque

Usage (depuis backend/) :
    ../.venv/bin/python scripts/sim_attack_pipeline.py
    ../.venv/bin/python scripts/sim_attack_pipeline.py --scenarios syn_flood,port_scan

Note : si toutes les actions ressortent "block" (meme le trafic benign), c'est
probablement du a la saturation du modele par les 6 features "bulk" (approximations
en debit : fwd/bwd_avg_bulk_rate, *_avg_packets_bulk) qui explosent pour les flux
courts (duration -> 1e-6). Ce n'est pas un artefact du script : c'est le comportement
reel du pipeline (flow_aggregator -> preprocessing -> DQN).
"""
from __future__ import annotations

import argparse
import asyncio
import os
import sys

# Rendre `app` importable quel que soit le cwd.
_BACKEND = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if _BACKEND not in sys.path:
    sys.path.insert(0, _BACKEND)

from unittest.mock import AsyncMock

from scapy.layers.inet import IP, TCP, UDP

from app.engine.processor import PacketProcessor
from app.services.flow_aggregator import flow_aggregator
from app.ml.preprocessing import preprocessor
from app.ml.dqn_runtime import dqn_runtime
from app.services.risk_signals import RiskSignal

# Drapeaux TCP
FIN, SYN, RST, PSH, ACK = 0x01, 0x02, 0x04, 0x08, 0x10

ACTION_VERDICT = {"allow": "AUTORISE", "alert": "ALERTE", "block": "BLOQUE"}


class Clock:
    """Horloge injectable : le moteur lit self._clock() au lieu de time.time()."""

    def __init__(self, t: float = 1000.0) -> None:
        self.t = float(t)

    def __call__(self) -> float:
        return self.t

    def advance(self, dt: float) -> None:
        self.t += float(dt)


def _tcp(sport, dport, flags, payload=b"", src="10.0.0.1", dst="10.0.0.2"):
    pkt = IP(src=src, dst=dst) / TCP(sport=sport, dport=dport, flags=flags)
    if payload:
        from scapy.packet import Raw
        pkt = pkt / Raw(load=payload)
    return pkt


def _udp(sport, dport, src="10.0.0.9", dst="10.0.0.10"):
    return IP(src=src, dst=dst) / UDP(sport=sport, dport=dport)


# --------------------------------------------------------------------------- scenarios
def scenario_benign_http():
    """Trafic HTTP normal : poignee de main + requete + reponse."""
    pkts = [
        _tcp(40000, 80, SYN),
        _tcp(80, 40000, SYN | ACK, src="10.0.0.2", dst="10.0.0.1"),
        _tcp(40000, 80, ACK),
        _tcp(40000, 80, PSH | ACK, payload=b"GET / HTTP/1.1\r\nHost: x\r\n\r\n"),
        _tcp(80, 40000, PSH | ACK, payload=b"HTTP/1.1 200 OK\r\n\r\n", src="10.0.0.2", dst="10.0.0.1"),
        _tcp(40000, 80, FIN | ACK),
    ]
    return pkts, True  # True = cloture sur FIN


def scenario_syn_flood():
    """100 SYN sur le meme 5-tuple (hping3 --syn)."""
    return [_tcp(12345, 80, SYN) for _ in range(100)], False


def scenario_port_scan():
    """40 SYN vers des ports de destination differents (scan horizontal)."""
    return [_tcp(12345, 20 + i, SYN) for i in range(40)], False


def scenario_udp_flood():
    """200 UDP sur le meme 5-tuple."""
    return [_udp(5353, 53) for _ in range(200)], False


def scenario_normal_tcp():
    """Connexion TCP complete avec transfert de donnees."""
    pkts = [
        _tcp(41000, 443, SYN),
        _tcp(443, 41000, SYN | ACK, src="10.0.0.2", dst="10.0.0.1"),
        _tcp(41000, 443, ACK),
        _tcp(41000, 443, PSH | ACK, payload=b"X" * 1400),
        _tcp(443, 41000, ACK, src="10.0.0.2", dst="10.0.0.1"),
        _tcp(41000, 443, FIN | ACK),
    ]
    return pkts, True


SCENARIOS = {
    "benign_http": scenario_benign_http,
    "syn_flood": scenario_syn_flood,
    "port_scan": scenario_port_scan,
    "udp_flood": scenario_udp_flood,
    "normal_tcp": scenario_normal_tcp,
}


# --------------------------------------------------------------------------- moteur
async def _noop(_info):
    return None


def _build_processor(clock: Clock) -> PacketProcessor:
    proc = PacketProcessor(alert_callback=_noop, clock=clock)
    proc.FLOW_EVAL_INTERVAL = 0.05          # ticks rapides pour le test
    proc._trigger_matrix_alert = lambda *a, **k: None
    # Chemin risque stubbe (pas de DB) : seule la decision du modele compte.
    proc.decision_engine.evaluate = AsyncMock(return_value={
        "decision": "none", "score": 0, "severity": "normal",
        "explanation": "stub", "contributions": {},
    })
    # Signaux sans dependance DB.
    import app.engine.processor as P
    P.baseline_signal = lambda ip: RiskSignal(name="baseline", score=0.0, explanation="stub", available=False)
    P.context_signal = lambda ip, dest_ip=None, dest_port=None: RiskSignal(
        name="context", score=0.0, explanation="stub", available=False)
    return proc


async def run_scenario(name: str, clock: Clock):
    """Execute un scenario via le VRAI moteur et retourne les decisions.

    Alimentation deterministe (pas de boucle async a temporiser) : on appelle les
    memes methodes que `start_processing`, puis `_evaluate_due_flows` (la methode
    que la boucle reelle utilise) pour clore/evaluer les flux.
    """
    flow_aggregator.flows.clear()
    flow_aggregator._flow_order.clear()
    dqn_runtime.fallback_count = 0

    packets, fin_close = SCENARIOS[name]()

    # Espionner le modele : (p_attaque, action) par flux evalue.
    records = []
    orig_build = preprocessor.build_state
    orig_act = dqn_runtime.act

    def build_spy(row):
        res = orig_build(row)
        records.append({"p_attaque": res.p_attaque, "action": None})
        return res

    def act_spy(state79):
        action = orig_act(state79)
        if records and records[-1]["action"] is None:
            records[-1]["action"] = action
        return action

    preprocessor.build_state = build_spy
    dqn_runtime.act = act_spy
    try:
        proc = _build_processor(clock)
        for p in packets:
            feats = proc._extract_features(p)
            if feats is None:
                continue
            proc._inspect_heuristics(feats)
            proc._detect_port_scan(feats)
            proc._detect_syn_flood(feats)
            proc._feed_flow(feats)
            await proc._evaluate_packet_risk(feats, p)

        # Cloture + evaluation deterministe (FIN/RST ou inactivite).
        if fin_close:
            await proc._evaluate_due_flows(clock.t)
        else:
            clock.advance(flow_aggregator.inactive_timeout + 1.0)
            await proc._evaluate_due_flows(clock.t)

        return {
            "name": name,
            "packets": len(packets),
            "flows": len(records),
            "records": records,
            "fallback": dqn_runtime.fallback_count,
        }
    finally:
        preprocessor.build_state = orig_build
        dqn_runtime.act = orig_act


async def main_async(selected):
    print("=== Simulation attaques : backend -> modele -> decision ===\n")
    print(f"modele DQN charge : {dqn_runtime.model is not None}")
    print(f"preprocesseur degrade : {preprocessor.get_stats()['degraded']}\n")

    names = [n for n in SCENARIOS if n in selected] if selected else list(SCENARIOS)
    results = []
    for name in names:
        clock = Clock(1000.0)
        res = await run_scenario(name, clock)
        results.append(res)

        print(f"--- Scenario : {name} ({res['packets']} paquets, {res['flows']} flux) ---")
        if not res["records"]:
            print("  (aucun flux evalue)\n")
            continue
        for i, rec in enumerate(res["records"], 1):
            p = rec["p_attaque"]
            a = rec["action"]
            verdict = ACTION_VERDICT.get(a, a or "?")
            p_str = f"{p:.4f}" if p is not None else "None"
            print(f"  flux {i}: p_attaque={p_str}  action={a}  -> {verdict}")
        print()

    print("=== RESUME ===")
    print(f"{'scenario':14} {'flux':>5} {'action(s)':22} {'verdict'}")
    for res in results:
        actions = [r["action"] for r in res["records"]]
        # Verdict dominant (le plus severe).
        order = {"block": 2, "alert": 1, "allow": 0, None: -1}
        dominant = max(actions, key=lambda a: order.get(a, -1)) if actions else None
        verdict = ACTION_VERDICT.get(dominant, dominant or "AUCUN")
        uniq = ", ".join(sorted({str(a) for a in actions})) or "-"
        print(f"{res['name']:14} {res['flows']:>5} {uniq:22} {verdict}")
    print()


def main():
    parser = argparse.ArgumentParser(description="Simule des attaques sur le moteur backend.")
    parser.add_argument(
        "--scenarios",
        default="",
        help="Liste de scenarios separes par des virgules (defaut: tous). "
             f"Choix: {', '.join(SCENARIOS)}",
    )
    args = parser.parse_args()
    selected = [s.strip() for s in args.scenarios.split(",") if s.strip()] or None
    unknown = [s for s in (selected or []) if s not in SCENARIOS]
    if unknown:
        parser.error(f"scenario(s) inconnu(s): {unknown}. Choix: {', '.join(SCENARIOS)}")
    asyncio.run(main_async(selected))


if __name__ == "__main__":
    main()