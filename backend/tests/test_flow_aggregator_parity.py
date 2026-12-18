"""Tests de parité des 78 features produites par FlowAggregator.

Vérifient que les valeurs extraites en capture sont fidèles aux définitions
CICFlowMeter (ground truth d'entraînement) : compteurs de flags, flags par
sens, payload/header réels, structure des 78 clés, et compatibilité avec
preprocessing.build_state.

Convention : on alimente des paquets via `add_packet` puis on force la
fermeture du flux (`flow.closed = True`) pour obtenir `_compute_features`.
"""
from __future__ import annotations

import json
import os

import numpy as np
import pytest

from app.services.flow_aggregator import FlowAggregator

FEATURE_COLUMNS_PATH = "ml_model/models/feature_columns.json"
SYN = 0x02
ACK = 0x10
FIN = 0x01
PSH = 0x08
URG = 0x20


def _run_packets(packets: list[tuple]) -> dict[str, float]:
    """Agrège des paquets (5-tuple identique) et retourne les 78 features.

    Chaque `packet` = (flags, payload_bytes). Tous les paquets partagent le
    même 5-tuple forward (src 10.0.0.1:12345 -> dst 10.0.0.2:80, TCP).
    """
    agg = FlowAggregator()
    ts = 1000.0
    for flags, payload_bytes in packets:
        agg.add_packet(
            timestamp=ts,
            src_ip="10.0.0.1",
            dst_ip="10.0.0.2",
            src_port=12345,
            dst_port=80,
            protocol=6,
            packet_length=60 + payload_bytes,
            flags=flags,
            payload_bytes=payload_bytes,
        )
        ts += 0.001
    key = list(agg.flows.keys())[0]
    flow = agg.flows[key]
    flow.closed = True
    return agg._compute_features(flow)


class TestFlagCounts:
    """P1 : les compteurs de flags comptent des paquets, pas des combinaisons."""

    def test_syn_flood_100_syn(self):
        feats = _run_packets([(SYN, 0)] * 100)
        assert feats["syn_flag_count"] == 100
        assert feats["ack_flag_count"] == 0
        assert feats["fin_flag_count"] == 0
        assert feats["rst_flag_count"] == 0

    def test_syn_ack_mix(self):
        feats = _run_packets([(SYN, 0)] * 5 + [(ACK, 0)] * 100)
        assert feats["syn_flag_count"] == 5
        assert feats["ack_flag_count"] == 100
        assert feats["fin_flag_count"] == 0

    def test_ack_syn_ack_count(self):
        # poignée de main : SYN, SYN-ACK, ACK (comptages par bit)
        feats = _run_packets([(SYN, 0), (SYN | ACK, 0), (ACK, 0)])
        assert feats["syn_flag_count"] == 2   # SYN et SYN-ACK portent le bit SYN
        assert feats["ack_flag_count"] == 2   # SYN-ACK et ACK portent le bit ACK


def _run_bidir(packets: list[tuple]) -> dict[str, float]:
    """Agrège des paquets dans les deux sens.

    Chaque `packet` = (dir, flags, payload_bytes) avec dir in {"fwd", "bwd"}.
    Le 1er paquet (forward) définit l'orientation du flux ; "bwd" = sens inverse
    (10.0.0.2:80 -> 10.0.0.1:12345).
    """
    agg = FlowAggregator()
    ts = 1000.0
    for direction, flags, payload_bytes in packets:
        if direction == "fwd":
            src, dst, sport, dport = "10.0.0.1", "10.0.0.2", 12345, 80
        else:
            src, dst, sport, dport = "10.0.0.2", "10.0.0.1", 80, 12345
        agg.add_packet(
            timestamp=ts, src_ip=src, dst_ip=dst,
            src_port=sport, dst_port=dport, protocol=6,
            packet_length=60 + payload_bytes, flags=flags, payload_bytes=payload_bytes,
        )
        ts += 0.001
    key = list(agg.flows.keys())[0]
    flow = agg.flows[key]
    flow.closed = True
    return agg._compute_features(flow)


class TestFlagDirections:
    """P2 : flags par sens (totaux = fwd+bwd ; fwd/bwd indépendants)."""

    def test_handshake_totals(self):
        # SYN (fwd), SYN-ACK (bwd), ACK (fwd)
        feats = _run_bidir([
            ("fwd", SYN, 0),
            ("bwd", SYN | ACK, 0),
            ("fwd", ACK, 0),
        ])
        assert feats["syn_flag_count"] == 2   # SYN + SYN-ACK
        assert feats["ack_flag_count"] == 2   # SYN-ACK + ACK
        assert feats["fin_flag_count"] == 0
        assert feats["rst_flag_count"] == 0

    def test_psh_by_direction(self):
        # 2 PSH forward, 3 PSH backward -> total 5, fwd/bwd distincts
        feats = _run_bidir(
            [("fwd", PSH | ACK, 0)] * 2 + [("bwd", PSH | ACK, 0)] * 3
        )
        assert feats["fwd_psh_flags"] == 2
        assert feats["bwd_psh_flags"] == 3
        assert feats["psh_flag_count"] == 5   # total des deux sens

    def test_urg_by_direction(self):
        feats = _run_bidir(
            [("fwd", URG | ACK, 0)] * 1 + [("bwd", URG | ACK, 0)] * 4
        )
        assert feats["fwd_urg_flags"] == 1
        assert feats["bwd_urg_flags"] == 4
        assert feats["urg_flag_count"] == 5


class TestFeatureStructure:
    """Structure : 78 clés, ordre = feature_columns.json, valeurs finies."""

    def test_78_keys_and_order(self):
        with open(FEATURE_COLUMNS_PATH, "r", encoding="utf-8") as f:
            cols = json.load(f)
        agg = FlowAggregator()
        feats = _run_packets([(SYN | ACK, 0), (ACK, 100)])
        assert list(feats.keys()) == cols
        assert len(feats) == 78

    def test_no_nan_or_inf(self):
        feats = _run_packets([(SYN | ACK, 0), (ACK, 100)])
        arr = np.array([feats[c] for c in feats], dtype=float)
        assert np.isfinite(arr).all()

    def test_zero_packets_flow_is_finite(self):
        # flux dégénéré (aucun paquet) : pas de NaN/inf, division par durée bornée
        agg = FlowAggregator()
        from app.services.flow_aggregator import FlowKey, FlowState
        key = FlowKey("10.0.0.1", "10.0.0.2", 12345, 80, 6)
        flow = FlowState(key=key, start_time=1000.0, last_time=1000.0, closed=True)
        feats = agg._compute_features(flow)
        arr = np.array([feats[c] for c in feats], dtype=float)
        assert np.isfinite(arr).all()


class TestTreeRuntimeIntegration:
    """Un flux synthétique fournit toutes les caractéristiques attendues par l'arbre."""

    def test_flow_to_tree_prediction(self):
        from app.ml.tree_runtime import tree_runtime

        agg = FlowAggregator()
        for i in range(10):
            agg.add_packet(
                timestamp=1000.0 + i * 0.01,
                src_ip="10.0.0.1", dst_ip="10.0.0.2",
                src_port=12345, dst_port=80, protocol=6,
                packet_length=80, flags=SYN | ACK, payload_bytes=20,
            )
        key = list(agg.flows.keys())[0]
        flow = agg.flows[key]
        flow.closed = True
        row = agg._compute_features(flow)
        res = tree_runtime.predict(row, destination_port=flow.key.dst_port)
        assert not res.degraded, f"arbre dégradé : {res.reason}"
        assert res.action in ("allow", "alert", "block")
        assert 0.0 <= float(res.p_attack) <= 1.0


class TestPayloadBytes:
    """P3 : payload_bytes réel (octets) et header_length = packet_length - payload."""

    def _proc(self):
        from app.engine.processor import PacketProcessor
        return PacketProcessor(alert_callback=lambda _info: None)

    def test_tcp_payload_100(self):
        from scapy.layers.inet import IP, TCP
        from scapy.packet import Raw
        pkt = IP(src="1.1.1.1", dst="2.2.2.2") / TCP(sport=1234, dport=80, flags="PA") / Raw(b"X" * 100)
        feats = self._proc()._extract_features(pkt)
        assert feats["payload_bytes"] == 100
        assert feats["packet_length"] == len(pkt)

    def test_tcp_no_payload(self):
        from scapy.layers.inet import IP, TCP
        pkt = IP(src="1.1.1.1", dst="2.2.2.2") / TCP(sport=1234, dport=80, flags="S")
        feats = self._proc()._extract_features(pkt)
        assert feats["payload_bytes"] == 0

    def test_udp_payload_50(self):
        from scapy.layers.inet import IP, UDP
        from scapy.packet import Raw
        pkt = IP(src="1.1.1.1", dst="2.2.2.2") / UDP(sport=1234, dport=53) / Raw(b"Y" * 50)
        feats = self._proc()._extract_features(pkt)
        assert feats["payload_bytes"] == 50

    def test_icmp_payload_30(self):
        from scapy.layers.inet import IP, ICMP
        from scapy.packet import Raw
        pkt = IP(src="1.1.1.1", dst="2.2.2.2") / ICMP() / Raw(b"Z" * 30)
        feats = self._proc()._extract_features(pkt)
        assert feats["payload_bytes"] == 30

    def test_header_length_uses_real_payload(self):
        # add_packet recoit le payload reel -> fwd_header_length = packet_length - payload
        agg = FlowAggregator()
        agg.add_packet(
            timestamp=1.0, src_ip="10.0.0.1", dst_ip="10.0.0.2",
            src_port=12345, dst_port=80, protocol=6,
            packet_length=160, flags=ACK, payload_bytes=100,
        )
        key = list(agg.flows.keys())[0]
        flow = agg.flows[key]
        flow.closed = True
        feats = agg._compute_features(flow)
        assert feats["fwd_header_length"] == 60
        assert feats["fwd_header_length_1"] == 60


class TestParity:
    """P4 : act_data_pkt_fwd et down_up_ratio conformes CICFlowMeter."""

    def test_act_data_pkt_fwd_counts_payload_packets(self):
        # 4 paquets fwd : 2 avec payload (>0), 2 sans payload -> act_data_pkt_fwd == 2
        feats = _run_packets([(ACK, 0), (ACK, 50), (ACK, 0), (ACK, 100)])
        assert feats["act_data_pkt_fwd"] == 2

    def test_act_data_pkt_fwd_zero_when_no_payload(self):
        feats = _run_packets([(SYN, 0), (ACK, 0)])
        assert feats["act_data_pkt_fwd"] == 0

    def test_down_up_ratio_bytes(self):
        # fwd 100 octets, bwd 300 octets -> ratio = 300/100 = 3.0
        feats = _run_bidir([
            ("fwd", ACK, 0),    # packet_length = 60
            ("fwd", ACK, 40),   # packet_length = 100 -> fwd_bytes = 160
            ("bwd", ACK, 0),    # packet_length = 60
            ("bwd", ACK, 240),  # packet_length = 300 -> bwd_bytes = 360
        ])
        # fwd_bytes = 160, bwd_bytes = 360 -> ratio = 360/160 = 2.25
        assert feats["down_up_ratio"] == pytest.approx(2.25)

    def test_down_up_ratio_zero_when_no_fwd_bytes(self):
        agg = FlowAggregator()
        from app.services.flow_aggregator import FlowKey, FlowState
        key = FlowKey("10.0.0.1", "10.0.0.2", 12345, 80, 6)
        flow = FlowState(key=key, start_time=1000.0, last_time=1000.0, closed=True)
        feats = agg._compute_features(flow)
        assert feats["down_up_ratio"] == 0.0


class TestGetFeaturesForIp:
    """Q2 : l'endpoint /ai/decision recupere les vraies features par IP."""

    def test_none_when_no_flow(self):
        agg = FlowAggregator()
        assert agg.get_features_for_ip("9.9.9.9") is None

    def test_returns_78_for_known_ip(self):
        agg = FlowAggregator()
        agg.add_packet(
            timestamp=1.0, src_ip="10.0.0.1", dst_ip="10.0.0.2",
            src_port=12345, dst_port=80, protocol=6,
            packet_length=100, flags=ACK, payload_bytes=20,
        )
        feats = agg.get_features_for_ip("10.0.0.1")
        assert feats is not None
        assert len(feats) == 78
        assert set(feats.keys()) == set(agg.feature_names)
        assert feats["total_fwd_packets"] == 1

    def test_matches_dst_ip_too(self):
        agg = FlowAggregator()
        agg.add_packet(
            timestamp=1.0, src_ip="10.0.0.1", dst_ip="10.0.0.2",
            src_port=12345, dst_port=80, protocol=6,
            packet_length=100, flags=SYN, payload_bytes=0,
        )
        assert agg.get_features_for_ip("10.0.0.2") is not None

    def test_returns_most_recent_flow(self):
        agg = FlowAggregator()
        # deux flux pour la meme IP : le plus recent doit etre retourne
        agg.add_packet(
            timestamp=1.0, src_ip="10.0.0.1", dst_ip="10.0.0.2",
            src_port=1111, dst_port=80, protocol=6,
            packet_length=100, flags=SYN, payload_bytes=0,
        )
        agg.add_packet(
            timestamp=2.0, src_ip="10.0.0.1", dst_ip="10.0.0.3",
            src_port=2222, dst_port=443, protocol=6,
            packet_length=200, flags=SYN | ACK, payload_bytes=0,
        )
        feats = agg.get_features_for_ip("10.0.0.1")
        assert feats is not None
        # le flux le plus recent (dst 10.0.0.3) -> 1 paquet, 200 octets
        assert feats["total_length_of_fwd_packets"] == 200


class TestTcpHeaderParity:
    """P5 : fenêtre TCP, en-tête TCP et longueur IP (sans +14 Ethernet).

    Ecarts mesures en Phase 1 : init_win_bytes_* valait la taille du paquet,
    min_seg_size_forward la longueur minimale du paquet, et packet_length
    incluait les 14 octets Ethernet (50,6 % des lignes d'entraînement ont
    fwd_packet_length_max <= 40, impossible avec ce décalage).
    """

    def test_init_win_uses_tcp_window(self):
        agg = FlowAggregator()
        agg.add_packet(
            timestamp=1.0, src_ip="10.0.0.1", dst_ip="10.0.0.2",
            src_port=12345, dst_port=80, protocol=6,
            packet_length=60, flags=SYN, payload_bytes=0,
            tcp_window=29200, tcp_header_len=40,
        )
        agg.add_packet(
            timestamp=1.1, src_ip="10.0.0.2", dst_ip="10.0.0.1",
            src_port=80, dst_port=12345, protocol=6,
            packet_length=60, flags=SYN | ACK, payload_bytes=0,
            tcp_window=65535, tcp_header_len=40,
        )
        feats = agg._compute_features(list(agg.flows.values())[0])
        assert feats["init_win_bytes_forward"] == 29200
        assert feats["init_win_bytes_backward"] == 65535
        # la valeur n'est plus la longueur du paquet (60)
        assert feats["init_win_bytes_forward"] != 60

    def test_min_seg_size_forward_uses_tcp_header_length(self):
        agg = FlowAggregator()
        for header_len, pkt_len in ((40, 74), (32, 66)):
            agg.add_packet(
                timestamp=1.0, src_ip="10.0.0.1", dst_ip="10.0.0.2",
                src_port=12345, dst_port=80, protocol=6,
                packet_length=pkt_len, flags=ACK, payload_bytes=0,
                tcp_window=64240, tcp_header_len=header_len,
            )
        feats = agg._compute_features(list(agg.flows.values())[0])
        assert feats["min_seg_size_forward"] == 32
        assert feats["min_seg_size_forward"] != feats["min_packet_length"]

    def test_no_tcp_fields_defaults_to_zero(self):
        agg = FlowAggregator()
        agg.add_packet(
            timestamp=1.0, src_ip="10.0.0.1", dst_ip="10.0.0.2",
            src_port=5353, dst_port=53, protocol=17,
            packet_length=42, flags=0, payload_bytes=14,
        )
        feats = agg._compute_features(list(agg.flows.values())[0])
        assert feats["init_win_bytes_forward"] == 0
        assert feats["init_win_bytes_backward"] == 0
        assert feats["min_seg_size_forward"] == 0

    def test_packet_length_is_ip_total_length(self):
        from scapy.all import Ether, IP as ScapyIP, Raw, TCP as ScapyTCP
        from app.engine.processor import PacketProcessor

        frame = bytes(
            Ether() / ScapyIP(src="1.1.1.1", dst="2.2.2.2")
            / ScapyTCP(sport=1234, dport=80, flags="PA") / Raw(b"X" * 100)
        )
        pkt = Ether(frame)
        feats = PacketProcessor(alert_callback=lambda _i: None)._extract_features(pkt)
        assert feats["packet_length"] == pkt[ScapyIP].len
        assert feats["packet_length"] == len(frame) - 14
        assert feats["tcp_header_len"] == 20
        assert feats["tcp_window"] == pkt[ScapyTCP].window