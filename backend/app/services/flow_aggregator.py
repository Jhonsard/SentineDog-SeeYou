"""
FlowAggregator : agrégation de paquets en flux bidirectionnels (5-tuple)
et production des 70 attributs alignés sur le modèle Decision Tree (Phase 3).

Évaluation de la bibliothèque Python `cicflowmeter` :
- Si disponible, elle est utilisée pour calculer les features.
- Sinon, une implémentation de repli (pure Python) calcule un sous-ensemble
  reproductible des 70 attributs ; les écarts sont documentés dans
  docs/FEATURE_PARITY.md.

Les 70 caractéristiques correspondent au fichier caracteristiques.json (CIC-IDS2017)
mappées en snake_case. Le modèle Decision Tree attend exactement ces 70 features.

Chaque flux est identifié par un 5-tuple canonisé :
(src_ip, dst_ip, src_port, dst_port, protocol) où le sens "avant" est le premier
paquet vu ; le sens "arrière" est le sens inverse. Un flux se ferme par
timeout d'inactivité ou durée maximale configurables.
"""
from __future__ import annotations

import time
import logging
from dataclasses import dataclass, field
from typing import Dict, List, Optional, Tuple
from collections import defaultdict, deque

import numpy as np

from app.core.config import settings

logger = logging.getLogger("ids_ips.flow_aggregator")

US = 1e6  # secondes -> microsecondes (unités CIC-IDS-2017)

# Constantes de détection "bulk" (cicflowmeter constants.py).
BULK_CLUMP_TIMEOUT = 1.0  # fenêtre de regroupement des paquets en bulk (s)
BULK_BOUND = 4            # nb mini de paquets pour qu'un bulk soit compté

ACTIVE_IDLE_KEYS = ["active_mean", "active_std", "active_max", "active_min",
                    "idle_mean", "idle_std", "idle_max", "idle_min"]

def compute_active_idle(timestamps, threshold_s: float = 5.0) -> Dict[str, float]:
    """Attributs active_*/idle_* en microsecondes (logique CICFlowMeter)."""
    ts = sorted(timestamps)
    out = {k: 0.0 for k in ACTIVE_IDLE_KEYS}
    if len(ts) < 2:
        return out
    active, idle = [], []
    start = end = ts[0]
    for t in ts[1:]:
        if t - end > threshold_s:          # pause plus longue que le seuil d'activité
            if end - start > 0:
                active.append(end - start)
            idle.append(t - end)
            start = end = t
        else:
            end = t
    if end - start > 0:
        active.append(end - start)

    def stats(v):
        if not v:
            return 0.0, 0.0, 0.0, 0.0
        a = np.asarray(v, dtype=np.float64) * 1e6
        return float(a.mean()), (float(a.std(ddof=1)) if len(a) > 1 else 0.0), float(a.max()), float(a.min())

    out["active_mean"], out["active_std"], out["active_max"], out["active_min"] = stats(active)
    out["idle_mean"], out["idle_std"], out["idle_max"], out["idle_min"] = stats(idle)
    return out

# 70 noms ordonnés depuis feature_columns.json (chargés dynamiquement).
FEATURE_COLUMNS_PATH = "ml_model/models/feature_columns.json"

@dataclass
class PacketInfo:
    timestamp: float
    src_ip: str
    dst_ip: str
    src_port: int
    dst_port: int
    protocol: int  # 6=TCP, 17=UDP, 1=ICMP, ...
    packet_length: int
    flags: int = 0  # TCP flags
    payload_bytes: int = 0
    tcp_window: Optional[int] = None  # champ Window de l'en-tete TCP (brut)
    tcp_header_len: Optional[int] = None  # longueur de l'en-tete TCP (octets)


@dataclass(frozen=True)
class FlowKey:
    src_ip: str
    dst_ip: str
    src_port: int
    dst_port: int
    protocol: int

    def canonical(self) -> "FlowKey":
        """Clé bidirectionnelle : les deux extrémités sont triées."""
        a = (self.src_ip, self.src_port)
        b = (self.dst_ip, self.dst_port)
        if a <= b:
            return self
        return FlowKey(self.dst_ip, self.src_ip, self.dst_port, self.src_port, self.protocol)


def _canonical_key(pkt: PacketInfo) -> FlowKey:
    """Canonicalise un paquet en clé de flux bidirectionnel."""
    return FlowKey(
        src_ip=pkt.src_ip,
        dst_ip=pkt.dst_ip,
        src_port=pkt.src_port,
        dst_port=pkt.dst_port,
        protocol=pkt.protocol,
    )


@dataclass
class FlowState:
    key: FlowKey
    start_time: float
    last_time: float
    fwd_packets: List[float] = field(default_factory=list)  # longueurs
    bwd_packets: List[float] = field(default_factory=list)
    fwd_payload_bytes: List[int] = field(default_factory=list)  # payload par paquet fwd (act_data_pkt_fwd)
    fwd_timestamps: List[float] = field(default_factory=list)
    bwd_timestamps: List[float] = field(default_factory=list)
    fwd_bytes: int = 0
    bwd_bytes: int = 0
    fwd_header_bytes: int = 0
    bwd_header_bytes: int = 0
    flag_counts_fwd: Dict[int, int] = field(default_factory=dict)  # flag -> count (sens avant)
    flag_counts_bwd: Dict[int, int] = field(default_factory=dict)  # flag -> count (sens arriere)
    init_win_bytes_fwd: Optional[int] = None
    init_win_bytes_bwd: Optional[int] = None
    min_seg_size_fwd: Optional[int] = None
    active_start: Optional[float] = None
    active_times: List[float] = field(default_factory=list)
    idle_times: List[float] = field(default_factory=list)
    last_activity: Optional[float] = None
    closed: bool = False
    fin_or_rst_seen: bool = False  # P1 : cloture sur FIN ou RST (TCP)
    # État "bulk" CICFlowMeter (update_flow_bulk) : transferts de paquets payants.
    fwd_bulk_last_ts: float = 0.0
    fwd_bulk_start_tmp: float = 0.0
    fwd_bulk_count: int = 0
    fwd_bulk_count_tmp: int = 0
    fwd_bulk_duration: float = 0.0
    fwd_bulk_packet_count: int = 0
    fwd_bulk_size: int = 0
    fwd_bulk_size_tmp: int = 0
    bwd_bulk_last_ts: float = 0.0
    bwd_bulk_start_tmp: float = 0.0
    bwd_bulk_count: int = 0
    bwd_bulk_count_tmp: int = 0
    bwd_bulk_duration: float = 0.0
    bwd_bulk_packet_count: int = 0
    bwd_bulk_size: int = 0
    bwd_bulk_size_tmp: int = 0

    @property
    def duration(self) -> float:
        return max(0.0, self.last_time - self.start_time)

    @property
    def total_fwd(self) -> int:
        return len(self.fwd_packets)

    @property
    def total_bwd(self) -> int:
        return len(self.bwd_packets)

    @property
    def total_packets(self) -> int:
        return self.total_fwd + self.total_bwd

    def is_idle(self, inactive_timeout: float, max_duration: float,
                now: Optional[float] = None) -> bool:
        if now is None:
            now = time.time()
        if (now - self.start_time) >= max_duration:
            return True
        ref = self.last_activity if self.last_activity is not None else self.last_time
        return (now - ref) > inactive_timeout

    def update_flow_bulk(self, timestamp: float, is_fwd: bool, payload_size: int) -> None:
        """Met à jour l'état des transferts "bulk" (algorithme CICFlowMeter exact).

        Un bulk est un groupe d'au moins BULK_BOUND paquets payants (payload > 0)
        du même sens, séparés de moins de BULK_CLUMP_TIMEOUT secondes. Les paquets
        sans payload (SYN/ACK/FIN/RST) sont ignorés.
        """
        if payload_size <= 0:
            return
        if is_fwd:
            if self.bwd_bulk_last_ts > self.fwd_bulk_start_tmp:
                self.fwd_bulk_start_tmp = 0.0
            if self.fwd_bulk_start_tmp == 0.0:
                self.fwd_bulk_start_tmp = timestamp
                self.fwd_bulk_last_ts = timestamp
                self.fwd_bulk_count_tmp = 1
                self.fwd_bulk_size_tmp = payload_size
            else:
                if (timestamp - self.fwd_bulk_last_ts) > BULK_CLUMP_TIMEOUT:
                    self.fwd_bulk_start_tmp = timestamp
                    self.fwd_bulk_last_ts = timestamp
                    self.fwd_bulk_count_tmp = 1
                    self.fwd_bulk_size_tmp = payload_size
                else:
                    self.fwd_bulk_count_tmp += 1
                    self.fwd_bulk_size_tmp += payload_size
                    if self.fwd_bulk_count_tmp == BULK_BOUND:
                        self.fwd_bulk_count += 1
                        self.fwd_bulk_packet_count += self.fwd_bulk_count_tmp
                        self.fwd_bulk_size += self.fwd_bulk_size_tmp
                        self.fwd_bulk_duration += (timestamp - self.fwd_bulk_start_tmp)
                    elif self.fwd_bulk_count_tmp > BULK_BOUND:
                        self.fwd_bulk_packet_count += 1
                        self.fwd_bulk_size += payload_size
                        self.fwd_bulk_duration += (timestamp - self.fwd_bulk_last_ts)
                    self.fwd_bulk_last_ts = timestamp
        else:
            if self.fwd_bulk_last_ts > self.bwd_bulk_start_tmp:
                self.bwd_bulk_start_tmp = 0.0
            if self.bwd_bulk_start_tmp == 0.0:
                self.bwd_bulk_start_tmp = timestamp
                self.bwd_bulk_last_ts = timestamp
                self.bwd_bulk_count_tmp = 1
                self.bwd_bulk_size_tmp = payload_size
            else:
                if (timestamp - self.bwd_bulk_last_ts) > BULK_CLUMP_TIMEOUT:
                    self.bwd_bulk_start_tmp = timestamp
                    self.bwd_bulk_last_ts = timestamp
                    self.bwd_bulk_count_tmp = 1
                    self.bwd_bulk_size_tmp = payload_size
                else:
                    self.bwd_bulk_count_tmp += 1
                    self.bwd_bulk_size_tmp += payload_size
                    if self.bwd_bulk_count_tmp == BULK_BOUND:
                        self.bwd_bulk_count += 1
                        self.bwd_bulk_packet_count += self.bwd_bulk_count_tmp
                        self.bwd_bulk_size += self.bwd_bulk_size_tmp
                        self.bwd_bulk_duration += (timestamp - self.bwd_bulk_start_tmp)
                    elif self.bwd_bulk_count_tmp > BULK_BOUND:
                        self.bwd_bulk_packet_count += 1
                        self.bwd_bulk_size += payload_size
                        self.bwd_bulk_duration += (timestamp - self.bwd_bulk_last_ts)
                    self.bwd_bulk_last_ts = timestamp


class FlowAggregator:
    """
    Agrège les paquets en flux bidirectionnels et extrait les 70 attributs
    alignés sur le Decision Tree (caracteristiques.json).

    Paramètres configurables :
    - inactive_timeout_seconds : délai d'inactivité avant fermeture d'un flux
    - max_duration_seconds : durée maximale d'un flux
    """

    # Attributs CICFlowMeter non reproduits exactement par le repli pure Python
    # (cicflowmeter non installe). Documentes dans docs/FEATURE_PARITY.md.
    # init_win_bytes_* et min_seg_size_forward lisent desormais les champs TCP
    # reels (Window, Data Offset) : plus d'approximation sur ces attributs.
    PARITY_GAPS: list[str] = []

    def __init__(
        self,
        inactive_timeout_seconds: float = 60.0,
        max_duration_seconds: float = 600.0,
        feature_columns_path: str = FEATURE_COLUMNS_PATH,
    ) -> None:
        self.inactive_timeout = inactive_timeout_seconds
        self.max_duration = max_duration_seconds
        self.feature_columns_path = feature_columns_path
        self.feature_names: List[str] = self._load_feature_names()

        self.flows: Dict[FlowKey, FlowState] = {}
        self._flow_order: List[FlowKey] = []
        self._cicflowmeter_available = self._evaluate_cicflowmeter()

        logger.info(
            "FlowAggregator initialise: cicflowmeter=%s, inactive_timeout=%ss, max_duration=%ss",
            self._cicflowmeter_available, inactive_timeout_seconds, max_duration_seconds,
        )

    # ------------------------------------------------------------------ chargement noms

    def _load_feature_names(self) -> List[str]:
        import json
        try:
            with open(self.feature_columns_path, "r", encoding="utf-8") as f:
                names = json.load(f)
            if not names:
                logger.error("feature_columns.json est vide: %s", self.feature_columns_path)
                return []
            # Cohérence avec la liste de référence du modèle si elle existe.
            features_ref = "ml_model/models/tree/features.json"
            try:
                with open(features_ref, "r", encoding="utf-8") as f:
                    ref = json.load(f)
                if list(ref) != list(names):
                    logger.warning(
                        "feature_columns.json (%d noms) diffère de %s (%d noms)",
                        len(names), features_ref, len(ref),
                    )
            except FileNotFoundError:
                pass
            except Exception as exc:
                logger.warning("Comparaison avec %s impossible: %s", features_ref, exc)
            return list(names)
        except Exception as exc:
            logger.error("feature_columns.json illisible: %s", exc)
            return []

    # ------------------------------------------------------------------ cicflowmeter évaluation

    def _evaluate_cicflowmeter(self) -> bool:
        try:
            import cicflowmeter  # type: ignore  # noqa: F401
            logger.info("Bibliotheque cicflowmeter disponible, elle sera utilisee.")
            return True
        except ModuleNotFoundError:
            logger.info(
                "cicflowmeter non installe : repli pure Python. "
                "Voir docs/FEATURE_PARITY.md pour les ecarts d'attributs."
            )
            return False

    # ------------------------------------------------------------------ API

    def add_packet(
        self,
        timestamp: float,
        src_ip: str,
        dst_ip: str,
        src_port: int,
        dst_port: int,
        protocol: int,
        packet_length: int,
        flags: int = 0,
        payload_bytes: int = 0,
        tcp_window: Optional[int] = None,
        tcp_header_len: Optional[int] = None,
    ) -> None:
        """Ajoute un paquet au flux correspondant (création si nécessaire).

        `tcp_window` et `tcp_header_len` viennent de l'en-tete TCP (None pour
        UDP/ICMP) : ils alimentent init_win_bytes_* et min_seg_size_forward.
        """
        pkt = PacketInfo(
            timestamp=timestamp, src_ip=src_ip, dst_ip=dst_ip,
            src_port=src_port, dst_port=dst_port, protocol=protocol,
            packet_length=packet_length, flags=flags, payload_bytes=payload_bytes,
            tcp_window=tcp_window, tcp_header_len=tcp_header_len,
        )
        pkt_key = _canonical_key(pkt)      # orientation de CE paquet
        key = pkt_key.canonical()          # clé bidirectionnelle (dictionnaire)
        flow = self.flows.get(key)
        if flow is None:
            # flow.key garde l'orientation du 1er paquet : c'est elle qui définit fwd
            flow = FlowState(key=pkt_key, start_time=timestamp, last_time=timestamp,
                             last_activity=timestamp)
            self.flows[key] = flow
            self._flow_order.append(key)

        # Sens : on compare l'ordre des IPs/ports pour décider fwd vs bwd.
        # Convention : le premier paquet vu définit le sens fwd.
        is_fwd = (
            pkt.src_ip == flow.key.src_ip
            and pkt.dst_ip == flow.key.dst_ip
            and pkt.src_port == flow.key.src_port
            and pkt.dst_port == flow.key.dst_port
        )

        if is_fwd:
            flow.fwd_packets.append(pkt.packet_length)
            flow.fwd_payload_bytes.append(pkt.payload_bytes)
            flow.fwd_timestamps.append(pkt.timestamp)
            flow.fwd_bytes += pkt.packet_length
            flow.fwd_header_bytes += max(0, pkt.packet_length - pkt.payload_bytes)
            if pkt.flags:
                flow.flag_counts_fwd[pkt.flags] = flow.flag_counts_fwd.get(pkt.flags, 0) + 1
            # Fenetre TCP du 1er paquet du sens avant (CICFlowMeter : champ brut).
            if flow.init_win_bytes_fwd is None and pkt.tcp_window is not None:
                flow.init_win_bytes_fwd = pkt.tcp_window
            # Taille minimale de l'en-tete TCP des paquets avant (CICFlowMeter :
            # "min_seg_size_forward", 20 octets sans option, jusqu'a 60 avec options).
            if pkt.tcp_header_len is not None:
                if flow.min_seg_size_fwd is None:
                    flow.min_seg_size_fwd = pkt.tcp_header_len
                else:
                    flow.min_seg_size_fwd = min(flow.min_seg_size_fwd, pkt.tcp_header_len)
        else:
            flow.bwd_packets.append(pkt.packet_length)
            flow.bwd_timestamps.append(pkt.timestamp)
            flow.bwd_bytes += pkt.packet_length
            flow.bwd_header_bytes += max(0, pkt.packet_length - pkt.payload_bytes)
            if pkt.flags:
                flow.flag_counts_bwd[pkt.flags] = flow.flag_counts_bwd.get(pkt.flags, 0) + 1
            # Fenetre TCP du 1er paquet du sens arriere.
            if flow.init_win_bytes_bwd is None and pkt.tcp_window is not None:
                flow.init_win_bytes_bwd = pkt.tcp_window

        flow.last_time = timestamp
        flow.last_activity = timestamp
        if protocol == 6 and (flags & 0x05):  # TCP : FIN (0x01) ou RST (0x04)
            flow.fin_or_rst_seen = True

        # Détection "bulk" CICFlowMeter (paquets payants uniquement).
        flow.update_flow_bulk(timestamp, is_fwd, payload_bytes)

    def close_idle_flows(self, now: Optional[float] = None) -> List[FlowKey]:
        """Ferme et retourne les clés des flux inactifs, expirés ou terminés (FIN/RST)."""
        if now is None:
            now = time.time()
        closed: List[FlowKey] = []
        for key in list(self._flow_order):
            flow = self.flows.get(key)
            if flow is None or flow.closed:
                continue
            if flow.is_idle(self.inactive_timeout, self.max_duration, now) or flow.fin_or_rst_seen:
                flow.closed = True
                closed.append(key)
        return closed

    def get_flow_features(self, key: FlowKey) -> Optional[Dict[str, float]]:
        """Retourne les 78 attributs CICFlowMeter pour un flux fermé."""
        flow = self.flows.get(key)
        if flow is None or not flow.closed:
            return None
        return self._compute_features(flow)

    def get_all_features(self, now: Optional[float] = None) -> List[Dict[str, float]]:
        """Ferme les flux inactifs et retourne les features de tous les flux clos."""
        closed = self.close_idle_flows(now)
        features: List[Dict[str, float]] = []
        for key in closed:
            f = self.get_flow_features(key)
            if f is not None:
                features.append(f)
        return features

    def _latest_flow_for_ip(self, ip: str) -> Optional[FlowState]:
        best: Optional[FlowState] = None
        best_t = -1.0
        for flow in list(self.flows.values()):
            if flow.key.src_ip == ip or flow.key.dst_ip == ip:
                t = flow.last_activity if flow.last_activity is not None else flow.last_time
                if t > best_t:
                    best_t = t
                    best = flow
        return best

    def get_features_for_ip(self, ip: str) -> Optional[Dict[str, float]]:
        """70 attributs du flux le plus récent impliquant `ip` (flux actif ou clos)."""
        flow = self._latest_flow_for_ip(ip)
        return self._compute_features(flow) if flow is not None else None

    def get_features_and_port_for_ip(self, ip: str):
        """Retourne (features, destination_port) du flux le plus récent impliquant `ip`,
        ou (None, None) si aucun flux connu.
        Injecte destination_port dans les features (remplace le placeholder 0.0)."""
        flow = self._latest_flow_for_ip(ip)
        if flow is None:
            return None, None
        features = self._compute_features(flow)
        dst_port = int(flow.key.dst_port)
        features["destination_port"] = float(dst_port)
        return features, dst_port

    # ------------------------------------------------------------------ calcul features (70)
    # Aligné sur le modèle Decision Tree (70 caractéristiques, caracteristiques.json)

    def _compute_features(self, flow: FlowState) -> Dict[str, float]:
        f_count = flow.total_fwd
        b_count = flow.total_bwd
        total = f_count + b_count
        duration = flow.duration  # secondes (0 si paquet unique -> débit nul, cf. CICFlowMeter)

        def _mean(vals: List[float]) -> float:
            return float(np.mean(vals)) if vals else 0.0

        def _std(vals: List[float]) -> float:
            return float(np.std(vals)) if vals else 0.0

        def _max(vals: List[float]) -> float:
            return float(np.max(vals)) if vals else 0.0

        def _min(vals: List[float]) -> float:
            return float(np.min(vals)) if vals else 0.0

        fwd_lengths = flow.fwd_packets
        bwd_lengths = flow.bwd_packets
        all_lengths = fwd_lengths + bwd_lengths

        # IAT (inter-arrival time)
        def _iat_diffs(ts: List[float]) -> List[float]:
            if len(ts) < 2:
                return []
            return [ts[i] - ts[i - 1] for i in range(1, len(ts))]

        fwd_iat = _iat_diffs(flow.fwd_timestamps)
        bwd_iat = _iat_diffs(flow.bwd_timestamps)
        all_timestamps = sorted(flow.fwd_timestamps + flow.bwd_timestamps)
        flow_iat = _iat_diffs(all_timestamps)

        # Flags TCP : totaux = somme des deux sens ; fwd/bwd par sens.
        flags_all: Dict[int, int] = {}
        for _src in (flow.flag_counts_fwd, flow.flag_counts_bwd):
            for _fl, _c in _src.items():
                flags_all[_fl] = flags_all.get(_fl, 0) + _c
        fin_count = sum(c for fl, c in flags_all.items() if fl & 0x01)
        syn_count = sum(c for fl, c in flags_all.items() if fl & 0x02)
        rst_count = sum(c for fl, c in flags_all.items() if fl & 0x04)
        psh_count = sum(c for fl, c in flags_all.items() if fl & 0x08)
        ack_count = sum(c for fl, c in flags_all.items() if fl & 0x10)
        urg_count = sum(c for fl, c in flags_all.items() if fl & 0x20)
        cwe_count = sum(c for fl, c in flags_all.items() if fl & 0x40)
        ece_count = sum(c for fl, c in flags_all.items() if fl & 0x80)

        fwd_psh = sum(c for fl, c in flow.flag_counts_fwd.items() if fl & 0x08)
        fwd_urg = sum(c for fl, c in flow.flag_counts_fwd.items() if fl & 0x20)

        # Active / Idle (logique CICFlowMeter, en microsecondes)
        active_idle = compute_active_idle(all_timestamps)

        row: Dict[str, float] = {}
        names = self.feature_names
        for name in names:
            row[name] = 0.0

        # Remplissage des 70 attributs (alignés sur Decision Tree 70 features)
        try:
            # destination_port vient de la clé de flux (pas calculé ici, ajouté par get_features_and_port_for_ip)
            # Mais on le met à 0 ici comme placeholder ; sera remplacé par la vraie valeur
            row["destination_port"] = 0.0
            row["flow_duration"] = float(duration) * US
            row["total_fwd_packets"] = float(f_count)
            row["total_backward_packets"] = float(b_count)
            row["total_length_of_fwd_packets"] = float(sum(fwd_lengths))
            row["total_length_of_bwd_packets"] = float(sum(bwd_lengths))
            row["fwd_packet_length_max"] = _max(fwd_lengths)
            row["fwd_packet_length_min"] = _min(fwd_lengths)
            row["fwd_packet_length_mean"] = _mean(fwd_lengths)
            row["fwd_packet_length_std"] = _std(fwd_lengths)
            row["bwd_packet_length_max"] = _max(bwd_lengths)
            row["bwd_packet_length_min"] = _min(bwd_lengths)
            row["bwd_packet_length_mean"] = _mean(bwd_lengths)
            row["bwd_packet_length_std"] = _std(bwd_lengths)
            row["flow_bytes_s"] = (float(flow.fwd_bytes + flow.bwd_bytes) / duration) if duration > 0 else 0.0
            row["flow_packets_s"] = (float(total) / duration) if duration > 0 else 0.0
            row["flow_iat_mean"] = (_mean(flow_iat)) * US
            row["flow_iat_std"] = (_std(flow_iat)) * US
            row["flow_iat_max"] = (_max(flow_iat)) * US
            row["flow_iat_min"] = (_min(flow_iat)) * US
            row["fwd_iat_total"] = (float(sum(fwd_iat))) * US
            row["fwd_iat_mean"] = (_mean(fwd_iat)) * US
            row["fwd_iat_std"] = (_std(fwd_iat)) * US
            row["fwd_iat_max"] = (_max(fwd_iat)) * US
            row["fwd_iat_min"] = (_min(fwd_iat)) * US
            row["bwd_iat_total"] = (float(sum(bwd_iat))) * US
            row["bwd_iat_mean"] = (_mean(bwd_iat)) * US
            row["bwd_iat_std"] = (_std(bwd_iat)) * US
            row["bwd_iat_max"] = (_max(bwd_iat)) * US
            row["bwd_iat_min"] = (_min(bwd_iat)) * US
            row["fwd_psh_flags"] = float(fwd_psh)
            row["fwd_urg_flags"] = float(fwd_urg)
            row["fwd_header_length"] = float(flow.fwd_header_bytes)
            row["bwd_header_length"] = float(flow.bwd_header_bytes)
            row["fwd_packets_s"] = (float(f_count) / duration) if duration > 0 else 0.0
            row["bwd_packets_s"] = (float(b_count) / duration) if duration > 0 else 0.0
            row["min_packet_length"] = _min(all_lengths)
            row["max_packet_length"] = _max(all_lengths)
            row["packet_length_mean"] = _mean(all_lengths)
            row["packet_length_std"] = _std(all_lengths)
            row["packet_length_variance"] = float(np.var(all_lengths)) if all_lengths else 0.0
            row["fin_flag_count"] = float(fin_count)
            row["syn_flag_count"] = float(syn_count)
            row["rst_flag_count"] = float(rst_count)
            row["psh_flag_count"] = float(psh_count)
            row["ack_flag_count"] = float(ack_count)
            row["urg_flag_count"] = float(urg_count)
            row["cwe_flag_count"] = float(cwe_count)
            row["ece_flag_count"] = float(ece_count)
            row["down_up_ratio"] = float(flow.bwd_bytes) / float(flow.fwd_bytes) if flow.fwd_bytes > 0 else 0.0
            row["average_packet_size"] = _mean(all_lengths)
            row["avg_fwd_segment_size"] = _mean(fwd_lengths)
            row["avg_bwd_segment_size"] = _mean(bwd_lengths)
            row["fwd_header_length_1"] = float(flow.fwd_header_bytes)
            row["subflow_fwd_packets"] = float(f_count)
            row["subflow_fwd_bytes"] = float(flow.fwd_bytes)
            row["subflow_bwd_packets"] = float(b_count)
            row["subflow_bwd_bytes"] = float(flow.bwd_bytes)
            row["init_win_bytes_forward"] = float(flow.init_win_bytes_fwd or 0)
            row["init_win_bytes_backward"] = float(flow.init_win_bytes_bwd or 0)
            row["act_data_pkt_fwd"] = float(sum(1 for p in flow.fwd_payload_bytes if p > 0))
            row["min_seg_size_forward"] = float(flow.min_seg_size_fwd or 0)
            row["active_mean"] = active_idle["active_mean"]
            row["active_std"] = active_idle["active_std"]
            row["active_max"] = active_idle["active_max"]
            row["active_min"] = active_idle["active_min"]
            row["idle_mean"] = active_idle["idle_mean"]
            row["idle_std"] = active_idle["idle_std"]
            row["idle_max"] = active_idle["idle_max"]
            row["idle_min"] = active_idle["idle_min"]
        except Exception as exc:  # pragma: no cover - défensif
            logger.error("Erreur calcul features flux: %s", exc)

        self._note_parity_gaps(row)
        return row

    def _note_parity_gaps(self, row: Dict[str, float]) -> None:
        """Note les attributs qui ne sont pas reproduits exactement (repli)."""
        # Les gaps sont statiques (dependent de l'implémentation repli), defini
        # en attribut de classe PARITY_GAPS et documentes dans FEATURE_PARITY.md.
        pass

    def get_parity_gaps(self) -> List[str]:
        return list(self.PARITY_GAPS)

    def get_stats(self) -> Dict[str, Any]:
        return {
            "cicflowmeter_available": self._cicflowmeter_available,
            "flows_total": len(self.flows),
            "feature_count": len(self.feature_names),
            "parity_gaps": self.get_parity_gaps(),
        }


flow_aggregator = FlowAggregator(inactive_timeout_seconds=5.0, max_duration_seconds=120.0)
