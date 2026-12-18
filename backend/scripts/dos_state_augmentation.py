#!/usr/bin/env python3
"""Couche 1 — State Augmentation pour la resilience aux DoS (module d'extension).

NE MODIFIE PAS le back-end. Ce module fournit des agregats contextuels
("pressure features") calcules en ligne, a la maniere de l'agregateur de flux
du back-end (fenetre glissante de paquets par source IP), pour enrichir l'etat
soumis au DQN.

Fonctionnalites :
  - Compteur de paquets par IP source sur une fenetre glissante (rate) ;
  - Debit global (paquets/s) et debit de paquets SYN (SYN/s) ;
  - Nombre de flux actifs / connexions semi-ouvertes (SYN sans ACK) ;
  - Entropie de distribution des IP sources (degre de distribution) ;
  - Ratio SYN / total (signature de SYN flood).

Ces agregats sont concus pour etre :
  - soit concatenes a l'etat 79D (state augmentation amont) -> etat 79+K ;
  - soit evalues seuls par la Safety Guard (couche 3).

Le module est autonome (aucun import back-end) et thread-safe.

Usage :
    from scripts.dos_state_augmentation import PressureMonitor, PressureVector

    mon = PressureMonitor(window_s=5.0)
    mon.observe(src_ip="1.2.3.4", is_syn=True, n_bytes=40, n_packets=1)
    vec = mon.snapshot()           # PressureVector
    extra = vec.to_array()         # np.ndarray (K,) pour enrichir l'etat
"""
from __future__ import annotations

import math
import threading
import time
from collections import defaultdict, deque
from dataclasses import dataclass, field
from typing import Any

import numpy as np

# Fenetre glissante par defaut (secondes) : capture la dynamique volumétrique
DEFAULT_WINDOW_S = 5.0


@dataclass
class PressureVector:
    """Vecteur de pression (agregats contextuels) a un instant t."""
    packets_per_s: float          # debit global paquets/s
    syn_per_s: float              # debit SYN/s
    syn_ratio: float              # part des SYN dans le trafic
    distinct_sources: int         # nb de sources IP distinctes
    flows_active: int             # nb de flux/proxy actifs
    half_open: int                # connexions semi-ouvertes (SYN sans ACK)
    src_entropy: float            # entropie de Shannon des IP sources (bits)

    def to_array(self) -> np.ndarray:
        """Retourne les agregats en float32 (ordre stable, pour concat/DQN)."""
        return np.asarray([
            self.packets_per_s,
            self.syn_per_s,
            self.syn_ratio,
            float(self.distinct_sources),
            float(self.flows_active),
            float(self.half_open),
            self.src_entropy,
        ], dtype=np.float32)

    def as_dict(self) -> dict[str, float]:
        return {
            "packets_per_s": round(self.packets_per_s, 3),
            "syn_per_s": round(self.syn_per_s, 3),
            "syn_ratio": round(self.syn_ratio, 4),
            "distinct_sources": self.distinct_sources,
            "flows_active": self.flows_active,
            "half_open": self.half_open,
            "src_entropy": round(self.src_entropy, 4),
        }


class PressureMonitor:
    """Moniteur de pression réseau sur fenetre glissante (thread-safe).

    A l'image de FlowAggregator (back-end), on observe des paquets et on
    maintient une fenetre glissante par source IP pour calculer des debits et
    des compteurs de connexions semi-ouvertes.
    """

    def __init__(self, window_s: float = DEFAULT_WINDOW_S, max_events: int = 200_000):
        if window_s <= 0:
            raise ValueError("window_s doit etre > 0")
        self.window_s = float(window_s)
        self.max_events = int(max_events)

        self._lock = threading.RLock()
        # (timestamp, src_ip, is_syn, is_ack, n_packets)
        self._events: deque[tuple[float, str, bool, bool, int]] = deque()
        # Compteurs par source : paquets, SYN, ACK dans la fenetre courante.
        self._pkt_by_src: dict[str, int] = defaultdict(int)
        self._syn_by_src: dict[str, int] = defaultdict(int)
        self._ack_by_src: dict[str, int] = defaultdict(int)
        self._syn_seen_src: set[str] = set()
        self._ack_seen_src: set[str] = set()

    # ------------------------------------------------------------------ ingestion

    def observe(
        self,
        src_ip: str,
        *,
        is_syn: bool = False,
        is_ack: bool = False,
        n_bytes: int = 0,
        n_packets: int = 1,
        timestamp: float | None = None,
    ) -> None:
        """Enregistre un paquet (ou un lot) pour une source IP."""
        ts = time.time() if timestamp is None else float(timestamp)
        with self._lock:
            self._events.append((ts, src_ip, bool(is_syn), bool(is_ack), int(n_packets)))
            self._pkt_by_src[src_ip] += int(n_packets)
            if is_syn:
                self._syn_by_src[src_ip] += 1
                self._syn_seen_src.add(src_ip)
            if is_ack:
                self._ack_by_src[src_ip] += 1
                self._ack_seen_src.add(src_ip)
            self._evict(ts)
            if len(self._events) > self.max_events:
                # borne de securite : retire les plus anciens evenements
                excess = len(self._events) - self.max_events
                for _ in range(excess):
                    self._events.popleft()
                self._recompute_counts()

    def _evict(self, now: float) -> None:
        """Retire les evenements hors fenetre glissante."""
        cutoff = now - self.window_s
        while self._events and self._events[0][0] < cutoff:
            _, src, is_syn, is_ack, n = self._events.popleft()
            self._pkt_by_src[src] = max(0, self._pkt_by_src[src] - n)
            if is_syn:
                self._syn_by_src[src] = max(0, self._syn_by_src[src] - 1)
                if self._syn_by_src[src] == 0:
                    self._syn_seen_src.discard(src)
            if is_ack:
                self._ack_by_src[src] = max(0, self._ack_by_src[src] - 1)
                if self._ack_by_src[src] == 0:
                    self._ack_seen_src.discard(src)
            if self._pkt_by_src[src] == 0:
                self._pkt_by_src.pop(src, None)

    def _recompute_counts(self) -> None:
        """Recalcule les compteurs par source (apres troncature de securite)."""
        self._pkt_by_src.clear()
        self._syn_by_src.clear()
        self._ack_by_src.clear()
        self._syn_seen_src.clear()
        self._ack_seen_src.clear()
        for _, src, is_syn, is_ack, n in self._events:
            self._pkt_by_src[src] += n
            if is_syn:
                self._syn_by_src[src] += 1
                self._syn_seen_src.add(src)
            if is_ack:
                self._ack_by_src[src] += 1
                self._ack_seen_src.add(src)

    # ------------------------------------------------------------------ snapshot

    def snapshot(self, now: float | None = None) -> PressureVector:
        """Calcule le vecteur de pression courant."""
        ts = time.time() if now is None else float(now)
        with self._lock:
            self._evict(ts)
            total_packets = sum(self._pkt_by_src.values())
            total_syn = sum(self._syn_by_src.values())
            distinct = len(self._pkt_by_src)
            half_open = len(self._syn_seen_src - self._ack_seen_src)
            # proxy de flux actifs : nb de sources distinctes (1 flux ~ 1 source)
            flows_active = distinct

            packets_per_s = total_packets / self.window_s
            syn_per_s = total_syn / self.window_s
            syn_ratio = (total_syn / total_packets) if total_packets > 0 else 0.0

            # entropie de Shannon des IP sources (bits)
            if distinct > 0 and total_packets > 0:
                counts = np.asarray(list(self._pkt_by_src.values()), dtype=np.float64)
                probs = counts / counts.sum()
                src_entropy = float(-(probs * np.log2(probs)).sum())
            else:
                src_entropy = 0.0

            return PressureVector(
                packets_per_s=float(packets_per_s),
                syn_per_s=float(syn_per_s),
                syn_ratio=float(syn_ratio),
                distinct_sources=int(distinct),
                flows_active=int(flows_active),
                half_open=int(half_open),
                src_entropy=float(src_entropy),
            )

    def reset(self) -> None:
        """Vide l'etat (utile entre deux campagnes de simulation)."""
        with self._lock:
            self._events.clear()
            self._pkt_by_src.clear()
            self._syn_by_src.clear()
            self._ack_by_src.clear()
            self._syn_seen_src.clear()
            self._ack_seen_src.clear()


if __name__ == "__main__":
    # Auto-demo : un SYN flood doit faire monter packets_per_s / syn_ratio / half_open
    import json

    mon = PressureMonitor(window_s=2.0)
    now = time.time()
    # 1) trafic normal : few packets, handshake complet
    for _ in range(10):
        mon.observe("10.0.0.1", is_syn=True, timestamp=now)
        mon.observe("10.0.0.1", is_ack=True, timestamp=now)
        mon.observe("10.0.0.1", is_ack=True, timestamp=now + 0.01)
    v_normal = mon.snapshot(now + 0.02)
    print("NORMAL   :", json.dumps(v_normal.as_dict()))

    # 2) SYN flood depuis 1 source : pas d'ACK -> half_open explose
    mon.reset()
    now = time.time()
    for _ in range(5000):
        mon.observe("6.6.6.6", is_syn=True, timestamp=now)
    v_flood = mon.snapshot(now + 0.001)
    print("SYN FLOOD:", json.dumps(v_flood.as_dict()))