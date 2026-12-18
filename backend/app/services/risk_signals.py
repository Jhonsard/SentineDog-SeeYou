"""
Signaux de risque pour le pipeline Score de risque (Phase 2).

Chaque signaleur retourne un RiskSignal : score s dans [0, 1] + explication textuelle.
Un signaleur indisponible retourne available=False ; le RiskScorer renormalise
sur les signaux presentes.
"""
from __future__ import annotations

import time
import logging
from dataclasses import dataclass
from typing import Optional
from collections import defaultdict, deque

from app.core.config import settings
from app.core.dependencies import SessionLocal
from app.db.models import Alert, BlockedRule
from app.engine.anomaly_detection.state_store import state_store
from app.engine.anomaly_detection.baseline_profiler import baseline_profiler

logger = logging.getLogger("ids_ips.risk_signals")


@dataclass
class RiskSignal:
    name: str
    score: float  # 0.0 - 1.0
    explanation: str
    available: bool = True

    def clamped(self) -> float:
        return max(0.0, min(1.0, self.score))


# ---------------------------------------------------------------------------
# a. Heuristiques (PacketProcessor : scan de ports, SYN flood, ICMP, payload)
# ---------------------------------------------------------------------------

def heuristic_signal(
    features: dict,
    scanned_ports_count: int = 0,
    syn_count: int = 0,
    icmp_count: int = 0,
    payload_suspicious: bool = False,
) -> RiskSignal:
    """
    Agrège les détections heuristiques du processeur en un seul signal [0,1].
    Ne déclenche aucun blocage : il émet uniquement un signal.
    """
    parts: list[str] = []
    score = 0.0

    if scanned_ports_count > 0:
        # Nombre de ports distincts scannes, normalise sur seuil 20
        s = min(scanned_ports_count / 20.0, 1.0)
        score = max(score, s)
        parts.append(f"scan_de_ports({scanned_ports_count} ports, s={s:.2f})")

    if syn_count > 0:
        s = min(syn_count / 100.0, 1.0)
        score = max(score, s)
        parts.append(f"syn_flood({syn_count} SYN, s={s:.2f})")

    if icmp_count > 0:
        s = min(icmp_count / 50.0, 1.0)
        score = max(score, s)
        parts.append(f"icmp_flood({icmp_count} ICMP, s={s:.2f})")

    if payload_suspicious:
        score = max(score, 0.8)
        parts.append("payload_suspect(s=0.80)")

    explanation = "; ".join(parts) if parts else "trafic_heuristique_normal"
    return RiskSignal(name="heuristiques", score=score, explanation=explanation, available=True)


# ---------------------------------------------------------------------------
# b. Baseline comportementale (Z-score par IP via anomaly_detection)
# ---------------------------------------------------------------------------

def baseline_signal(ip: str) -> RiskSignal:
    """
    Calcule un signal d'anomalie comportementale a partir des baselines Z-score
    apprises par IP (volume, debit, ports distincts, protocoles, heure).
    Retourne available=False si pas assez d'echantillons (periode de chauffe).
    """
    indicators = []

    # Debit de paquets
    pps_state = state_store.get_state(ip)
    if pps_state:
        pps = pps_state.get("packets_per_second", 0.0)
        # On utilise le baseline profiler pour le Z-score si assez d'echantillons
        # baseline_profiler.is_anomaly renvoie False si < min_samples (chauffe)
        stats = baseline_profiler.get_baseline_stats(ip, "packet_rate")
        if stats and stats.get("sample_count", 0) >= baseline_profiler._min_samples:
            z = abs(pps - stats["mean"]) / stats["std"] if stats["std"] > 0 else 0.0
            s = min(z / 3.0, 1.0)  # Z-score 3 => s=1.0
            score_pps = s
            indicators.append(f"debit_paquets(z={z:.1f}, s={score_pps:.2f})")
        else:
            # Periode de chauffe : pas de signal fiable
            pass

    # Entropie des ports
    port_entropy = pps_state.get("port_entropy", 0.0) if pps_state else 0.0
    stats_ent = baseline_profiler.get_baseline_stats(ip, "port_entropy")
    if stats_ent and stats_ent.get("sample_count", 0) >= baseline_profiler._min_samples:
        z = abs(port_entropy - stats_ent["mean"]) / stats_ent["std"] if stats_ent["std"] > 0 else 0.0
        s = min(z / 3.0, 1.0)
        indicators.append(f"entropie_ports(z={z:.1f}, s={s:.2f})")

    score = max([float(i.split("s=")[1].rstrip("}")) for i in indicators] or [0.0])
    explanation = "; ".join(indicators) if indicators else "baseline_en_chauffe"
    available = len(indicators) > 0

    return RiskSignal(name="baseline", score=score, explanation=explanation, available=available)


# ---------------------------------------------------------------------------
# c. Classifieur : p_attaque de l'observateur (stub Phase 3)
# ---------------------------------------------------------------------------

def classifier_signal(p_attaque: Optional[float] = None) -> RiskSignal:
    """
    Signaleur classifieur. p_attaque vient de l'observateur (Phase 3, dqn_online).
    En attendant les artefacts, retourne available=False si p_attaque est None.
    """
    if p_attaque is None:
        return RiskSignal(
            name="classifieur",
            score=0.0,
            explanation="observateur_indisponible",
            available=False,
        )
    s = max(0.0, min(1.0, float(p_attaque)))
    return RiskSignal(
        name="classifieur",
        score=s,
        explanation=f"p_attaque={s:.2f}",
        available=True,
    )


# ---------------------------------------------------------------------------
# e. Contexte : reputation IP + sensibilité cible
# ---------------------------------------------------------------------------

def _recent_alerts_count(db, ip: str, window_seconds: int) -> int:
    since = time.time() - window_seconds
    try:
        from datetime import datetime, timezone
        since_dt = datetime.fromtimestamp(since, tz=timezone.utc)
        return (
            db.query(Alert)
            .filter(Alert.source_ip == ip)
            .filter(Alert.timestamp >= since_dt)
            .count()
        )
    except Exception:
        return 0


def _recent_blocks_count(db, ip: str, window_seconds: int) -> int:
    since = time.time() - window_seconds
    try:
        from datetime import datetime, timezone
        since_dt = datetime.fromtimestamp(since, tz=timezone.utc)
        return (
            db.query(BlockedRule)
            .filter(BlockedRule.ip_address == ip)
            .filter(BlockedRule.status.in_(("ACTIVE", "PENDING")))
            .filter(BlockedRule.created_at >= since_dt)
            .count()
        )
    except Exception:
        return 0


def context_signal(ip: str, dest_ip: Optional[str] = None, dest_port: Optional[int] = None) -> RiskSignal:
    """
    Signal de contexte : reputation de l'IP (alertes/blocages sur fenêtre
    glissante) et sensibilite de la cible (hosts/ports critiques configures).
    """
    window = int(getattr(settings, "REPUTATION_WINDOW_SECONDS", 3600))
    parts: list[str] = []
    score = 0.0

    with SessionLocal() as db:
        alert_count = _recent_alerts_count(db, ip, window)
        block_count = _recent_blocks_count(db, ip, window)

    # Reputation : nombre d'alertes recentes normalise
    if alert_count > 0:
        s_rep = min(alert_count / 10.0, 1.0)
        score = max(score, s_rep)
        parts.append(f"alertes_recentes({alert_count}, s={s_rep:.2f})")

    # Reputation : blocages recents
    if block_count > 0:
        s_blk = min(block_count / 5.0, 1.0)
        score = max(score, s_blk)
        parts.append(f"blocages_recentes({block_count}, s={s_blk:.2f})")

    # Sensibilite cible
    critical_hosts = list(getattr(settings, "CRITICAL_HOSTS", []))
    critical_ports = list(getattr(settings, "CRITICAL_PORTS", []))
    target_sensitive = False
    if dest_ip and dest_ip in critical_hosts:
        target_sensitive = True
        parts.append("cible_critique(host)")
    if dest_port and dest_port in critical_ports:
        target_sensitive = True
        parts.append(f"port_critique({dest_port})")

    if target_sensitive:
        score = max(score, 0.5)
        parts.append("sensibilite_cible(s=0.50)")

    explanation = "; ".join(parts) if parts else "contexte_neutre"
    return RiskSignal(name="contexte", score=score, explanation=explanation, available=True)