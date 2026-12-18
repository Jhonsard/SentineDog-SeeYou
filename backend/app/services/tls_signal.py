"""
Empreinte TLS/JA3 (Phase 4).

Extrait l'empreinte JA3 d'un ClientHello TLS (Scapy) et la convertit en un
signal de risque [0,1] pour le RiskScorer.

JA3 (standard) : MD5 de la chaine
    {version TLS},{cipher suites},{extensions},{elliptic curves},{point formats}
Chaque liste est separée par des tirets.

Si le paquet n'est pas un ClientHello TLS (pas de port 443, pas de handshake,
ou echec de parsing), le signal est indisponible (available=False).
Une empreinte inconnue (hors allowlist) se voit assigner JA3_UNKNOWN_SCORE.
"""
from __future__ import annotations

import hashlib
import logging
from typing import Optional, Tuple

from scapy.layers.inet import TCP, IP
import scapy.all as scapy

from app.core.config import settings

logger = logging.getLogger("ids_ips.tls_signal")

# Types d'extension TLS utiles au JA3.
EXT_SUPPORTED_GROUPS = 10   # elliptic curves
EXT_EC_POINT_FORMATS = 11   # elliptic curve point formats


def _parse_client_hello(payload: bytes) -> Optional[Tuple[str, str, str, str, str]]:
    """
    Parse un ClientHello TLS et retourne
    (version, cipher_suites, extensions, elliptic_curves, point_formats)
    ou None si ce n'est pas un ClientHello valide.
    """
    if len(payload) < 2:
        return None
    if payload[0] != 0x16:  # Handshake
        return None

    # Skip content type (1) + version (2) + length (2) = 5
    if len(payload) < 5:
        return None
    handshake_type = payload[5]
    if handshake_type != 0x01:  # ClientHello
        return None

    hs_len = int.from_bytes(payload[6:9], "big")
    body = payload[9:9 + hs_len]
    if len(body) < 2:
        return None

    # Version (2 octets)
    version = int.from_bytes(body[0:2], "big")
    pos = 2

    # Random (32)
    if len(body) < pos + 32:
        return None
    pos += 32

    # Session ID
    if len(body) < pos + 1:
        return None
    sid_len = body[pos]
    pos += 1 + sid_len

    # Cipher suites
    if len(body) < pos + 2:
        return None
    cs_len = int.from_bytes(body[pos:pos + 2], "big")
    pos += 2
    ciphers = []
    for i in range(0, cs_len, 2):
        if pos + i + 2 > len(body):
            break
        ciphers.append(str(int.from_bytes(body[pos + i:pos + i + 2], "big")))
    pos += cs_len

    # Compression methods
    if len(body) < pos + 1:
        return None
    comp_len = body[pos]
    pos += 1 + comp_len

    # Extensions
    if len(body) < pos + 2:
        ext_str = ""
        curves_str = ""
        point_fmts_str = ""
    else:
        ext_len = int.from_bytes(body[pos:pos + 2], "big")
        pos += 2
        ext_end = pos + ext_len
        extensions = []
        curves = []
        point_formats = []
        while pos + 4 <= ext_end:
            ext_type = int.from_bytes(body[pos:pos + 2], "big")
            ext_len2 = int.from_bytes(body[pos + 2:pos + 4], "big")
            pos += 4
            ext_data = body[pos:pos + ext_len2]
            pos += ext_len2
            extensions.append(str(ext_type))
            if ext_type == EXT_SUPPORTED_GROUPS and len(ext_data) >= 2:
                n_curves = int.from_bytes(ext_data[0:2], "big")
                for i in range(0, n_curves * 2, 2):
                    if i + 2 <= len(ext_data):
                        curves.append(str(int.from_bytes(ext_data[i:i + 2], "big")))
            elif ext_type == EXT_EC_POINT_FORMATS and len(ext_data) >= 1:
                n_fmts = ext_data[0]
                for i in range(1, 1 + n_fmts):
                    if i < len(ext_data):
                        point_formats.append(str(ext_data[i]))
        ext_str = "-".join(extensions)
        curves_str = "-".join(curves)
        point_fmts_str = "-".join(point_formats)

    return (
        str(version),
        "-".join(ciphers),
        ext_str,
        curves_str,
        point_fmts_str,
    )


def ja3_hash(version: str, ciphers: str, extensions: str, curves: str, point_formats: str) -> str:
    """Calcule le hash JA3 (MD5) de la chaine standard."""
    chain = f"{version},{ciphers},{extensions},{curves},{point_formats}"
    return hashlib.md5(chain.encode("utf-8")).hexdigest()


def _is_tls_client_hello(pkt) -> bool:
    """Verifie rapidement si pkt contient un ClientHello TLS (port 443 + handshake 0x01)."""
    if not pkt.haslayer(TCP):
        return False
    tcp = pkt[TCP]
    if tcp.dport != 443 and tcp.sport != 443:
        return False
    if not tcp.payload:
        return False
    try:
        raw = bytes(tcp.payload)
    except Exception:
        return False
    return len(raw) >= 9 and raw[0] == 0x16 and raw[5] == 0x01


def ja3_signal_from_packet(pkt) -> "RiskSignal":
    """
    Construit un RiskSignal JA3 depuis un paquet Scapy.
    Retourne available=False si ce n'est pas un ClientHello TLS exploitable.
    """
    from app.services.risk_signals import RiskSignal

    if not _is_tls_client_hello(pkt):
        return RiskSignal(name="ja3", score=0.0, explanation="pas_de_clienthello_tls", available=False)

    try:
        raw = bytes(pkt[TCP].payload)
    except Exception:
        return RiskSignal(name="ja3", score=0.0, explanation="payload_illisible", available=False)

    parsed = _parse_client_hello(raw)
    if parsed is None:
        return RiskSignal(name="ja3", score=0.0, explanation="echec_parsing_tls", available=False)

    version, ciphers, extensions, curves, point_formats = parsed
    digest = ja3_hash(version, ciphers, extensions, curves, point_formats)

    allowlist = list(getattr(settings, "JA3_ALLOWLIST", []))
    if digest in allowlist:
        return RiskSignal(
            name="ja3",
            score=0.0,
            explanation=f"ja3_connu({digest[:12]}...)",
            available=True,
        )

    unknown_score = float(getattr(settings, "JA3_UNKNOWN_SCORE", 0.6))
    return RiskSignal(
        name="ja3",
        score=unknown_score,
        explanation=f"ja3_inconnu({digest[:12]}...)",
        available=True,
    )


def ja3_signal_from_hash(digest: str) -> "RiskSignal":
    """
    Construit un RiskSignal JA3 a partir d'un empreinte dejà calculee
    (utile pour les tests ou l'integration depuis un flux enregistre).
    """
    from app.services.risk_signals import RiskSignal

    allowlist = list(getattr(settings, "JA3_ALLOWLIST", []))
    if digest in allowlist:
        return RiskSignal(name="ja3", score=0.0, explanation="ja3_connu", available=True)
    unknown_score = float(getattr(settings, "JA3_UNKNOWN_SCORE", 0.6))
    return RiskSignal(
        name="ja3",
        score=unknown_score,
        explanation=f"ja3_inconnu({digest[:12]}...)",
        available=True,
    )