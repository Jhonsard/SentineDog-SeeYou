import asyncio
import time
import logging
import re
import json
from urllib.parse import unquote
from collections import defaultdict, deque
from typing import Dict, Any, Optional, Callable, Set
from scapy.layers.inet import IP, TCP, UDP, ICMP
from scapy.layers.l2 import Ether
import scapy.all as scapy
from app.core.config import settings
from app.engine.queue_manager import PacketQueueManager
from app.engine.firewall import firewall_manager

_PROTO = {"TCP": 6, "UDP": 17, "ICMP": 1}

from app.services.risk_signals import (
    RiskSignal, heuristic_signal, baseline_signal, context_signal,
)
from app.services.risk_scorer import RiskScorer
from app.services.decision_engine import DecisionEngine
from app.services.tls_signal import ja3_signal_from_packet
from app.services.flow_aggregator import flow_aggregator
from app.services.risk_signals import classifier_signal
from app.services.critical_trigger import critical_trigger
from app.services.mitigation_service import mitigation_service

from app.ml.tree_runtime import tree_runtime

logger = logging.getLogger("ids_ips.processor")

SQLI_PATTERNS = [
    re.compile(r"union\s+select", re.IGNORECASE),
    re.compile(r"or\s+1\s*=\s*1", re.IGNORECASE),
    re.compile(r"select\s+.+\s+from", re.IGNORECASE),
]

XSS_PATTERNS = [
    re.compile(r"<script\b[^<]*(?:(?!<\/script>)<[^<]*)*<\/script>", re.IGNORECASE),
    re.compile(r"javascript\s*:", re.IGNORECASE),
]

RCE_PATTERNS = [
    re.compile(r"bin\/(?:sh|bash)", re.IGNORECASE),
    re.compile(r"cmd\.exe", re.IGNORECASE),
]

ATTACK_MATRIX: Dict[int, Dict[str, str]] = {
    1: {"name": "Reconnaissance passive", "severity": "normal"},
    2: {"name": "Reconnaissance active", "severity": "warning"},
    3: {"name": "Collecte d'informations (Information Gathering)", "severity": "normal"},
    4: {"name": "Découverte des hôtes", "severity": "normal"},
    5: {"name": "Scan ICMP (Ping Sweep)", "severity": "warning"},
    6: {"name": "Scan ARP", "severity": "warning"},
    7: {"name": "Scan de ports TCP", "severity": "warning"},
    8: {"name": "Scan de ports UDP", "severity": "warning"},
    9: {"name": "Scan SYN", "severity": "warning"},
    10: {"name": "Scan ACK", "severity": "normal"},
    11: {"name": "Scan FIN", "severity": "warning"},
    12: {"name": "Scan NULL", "severity": "critique"},
    13: {"name": "Scan XMAS", "severity": "critique"},
    14: {"name": "Détection des services", "severity": "normal"},
    15: {"name": "Détection des versions", "severity": "normal"},
    16: {"name": "Détection du système d'exploitation", "severity": "warning"},
    17: {"name": "Énumération DNS", "severity": "normal"},
    18: {"name": "Énumération SMB", "severity": "warning"},
    19: {"name": "Énumération SNMP", "severity": "critique"},
    20: {"name": "Énumération LDAP", "severity": "warning"},
    21: {"name": "Énumération NetBIOS", "severity": "normal"},
    22: {"name": "Énumération NFS", "severity": "warning"},
    23: {"name": "Énumération RPC", "severity": "normal"},
    24: {"name": "Énumération FTP", "severity": "normal"},
    25: {"name": "Énumération SSH", "severity": "normal"},
    26: {"name": "Énumération HTTP", "severity": "normal"},
    27: {"name": "Énumération SMTP", "severity": "normal"},
    28: {"name": "Énumération des utilisateurs", "severity": "warning"},
    29: {"name": "Énumération des partages réseau", "severity": "warning"},
    30: {"name": "Analyse des vulnérabilités", "severity": "warning"},
    31: {"name": "Validation des vulnérabilités", "severity": "warning"},
    32: {"name": "Exploitation de vulnérabilités", "severity": "critique"},
    33: {"name": "Exploitation locale", "severity": "critique"},
    34: {"name": "Exploitation à distance", "severity": "tres_critique"},
    35: {"name": "Attaque par force brute", "severity": "critique"},
    36: {"name": "Attaque par dictionnaire", "severity": "critique"},
    37: {"name": "Password Spraying", "severity": "critique"},
    38: {"name": "Credential Stuffing", "severity": "critique"},
    39: {"name": "Capture d'identifiants", "severity": "critique"},
    40: {"name": "Vol de mots de passe", "severity": "tres_critique"},
    41: {"name": "Escalade de privilèges", "severity": "tres_critique"},
    42: {"name": "Mouvement latéral", "severity": "tres_critique"},
    43: {"name": "Persistance", "severity": "tres_critique"},
    44: {"name": "Exfiltration de données", "severity": "tres_critique"},
    45: {"name": "Effacement des traces", "severity": "tres_critique"},
    46: {"name": "Sniffing", "severity": "critique"},
    47: {"name": "Spoofing IP", "severity": "critique"},
    48: {"name": "Spoofing ARP", "severity": "critique"},
    49: {"name": "Spoofing DNS", "severity": "critique"},
    50: {"name": "Spoofing MAC", "severity": "warning"},
    51: {"name": "Attaque Man-in-the-Middle (MITM)", "severity": "tres_critique"},
    52: {"name": "Empoisonnement ARP (ARP Poisoning)", "severity": "critique"},
    53: {"name": "Empoisonnement DNS (DNS Poisoning)", "severity": "critique"},
    54: {"name": "Détournement de session (Session Hijacking)", "severity": "tres_critique"},
    55: {"name": "Rejeu de paquets (Replay Attack)", "severity": "critique"},
    56: {"name": "Injection SQL (SQL Injection)", "severity": "tres_critique"},
    57: {"name": "Injection de commandes (Command Injection)", "severity": "tres_critique"},
    58: {"name": "Injection LDAP", "severity": "critique"},
    59: {"name": "Injection XPath", "severity": "critique"},
    60: {"name": "Injection XML", "severity": "critique"},
    61: {"name": "Injection NoSQL", "severity": "critique"},
    62: {"name": "Cross-Site Scripting (XSS)", "severity": "warning"},
    63: {"name": "Cross-Site Request Forgery (CSRF)", "severity": "warning"},
    64: {"name": "Inclusion de fichiers locaux (LFI)", "severity": "critique"},
    65: {"name": "Inclusion de fichiers distants (RFI)", "severity": "tres_critique"},
    66: {"name": "Traversée de répertoires (Directory Traversal)", "severity": "warning"},
    67: {"name": "Téléversement de fichiers malveillants", "severity": "tres_critique"},
    68: {"name": "Exécution de code à distance (RCE)", "severity": "tres_critique"},
    69: {"name": "Désérialisation non sécurisée", "severity": "critique"},
    70: {"name": "Contournement de l'authentification", "severity": "tres_critique"},
    71: {"name": "Contournement de l'autorisation", "severity": "critique"},
    72: {"name": "Détournement de cookies", "severity": "warning"},
    73: {"name": "Vol de session", "severity": "critique"},
    74: {"name": "Déni de service (DoS)", "severity": "critique"},
    75: {"name": "Déni de service distribué (DDoS)", "severity": "tres_critique"},
    76: {"name": "Attaque SYN Flood", "severity": "critique"},
    77: {"name": "Attaque UDP Flood", "severity": "critique"},
    78: {"name": "Attaque ICMP Flood", "severity": "critique"},
    79: {"name": "Attaque HTTP Flood", "severity": "critique"},
    80: {"name": "Attaque Slowloris", "severity": "critique"},
    81: {"name": "Attaque Smurf", "severity": "critique"},
    82: {"name": "Attaque Ping of Death", "severity": "tres_critique"},
    83: {"name": "Attaque Teardrop", "severity": "tres_critique"},
    84: {"name": "Attaque DNS Amplification", "severity": "critique"},
    85: {"name": "Attaque NTP Amplification", "severity": "critique"},
    86: {"name": "Attaque SSDP Amplification", "severity": "warning"},
    87: {"name": "Attaque DHCP Starvation", "severity": "critique"},
    88: {"name": "Rogue DHCP", "severity": "tres_critique"},
    89: {"name": "Rogue Access Point", "severity": "tres_critique"},
    90: {"name": "Evil Twin", "severity": "tres_critique"},
    91: {"name": "Déauthentification Wi-Fi", "severity": "critique"},
    92: {"name": "Cassage de clé WPA/WPA2", "severity": "critique"},
    93: {"name": "Capture de handshake Wi-Fi", "severity": "warning"},
    94: {"name": "Installation de porte dérobée (Backdoor)", "severity": "tres_critique"},
    95: {"name": "Déploiement de malware", "severity": "tres_critique"},
    96: {"name": "Déploiement de ransomware", "severity": "tres_critique"},
    97: {"name": "Déploiement de spyware", "severity": "critique"},
    98: {"name": "Déploiement de rootkit", "severity": "tres_critique"},
    99: {"name": "Contrôle à distance (Command and Control - C2)", "severity": "tres_critique"},
    100: {"name": "Sabotage ou destruction de données", "severity": "tres_critique"}
}

class PacketProcessor:
    def __init__(self, alert_callback: Callable[[Dict[str, Any]], Any]) -> None:
        self.alert_callback: Callable[[Dict[str, Any]], Any] = alert_callback

        # Structure glissante pour suivre TOUS les outils/événements génériques par IP
        # Format: self.generic_event_tracker[src_ip][attack_id] -> count (entier x)
        self.generic_event_tracker: Dict[str, Dict[int, int]] = defaultdict(lambda: defaultdict(int))

        # Anciens Trackers conservés pour compatibilité et comportements bas niveau
        self.port_scan_tracker: Dict[str, Dict[str, Any]] = defaultdict(lambda: {
            "scanned_ports": set(),
            "last_seen": time.time()
        })
        self.syn_flood_tracker: Dict[str, deque] = defaultdict(
            lambda: deque(maxlen=int(settings.ALERT_THRESHOLD_SYN_FLOOD * 2))
        )

        self.SYN_FLOOD_WINDOW_SECONDS: float = 1.0
        self.TRACKER_CLEANUP_INTERVAL: float = 60.0
        self.TRACKER_EXPIRY_SECONDS: float = 300.0
        self._is_running: bool = False
        self._circuit_open: bool = False
        self._consecutive_errors: int = 0
        self._MAX_CONSECUTIVE_ERRORS: int = 3
        self._circuit_open_since: float = 0.0
        self._CIRCUIT_TIMEOUT_SECONDS: float = 30.0
        self._cleanup_task: Optional[asyncio.Task] = None

        # Chantier D : Coalescence d'alertes
        # Clé : (src_ip, attack_id, dst_ip) -> {"count": int, "first_alert": alert_info, "timer": asyncio.Task}
        self._alert_coalesce: Dict[tuple, Dict[str, Any]] = {}
        self._coalesce_lock = asyncio.Lock()

        # Phase 2 - Flow evaluation & Risk scoring
        self.FLOW_EVAL_INTERVAL: float = 10.0
        self.AGENT_CACHE_TTL: float = 30.0
        self._agent_cache: Dict[str, Dict[str, Any]] = {}
        self.risk_scorer = RiskScorer()
        self.decision_engine = DecisionEngine()
        self._clock = time.time
        # Instrumentation flux (B5) : compteur et drapeau d'erreur unique
        self._flow_dump_count = 0
        self._flow_dump_error_logged = False

    def _extract_features(self, packet: scapy.Packet) -> Optional[Dict[str, Any]]:
        if not packet.haslayer(IP):
            return None

        ip_layer = packet[IP]
        # Un paquet capture possede toujours ihl/len (et dataofs/len pour les couches
        # hautes). Les paquets construits programmatiquement (simulation, tests
        # d'injection) ne les ont qu'une fois serialises : on materialise ces champs
        # en reparsant les octets de la couche IP, sinon ihl vaut None et le calcul
        # des longueurs leve un TypeError.
        if ip_layer.ihl is None or ip_layer.len is None:
            packet = IP(bytes(ip_layer))
            ip_layer = packet[IP]

        ihl = ip_layer.ihl * 4
        # Longueur au sens CICFlowMeter (jeu d'entrainement) : longueur IP totale.
        # Les 14 octets de l'en-tete Ethernet d'une trame capturee ne doivent PAS
        # etre ajoutes, sinon toutes les longueurs sont decalees de +14 par rapport
        # au modele. Ecart mesure en Phase 1 : 50,6 % des lignes d'entrainement ont
        # fwd_packet_length_max <= 40, ce qu'un pipeline ajoutant 14 ne peut pas produire.
        ip_total_len = ip_layer.len if ip_layer.len >= ihl else len(packet) - (
            14 if packet.haslayer(Ether) else 0
        )

        features: Dict[str, Any] = {
            "timestamp": time.time(),
            "source_ip": ip_layer.src,
            "destination_ip": ip_layer.dst,
            "ttl": ip_layer.ttl,
            "packet_length": ip_total_len,
            "tcp_window": None,
            "tcp_header_len": None,
            "protocol": "UNKNOWN",
            "source_port": None,
            "destination_port": None,
            "flags_int": 0,
            "flags_str": "",
            "payload": ""
        }

        if packet.haslayer(TCP):
            tcp_layer = packet[TCP]
            # Un paquet construit programmatiquement n'a pas encore dataofs/window :
            # on materialise l'en-tete TCP en reparsant ses octets.
            if tcp_layer.dataofs is None or tcp_layer.window is None:
                tcp_layer = TCP(bytes(tcp_layer))
            features["protocol"] = "TCP"
            features["source_port"] = tcp_layer.sport
            features["destination_port"] = tcp_layer.dport
            features["flags_int"] = int(tcp_layer.flags)
            features["flags_str"] = str(tcp_layer.flags)
            # TCP: max(0, ip_total_len - ihl - tcp_layer.dataofs * 4)
            features["payload_bytes"] = max(0, ip_total_len - ihl - tcp_layer.dataofs * 4)
            # Fenetre TCP brute (non mise a l'echelle) : c'est la valeur du jeu
            # d'entrainement (maximum observe 65535), pas la taille du paquet.
            features["tcp_window"] = int(tcp_layer.window)
            # Longueur de l'en-tete TCP en octets (20 a 60, options incluses).
            features["tcp_header_len"] = int(tcp_layer.dataofs) * 4
            if tcp_layer.payload:
                features["payload"] = str(tcp_layer.payload)
        elif packet.haslayer(UDP):
            udp_layer = packet[UDP]
            features["protocol"] = "UDP"
            features["source_port"] = udp_layer.sport
            features["destination_port"] = udp_layer.dport
            if udp_layer.payload:
                features["payload"] = str(udp_layer.payload)
        elif packet.haslayer(ICMP):
            features["protocol"] = "ICMP"

        return features

    def _trigger_matrix_alert(self, features: Dict[str, Any], attack_id: int, custom_desc: Optional[str] = None) -> None:
        """
        Générateur centralisé d'alertes basé sur la matrice des 100 attaques.
        Incrémente le compteur x de l'IP cible et transmet la structure complète.

        Chantier D : Coalescence d'alertes - regroupe les alertes identiques
        (même source_ip, attack_id, destination_ip) sur ALERT_COALESCE_WINDOW_SECONDS.
        """
        src_ip = features["source_ip"]
        dst_ip = features["destination_ip"]
        attack_info = ATTACK_MATRIX.get(attack_id, {"name": "Opération Inconnue", "severity": "normal"})

        # Incrémentation de x (Le nombre de requêtes faites par l'adresse IP x)
        self.generic_event_tracker[src_ip][attack_id] += 1
        current_count = self.generic_event_tracker[src_ip][attack_id]

        base_desc = custom_desc or f"Activité détectée : {attack_info['name']}"
        desc = base_desc + f" [Total occurrences pour cette IP: {current_count}]"

        alert_info = {
            "source_ip": src_ip,
            "destination_ip": dst_ip,
            "source_port": features["source_port"],
            "destination_port": features["destination_port"],
            "protocol": features["protocol"],
            "alert_type": attack_info["name"],
            "severity": attack_info["severity"],
            "description": desc,
            "event_count": current_count
        }

        # Coalescence : clé unique par (src_ip, attack_id, dst_ip)
        coalesce_window = getattr(settings, "ALERT_COALESCE_WINDOW_SECONDS", 10)
        if coalesce_window <= 0:
            # Coalescence désactivée : comportement original
            asyncio.create_task(self.alert_callback(alert_info))
            return

        key = (src_ip, attack_id, dst_ip)

        async def _coalesce_and_emit():
            async with self._coalesce_lock:
                entry = self._alert_coalesce.get(key)

                if entry is None:
                    # Première alerte pour cette clé : créer la ligne immédiatement.
                    # Le callback pose alert_info['id'] après l'INSERT.
                    asyncio.create_task(self.alert_callback(alert_info))

                    # Fin de fenêtre : UPDATE de la ligne créée (jamais un nouvel INSERT).
                    async def _flush():
                        await asyncio.sleep(coalesce_window)
                        async with self._coalesce_lock:
                            entry = self._alert_coalesce.pop(key, None)
                        if entry and entry["count"] > 1:
                            await self._update_coalesced_alert(entry, coalesce_window)

                    self._alert_coalesce[key] = {
                        "count": 1,
                        "first_alert": alert_info,
                        "base_desc": base_desc,
                        "last_ts": time.time(),
                        "timer": asyncio.create_task(_flush()),
                    }
                else:
                    # Alerte subséquente dans la fenêtre : incrémenter le compteur seulement
                    entry["count"] += 1
                    entry["last_ts"] = time.time()
                    # Ne pas émettre de nouvelle alerte, ne pas créer de nouvelle tâche

        asyncio.create_task(_coalesce_and_emit())

    async def _update_coalesced_alert(self, entry: Dict[str, Any], coalesce_window: int) -> None:
        """UPDATE de la ligne d'alerte initiale avec le cumul de la fenêtre.

        N'appelle jamais alert_callback (pas de second INSERT). Si l'id n'est
        pas encore posé (insertion en cours), réessaie un nombre borné de fois.
        """
        from datetime import datetime, timezone
        from app.core.dependencies import SessionLocal
        from app.db.models import Alert

        count = entry["count"]
        description = (
            f"{entry['base_desc']} [Total occurrences pour cette IP: {count} "
            f"(coalescé sur {coalesce_window}s)]"
        )[:500]
        last_ts = entry.get("last_ts", time.time())

        def _write(alert_id: int) -> bool:
            with SessionLocal() as db:
                db_alert = db.get(Alert, alert_id)
                if db_alert is None:
                    return False
                db_alert.event_count = count
                db_alert.description = description
                db_alert.timestamp = datetime.fromtimestamp(last_ts, tz=timezone.utc).replace(tzinfo=None)
                db.commit()
                return True

        for _attempt in range(5):
            alert_id = entry["first_alert"].get("id")
            if alert_id is not None:
                try:
                    ok = await asyncio.to_thread(_write, alert_id)
                    if ok:
                        logger.info(
                            "Coalescence: alerte #%s mise à jour (event_count=%d, fenêtre=%ds)",
                            alert_id, count, coalesce_window,
                        )
                    else:
                        logger.warning(
                            "Coalescence: alerte #%s introuvable en base, cumul %d ignoré",
                            alert_id, count,
                        )
                except Exception as exc:
                    logger.error("Coalescence: échec UPDATE alerte #%s: %s", alert_id, exc)
                return
            await asyncio.sleep(0.2)
        logger.warning(
            "Coalescence: id de l'alerte initiale indisponible après 5 essais, cumul %d non appliqué",
            count,
        )

    def _inspect_heuristics(self, features: Dict[str, Any]) -> None:
        """
        Analyse les métadonnées et aiguille le trafic vers les 100 identifiants de la matrice.
        """
        payload_str = unquote(features["payload"]).lower()
        src_ip = features["source_ip"]

        if self._circuit_open:
            return

        # 1. Analyse ICMP / Découverte d'hôtes / Ping Sweep
        if features["protocol"] == "ICMP":
            self._trigger_matrix_alert(features, 4, "Hote distant testant la connectivite locale.")
            self.generic_event_tracker[src_ip][78] += 1
            if self.generic_event_tracker[src_ip][78] > 100:
                self._trigger_matrix_alert(features, 78, f"Alerte saturation : ICMP Flood suspecte depuis {src_ip}.")
                self.generic_event_tracker[src_ip][78] = 0

        # 2. Analyse des Scans de ports avances (SYN, XMAS, NULL) via les flags TCP
        if features["protocol"] == "TCP":
            flags = features["flags_int"]
            if flags == 0:
                self._trigger_matrix_alert(features, 12, "Scan furtif TCP NULL intercepted.")
            elif (flags & 0x01) and (flags & 0x08) and (flags & 0x20):
                self._trigger_matrix_alert(features, 13, "Scan agressif TCP XMAS intercepte.")

        # 3. Detection basique d'attaques applicatives web (Injections SQL, XSS, RCE)
        if features["protocol"] == "TCP" and features["destination_port"] in (80, 443, 8080):
            if any(p.search(payload_str) for p in SQLI_PATTERNS):
                self._trigger_matrix_alert(features, 56, "Signature d'injection SQL trouvee dans le payload HTTP.")
            
            if any(p.search(payload_str) for p in XSS_PATTERNS):
                self._trigger_matrix_alert(features, 62, "Tentative d'injection de script Cross-Site Scripting (XSS).")

            if any(p.search(payload_str) for p in RCE_PATTERNS):
                self._trigger_matrix_alert(features, 68, "Tentative d'execution de code a distance (RCE) detectee.")

    def _detect_port_scan(self, features: Dict[str, Any]) -> None:
        src_ip = features["source_ip"]
        dst_ip = features["destination_ip"]
        dst_port = features["destination_port"]
        proto = features["protocol"]

        if not src_ip or not dst_ip or dst_port is None or proto not in ("TCP", "UDP"):
            return

        key = f"{src_ip}->{dst_ip}"
        tracker = self.port_scan_tracker[key]
        tracker["last_seen"] = features["timestamp"]
        
        port_identifier = f"{proto}/{dst_port}"
        tracker["scanned_ports"].add(port_identifier)

        if len(tracker["scanned_ports"]) > settings.ALERT_THRESHOLD_PORT_SCAN:
            # Map vers l'identifiant 7 de notre matrice (Scan de ports TCP) ou 8 (UDP)
            attack_id = 7 if proto == "TCP" else 8
            self._trigger_matrix_alert(
                features, 
                attack_id, 
                f"Balayage de ports horizontal détecté de {src_ip} vers {dst_ip}. Total ports: {len(tracker['scanned_ports'])}."
            )
            tracker["scanned_ports"].clear()

    def _detect_syn_flood(self, features: Dict[str, Any]) -> None:
        if features["protocol"] != "TCP":
            return

        flags = features["flags_int"]
        is_syn_pure = (flags & 0x02) and not (flags & 0x10)

        if not is_syn_pure:
            return

        src_ip = features["source_ip"]
        dst_ip = features["destination_ip"]
        current_time = features["timestamp"]

        key = f"{src_ip}->{dst_ip}"
        timestamps = self.syn_flood_tracker[key]

        while timestamps and timestamps[0] < current_time - self.SYN_FLOOD_WINDOW_SECONDS:
            timestamps.popleft()

        timestamps.append(current_time)

        if len(timestamps) > settings.ALERT_THRESHOLD_SYN_FLOOD:
            # Déclenche l'attaque ID 76 (Attaque SYN Flood) de la liste
            self._trigger_matrix_alert(
                features,
                76,
                f"Inondation de paquets SYN (DDoS). Fréquence: {len(timestamps)} p/s."
            )
            timestamps.clear()

    def _heuristic_counts(self, src_ip: str) -> Dict[str, int]:
        """
        Retourne les compteurs heuristiques actuels pour une IP (sans les reset).
        Utilise pour construire le signal heuristique.
        """
        # Ports scannes distincts (dernier tracker connu)
        scanned = 0
        for key, tracker in self.port_scan_tracker.items():
            if key.startswith(f"{src_ip}->"):
                scanned = max(scanned, len(tracker["scanned_ports"]))

        # SYN en cours (dans la fenetre)
        syn_count = 0
        for key, queue in self.syn_flood_tracker.items():
            if key.startswith(f"{src_ip}->"):
                syn_count = max(syn_count, len(queue))

        # ICMP flood compteur
        icmp_count = self.generic_event_tracker[src_ip].get(78, 0)

        return {"scanned_ports": scanned, "syn": syn_count, "icmp": icmp_count}

    def _feed_flow(self, f: Dict[str, Any]) -> None:
        flow_aggregator.add_packet(
            timestamp=f["timestamp"], src_ip=f["source_ip"], dst_ip=f["destination_ip"],
            src_port=f["source_port"] or 0, dst_port=f["destination_port"] or 0,
            protocol=_PROTO.get(f["protocol"], 0), packet_length=f["packet_length"],
            flags=f["flags_int"], payload_bytes=f.get("payload_bytes", 0),
            tcp_window=f.get("tcp_window"), tcp_header_len=f.get("tcp_header_len"),
        )

    def _infer_flow(self, row, dst_port=None):
        # C3 : validation stricte avant envoi au modele
        if not isinstance(row, dict) or len(row) != 78:
            raise ValueError(f"row invalide: type={type(row).__name__}, len={len(row) if isinstance(row, dict) else 'N/A'}")
        import numpy as np
        vals = list(row.values())
        if not all(np.isfinite(v) for v in vals):
            non_finite = [k for k, v in row.items() if not np.isfinite(v)]
            raise ValueError(f"valeurs non-finies dans row: {non_finite}")

        t0 = time.perf_counter()
        # Agent unique : Decision Tree (48 caracteristiques choisies par nom).
        result = tree_runtime.predict(row, destination_port=dst_port)
        if result.degraded:
            raise RuntimeError(result.reason or "decision tree indisponible")
        logger.info("flux (Tree): p_attaque=%.3f action=%s (%.2f ms)",
                    result.p_attack or 0.0, result.action,
                    (time.perf_counter() - t0) * 1000)
        return result.action, result.p_attack

    async def _evaluate_due_flows(self, now: Optional[float] = None) -> None:
        """Evalue (build_state + DQN) les flux clos (inactivite, FIN, RST).

        Extrait de `_flow_eval_loop` pour etre testable sans `asyncio.sleep`.
        Chaque flux est retire du dictionnaire apres evaluation : pas de fuite
        memoire, pas de double decision. Ne propage jamais d'exception.
        """
        loop = asyncio.get_running_loop()
        if now is None:
            now = self._clock()
        for key in flow_aggregator.close_idle_flows(now):
            flow = flow_aggregator.flows.get(key)
            row = flow_aggregator.get_flow_features(key)
            if flow is None or row is None:
                flow_aggregator.flows.pop(key, None)       # évite la fuite mémoire
                if key in flow_aggregator._flow_order:
                    flow_aggregator._flow_order.remove(key)
                continue
            src = flow.key.src_ip            # initiateur du flux
            try:
                action, p = await loop.run_in_executor(None, self._infer_flow, row, flow.key.dst_port)
            except Exception as exc:
                tree_runtime.fallback_count += 1
                logger.error("inference flux echouee : %s", exc)
                continue
            finally:
                flow_aggregator.flows.pop(key, None)       # évite la fuite mémoire
                if key in flow_aggregator._flow_order:
                    flow_aggregator._flow_order.remove(key)
            self._agent_cache[src] = {"action": action, "p_attaque": p, "ts": now}

    async def _flow_eval_loop(self) -> None:
        """Boucle d'evaluation : ne meurt jamais sur une erreur isolee (P0)."""
        while self._is_running:
            try:
                await asyncio.sleep(self.FLOW_EVAL_INTERVAL)
                await self._evaluate_due_flows()
            except Exception as exc:
                logger.error("boucle d'evaluation des flux interrompue (relance) : %s", exc)
                await asyncio.sleep(self.FLOW_EVAL_INTERVAL)

    async def _evaluate_packet_risk(self, features: Dict[str, Any], packet: Any = None) -> None:
        """
        Pipeline Phase 2 : Signaux -> RiskScorer -> DecisionEngine -> MitigationService.
        Ne déclenche aucun blocage directement : Delegue a MitigationService.
        """
        src_ip = features["source_ip"]
        dst_ip = features.get("destination_ip")
        dst_port = features.get("destination_port")
        payload_str = unquote(features.get("payload", "")).lower()

        counts = self._heuristic_counts(src_ip)
        payload_suspicious = bool(
            payload_str
            and (
                any(p.search(payload_str) for p in SQLI_PATTERNS)
                or any(p.search(payload_str) for p in XSS_PATTERNS)
                or any(p.search(payload_str) for p in RCE_PATTERNS)
            )
        )

        # Signaux
        sig_heuristic = heuristic_signal(
            features,
            scanned_ports_count=counts["scanned_ports"],
            syn_count=counts["syn"],
            icmp_count=counts["icmp"],
            payload_suspicious=payload_suspicious,
        )
        sig_baseline = baseline_signal(src_ip)
        cached = self._agent_cache.get(src_ip)
        fresh = cached is not None and self._clock() - cached["ts"] < self.AGENT_CACHE_TTL
        agent_action = cached["action"] if fresh else "unavailable"
        sig_classifier = classifier_signal(cached["p_attaque"] if fresh else None)
        sig_context = context_signal(src_ip, dest_ip=dst_ip, dest_port=dst_port)
        sig_ja3 = ja3_signal_from_packet(packet) if packet is not None else RiskSignal(
            name="ja3", score=0.0, explanation="pas_de_paquet", available=False,
        )

        signals = {
            "heuristiques": sig_heuristic,
            "baseline": sig_baseline,
            "classifieur": sig_classifier,
            "contexte": sig_context,
            "ja3": sig_ja3,
        }

        # Score
        score_result = self.risk_scorer.score(signals)

        # Decision (agent pas encore opere en Phase 2 => unavailable)
        decision = await self.decision_engine.evaluate(
            ip=src_ip,
            score_result=score_result,
            agent_action=agent_action,
            dest_ip=dst_ip,
            dest_port=dst_port,
            alert_id=None,
            actor="processor",
            reason=f"Heuristiques: {sig_heuristic.explanation}",
        )

        # Si une decision de blocage ou pending est prise, l'alerte est deja tracee
        # par MitigationService via BlockedRule. On cree aussi une alerte classique
        # si le score justifie une notification.
        if decision["decision"] in ("auto", "pending"):
            alert_info = {
                "source_ip": src_ip,
                "destination_ip": dst_ip,
                "source_port": features.get("source_port"),
                "destination_port": dst_port,
                "protocol": features.get("protocol"),
                "alert_type": "risque_automatique",
                "severity": decision.get("severity", "warning"),
                "description": f"Score de risque {decision['score']}/100 - {decision['explanation']}",
                "event_count": 1,
                "risk_score": decision["score"],
                "risk_contributions": json.dumps(decision.get("contributions", {})),
                "decision": decision["decision"],
            }
            asyncio.create_task(self.alert_callback(alert_info))

    def cleanup_trackers(self) -> None:
        current_time = time.time()
        expired_scan_keys = [
            key for key, data in self.port_scan_tracker.items()
            if current_time - data["last_seen"] > self.TRACKER_EXPIRY_SECONDS
        ]
        for key in expired_scan_keys:
            del self.port_scan_tracker[key]

        expired_syn_keys = [
            key for key, queue in self.syn_flood_tracker.items()
            if not queue or (current_time - queue[-1] > self.TRACKER_EXPIRY_SECONDS)
        ]
        for key in expired_syn_keys:
            del self.syn_flood_tracker[key]

        # Évacuation ciblée : supprimer les entrées les plus anciennes au lieu de tout effacer
        if len(self.generic_event_tracker) > 5000:
            excess_count = len(self.generic_event_tracker) - 4000
            stale_keys = list(self.generic_event_tracker.keys())[:excess_count]
            for key in stale_keys:
                del self.generic_event_tracker[key]
            logger.info(f"Évacuation générique: {excess_count} IP(s) ancienne(s) expirée(s) du tracker")

        # Nettoyer les alertes en coalescence expirées (timer déjà écoulé mais tâche non finie)
        # Note : les timers se nettoient eux-mêmes, mais on peut forcer le nettoyage des entrées orphelines
        if self._alert_coalesce:
            now = time.time()
            # Les entrées devraient avoir été nettoyées par leur timer, mais par sécurité :
            pass  # Les timers gèrent leur propre nettoyage

        firewall_manager.cleanup_trackers()

    async def _periodic_cleanup_loop(self) -> None:
        while self._is_running:
            await asyncio.sleep(self.TRACKER_CLEANUP_INTERVAL)
            self.cleanup_trackers()

    def _dump_flow_debug(self, flow_key, flow, row, p_attack, action) -> None:
        """Instrumentation optionnelle des flux évalués (FLOW_DEBUG_DUMP_ENABLED=false par défaut)."""
        if not getattr(settings, "FLOW_DEBUG_DUMP_ENABLED", False):
            return
        if firewall_manager.is_protected(flow_key.src_ip):
            return
        max_lines = int(getattr(settings, "FLOW_DEBUG_DUMP_MAX", 600) or 0)
        if max_lines <= 0 or self._flow_dump_count >= max_lines:
            return
        self._flow_dump_count += 1
        try:
            import os
            from pathlib import Path
            path = getattr(settings, "FLOW_DEBUG_DUMP_PATH", "backend/logs/flow_dump.jsonl")
            if path.startswith("backend/") and Path.cwd().name == "backend":
                path = path[len("backend/"):]
            record = {
                "ts": time.time(),
                "src_ip": flow_key.src_ip,
                "dst_ip": flow_key.dst_ip,
                "dst_port": flow_key.dst_port,
                "protocol": flow_key.protocol,
                "n_packets": int(flow.total_packets),
                "duration": float(flow.duration),
                "features": {k: float(v) for k, v in row.items()},
                "p_attaque": p_attack,
                "action": action,
            }
            line = json.dumps(record, ensure_ascii=False)

            def _write():
                try:
                    parent = os.path.dirname(path)
                    if parent:
                        os.makedirs(parent, exist_ok=True)
                    with open(path, "a", encoding="utf-8") as fh:
                        fh.write(line + "\n")
                except Exception as exc:
                    if not self._flow_dump_error_logged:
                        self._flow_dump_error_logged = True
                        logger.warning("flow_dump: écriture impossible (%s), instrumentation ignorée", exc)

            asyncio.create_task(asyncio.to_thread(_write))
        except Exception as exc:
            if not self._flow_dump_error_logged:
                self._flow_dump_error_logged = True
                logger.warning("flow_dump: préparation impossible (%s), instrumentation ignorée", exc)

    async def start_processing(self, packet_queue: PacketQueueManager) -> None:
        self._is_running = True
        self._cleanup_task = asyncio.create_task(self._periodic_cleanup_loop())
        self._flow_eval_task = asyncio.create_task(self._flow_eval_loop())
        logger.info("Moteur d'analyse comportementale etendu (100 types d'attaques) pret.")

        while self._is_running:
            if self._circuit_open:
                if time.time() - self._circuit_open_since > self._CIRCUIT_TIMEOUT_SECONDS:
                    self._circuit_open = False
                    self._consecutive_errors = 0
                    logger.warning("Circuit breaker: retour en mode CLOSED (test half-open).")
                else:
                    try:
                        packet = await asyncio.wait_for(packet_queue.queue.get(), timeout=0.1)
                    except asyncio.TimeoutError:
                        continue
                    packet_queue.task_done()
                    continue

            packet = await packet_queue.queue.get()
            try:
                features = self._extract_features(packet)
                if features:
                    src_ip = features.get("source_ip")
                    if (
                        src_ip
                        and getattr(settings, "BLOCKED_IP_SILENCE_ENABLED", True)
                        and mitigation_service.is_ip_blocked(src_ip)
                    ):
                        # IP déjà bloquée ACTIVE : silence total (paquet consommé,
                        # aucune alerte, aucun re-déclenchement, aucun mail).
                        pass
                    else:
                        self._inspect_heuristics(features)
                        self._detect_port_scan(features)
                        self._detect_syn_flood(features)
                        self._feed_flow(features)
                        await self._evaluate_packet_risk(features, packet)
                        # Chantier D : déclencheur critique
                        await critical_trigger.process_packet(features)
                        try:
                            fw_packet_info = {
                                "src_ip": features["source_ip"],
                                "dst_ip": features["destination_ip"],
                                "protocol": features["protocol"],
                                "dst_port": features["destination_port"],
                                "flags": features["flags_int"],
                            }
                            await firewall_manager.apply_advanced_firewall_rules(fw_packet_info)
                        except Exception as e:
                            logger.error(f"Erreur FirewallManager pendant traitement paquet: {str(e)}")
                self._consecutive_errors = 0
            except Exception as e:
                self._consecutive_errors += 1
                logger.error(f"Incident lors de l'analyse du paquet par le processeur: {str(e)}")
                if self._consecutive_errors >= self._MAX_CONSECUTIVE_ERRORS:
                    self._circuit_open = True
                    self._circuit_open_since = time.time()
                    logger.critical("Circuit breaker: mode FAIL_CLOSE active apres 3 erreurs consecutives.")
            finally:
                packet_queue.task_done()

    def stop_processing(self) -> None:
        self._is_running = False
        if self._cleanup_task and not self._cleanup_task.done():
            self._cleanup_task.cancel()
        if hasattr(self, '_flow_eval_task') and self._flow_eval_task and not self._flow_eval_task.done():
            self._flow_eval_task.cancel()

        # P1 : flush a l'arret -> tous les flux ouverts sont evalues (aucune fuite).
        self._flush_open_flows()

    def _heuristic_counts(self, src_ip: str) -> Dict[str, int]:
        """
        Retourne les compteurs heuristiques actuels pour une IP (sans les reset).
        Utilise pour construire le signal heuristique.
        """
        # Ports scannes distincts (dernier tracker connu)
        scanned = 0
        for key, tracker in self.port_scan_tracker.items():
            if key.startswith(f"{src_ip}->"):
                scanned = max(scanned, len(tracker["scanned_ports"]))

        # SYN en cours (dans la fenetre)
        syn_count = 0
        for key, queue in self.syn_flood_tracker.items():
            if key.startswith(f"{src_ip}->"):
                syn_count = max(syn_count, len(queue))

        # ICMP flood compteur
        icmp_count = self.generic_event_tracker[src_ip].get(78, 0)

        return {"scanned_ports": scanned, "syn": syn_count, "icmp": icmp_count}

    def _feed_flow(self, f: Dict[str, Any]) -> None:
        flow_aggregator.add_packet(
            timestamp=f["timestamp"], src_ip=f["source_ip"], dst_ip=f["destination_ip"],
            src_port=f["source_port"] or 0, dst_port=f["destination_port"] or 0,
            protocol=_PROTO.get(f["protocol"], 0), packet_length=f["packet_length"],
            flags=f["flags_int"], payload_bytes=f.get("payload_bytes", 0),
            tcp_window=f.get("tcp_window"), tcp_header_len=f.get("tcp_header_len"),
        )

    def _infer_flow(self, row, dst_port=None):
        # C3 : validation stricte avant envoi au modele - 70 features (Decision Tree)
        if not isinstance(row, dict) or len(row) != 70:
            raise ValueError(f"row invalide: type={type(row).__name__}, len={len(row) if isinstance(row, dict) else 'N/A'}")
        import numpy as np
        vals = list(row.values())
        if not all(np.isfinite(v) for v in vals):
            non_finite = [k for k, v in row.items() if not np.isfinite(v)]
            raise ValueError(f"valeurs non-finies dans row: {non_finite}")

        t0 = time.perf_counter()
        # Agent unique : Decision Tree (70 caracteristiques choisies par nom).
        result = tree_runtime.predict(row, destination_port=dst_port)
        if result.degraded:
            raise RuntimeError(result.reason or "decision tree indisponible")
        logger.info("flux (Tree): p_attaque=%.3f action=%s (%.2f ms)",
                    result.p_attack or 0.0, result.action,
                    (time.perf_counter() - t0) * 1000)
        return result.action, result.p_attack

    async def _evaluate_due_flows(self, now: Optional[float] = None) -> None:
        """Evalue (build_state + DQN) les flux clos (inactivite, FIN, RST).

        Extrait de `_flow_eval_loop` pour etre testable sans `asyncio.sleep`.
        Chaque flux est retire du dictionnaire apres evaluation : pas de fuite
        memoire, pas de double decision. Ne propage jamais d'exception.
        """
        loop = asyncio.get_running_loop()
        if now is None:
            now = self._clock()
        for key in flow_aggregator.close_idle_flows(now):
            flow = flow_aggregator.flows.get(key)
            row = flow_aggregator.get_flow_features(key)
            if flow is None or row is None:
                flow_aggregator.flows.pop(key, None)       # évite la fuite mémoire
                if key in flow_aggregator._flow_order:
                    flow_aggregator._flow_order.remove(key)
                continue
            src = flow.key.src_ip            # initiateur du flux
            try:
                action, p = await loop.run_in_executor(None, self._infer_flow, row, flow.key.dst_port)
            except Exception as exc:
                tree_runtime.fallback_count += 1
                logger.error("inference flux echouee : %s", exc)
                continue
            finally:
                flow_aggregator.flows.pop(key, None)       # évite la fuite mémoire
                if key in flow_aggregator._flow_order:
                    flow_aggregator._flow_order.remove(key)
            self._agent_cache[src] = {"action": action, "p_attaque": p, "ts": now}
            self._dump_flow_debug(flow.key, flow, row, p, action)

    async def _flow_eval_loop(self) -> None:
        """Boucle d'evaluation : ne meurt jamais sur une erreur isolee (P0)."""
        while self._is_running:
            try:
                await asyncio.sleep(self.FLOW_EVAL_INTERVAL)
                await self._evaluate_due_flows()
            except Exception as exc:
                logger.error("boucle d'evaluation des flux interrompue (relance) : %s", exc)
                await asyncio.sleep(self.FLOW_EVAL_INTERVAL)

    async def _evaluate_packet_risk(self, features: Dict[str, Any], packet: Any = None) -> None:
        """
        Pipeline Phase 2 : Signaux -> RiskScorer -> DecisionEngine -> MitigationService.
        Ne déclenche aucun blocage directement : Delegue a MitigationService.
        """
        src_ip = features["source_ip"]
        dst_ip = features.get("destination_ip")
        dst_port = features.get("destination_port")
        payload_str = unquote(features.get("payload", "")).lower()

        counts = self._heuristic_counts(src_ip)
        payload_suspicious = bool(
            payload_str
            and (
                any(p.search(payload_str) for p in SQLI_PATTERNS)
                or any(p.search(payload_str) for p in XSS_PATTERNS)
                or any(p.search(payload_str) for p in RCE_PATTERNS)
            )
        )

        # Signaux
        sig_heuristic = heuristic_signal(
            features,
            scanned_ports_count=counts["scanned_ports"],
            syn_count=counts["syn"],
            icmp_count=counts["icmp"],
            payload_suspicious=payload_suspicious,
        )
        sig_baseline = baseline_signal(src_ip)
        cached = self._agent_cache.get(src_ip)
        fresh = cached is not None and self._clock() - cached["ts"] < self.AGENT_CACHE_TTL
        agent_action = cached["action"] if fresh else "unavailable"
        sig_classifier = classifier_signal(cached["p_attaque"] if fresh else None)
        sig_context = context_signal(src_ip, dest_ip=dst_ip, dest_port=dst_port)
        sig_ja3 = ja3_signal_from_packet(packet) if packet is not None else RiskSignal(
            name="ja3", score=0.0, explanation="pas_de_paquet", available=False,
        )

        signals = {
            "heuristiques": sig_heuristic,
            "baseline": sig_baseline,
            "classifieur": sig_classifier,
            "contexte": sig_context,
            "ja3": sig_ja3,
        }

        # Score
        score_result = self.risk_scorer.score(signals)

        # Decision (agent pas encore opere en Phase 2 => unavailable)
        decision = await self.decision_engine.evaluate(
            ip=src_ip,
            score_result=score_result,
            agent_action=agent_action,
            dest_ip=dst_ip,
            dest_port=dst_port,
            alert_id=None,
            actor="processor",
            reason=f"Heuristiques: {sig_heuristic.explanation}",
        )

        # Si une decision de blocage ou pending est prise, l'alerte est deja tracee
        # par MitigationService via BlockedRule. On cree aussi une alerte classique
        # si le score justifie une notification.
        if decision["decision"] in ("auto", "pending"):
            alert_info = {
                "source_ip": src_ip,
                "destination_ip": dst_ip,
                "source_port": features.get("source_port"),
                "destination_port": dst_port,
                "protocol": features.get("protocol"),
                "alert_type": "risque_automatique",
                "severity": decision.get("severity", "warning"),
                "description": f"Score de risque {decision['score']}/100 - {decision['explanation']}",
                "event_count": 1,
                "risk_score": decision["score"],
                "risk_contributions": json.dumps(decision.get("contributions", {})),
                "decision": decision["decision"],
            }
            asyncio.create_task(self.alert_callback(alert_info))

    def _flush_open_flows(self) -> None:
        """Clôture TOUS les flux ouverts et les evalue (synchrone, a l'arret)."""
        closed = flow_aggregator.close_idle_flows(float("inf"))
        for key in closed:
            flow = flow_aggregator.flows.get(key)
            row = flow_aggregator.get_flow_features(key)
            if flow is None or row is None:
                flow_aggregator.flows.pop(key, None)
                if key in flow_aggregator._flow_order:
                    flow_aggregator._flow_order.remove(key)
                continue
            try:
                action, p = self._infer_flow(row, flow.key.dst_port)
            except Exception as exc:
                logger.error("inference flux echouee (flush) : %s", exc)
                continue
            finally:
                flow_aggregator.flows.pop(key, None)
                if key in flow_aggregator._flow_order:
                    flow_aggregator._flow_order.remove(key)
            self._agent_cache[flow.key.src_ip] = {
                "action": action, "p_attaque": p, "ts": self._clock()
            }
