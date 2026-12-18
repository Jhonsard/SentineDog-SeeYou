#!/usr/bin/env python3
"""
Build dataset from captured session packets.

Reads one or more session folders (~/dataset/raw/<session>/capture.pcap + journal.csv),
reconstructs flows with FlowAggregator (production code), labels each flow according
to journal.csv, and writes a CSV with 78 feature columns + label.

Le label est le NOM de l'attaque ou "normal" (la conversion binaire se fait a
l'entrainement). Dans un dossier d'attaque, un flux dont le start_time ne tombe
dans aucun intervalle du journal est ECARTE, jamais etiquete "normal" : le
trafic hors intervalle (multicast SSDP/IGMP, ARP de Kali, etc.) ne pollue pas
la classe normale.
"""

import argparse
import csv
import json
import logging
import os
import random
import sys
from collections import defaultdict
from datetime import datetime, timezone

import numpy as np
import scapy.all as scapy

# Executable directement (python scripts/build_dataset.py) : le dossier backend
# doit etre sur sys.path pour importer app.*.
_BACKEND_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if _BACKEND_DIR not in sys.path:
    sys.path.insert(0, _BACKEND_DIR)

from app.services.flow_aggregator import FlowAggregator
from app.ml.preprocessing import preprocessor

# Load feature column names (chemin resolu depuis backend/, pas depuis le cwd)
FEATURE_COLUMNS_PATH = os.path.join(
    _BACKEND_DIR, "ml_model", "models", "feature_columns.json"
)
with open(FEATURE_COLUMNS_PATH, "r", encoding="utf-8") as f:
    FEATURE_NAMES = json.load(f)

logger = logging.getLogger("build_dataset")
logging.basicConfig(level=logging.INFO, format="%(levelname)s: %(message)s")

# Taille <= 24 octets = en-tete pcap "plat" sans paquet : capture corrompue/ecrasee.
_MIN_VALID_PCAP_BYTES = 24

# ------------------------------------------------------------------ determinisme
# Graine UNIQUE du projet (SEED=42) : toute source d'alea en derive. Les scripts
# aval (make_dataset_v0, package_kaggle) importent cette constante, ils n'en
# definissent pas d'autre.
SEED = 42

# Precision flottante fixe des CSV et fin de ligne "\n" : sorties identiques
# a l'octet d'une execution a l'autre.
FLOAT_FORMAT = "%.10g"
NEWLINE = "\n"


def seed_all(seed=SEED):
    """Fixe random et numpy (pandas herite du generateur legacy de numpy).

    Aucun echantillonnage aleatoire n'est utilise dans ce projet : l'appel
    garantit seulement qu'aucun code importe ne part d'un etat non deterministe.
    """
    random.seed(seed)
    np.random.seed(seed)
    return seed


def correct_packet_length(packet):
    """Apply the same Ethernet padding correction as in processor.py."""
    if not packet.haslayer(scapy.IP):
        return None
    ip_layer = packet[scapy.IP]
    ihl = ip_layer.ihl * 4
    ip_total_len = ip_layer.len if ip_layer.len >= ihl else len(packet) - 14
    packet_length_corrected = ip_total_len + 14  # + en-tête Ethernet
    return packet_length_corrected


def correct_payload_bytes(packet, ip_layer, ip_total_len, ihl):
    """Apply the same payload bytes correction as in processor.py."""
    if packet.haslayer(scapy.TCP):
        # TCP: max(0, ip_total_len - ihl - tcp_layer.dataofs * 4)
        return max(0, ip_total_len - ihl - packet[scapy.TCP].dataofs * 4)
    elif packet.haslayer(scapy.UDP):
        # UDP: max(0, udp_layer.len - 8)
        return max(0, packet[scapy.UDP].len - 8)
    elif packet.haslayer(scapy.ICMP):
        # ICMP: max(0, ip_total_len - ihl - 8)
        return max(0, ip_total_len - ihl - 8)
    return 0


def _parse_iso_to_epoch(ts_str):
    """Parse un horodatage ISO-8601 en epoch (secondes), en UTC explicite.

    Le suffixe "Z" est converti en "+00:00" puis interprete comme UTC : le resultat
    est independant du fuseau local de la machine (ex. UTC+2). Un datetime naive
    (sans Z ni offset) est assimile a l'UTC, JAMAIS au fuseau local.
    """
    ts_str = ts_str.strip()
    if ts_str.endswith("Z"):
        ts_str = ts_str[:-1] + "+00:00"
    dt = datetime.fromisoformat(ts_str)
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return dt.timestamp()


def load_journal_labels(journal_csv_path):
    """
    journal.csv sans en-tete : horodatage_iso,nom_attaque,evenement(start|end).
    Apparie chaque "start" avec le "end" suivant de meme nom, dans l'ordre des
    lignes, pour supporter les lancements repetes d'une meme attaque (plus
    d'indexation par nom seul : les noms repetes ne s'ecraset plus).
    Retourne une liste de tuples (debut_epoch, fin_epoch, nom_attaque).
    """
    if not os.path.exists(journal_csv_path):
        return []

    ranges = []
    pending_starts = defaultdict(list)  # nom -> [epoch, ...] en attente d'un end
    with open(journal_csv_path, "r", encoding="utf-8") as f:
        reader = csv.reader(f)
        for row in reader:
            if len(row) < 3:
                continue
            ts_str, attack_name, event = (
                row[0], row[1].strip(), row[2].strip().lower()
            )
            try:
                ts = _parse_iso_to_epoch(ts_str)
            except ValueError:
                logger.warning("journal.csv : horodatage invalide, ignore : %r", ts_str)
                continue
            if event == "start":
                pending_starts[attack_name].append(ts)
            elif event == "end":
                if pending_starts[attack_name]:
                    start_ts = pending_starts[attack_name].pop(0)
                    if start_ts > ts:
                        logger.warning(
                            "journal.csv : 'end' (%.3f) avant 'start' (%.3f) pour "
                            "'%s' : paire ecartee",
                            ts, start_ts, attack_name,
                        )
                        continue
                    ranges.append((start_ts, ts, attack_name))
                else:
                    logger.warning(
                        "journal.csv : 'end' sans 'start' pour '%s', ignoree", attack_name
                    )

    # Paires incompletes : start sans end.
    for attack_name, starts in pending_starts.items():
        for _ in starts:
            logger.warning(
                "journal.csv : paire start/end incomplete pour '%s', ignoree", attack_name
            )

    # Chevauchement d'intervalles : signale en erreur (les ranges sont conservees).
    ordered = sorted(ranges, key=lambda r: r[0])
    for (a0, a1, an), (b0, b1, bn) in zip(ordered, ordered[1:]):
        if b0 < a1:
            logger.error(
                "journal.csv : chevauchement des intervalles '%s' [%.3f..%.3f] "
                "et '%s' [%.3f..%.3f]",
                an, a0, a1, bn, b0, b1,
            )

    return ranges


def find_label_for_timestamp(start_time, journal_labels, is_attack_folder):
    """Etiquette un flux selon le journal.

    - journal vide : "normal" pour un dossier non-attaque ; un dossier d'attaque
      sans intervalle est intercepte en amont par _require_attack_journal ;
    - journal non vide : le nom de l'attaque dont l'intervalle contient
      start_time, sinon None (flux hors intervalle : a ecarter, JAMAIS "normal").
    """
    if not journal_labels:
        if is_attack_folder:
            return None
        return "normal"
    for ts_start, ts_end, attack_name in journal_labels:
        if ts_start <= start_time <= ts_end:
            return attack_name
    return None


def _resolve_pcap(session_dir):
    """Choisit le pcap a lire dans le dossier de session.

    Prefere capture_recovered.pcap s'il existe, sinon capture.pcap. Un fichier
    de taille <= 24 octets est signale (WARNING) et ignore.
    Retourne le chemin retenu, ou None si aucun pcap exploitable.
    """
    recovered = os.path.join(session_dir, "capture_recovered.pcap")
    standard = os.path.join(session_dir, "capture.pcap")

    chosen = None
    if os.path.exists(recovered):
        if os.path.getsize(recovered) <= _MIN_VALID_PCAP_BYTES:
            logger.warning(
                "pcap ignore (taille %d octets, corrompu?) : %s",
                os.path.getsize(recovered), recovered,
            )
        else:
            chosen = recovered
    if chosen is None and os.path.exists(standard):
        if os.path.getsize(standard) <= _MIN_VALID_PCAP_BYTES:
            logger.warning(
                "pcap ignore (taille %d octets, corrompu?) : %s",
                os.path.getsize(standard), standard,
            )
        else:
            chosen = standard

    if chosen is not None:
        logger.info("Lecture du pcap : %s", chosen)
    return chosen


def _detect_cicflowmeter():
    """Detecte la bibliotheque cicflowmeter et sa version.

    Retourne (disponible: bool, version: str ou None).
    """
    try:
        import cicflowmeter  # noqa: F401
    except Exception:
        return False, None
    try:
        from importlib.metadata import version as _pkg_version
        return True, _pkg_version("cicflowmeter")
    except Exception:
        return True, None


def require_engine(flow_aggregator):
    """Moteur d'attributs SANS repli silencieux.

    Exige cicflowmeter : s'il est absent, SystemExit(1) avec un message clair
    (pas de repli pure Python). Retourne l'info moteur a ecrire au log et a
    l'<out>.info.txt : {"engine","available","version"}.
    """
    available, version = _detect_cicflowmeter()
    info = {"engine": "cicflowmeter", "available": available, "version": version}
    if not available:
        msg = ("Moteur d'attributs introuvable : 'cicflowmeter' n'est pas installe. "
               "Pas de repli pure Python. Installez-le (pip install cicflowmeter==0.5.0) "
               "puis relancez ce script.")
        logger.critical(msg)
        raise SystemExit(1)
    logger.info("Moteur d'attributs utilise : cicflowmeter=True, version=%s", version)
    return info


def _is_attack_folder(session_dir):
    """Dossier dont le nom contient "attaque" (insensible a la casse)."""
    return "attaque" in os.path.basename(session_dir).lower()


def _require_attack_journal(session_dir, journal_labels):
    """Garde-fou : un dossier d'attaque sans intervalle valide est une erreur bloquante."""
    if _is_attack_folder(session_dir) and not journal_labels:
        raise RuntimeError(
            f"Dossier d'attaque '{os.path.basename(session_dir)}' sans journal "
            f"exploitable (journal.csv absent ou aucun intervalle start/end complet) : "
            f"refus d'etiqueter ses flux 'normal'."
        )


def process_session(session_dir, flow_aggregator):
    """
    Process a single session directory.
    Returns (rows, meta_rows, stats) :
      - rows : dicts 78 features + "label" (ordre du CSV principal)
      - meta_rows : dicts {session, start_time, label}, meme ordre que rows (--meta)
      - stats : {"kept_by_label": {...}, "excluded_validation": n,
                 "excluded_out_of_interval": n}
    """
    session_name = os.path.basename(session_dir.rstrip(os.sep)) or session_dir
    journal_path = os.path.join(session_dir, "journal.csv")

    stats = {
        "kept_by_label": {},
        "excluded_validation": 0,
        "excluded_out_of_interval": 0,
    }
    rows = []
    meta_rows = []

    # Garde-fou AVANT toute lecture du pcap : un dossier d'attaque sans
    # journal exploitable echoue immediatement, quel que soit l'etat du pcap.
    journal_labels = load_journal_labels(journal_path)
    is_attack = _is_attack_folder(session_dir)
    _require_attack_journal(session_dir, journal_labels)

    capture_path = _resolve_pcap(session_dir)
    if capture_path is None:
        logger.warning("Aucun pcap exploitable dans %s", session_dir)
        return rows, meta_rows, stats

    # Track last timestamp seen for final flow closure
    last_timestamp = 0.0

    # Read packets with PcapReader
    try:
        pcap_reader = scapy.PcapReader(capture_path)
    except Exception as e:
        logger.error("Cannot open pcap %s: %s", capture_path, e)
        return rows, meta_rows, stats

    def _record_closed(key):
        """Traite un flux ferme : features -> etiquetage -> validation -> rows."""
        flow = flow_aggregator.flows.get(key)
        if flow is None:
            # Deja retire (double cloture) : on ne le compte pas.
            flow_aggregator.flows.pop(key, None)
            if key in flow_aggregator._flow_order:
                flow_aggregator._flow_order.remove(key)
            return

        # close_idle_flows a marque flow.closed = True ; get_flow_features
        # exige precisement cet etat (comme dans le _evaluate_due_flows de prod).
        features = flow_aggregator.get_flow_features(key)
        if features is None:
            flow_aggregator.flows.pop(key, None)
            if key in flow_aggregator._flow_order:
                flow_aggregator._flow_order.remove(key)
            return

        # Remove flow from flows and _flow_order (no memory leak)
        flow_aggregator.flows.pop(key, None)
        if key in flow_aggregator._flow_order:
            flow_aggregator._flow_order.remove(key)

        # Get start_time for labeling from the flow
        start_time = flow.start_time

        # Label the flow according to journal.csv (None = hors intervalle)
        label = find_label_for_timestamp(start_time, journal_labels, is_attack)
        if label is None:
            stats["excluded_out_of_interval"] += 1
            return

        # Force init_win_bytes_forward and init_win_bytes_backward to -1.0
        features["init_win_bytes_forward"] = -1.0
        features["init_win_bytes_backward"] = -1.0

        # Validate: exactement 78 colonnes
        if len(features) != 78:
            logger.warning(
                "Flux %s: %d colonnes (attendu 78), exclue", key, len(features)
            )
            stats["excluded_validation"] += 1
            return

        # Valeurs finies (pas de NaN/inf)
        non_finite = [k for k, v in features.items() if not np.isfinite(v)]
        if non_finite:
            logger.warning(
                "Flux %s: valeurs non finies (%s), exclue", key, non_finite
            )
            stats["excluded_validation"] += 1
            return

        # Add label to the row (78 features + label = 79 colonnes)
        row = dict(features)
        row["label"] = label
        if len(row) != 79:
            logger.warning(
                "Flux %s: %d colonnes totales (attendu 79), exclue", key, len(row)
            )
            stats["excluded_validation"] += 1
            return

        rows.append(row)
        # seq = ordre d'apparition du flux DANS la session (avant tout re-tri) :
        # il sert de 3e cle du tri global (session, start_time, seq) pour la
        # reproductibilite a l'octet. La position dans meta_rows == seq.
        seq = len(meta_rows)
        meta_rows.append(
            {"session": session_name, "start_time": start_time, "label": label, "seq": seq}
        )
        stats["kept_by_label"][label] = stats["kept_by_label"].get(label, 0) + 1

    # Read packets and batch close flows every ~1 second of traffic
    current_batch_time = 0.0

    for pkt in pcap_reader:
        try:
            timestamp = float(pkt.time)
        except (ValueError, TypeError):
            continue

        last_timestamp = max(last_timestamp, timestamp)

        # Ignore packets without IP layer
        if not pkt.haslayer(scapy.IP):
            continue

        ip_layer = pkt[scapy.IP]
        ihl = ip_layer.ihl * 4
        ip_total_len = ip_layer.len if ip_layer.len >= ihl else len(pkt) - 14
        packet_length_corrected = ip_total_len + 14

        # Extract features the same way as _extract_features
        proto = "UNKNOWN"
        src_port = None
        dst_port = None
        flags_int = 0
        payload_bytes = 0

        if pkt.haslayer(scapy.TCP):
            tcp_layer = pkt[scapy.TCP]
            proto = "TCP"
            src_port = tcp_layer.sport
            dst_port = tcp_layer.dport
            flags_int = int(tcp_layer.flags)
            payload_bytes = max(0, ip_total_len - ihl - tcp_layer.dataofs * 4)
        elif pkt.haslayer(scapy.UDP):
            udp_layer = pkt[scapy.UDP]
            proto = "UDP"
            src_port = udp_layer.sport
            dst_port = udp_layer.dport
            payload_bytes = max(0, udp_layer.len - 8)
        elif pkt.haslayer(scapy.ICMP):
            proto = "ICMP"
            payload_bytes = max(0, ip_total_len - ihl - 8)

        # Add packet to flow aggregator
        flow_aggregator.add_packet(
            timestamp=timestamp,
            src_ip=ip_layer.src,
            dst_ip=ip_layer.dst,
            src_port=src_port,
            dst_port=dst_port,
            protocol={
                "TCP": 6,
                "UDP": 17,
                "ICMP": 1,
            }.get(proto, 0),
            packet_length=packet_length_corrected,
            flags=flags_int,
            payload_bytes=payload_bytes,
        )

        # Close idle flows at regular interval (~1s of traffic)
        if timestamp - current_batch_time >= 1.0:
            for key in flow_aggregator.close_idle_flows(now=timestamp):
                _record_closed(key)
            current_batch_time = timestamp

    # After reading all packets, force close all remaining flows
    # with now = last_timestamp + 130 (covers max_duration=120s)
    if last_timestamp > 0:
        for key in flow_aggregator.close_idle_flows(now=last_timestamp + 130):
            _record_closed(key)

    if stats["excluded_out_of_interval"]:
        logger.info(
            "Session %s : %d flux hors intervalle écartés",
            session_name, stats["excluded_out_of_interval"],
        )

    # Reset the aggregator for the next session
    flow_aggregator.flows.clear()
    flow_aggregator._flow_order.clear()

    return rows, meta_rows, stats


def main():
    parser = argparse.ArgumentParser(
        description="Build dataset from captured session packets"
    )
    parser.add_argument(
        "--sessions",
        nargs="+",
        required=True,
        help="One or more session directories (e.g. --sessions session1 session2)",
    )
    parser.add_argument(
        "--out",
        required=True,
        help="Output CSV file (e.g. --out dataset.csv)",
    )
    parser.add_argument(
        "--meta",
        action="store_true",
        help="Ecrire aussi <out>.meta.csv (session, start_time, label), dans le meme "
             "ordre que le CSV principal (sert a decouper chaque intervalle 70/30)",
    )
    args = parser.parse_args()

    seed_all(SEED)

    # Sessions traitees dans l'ordre alphabetique trie, jamais dans l'ordre
    # de la ligne de commande.
    session_dirs = sorted(args.sessions)
    output_file = args.out

    # Global flow aggregator (shared across sessions, reset between sessions)
    flow_aggregator = FlowAggregator(inactive_timeout_seconds=5.0, max_duration_seconds=120.0)

    # Moteur sans repli silencieux : cicflowmeter requis, sinon SystemExit(1).
    engine_info = require_engine(flow_aggregator)

    all_rows = []
    all_meta = []
    # (session, start_time, seq, row, meta) : cle de tri globale explicite.
    records = []
    session_summaries = []

    for session_dir in session_dirs:
        logger.info("Processing session: %s", session_dir)
        rows, meta_rows, stats = process_session(session_dir, flow_aggregator)
        all_rows.extend(rows)
        all_meta.extend(meta_rows)
        records.extend(
            (m["session"], m["start_time"], m["seq"], r, m)
            for r, m in zip(rows, meta_rows)
        )
        session_summaries.append(
            {
                "session": os.path.basename(session_dir.rstrip(os.sep)) or session_dir,
                "stats": stats,
            }
        )

    # Résumé par session et par label
    for summary in session_summaries:
        s = summary["stats"]
        logger.info(
            "Session %s : %d flux gardés %s | %d exclus (validation) | %d exclus (hors intervalle)",
            summary["session"],
            sum(s["kept_by_label"].values()),
            s["kept_by_label"] or {},
            s["excluded_validation"],
            s["excluded_out_of_interval"],
        )

    # Refus d'ecrire un CSV vide
    if not all_rows:
        logger.error("Aucun flux valide : refus d'ecrire un CSV vide (%s).", output_file)
        sys.exit(1)

    # Ordre deterministe AVANT toute ecriture : (session, start_time, seq).
    # La cle seq (ordre d'apparition du flux dans sa session) departage les
    # start_time egaux, donc le resultat ne depend d'aucun tri instable.
    records.sort(key=lambda item: (item[0], item[1], item[2]))

    # Write output CSV
    # Column order: 78 feature columns from feature_columns.json, then label
    column_order = list(FEATURE_NAMES) + ["label"]

    # Write header
    with open(output_file, "w", newline="", encoding="utf-8") as f:
        writer = csv.writer(f, lineterminator=NEWLINE)
        writer.writerow(column_order)

        # Write rows (precision flottante fixe, ordre fige ci-dessus)
        for _session, _start, _seq, row, _meta in records:
            writer.writerow(
                [FLOAT_FORMAT % float(row.get(col, 0.0)) for col in FEATURE_NAMES]
                + [row.get("label", "normal")]
            )

    # Sortie optionnelle de metadonnees (--meta), meme ordre que le CSV principal
    if args.meta:
        meta_path = output_file + ".meta.csv"
        with open(meta_path, "w", newline="", encoding="utf-8") as f:
            writer = csv.writer(f, lineterminator=NEWLINE)
            writer.writerow(["session", "start_time", "label"])
            for session, start_time, _seq, _row, meta in records:
                # %.6f : epoch a la microseconde, independant du repr de float.
                writer.writerow([session, "%.6f" % float(start_time), meta["label"]])
        logger.info("Metadonnées ecrites : %d lignes dans %s", len(all_meta), meta_path)

    peak_rss_mb = _peak_rss_mb()

    logger.info("Dataset écrit : %d lignes dans %s", len(all_rows), output_file)
    logger.info("Moteur d'attributs : cicflowmeter=True, version=%s",
                engine_info["version"])
    logger.info("SEED : %d | format flottant : %s", SEED, FLOAT_FORMAT)
    logger.info("Labels : %s", _count_labels(all_rows))
    if peak_rss_mb is not None:
        logger.info("Pic memoire (RSS) : %.1f Mio", peak_rss_mb)

    # <out>.info.txt : trace le moteur utilise (exigence B.3), la graine et
    # les statistiques par session (consommees par make_dataset_v0).
    info_path = output_file + ".info.txt"
    with open(info_path, "w", encoding="utf-8", newline=NEWLINE) as f:
        f.write("moteur : cicflowmeter=True, version=%s\n" % engine_info["version"])
        f.write("moteur_disponible : %s\n" % engine_info["available"])
        f.write("repli_pure_python : False\n")
        f.write("seed : %d\n" % SEED)
        f.write("float_format : %s\n" % FLOAT_FORMAT)
        f.write("lignes : %d\n" % len(all_rows))
        if peak_rss_mb is not None:
            f.write("pic_rss_mb : %.1f\n" % peak_rss_mb)
        f.write(
            "sessions_json: %s\n"
            % json.dumps(
                {s["session"]: s["stats"] for s in session_summaries},
                sort_keys=True,
            )
        )
    logger.info("Info moteur écrite dans %s", info_path)


def _peak_rss_mb():
    """Pic de memoire residente du processus, en Mio (None si indisponible)."""
    try:
        import resource
        return resource.getrusage(resource.RUSAGE_SELF).ru_maxrss / 1024.0
    except Exception:  # pragma: no cover - non-Linux
        return None


def _count_labels(rows):
    """Count number of flows per label."""
    counts = defaultdict(int)
    for row in rows:
        label = row.get("label", "normal")
        counts[label] += 1
    return dict(counts)


if __name__ == "__main__":
    main()
