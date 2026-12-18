#!/usr/bin/env python3
"""Capture de trafic REEL et constitution d'un corpus de calibration.

Les paquets sont captures par scapy (aucune donnee synthetique au niveau flux) :
le trafic legitime est produit par de vraies sessions TCP/UDP/ICMP locales, le
trafic d'attaque par de vrais paquets SYN/UDP/scan emis sur l'interface. Chaque
paquet traverse ensuite le MEME chemin de production que le sniffer :
`PacketProcessor._extract_features` puis `FlowAggregator` (78 attributs).

Sans root : lancer le script dans un namespace reseau utilisateur, qui donne
CAP_NET_RAW sur son propre `lo` :

    unshare -Urn --map-root-user sh -c 'ip link set lo up; \
        ../.venv/bin/python scripts/capture_real_flows.py --out logs/calibration_corpus.json'

Le corpus produit est consomme par `scripts/calibrate_mlp_threshold.py`.
"""
from __future__ import annotations

import argparse
import json
import socket
import sys
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.request import urlopen

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from scapy.all import AsyncSniffer, ICMP, IP, TCP, UDP, send, sr1  # noqa: E402

from app.engine.processor import PacketProcessor  # noqa: E402
from app.services.flow_aggregator import FlowAggregator  # noqa: E402

PROTO_NUM = {"TCP": 6, "UDP": 17, "ICMP": 1}


class Clock:
    """Horloge pilotable : `_extract_features` horodate chaque paquet capture."""

    def __init__(self) -> None:
        self.t = 0.0

    def __call__(self) -> float:
        return self.t


class _Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def do_GET(self):  # noqa: N802 - API http.server
        body = b"ok" * 64
        self.send_response(200)
        self.send_header("Content-Type", "text/plain")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *args):  # silence
        pass


def _http_server() -> tuple[ThreadingHTTPServer, int]:
    srv = ThreadingHTTPServer(("127.0.0.1", 0), _Handler)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    return srv, srv.server_address[1]


def _udp_server() -> tuple[socket.socket, int]:
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.bind(("127.0.0.1", 0))
    sock.settimeout(0.2)

    def _serve():
        while True:
            try:
                data, addr = sock.recvfrom(4096)
            except OSError:
                return
            except socket.timeout:
                continue
            try:
                sock.sendto(b"pong", addr)
            except OSError:
                pass

    threading.Thread(target=_serve, daemon=True).start()
    return sock, sock.getsockname()[1]


# --------------------------------------------------------------------- scenarios


def benign_http_get(port: int, n: int) -> None:
    for _ in range(n):
        with urlopen(f"http://127.0.0.1:{port}/", timeout=2) as resp:
            resp.read()


def benign_http_concurrent(port: int, workers: int, per_worker: int) -> None:
    def worker():
        for _ in range(per_worker):
            try:
                with urlopen(f"http://127.0.0.1:{port}/", timeout=2) as resp:
                    resp.read()
            except OSError:
                pass

    threads = [threading.Thread(target=worker) for _ in range(workers)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()


def benign_udp(port: int, n: int) -> None:
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.settimeout(0.3)
    for _ in range(n):
        s.sendto(b"ping" * 8, ("127.0.0.1", port))
        try:
            s.recvfrom(64)
        except OSError:
            pass


def benign_icmp(n: int) -> None:
    for _ in range(n):
        sr1(IP(dst="127.0.0.1") / ICMP(), timeout=1, verbose=0)


def attack_port_scan(n_ports: int) -> None:
    for p in range(40000, 40000 + n_ports):
        s = socket.socket()
        s.settimeout(0.05)
        try:
            s.connect(("127.0.0.1", p))
        except OSError:
            pass
        finally:
            s.close()


def attack_syn_flood(n: int) -> None:
    send(IP(dst="127.0.0.1") / TCP(sport=4455, dport=81, flags="S"), count=n, verbose=0, inter=0)


def attack_udp_flood(n: int) -> None:
    send(IP(dst="127.0.0.1") / UDP(sport=4455, dport=82), count=n, verbose=0, inter=0)


def attack_bruteforce(n: int) -> None:
    for _ in range(n):
        s = socket.socket()
        s.settimeout(0.05)
        try:
            s.connect(("127.0.0.1", 2222))
        except OSError:
            pass
        finally:
            s.close()


# --------------------------------------------------------------------- capture


def _capture(run, iface: str, warmup: float = 0.3, settle: float = 0.4):
    sniffer = AsyncSniffer(iface=iface, filter="ip", store=True)
    sniffer.start()
    time.sleep(warmup)
    run()
    time.sleep(settle)
    return sniffer.stop() or []


def _flows_from_packets(packets, label: int, klass: str) -> list[dict]:
    proc = PacketProcessor(alert_callback=None, clock=Clock())
    agg = FlowAggregator(inactive_timeout_seconds=3600.0, max_duration_seconds=3600.0)
    clock = proc._clock

    for pkt in packets:
        if not pkt.haslayer(IP):
            continue
        clock.t = float(pkt.time)
        feats = proc._extract_features(pkt)
        if feats is None:
            continue
        agg.add_packet(
            timestamp=feats["timestamp"],
            src_ip=feats["source_ip"],
            dst_ip=feats["destination_ip"],
            src_port=int(feats["source_port"] or 0),
            dst_port=int(feats["destination_port"] or 0),
            protocol=PROTO_NUM.get(feats["protocol"], 0),
            packet_length=int(feats["packet_length"]),
            flags=int(feats["flags_int"]),
            payload_bytes=int(feats["payload_bytes"]),
            tcp_window=feats.get("tcp_window"),
            tcp_header_len=feats.get("tcp_header_len"),
        )

    rows = []
    for key, flow in agg.flows.items():
        flow.closed = True
        features = agg.get_flow_features(key)
        if features is None:
            continue
        rows.append({
            "class": klass,
            "label": label,
            "packets": flow.total_packets,
            "features": {k: float(v) for k, v in features.items()},
        })
    return rows


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--iface", default="lo")
    ap.add_argument("--out", type=Path, default=Path("logs/calibration_corpus.json"))
    args = ap.parse_args()

    http_srv, http_port = _http_server()
    udp_sock, udp_port = _udp_server()

    scenarios = [
        ("benign_http_get", 0, lambda: benign_http_get(http_port, 12)),
        ("benign_http_concurrent", 0, lambda: benign_http_concurrent(http_port, 6, 4)),
        ("benign_udp", 0, lambda: benign_udp(udp_port, 40)),
        ("benign_icmp", 0, lambda: benign_icmp(8)),
        ("attack_port_scan", 1, lambda: attack_port_scan(120)),
        ("attack_syn_flood", 1, lambda: attack_syn_flood(300)),
        ("attack_udp_flood", 1, lambda: attack_udp_flood(300)),
        ("attack_bruteforce", 1, lambda: attack_bruteforce(40)),
    ]

    corpus: list[dict] = []
    meta: dict = {"iface": args.iface, "captured_at": time.strftime("%Y-%m-%dT%H:%M:%S")}
    for name, label, run in scenarios:
        packets = _capture(run, args.iface)
        rows = _flows_from_packets(packets, label, name)
        corpus.extend(rows)
        print(f"{name:<26} paquets={len(packets):>5}  flux={len(rows):>3}")
        meta[name] = {"packets": len(packets), "flows": len(rows)}

    http_srv.shutdown()
    udp_sock.close()

    args.out.parent.mkdir(parents=True, exist_ok=True)
    args.out.write_text(
        json.dumps({"meta": meta, "flows": corpus}, ensure_ascii=False),
        encoding="utf-8",
    )
    n_pos = sum(r["label"] for r in corpus)
    print(f"\nCorpus: {len(corpus)} flux ({len(corpus) - n_pos} benins, {n_pos} attaques) -> {args.out}")
    return 0 if corpus else 2


if __name__ == "__main__":
    raise SystemExit(main())
