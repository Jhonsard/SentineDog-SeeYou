#!/usr/bin/env python3
"""Test LIVE contre un backend demarre (uvicorn) : chaine reelle
sniffer -> processor -> flow_aggregator -> modele -> decision.

Prerequis :
  1. Backend demarre avec le sniffer actif sur une interface. Le backend doit
     capturer l'interface sur laquelle on envoie les paquets :
         NETWORK_INTERFACE=lo <commande de demarrage du backend>
     (le backend doit tourner avec les droits root pour le sniff).
  2. Compte admin (INIT_ADMIN_USERNAME / INIT_ADMIN_PASSWORD au demarrage).
  3. Droits root pour envoyer des paquets (scapy sendp) : lancer avec sudo.

Fonctionnement :
  - Envoie des paquets d'attaque sur l'interface (scapy) -> le backend les capture.
  - Interroge POST /ai/decision pour l'IP source -> action (allow/alert/block).

Usage :
  sudo ../.venv/bin/python scripts/sim_attack_http.py \
      --iface lo --src 127.0.0.1 --dst 127.0.0.2 --dst-port 80 --count 100
"""
from __future__ import annotations

import argparse
import json
import os
import sys
import time
import urllib.parse
import urllib.request
import urllib.error

_BACKEND = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if _BACKEND not in sys.path:
    sys.path.insert(0, _BACKEND)


def _post(url, data, headers=None, form=False):
    if form:
        body = "&".join(f"{k}={urllib.parse.quote(str(v))}" for k, v in data.items()).encode()
        headers = {"Content-Type": "application/x-www-form-urlencoded"}
    else:
        body = json.dumps(data).encode()
        headers = {"Content-Type": "application/json", **(headers or {})}
    req = urllib.request.Request(url, data=body, headers=headers, method="POST")
    with urllib.request.urlopen(req, timeout=10) as resp:
        return json.loads(resp.read().decode())


def login(base, user, password):
    """POST /auth/token (OAuth2PasswordRequestForm) -> JWT."""
    r = _post(f"{base}/auth/token", {"username": user, "password": password}, form=True)
    return r.get("access_token")


def send_attack(iface, src, dst, dst_port, count, syn=True):
    """Envoie `count` paquets TCP SYN (ou UDP) via scapy (root requis)."""
    from scapy.all import sendp, Ether
    from scapy.layers.inet import IP, TCP, UDP

    pkts = []
    for _ in range(count):
        if syn:
            p = Ether() / IP(src=src, dst=dst) / TCP(sport=40000, dport=dst_port, flags="S")
        else:
            p = Ether() / IP(src=src, dst=dst) / UDP(sport=40000, dport=dst_port)
        pkts.append(p)
    sendp(pkts, iface=iface, verbose=False)
    return len(pkts)


def query_decision(base, token, ip):
    """POST /ai/decision {ip} -> action/score/decision."""
    return _post(
        f"{base}/ai/decision",
        {"ip": ip, "context": {}},
        headers={"Authorization": f"Bearer {token}"},
    )


def main():
    p = argparse.ArgumentParser(description="Test live backend -> modele -> decision.")
    p.add_argument("--base", default="http://127.0.0.1:8000", help="URL du backend")
    p.add_argument("--iface", default="lo", help="Interface d'envoi (doit etre capturee par le backend)")
    p.add_argument("--src", default="127.0.0.1", help="IP source des paquets")
    p.add_argument("--dst", default="127.0.0.2", help="IP destination")
    p.add_argument("--dst-port", type=int, default=80, help="Port destination")
    p.add_argument("--count", type=int, default=100, help="Nombre de paquets")
    p.add_argument("--udp", action="store_true", help="Envoyer de l'UDP au lieu de TCP SYN")
    p.add_argument("--user", default=None, help="User admin (defaut: INIT_ADMIN_USERNAME)")
    p.add_argument("--password", default=None, help="Mot de passe admin (defaut: INIT_ADMIN_PASSWORD)")
    args = p.parse_args()

    user = args.user or os.getenv("INIT_ADMIN_USERNAME", "admin")
    password = args.password or os.getenv("INIT_ADMIN_PASSWORD")
    if not password:
        p.error("Mot de passe admin requis (--password ou INIT_ADMIN_PASSWORD).")

    print(f"Backend : {args.base}")
    print(f"Login   : {user}")
    try:
        token = login(args.base, user, password)
    except urllib.error.HTTPError as e:
        p.error(f"Echec login ({e.code}) : verifie INIT_ADMIN_USERNAME / INIT_ADMIN_PASSWORD.")
    if not token:
        p.error("Login sans token.")
    print("Login OK.\n")

    print(f"Envoi de {args.count} paquets ({'UDP' if args.udp else 'TCP SYN'}) "
          f"{args.src} -> {args.dst}:{args.dst_port} sur {args.iface} ...")
    try:
        sent = send_attack(args.iface, args.src, args.dst, args.dst_port, args.count, syn=not args.udp)
    except PermissionError:
        p.error("Permission refusee pour sendp : lance ce script avec sudo (root requis).")
    except Exception as e:
        p.error(f"Envoi impossible : {e}")
    print(f"{sent} paquets envoyes.\n")

    # Laisser le backend capturer/traiter.
    time.sleep(1.5)

    print(f"Interrogation POST /ai/decision pour {args.src} ...")
    try:
        dec = query_decision(args.base, token, args.src)
    except urllib.error.HTTPError as e:
        p.error(f"Decision echouee ({e.code}) : {e.read().decode()[:200]}")
    except Exception as e:
        p.error(f"Decision echouee : {e}")

    action = dec.get("action")
    verdict = {0: "AUTORISE", 1: "ALERTE", 2: "BLOQUE"}.get(action, action)
    print("\n=== DECISION DU BACKEND ===")
    print(f"  ip        : {dec.get('ip')}")
    print(f"  action    : {action}  -> {verdict}")
    print(f"  score     : {dec.get('score')}")
    print(f"  decision  : {dec.get('decision')}")
    print(f"  severity  : {dec.get('severity')}")
    print(f"  degraded  : {dec.get('degraded')}")
    print(f"  reason    : {dec.get('explanation')}")


if __name__ == "__main__":
    main()