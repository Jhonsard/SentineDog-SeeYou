#!/usr/bin/env python3
"""Diagnostic SMTP étape par étape pour SentineDog-SeeYou (Backend V2).

Usage :
    python scripts/smtp_check.py           # connecte / EHLO / STARTTLS / LOGIN uniquement
    python scripts/smtp_check.py --send    # envoie aussi un e-mail de test à ADMIN_EMAIL

Lit .env (répertoire courant ou parent du script), n'affiche JAMAIS le mot de passe.
Aucune dépendance externe : smtplib / ssl / socket uniquement.
"""
from __future__ import annotations

import argparse
import os
import smtplib
import ssl
import sys
from email.mime.text import MIMEText
from pathlib import Path


def load_env() -> dict:
    candidates = [Path.cwd() / ".env", Path(__file__).resolve().parents[1] / ".env"]
    for path in candidates:
        if path.is_file():
            values = {}
            for line in path.read_text(encoding="utf-8", errors="ignore").splitlines():
                line = line.strip()
                if not line or line.startswith("#") or "=" not in line:
                    continue
                key, value = line.split("=", 1)
                values[key.strip()] = value.strip().strip('"').strip("'")
            return values
    return dict(os.environ)


def main() -> int:
    parser = argparse.ArgumentParser(description="Test SMTP étape par étape")
    parser.add_argument("--send", action="store_true", help="envoie un e-mail de test à ADMIN_EMAIL")
    parser.add_argument("--to", default=None, help="destinataire du mail de test (défaut ADMIN_EMAIL)")
    args = parser.parse_args()

    env = load_env()
    host = env.get("SMTP_SERVER")
    try:
        port = int(env.get("SMTP_PORT", "587"))
    except ValueError:
        print("ERREUR : SMTP_PORT invalide dans .env")
        return 2
    username = env.get("SMTP_USERNAME") or ""
    password = env.get("SMTP_PASSWORD") or ""
    sender = env.get("SMTP_SENDER_EMAIL") or ""
    admin = env.get("ADMIN_EMAIL") or ""
    timeout = int(env.get("SMTP_TIMEOUT_SECONDS", "15") or 15)
    use_ssl_raw = str(env.get("SMTP_USE_SSL", "auto")).strip().lower()
    if use_ssl_raw in ("1", "true", "yes", "on", "ssl"):
        use_ssl = True
    elif use_ssl_raw in ("0", "false", "no", "off", "starttls"):
        use_ssl = False
    else:
        use_ssl = port == 465

    # --- Diagnostic des identifiants (sans afficher le mot de passe) ---
    print("== Diagnostic de configuration (aucun secret affiché) ==")
    print(f"- SMTP_SERVER          : {host or '(manquant)'}")
    print(f"- SMTP_PORT            : {port} (SSL={use_ssl})")
    print(f"- SMTP_USERNAME        : {username or '(manquant)'}")
    if username and "@" not in username:
        print("  /!\\ SMTP_USERNAME ne contient pas '@' : Gmail exige l'adresse complète.")
    print(f"- Longueur SMTP_PASSWORD : {len(password)} caractère(s)")
    if len(password) != 16 and "gmail" in (host or "").lower():
        print("  /!\\ Mot de passe d'application Gmail attendu : 16 caractères, sans espaces.")
    if not all([host, port, username, password, sender, admin]):
        print("ERREUR : paramètres SMTP incomplets dans .env")
        return 2

    context = ssl.create_default_context()
    stage = "CONNECT"
    server = None
    try:
        print("\n== Test des étapes SMTP ==")
        if use_ssl:
            server = smtplib.SMTP_SSL(host, port, context=context, timeout=timeout)
        else:
            server = smtplib.SMTP(host, port, timeout=timeout)
        print(f"[OK] CONNECT {host}:{port}")

        stage = "EHLO"
        code, msg = server.ehlo()
        print(f"[OK] EHLO initial ({code})")

        if not use_ssl:
            stage = "STARTTLS"
            server.starttls(context=context)
            print("[OK] STARTTLS")
            stage = "EHLO"
            code, msg = server.ehlo()
            print(f"[OK] EHLO après STARTTLS ({code})")

        stage = "LOGIN"
        server.login(username, password)
        print("[OK] LOGIN (authentification acceptée)")

        if args.send:
            stage = "SEND"
            recipient = args.to or admin
            mail = MIMEMultipart("alternative")
            mail["From"] = sender
            mail["To"] = recipient
            mail["Subject"] = "[TEST] SentineDog SMTP check"
            mail.attach(MIMEText(
                "Ceci est un e-mail de test envoyé par scripts/smtp_check.py.\n",
                "plain", "utf-8",
            ))
            server.send_message(mail)
            print(f"[OK] SEND vers {recipient}")
        else:
            print("(envoi non testé : relancer avec --send)")
        return 0
    except Exception as exc:
        print(f"[ECHEC] Étape {stage} : {exc.__class__.__name__}")
        if stage == "LOGIN":
            print(
                "Diagnostic : authentification refusée ou connexion coupée par le serveur. "
                "Vérifier SMTP_USERNAME (adresse complète) et le mot de passe d'application "
                "(16 caractères, sans espaces)."
            )
        else:
            print(f"Détail : {str(exc)[:200]}")
        return 1
    finally:
        if server is not None:
            try:
                server.quit()
            except Exception:
                pass


if __name__ == "__main__":
    sys.exit(main())
