import subprocess
import os
import logging

logger = logging.getLogger("ids_ips.firewall")


def _detect_and_add_protected_ips(protected_ips: list[str]) -> list[str]:
    """
    Détecte automatiquement : IP locale, passerelle par défaut, DNS
    et les ajoute à la liste protégée.
    Modifie la liste en place et la renvoie.
    """
    ips_to_add = []

    # 1. IP Locale
    try:
        import socket
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s.connect(("8.8.8.8", 80))
        local_ip = s.getsockname()[0]
        s.close()
        ips_to_add.append(local_ip)
    except Exception as e:
        logger.debug("Détection IP locale échouée: %s", e)

    # 2. Passerelle par défaut
    try:
        route = subprocess.check_output(["ip", "route", "show", "default"], text=True)
        # ex: "default via 192.168.1.1 dev wlan0 ..."
        parts = route.split()
        if "via" in parts:
            gateway = parts[parts.index("via") + 1]
            ips_to_add.append(gateway)
    except Exception as e:
        logger.debug("Détection passerelle échouée: %s", e)

    # 3. DNS
    try:
        if os.path.exists("/etc/resolv.conf"):
            with open("/etc/resolv.conf", "r") as f:
                for line in f:
                    if line.startswith("nameserver"):
                        ips_to_add.append(line.split()[1])
    except Exception as e:
        logger.debug("Détection DNS échouée: %s", e)

    for ip in ips_to_add:
        if ip not in protected_ips:
            protected_ips.append(ip)
            logger.info("IP détectée %s ajoutée automatiquement à la liste protégée.", ip)

    return protected_ips