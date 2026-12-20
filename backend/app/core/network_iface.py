"""Détection et validation sécurisée des interfaces réseau."""
import logging
import os
import re
import subprocess
from dataclasses import dataclass
from typing import List, Optional

logger = logging.getLogger("ids_ips.realtime_iface")


IFACE_NAME_RE = re.compile(r"^[a-zA-Z0-9_.+\-]+$")


@dataclass(frozen=True)
class IfaceInfo:
    name: str
    operstate: str
    mac: Optional[str]
    ipv4: Optional[str]


def detect_interfaces() -> List[IfaceInfo]:
    """Retourne les interfaces réseau disponibles sur la machine.

    Explore /sys/class/net pour les noms et états, et utilise 'ip' pour les IPv4.
    """
    ifaces: List[IfaceInfo] = []
    net_dir = "/sys/class/net"

    if not os.path.isdir(net_dir):
        return ifaces

    for name in sorted(os.listdir(net_dir)):
        operstate_path = os.path.join(net_dir, name, "operstate")
        operstate = "unknown"
        if os.path.isfile(operstate_path):
            try:
                with open(operstate_path, "r") as fh:
                    operstate = fh.read().strip().lower()
            except (OSError, IOError):
                pass

        mac: Optional[str] = None
        addr_path = os.path.join(net_dir, name, "address")
        if os.path.isfile(addr_path):
            try:
                with open(addr_path, "r") as fh:
                    mac = fh.read().strip()
            except (OSError, IOError):
                pass

        ipv4: Optional[str] = None
        try:
            result = subprocess.run(
                ["ip", "-4", "addr", "show", name],
                capture_output=True,
                text=True,
                timeout=10,
            )
            for line in result.stdout.splitlines():
                line = line.strip()
                if line.startswith("inet "):
                    ipv4 = line.split()[1].split("/")[0]
                    break
        except (FileNotFoundError, OSError):
            ipv4 = None

        ifaces.append(IfaceInfo(name=name, operstate=operstate, mac=mac, ipv4=ipv4))

    return ifaces


def validate_iface(name: str) -> bool:
    """Vérifie que le nom de l'interface est valide et détectable.

    Une interface valide est détectée dans la liste courante et son état
    est conforme à une utilisation possible (up ou unknown).
    """
    if not IFACE_NAME_RE.match(name):
        logger.warning("Nom d'interface invalide : %s", name)
        return False

    for info in detect_interfaces():
        if info.name == name and info.operstate in ("up", "unknown"):
            return True

    return False


class BlockedIfaceError(Exception):
    """Levée quand l'interface demandée ne peut pas être utilisée."""

    def __init__(self, iface: str, reason: Optional[str] = None) -> None:
        super().__init__(f"L'interface {iface} est bloquée : {reason or 'inutilisable'}")
        self.iface = iface
        self.reason = reason or "inutilisable"


class NoUsableInterfaceError(Exception):
    """Levée quand aucune interface utilisable n'est disponible."""

    def __init__(self, reason: Optional[str] = None) -> None:
        super().__init__(reason or "Aucune interface réseau utilisable n'a été détectée.")
        self.reason = reason or "Aucune interface réseau utilisable n'a été détectée."
