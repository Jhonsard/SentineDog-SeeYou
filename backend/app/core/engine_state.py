"""
Source de vérité unique pour l'état du moteur IDS/IPS.

Remplace les booléens dispersés (ai_mode_enabled, rl_manual_mode, ...)
par un état centralisé : sniffer démarré, agent chargé, mode d'exécution.
"""
import threading
from enum import Enum
from typing import Optional


class EngineMode(str, Enum):
    MANUAL = "manual"
    ASSISTED = "assisted"


class EngineState:
    """État global du moteur d'interception et de décision."""

    def __init__(self) -> None:
        self._lock = threading.RLock()
        self.sniffer_running: bool = False
        self.processor_running: bool = False
        self.agent_loaded: bool = False
        self.mode: EngineMode = EngineMode.ASSISTED
        self.agent_version: Optional[str] = None

    @property
    def is_manual(self) -> bool:
        return self.mode == EngineMode.MANUAL

    @property
    def is_assisted(self) -> bool:
        return self.mode == EngineMode.ASSISTED

    def set_sniffer_running(self, value: bool) -> None:
        with self._lock:
            self.sniffer_running = bool(value)

    def set_processor_running(self, value: bool) -> None:
        with self._lock:
            self.processor_running = bool(value)

    def set_agent_loaded(self, value: bool, version: Optional[str] = None) -> None:
        with self._lock:
            self.agent_loaded = bool(value)
            if version is not None:
                self.agent_version = version

    def set_mode(self, mode: EngineMode) -> EngineMode:
        with self._lock:
            self.mode = mode
        return self.mode

    def snapshot(self) -> dict:
        with self._lock:
            return {
                "sniffer_running": self.sniffer_running,
                "processor_running": self.processor_running,
                "agent_loaded": self.agent_loaded,
                "agent_version": self.agent_version,
                "mode": self.mode.value,
            }

    def engine_or_agent_started(self) -> bool:
        """Précondition pour un blocage manuel : moteur ou agent démarré."""
        with self._lock:
            return self.sniffer_running or self.processor_running or self.agent_loaded


engine_state = EngineState()