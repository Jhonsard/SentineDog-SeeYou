"""
Contrôleur de cycle de vie du moteur d'acquisition/analyse.

Centralise le pilotage du sniffer Scapy et du processeur de paquets afin que
l'API (POST /engine/sniffer/start|stop) puisse réellement armer/désarmer la
capture réseau, au lieu de la démarrer systématiquement au lancement.
"""
import asyncio
import contextlib
import logging
from typing import Any, Dict, Optional

from app.core.config import settings
from app.core.engine_state import engine_state
from app.engine.processor import PacketProcessor
from app.engine.queue_manager import PacketQueueManager
from app.engine.sniffer import NetworkSniffer
from app.core.network_iface import (
    NoUsableInterfaceError,
    validate_iface,
)

logger = logging.getLogger("ids_ips.engine")


class EngineController:
    """Pilote le sniffer et le processeur comme des tâches asyncio annulables."""

    def __init__(
        self,
        packet_queue: PacketQueueManager,
        processor: PacketProcessor,
        sniffer: NetworkSniffer,
    ) -> None:
        self.packet_queue = packet_queue
        self.processor = processor
        self.sniffer = sniffer
        self._sniffer_task: Optional[asyncio.Task] = None
        self._processor_task: Optional[asyncio.Task] = None

    @staticmethod
    def _is_task_running(task: Optional[asyncio.Task]) -> bool:
        return task is not None and not task.done()

    @property
    def sniffer_running(self) -> bool:
        return self._is_task_running(self._sniffer_task)

    @property
    def processor_running(self) -> bool:
        return self._is_task_running(self._processor_task)

    @property
    def running(self) -> bool:
        return self.sniffer_running

    def status(self) -> Dict[str, Any]:
        return {
            "running": self.running,
            "sniffer_running": self.sniffer_running,
            "processor_running": self.processor_running,
            "interface": self.sniffer.interface,
            "autostart": bool(getattr(settings, "SNIFFER_AUTOSTART", False)),
            "queue": self.packet_queue.get_metrics(),
        }

    async def start_processor(self) -> None:
        """Démarre le consommateur de la file (nécessaire pour traiter les paquets capturés)."""
        if self.processor_running:
            return
        self.processor._is_running = True
        self._processor_task = asyncio.create_task(
            self.processor.start_processing(self.packet_queue)
        )
        engine_state.set_processor_running(True)
        logger.info("Processeur de paquets démarré.")


    def _on_sniffer_task_done(self, task: asyncio.Task) -> None:
        """Synchronise l'état quand la tâche de capture se termine."""
        if self._sniffer_task is not task:
            return
        self._sniffer_task = None
        engine_state.set_sniffer_running(False)
        # Sans moteur actif, l'agent IA ne doit pas rester actif.
        try:
            from app.core import runtime_ai
            if runtime_ai.get_state().get("ai_mode_enabled", False):
                runtime_ai.set_state(ai_mode_enabled=False)
        except Exception:
            pass
        if task.cancelled():
            return
        exc = task.exception()
        if exc is not None:
            logger.error("Tâche de capture terminée en erreur : %s", exc)

    async def _ensure_sniffer_task(self) -> bool:
        """Assure qu'une seule tâche de capture est en cours.

        Retourne true si la capture est armée après l'appel.
        """
        if self._sniffer_task is not None and not self._sniffer_task.done():
            engine_state.set_sniffer_running(True)
            return True

        self.sniffer.interface = settings.NETWORK_INTERFACE
        if not validate_iface(self.sniffer.interface):
            engine_state.set_sniffer_running(False)
            logger.warning(
                "L'interface %s n'est pas utilisable : capture non armée.",
                self.sniffer.interface,
            )
            return False

        task = asyncio.create_task(self.sniffer.start_capture())
        self._sniffer_task = task
        task.add_done_callback(self._on_sniffer_task_done)
        engine_state.set_sniffer_running(True)
        await asyncio.sleep(0)
        if task.done():
            if self._sniffer_task is task:
                self._sniffer_task = None
            engine_state.set_sniffer_running(False)
            reason = None
            if not task.cancelled():
                reason = task.exception()
            logger.warning(
                "Capture non armée sur l'interface %s : %s",
                self.sniffer.interface,
                reason,
            )
            return False

        logger.info(
            "Capture réseau armée sur l'interface %s.",
            self.sniffer.interface,
        )
        return True

    async def start_sniffer(self) -> Dict[str, Any]:
        """Arme la capture réseau sur l'interface sélectionnée par l'admin.

        Idempotent : ne recrée pas de tâche si la capture tourne déjà.
        """
        await self.start_processor()
        if not await self._ensure_sniffer_task():
            return {"started": False, "reason": "interface_unavailable", **self.status()}
        return {"started": True, **self.status()}

    async def stop_sniffer(self) -> Dict[str, Any]:
        """Désarme la capture réseau sans arrêter le processeur."""
        was_running = self.sniffer_running

        with contextlib.suppress(Exception):
            await self.sniffer.stop_capture()

        task = self._sniffer_task
        self._sniffer_task = None
        if task is not None:
            task.cancel()
            with contextlib.suppress(asyncio.CancelledError, Exception):
                await task

        engine_state.set_sniffer_running(False)

        # Purge la file : aucun paquet capturé avant l'arrêt n'est traité après.
        drained = 0
        while True:
            try:
                self.packet_queue.get_nowait()
            except asyncio.QueueEmpty:
                break
            else:
                self.packet_queue.task_done()
                drained += 1
        if drained:
            logger.info("File de capture purgée à l'arrêt (%d paquet(s)).", drained)

        if not was_running:
            return {"stopped": False, "reason": "not_running", **self.status()}
        logger.info("Capture réseau désarmée.")
        return {"stopped": True, **self.status()}

    async def switch_interface(self, new_interface: str) -> Dict[str, Any]:
        """Change réellement l'interface de capture et redémarre le sniffer.

        L'ancienne capture est stoppée (ressources libérées), la nouvelle
        interface est validée puis armée. En cas d'échec, l'ancienne
        interface est restaurée. Retourne le statut du moteur après action.
        """
        old_interface = self.sniffer.interface
        running = self.sniffer_running

        if running:
            with contextlib.suppress(Exception):
                await self.sniffer.stop_capture()

            task = self._sniffer_task
            self._sniffer_task = None
            if task is not None:
                task.cancel()
                with contextlib.suppress(asyncio.CancelledError, Exception):
                    await task

            engine_state.set_sniffer_running(False)

        self.sniffer.interface = new_interface
        if not validate_iface(new_interface):
            self.sniffer.interface = old_interface
            logger.warning(
                "Interface %s non utilisable : repli sur %s.", new_interface, old_interface,
            )
            return {
                "switched": False,
                "reason": "interface_unavailable",
                "interface": old_interface,
                **self.status(),
            }

        if running:
            started = await self._ensure_sniffer_task()
            if not started:
                self.sniffer.interface = old_interface
                return {
                    "switched": False,
                    "reason": "interface_unavailable",
                    "interface": old_interface,
                    **self.status(),
                }

        logger.info(
            "Changement d'interface de capture : %s -> %s.",
            old_interface, new_interface,
        )
        return {"switched": True, "interface": new_interface, **self.status()}

    async def shutdown(self) -> None:
        """Arrêt propre de toutes les tâches du moteur (appelé au lifespan shutdown)."""
        if self.sniffer_running:
            with contextlib.suppress(Exception):
                await self.stop_sniffer()

        if self.processor_running:
            self.processor.stop_processing()
            task = self._processor_task
            self._processor_task = None
            if task is not None:
                task.cancel()
                with contextlib.suppress(asyncio.CancelledError, Exception):
                    await task
            engine_state.set_processor_running(False)
