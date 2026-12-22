"""
Tests pour le CriticalTrigger (Chantier D).
Tests unitaires sans réseau, avec horloge injectable.
"""
import asyncio
import time
from unittest.mock import AsyncMock, MagicMock, patch

import pytest

from app.services.critical_trigger import (
    CriticalEvent,
    CriticalEventBus,
    SlidingWindowCounter,
    DistinctPortTracker,
    CriticalTrigger,
    critical_trigger,
)


class TestSlidingWindowCounter:
    """Tests pour SlidingWindowCounter."""

    def test_basic_count(self):
        counter = SlidingWindowCounter(window_seconds=5)
        now = 1000.0

        # Ajouter quelques événements
        assert counter.add("1.2.3.4", now) == 1
        assert counter.add("1.2.3.4", now + 1) == 2
        assert counter.add("1.2.3.4", now + 2) == 3

        # Vérifier get sans ajouter
        assert counter.get("1.2.3.4", now + 2) == 3

    def test_window_expiration(self):
        counter = SlidingWindowCounter(window_seconds=5)
        now = 1000.0

        counter.add("1.2.3.4", now)
        counter.add("1.2.3.4", now + 1)
        counter.add("1.2.3.4", now + 2)

        # Après 5 secondes, les premiers expirent
        assert counter.get("1.2.3.4", now + 5) == 2  # now+1 et now+2
        assert counter.get("1.2.3.4", now + 6) == 1  # now+2 seulement
        assert counter.get("1.2.3.4", now + 8) == 0  # tout expiré

    def test_cleanup(self):
        counter = SlidingWindowCounter(window_seconds=5)
        now = 1000.0

        counter.add("1.2.3.4", now)
        counter.add("5.6.7.8", now)

        # Nettoyer avec un now explicite (simuler que 2 secondes se sont écoulées)
        counter.cleanup(max_age_seconds=1, now=now + 2)

        # Les entrées devraient être nettoyées car max_age_seconds=1 et maintenant=now+2
        assert counter.get("1.2.3.4", now + 2) == 0


class TestDistinctPortTracker:
    """Tests pour DistinctPortTracker."""

    def test_distinct_ports(self):
        tracker = DistinctPortTracker(window_seconds=5)
        now = 1000.0

        assert tracker.add("1.2.3.4", 80, now) == 1
        assert tracker.add("1.2.3.4", 443, now) == 2
        assert tracker.add("1.2.3.4", 80, now + 1) == 2  # port déjà vu
        assert tracker.add("1.2.3.4", 22, now + 1) == 3

    def test_port_expiration(self):
        tracker = DistinctPortTracker(window_seconds=5)
        now = 1000.0

        tracker.add("1.2.3.4", 80, now)
        tracker.add("1.2.3.4", 443, now + 1)
        tracker.add("1.2.3.4", 22, now + 2)

        # Après fenêtre, les ports expirent
        assert tracker.get("1.2.3.4", now + 5) == 2  # 443, 22
        assert tracker.get("1.2.3.4", now + 7) == 0  # tout expiré


class TestCriticalEventBus:
    """Tests pour le bus d'événements CriticalEvent."""

    @pytest.mark.asyncio
    async def test_subscribe_and_emit(self):
        bus = CriticalEventBus()
        received = []

        async def handler(event):
            received.append(event)

        bus.subscribe(handler)

        event = CriticalEvent(
            ip="1.2.3.4",
            signal="syn",
            value=150,
            window_s=5,
            protocols={"TCP": 150},
            event_count=150,
            score=100,
            rule_id=1,
            rule_status="ACTIVE",
            alert_id=10,
            ts=time.time(),
        )

        await bus.emit(event)

        assert len(received) == 1
        assert received[0].ip == "1.2.3.4"
        assert received[0].signal == "syn"

    @pytest.mark.asyncio
    async def test_exception_isolation(self):
        """Un abonné qui lève une exception ne bloque pas les autres."""
        bus = CriticalEventBus()
        received = []
        error_raised = False

        async def bad_handler(event):
            nonlocal error_raised
            error_raised = True
            raise ValueError("Erreur volontaire")

        async def good_handler(event):
            received.append(event)

        bus.subscribe(bad_handler)
        bus.subscribe(good_handler)

        event = CriticalEvent(
            ip="1.2.3.4", signal="syn", value=150, window_s=5,
            protocols={}, event_count=150, score=100,
            rule_id=1, rule_status="ACTIVE", alert_id=10, ts=time.time()
        )

        await bus.emit(event)

        assert error_raised
        assert len(received) == 1  # Le bon handler a quand même reçu l'événement


class TestCriticalTrigger:
    """Tests pour CriticalTrigger."""

    @pytest.fixture
    def trigger(self):
        """Crée un CriticalTrigger avec configuration de test."""
        with patch("app.services.critical_trigger.settings") as mock_settings:
            with patch("app.services.critical_trigger.firewall_manager") as mock_fw:
                with patch("app.services.critical_trigger.mitigation_service") as mock_mitigation:
                    with patch("app.services.critical_trigger.engine_state") as mock_engine:
                        mock_settings.CRITICAL_TRIGGER_ENABLED = True
                        mock_settings.CRITICAL_WINDOW_SECONDS = 5
                        mock_settings.CRITICAL_SYN_COUNT = 10
                        mock_settings.CRITICAL_DISTINCT_PORTS = 5
                        mock_settings.CRITICAL_PACKETS_PER_SECOND = 50
                        mock_settings.CRITICAL_ICMP_COUNT = 10
                        mock_settings.CRITICAL_COOLDOWN_SECONDS = 10

                        mock_fw.is_protected.return_value = False
                        mock_engine.is_manual = False
                        mock_mitigation.find_rule = AsyncMock(return_value=None)
                        mock_mitigation.request_block = AsyncMock(return_value={
                            "id": 1, "status": "ACTIVE"
                        })
                        mock_mitigation.promote_pending_to_active = AsyncMock(return_value={
                            "id": 1, "status": "ACTIVE"
                        })

                        trigger = CriticalTrigger()
                        yield trigger

                        # Nettoyage
                        asyncio.run(trigger.stop())

    @pytest.mark.asyncio
    async def test_syn_threshold_trigger(self, trigger):
        """Test : seuil SYN déclenche un événement."""
        features = {
            "source_ip": "192.168.1.100",
            "destination_ip": "10.0.0.1",
            "destination_port": 80,
            "protocol": "TCP",
            "flags_int": 0x02,  # SYN pur
            "timestamp": time.time(),
        }

        # Envoyer 9 SYN - pas de déclenchement
        for i in range(9):
            event = await trigger.process_packet(features)
            assert event is None

        # 10ème SYN - déclenchement
        event = await trigger.process_packet(features)
        assert event is not None
        assert event.signal == "syn"
        assert event.value == 10
        assert event.ip == "192.168.1.100"

    @pytest.mark.asyncio
    async def test_below_threshold_no_trigger(self, trigger):
        """Test : sous le seuil, pas d'événement."""
        features = {
            "source_ip": "192.168.1.101",
            "destination_ip": "10.0.0.1",
            "destination_port": 80,
            "protocol": "TCP",
            "flags_int": 0x02,
            "timestamp": time.time(),
        }

        for i in range(5):  # Bien en dessous du seuil de 10
            event = await trigger.process_packet(features)
            assert event is None

    @pytest.mark.asyncio
    async def test_distinct_ports_trigger(self, trigger):
        """Test : seuil ports distincts déclenche."""
        base_time = time.time()

        for port in range(6):  # 6 ports distincts, seuil = 5
            features = {
                "source_ip": "192.168.1.102",
                "destination_ip": "10.0.0.1",
                "destination_port": 1000 + port,
                "protocol": "TCP",
                "flags_int": 0x12,  # SYN-ACK
                "timestamp": base_time,
            }
            event = await trigger.process_packet(features)

            if port < 4:  # ports 0,1,2,3 (4 premiers) - pas de déclenchement
                assert event is None
            elif port == 4:  # 5ème port distinct (index 4) - déclenchement
                assert event is not None
                assert event.signal == "distinct_ports"
                assert event.value >= 5
            else:  # port 5 - cooldown empêche le re-déclenchement
                assert event is None

    @pytest.mark.asyncio
    async def test_pps_trigger(self, trigger):
        """Test : seuil paquets/seconde déclenche."""
        base_time = time.time()

        # Envoyer 250 paquets sur 5 secondes = 50 pps (seuil)
        for i in range(250):
            features = {
                "source_ip": "192.168.1.103",
                "destination_ip": "10.0.0.1",
                "destination_port": 80,
                "protocol": "TCP",
                "flags_int": 0x10,  # ACK
                "timestamp": base_time + (i * 0.02),  # 50 paquets/s
            }
            event = await trigger.process_packet(features)

            if i < 249:
                assert event is None
            else:
                assert event is not None
                assert event.signal == "pps"
                assert event.value >= 50

    @pytest.mark.asyncio
    async def test_icmp_trigger(self, trigger):
        """Test : seuil ICMP déclenche."""
        base_time = time.time()

        for i in range(11):  # Seuil = 10
            features = {
                "source_ip": "192.168.1.104",
                "destination_ip": "10.0.0.1",
                "destination_port": 0,
                "protocol": "ICMP",
                "flags_int": 0,
                "timestamp": base_time,
            }
            event = await trigger.process_packet(features)

            if i < 9:  # indices 0-8 : pas de déclenchement (count < 10)
                assert event is None
            elif i == 9:  # 10ème paquet (index 9) : déclenchement
                assert event is not None
                assert event.signal == "icmp"
                assert event.value >= 10
            else:  # index 10 : cooldown empêche le re-déclenchement
                assert event is None

    @pytest.mark.asyncio
    async def test_protected_ip_no_trigger(self, trigger):
        """Test : IP protégée ne déclenche jamais."""
        with patch("app.services.critical_trigger.firewall_manager") as mock_fw:
            mock_fw.is_protected.return_value = True

            features = {
                "source_ip": "127.0.0.1",
                "destination_ip": "10.0.0.1",
                "destination_port": 80,
                "protocol": "TCP",
                "flags_int": 0x02,
                "timestamp": time.time(),
            }

            # Même avec beaucoup de SYN, pas de déclenchement
            for i in range(20):
                event = await trigger.process_packet(features)
                assert event is None

    @pytest.mark.asyncio
    async def test_cooldown_prevents_retrigger(self, trigger):
        """Test : cooldown empêche le re-déclenchement."""
        features = {
            "source_ip": "192.168.1.105",
            "destination_ip": "10.0.0.1",
            "destination_port": 80,
            "protocol": "TCP",
            "flags_int": 0x02,
            "timestamp": time.time(),
        }

        # Déclencher une première fois
        for i in range(10):
            event = await trigger.process_packet(features)

        assert event is not None
        first_event = event

        # Immédiatement après, renvoyer des paquets - pas de nouvel événement
        for i in range(10):
            event = await trigger.process_packet(features)
            assert event is None, "Cooldown devrait empêcher le re-déclenchement"

    @pytest.mark.asyncio
    async def test_disabled_trigger(self):
        """Test : trigger désactivé ne fait rien."""
        with patch("app.services.critical_trigger.settings") as mock_settings:
            mock_settings.CRITICAL_TRIGGER_ENABLED = False
            mock_settings.CRITICAL_WINDOW_SECONDS = 5
            mock_settings.CRITICAL_SYN_COUNT = 10
            mock_settings.CRITICAL_DISTINCT_PORTS = 5
            mock_settings.CRITICAL_PACKETS_PER_SECOND = 50
            mock_settings.CRITICAL_ICMP_COUNT = 10
            mock_settings.CRITICAL_COOLDOWN_SECONDS = 10

            trigger = CriticalTrigger()

            features = {
                "source_ip": "192.168.1.106",
                "destination_ip": "10.0.0.1",
                "destination_port": 80,
                "protocol": "TCP",
                "flags_int": 0x02,
                "timestamp": time.time(),
            }

            for i in range(20):
                event = await trigger.process_packet(features)
                assert event is None

            await trigger.stop()

    @pytest.mark.asyncio
    async def test_zero_threshold_disables_signal(self):
        """Test : seuil à 0 désactive ce signal."""
        with patch("app.services.critical_trigger.settings") as mock_settings:
            mock_settings.CRITICAL_TRIGGER_ENABLED = True
            mock_settings.CRITICAL_WINDOW_SECONDS = 5
            mock_settings.CRITICAL_SYN_COUNT = 0  # Désactivé
            mock_settings.CRITICAL_DISTINCT_PORTS = 5
            mock_settings.CRITICAL_PACKETS_PER_SECOND = 50
            mock_settings.CRITICAL_ICMP_COUNT = 10
            mock_settings.CRITICAL_COOLDOWN_SECONDS = 10

            trigger = CriticalTrigger()

            features = {
                "source_ip": "192.168.1.107",
                "destination_ip": "10.0.0.1",
                "destination_port": 80,
                "protocol": "TCP",
                "flags_int": 0x02,
                "timestamp": time.time(),
            }

            # Même avec beaucoup de SYN, pas de déclenchement (seuil = 0)
            for i in range(100):
                event = await trigger.process_packet(features)
                assert event is None

            await trigger.stop()


class TestCriticalTriggerIntegration:
    """Tests d'intégration avec mitigation_service mocké."""

    @pytest.mark.asyncio
    async def test_existing_pending_promoted_to_active(self):
        """Test : règle PENDING existante est promue en ACTIVE."""
        with patch("app.services.critical_trigger.settings") as mock_settings:
            mock_settings.CRITICAL_TRIGGER_ENABLED = True
            mock_settings.CRITICAL_WINDOW_SECONDS = 5
            mock_settings.CRITICAL_SYN_COUNT = 10
            mock_settings.CRITICAL_DISTINCT_PORTS = 5
            mock_settings.CRITICAL_PACKETS_PER_SECOND = 50
            mock_settings.CRITICAL_ICMP_COUNT = 10
            mock_settings.CRITICAL_COOLDOWN_SECONDS = 10

            with patch("app.services.critical_trigger.mitigation_service") as mock_mitigation:
                with patch("app.services.critical_trigger.firewall_manager") as mock_fw:
                    with patch("app.services.critical_trigger.engine_state") as mock_engine:
                        mock_fw.is_protected.return_value = False
                        mock_engine.is_manual = False

                        # Mock : règle PENDING existante
                        mock_pending_rule = MagicMock()
                        mock_pending_rule.id = 42
                        mock_pending_rule.status = "PENDING"
                        mock_mitigation.find_rule = AsyncMock(return_value=mock_pending_rule)
                        mock_mitigation.promote_pending_to_active = AsyncMock(return_value={
                            "id": 42, "status": "ACTIVE"
                        })

                        trigger = CriticalTrigger()
                        # L'agent IA doit demander le blocage (nouvelle règle).
                        trigger._agent_decision_for = MagicMock(return_value=("block", None))

                        features = {
                            "source_ip": "192.168.1.200",
                            "destination_ip": "10.0.0.1",
                            "destination_port": 80,
                            "protocol": "TCP",
                            "flags_int": 0x02,
                            "timestamp": time.time(),
                        }

                        for i in range(10):
                            event = await trigger.process_packet(features)

                        assert event is not None
                        assert event.rule_id == 42
                        assert event.rule_status == "ACTIVE"

                        # Vérifier que promote a été appelé
                        mock_mitigation.promote_pending_to_active.assert_called_once_with(42, actor="critical_trigger")

                        await trigger.stop()

    @pytest.mark.asyncio
    async def test_manual_mode_keeps_pending(self):
        """Test : en mode manuel, la règle reste PENDING."""
        with patch("app.services.critical_trigger.settings") as mock_settings:
            mock_settings.CRITICAL_TRIGGER_ENABLED = True
            mock_settings.CRITICAL_WINDOW_SECONDS = 5
            mock_settings.CRITICAL_SYN_COUNT = 10
            mock_settings.CRITICAL_DISTINCT_PORTS = 5
            mock_settings.CRITICAL_PACKETS_PER_SECOND = 50
            mock_settings.CRITICAL_ICMP_COUNT = 10
            mock_settings.CRITICAL_COOLDOWN_SECONDS = 10

            with patch("app.services.critical_trigger.mitigation_service") as mock_mitigation:
                with patch("app.services.critical_trigger.firewall_manager") as mock_fw:
                    with patch("app.services.critical_trigger.engine_state") as mock_engine:
                        mock_fw.is_protected.return_value = False
                        mock_engine.is_manual = True  # Mode manuel

                        mock_mitigation.find_rule = AsyncMock(return_value=None)
                        mock_mitigation.request_block = AsyncMock(return_value={
                            "id": 99, "status": "PENDING"
                        })

                        trigger = CriticalTrigger()
                        # L'agent IA doit demander le blocage (nouvelle règle).
                        trigger._agent_decision_for = MagicMock(return_value=("block", None))

                        features = {
                            "source_ip": "192.168.1.201",
                            "destination_ip": "10.0.0.1",
                            "destination_port": 80,
                            "protocol": "TCP",
                            "flags_int": 0x02,
                            "timestamp": time.time(),
                        }

                        for i in range(10):
                            event = await trigger.process_packet(features)

                        assert event is not None
                        assert event.rule_id == 99
                        assert event.rule_status == "PENDING"  # Reste PENDING en mode manuel

                        # Vérifier que request_block a été appelé avec force_pending=True
                        mock_mitigation.request_block.assert_called_once()
                        call_kwargs = mock_mitigation.request_block.call_args.kwargs
                        assert call_kwargs["force_pending"] is True

                        await trigger.stop()

    @pytest.mark.asyncio
    async def test_no_block_when_agent_does_not_block(self):
        """Seuil franchi mais l'agent ne demande pas le blocage : alerte seule."""
        with patch("app.services.critical_trigger.settings") as mock_settings:
            mock_settings.CRITICAL_TRIGGER_ENABLED = True
            mock_settings.CRITICAL_WINDOW_SECONDS = 5
            mock_settings.CRITICAL_SYN_COUNT = 10
            mock_settings.CRITICAL_DISTINCT_PORTS = 5
            mock_settings.CRITICAL_PACKETS_PER_SECOND = 50
            mock_settings.CRITICAL_ICMP_COUNT = 10
            mock_settings.CRITICAL_COOLDOWN_SECONDS = 10

            with patch("app.services.critical_trigger.mitigation_service") as mock_mitigation:
                with patch("app.services.critical_trigger.firewall_manager") as mock_fw:
                    with patch("app.services.critical_trigger.engine_state") as mock_engine:
                        mock_fw.is_protected.return_value = False
                        mock_engine.is_manual = False
                        mock_mitigation.find_rule = AsyncMock(return_value=None)
                        mock_mitigation.request_block = AsyncMock()

                        trigger = CriticalTrigger()
                        trigger._agent_decision_for = MagicMock(return_value=("alert", None))

                        features = {
                            "source_ip": "192.168.1.202",
                            "destination_ip": "10.0.0.1",
                            "destination_port": 80,
                            "protocol": "TCP",
                            "flags_int": 0x02,
                            "timestamp": time.time(),
                        }

                        for i in range(10):
                            event = await trigger.process_packet(features)

                        assert event is not None
                        assert event.rule_status == "NONE"
                        assert event.rule_id is None
                        mock_mitigation.request_block.assert_not_called()

                        await trigger.stop()


if __name__ == "__main__":
    pytest.main([__file__, "-v"])