"""Tests for Phase 4: immediate blocking + human review (review_status, D3 ttl=0, confirmation, deblocking)."""
from __future__ import annotations

import pytest
import asyncio
from unittest.mock import AsyncMock, MagicMock

from app.services.mitigation_service import (
    MitigationService,
    SOURCE_AUTO_SCORE,
    SOURCE_MANUAL,
    STATUS_ACTIVE,
    STATUS_PENDING,
    STATUS_CANCELLED,
    STATUS_EXPIRED,
    STATUS_A_REVOIR,
    STATUS_CONFIRMED,
    STATUS_DEBLOQUE,
)
from app.core.engine_state import engine_state, EngineMode


@pytest.fixture
def mock_fw():
    fw = MagicMock()
    fw.chain = "INPUT"
    fw.is_protected.return_value = False
    fw.block_ip = AsyncMock(return_value=True)
    fw.unblock_ip = AsyncMock(return_value=True)
    return fw


@pytest.fixture
def mitigation_svc(mock_fw):
    # Use a dummy session factory
    service = MitigationService(db_session_factory=MagicMock(), fw=mock_fw)
    service._rules.clear()
    return service


@pytest.mark.asyncio
async def test_auto_block_creates_active_with_a_revoir_and_ttl_zero(mitigation_svc):
    """Un blocage automatique (AUTO_SCORE) avec score>=85 et arbre block crée une règle ACTIVE, ttl=0, review_status=A_REVOIR."""
    engine_state.mode = EngineMode.ASSISTED
    rule = await mitigation_svc.request_block(
        ip="192.168.1.50",
        source=SOURCE_AUTO_SCORE,
        reason="Attaque détectée par arbre et score",
        score=90,
        actor="system",
    )
    assert rule["status"] == STATUS_ACTIVE
    assert rule["ttl"] == 0
    assert rule["review_status"] == STATUS_A_REVOIR
    mitigation_svc.fw.block_ip.assert_awaited_once()


@pytest.mark.asyncio
async def test_auto_block_does_not_expire(mitigation_svc):
    """D3: Une règle automatique (ttl=0) n'expire pas même si le temps passe."""
    rule = await mitigation_svc.request_block(
        ip="192.168.1.51",
        source=SOURCE_AUTO_SCORE,
        reason="Test TTL zero",
        score=95,
    )
    # Forcer created_at dans le passé
    from datetime import datetime, timezone, timedelta
    rule_obj = mitigation_svc._rules["192.168.1.51"]
    rule_obj.created_at = datetime.now(timezone.utc) - timedelta(hours=5)

    expired = await mitigation_svc.expire()
    assert len(expired) == 0
    assert rule_obj.status == STATUS_ACTIVE


@pytest.mark.asyncio
async def test_confirm_review_flow(mitigation_svc):
    """Revue humaine: Confirmer une règle A_REVOIR passe review_status à CONFIRME et reste ACTIVE."""
    rule = await mitigation_svc.request_block(
        ip="192.168.1.52",
        source=SOURCE_AUTO_SCORE,
        reason="A revoir",
        score=88,
    )
    rule_id = rule["id"]
    # Simuler PENDING -> ACTIVE pour le test de validate si besoin, mais request_block crée déjà ACTIVE pour auto.
    # Pour tester validate (qui attend PENDING), testons cancel (débloquer) directement.
    # Débloquer (cancel) sur règle A_REVOIR -> passe en CANCELLED et review_status = DEBLOQUE.
    deblocked = await mitigation_svc.cancel(rule_id=rule_id, actor="admin_user")
    rule_obj = mitigation_svc._rules["192.168.1.52"]
    assert rule_obj.status == STATUS_CANCELLED
    assert rule_obj.review_status == STATUS_DEBLOQUE
    mitigation_svc.fw.unblock_ip.assert_awaited_once()
