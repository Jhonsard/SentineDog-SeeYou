import time
import threading
import asyncio
import os
import tempfile
from datetime import datetime, timezone, timedelta

import pytest
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker

from app.core.engine_state import engine_state, EngineMode
from app.services.mitigation_service import (
    MitigationService,
    SOURCE_AUTO_SCORE,
    SOURCE_AI,
    SOURCE_MANUAL,
    SOURCE_MCP,
    STATUS_ACTIVE,
    STATUS_PENDING,
    STATUS_CANCELLED,
    STATUS_EXPIRED,
    MitigationError,
)
from app.db.models import Base, BlockedRule


@pytest.fixture
def svc():
    fd, path = tempfile.mkstemp(suffix=".db")
    os.close(fd)
    engine = create_engine(f"sqlite:///{path}", connect_args={"check_same_thread": False})
    Base.metadata.create_all(engine)
    SessionLocalTest = sessionmaker(bind=engine)
    service = MitigationService(db_session_factory=SessionLocalTest)
    yield service
    engine.dispose()
    os.unlink(path)


@pytest.fixture(autouse=True)
def restore_engine_state():
    previous_mode = engine_state.mode
    previous_processor = engine_state.processor_running
    previous_sniffer = engine_state.sniffer_running
    previous_agent = engine_state.agent_loaded
    yield
    engine_state.set_mode(previous_mode)
    engine_state.set_processor_running(previous_processor)
    engine_state.set_sniffer_running(previous_sniffer)
    engine_state.set_agent_loaded(previous_agent)


def _run(coro):
    return asyncio.run(coro)


def _make_rule(status=STATUS_ACTIVE, ttl=3600, ip="10.0.0.1", source=SOURCE_MANUAL):
    rule = BlockedRule(
        ip_address=ip,
        source=source,
        score=50,
        alert_id=None,
        ttl=ttl,
        status=status,
        reason="test",
        chain="INPUT",
    )
    rule.created_at = datetime.now(timezone.utc)
    rule.id = 1
    return rule


class TestMitigationService:
    def test_idempotence_same_ip_one_rule(self, svc):
        engine_state.set_processor_running(True)
        r1 = _run(svc.request_block("10.0.0.50", SOURCE_MANUAL, "test", actor="alice"))
        r2 = _run(svc.request_block("10.0.0.50", SOURCE_MANUAL, "test", actor="alice"))
        assert r1["id"] == r2["id"]
        assert r1["status"] == STATUS_ACTIVE
        rules = _run(svc.list_rules())
        rules = [r for r in rules if r["ip_address"] == "10.0.0.50"]
        assert len(rules) == 1

    def test_protected_ip_refused(self, svc):
        engine_state.set_processor_running(True)
        svc.fw.protected_ips.append("10.0.0.99")
        with pytest.raises(MitigationError):
            _run(svc.request_block("10.0.0.99", SOURCE_MANUAL, "test", actor="alice"))
        rules = _run(svc.list_rules())
        rules = [r for r in rules if r["ip_address"] == "10.0.0.99"]
        assert rules == []

    def test_pending_then_validate_becomes_active(self, svc):
        engine_state.set_mode(EngineMode.MANUAL)
        engine_state.set_processor_running(True)
        rule = _run(svc.request_block("10.0.0.51", SOURCE_AUTO_SCORE, "auto", score=90, actor="system"))
        assert rule["status"] == STATUS_PENDING
        pending = _run(svc.list_rules(status=STATUS_PENDING))
        assert any(r["id"] == rule["id"] for r in pending)
        updated = _run(svc.validate(rule["id"], actor="alice"))
        assert updated["status"] == STATUS_ACTIVE
        assert updated["validated_by"] == "alice"
        pending_after = _run(svc.list_rules(status=STATUS_PENDING))
        assert not any(r["id"] == rule["id"] for r in pending_after)

    def test_cancel_lifts_rule(self, svc):
        engine_state.set_processor_running(True)
        rule = _run(svc.request_block("10.0.0.52", SOURCE_MANUAL, "test", actor="alice"))
        assert rule["status"] == STATUS_ACTIVE
        cancelled = _run(svc.cancel(rule["id"], actor="alice"))
        assert cancelled["status"] == STATUS_CANCELLED
        assert _run(svc.get_rule(rule["id"]))["status"] == STATUS_CANCELLED

    def test_expire_marks_ttl_rules_expired(self, svc):
        engine_state.set_processor_running(True)
        # Create a rule via request_block (which adds to firewall too)
        rule = _run(svc.request_block("10.0.0.53", SOURCE_MANUAL, "test", actor="alice"))
        # Manually adjust created_at to be in the past (2 seconds ago, ttl=1)
        with svc.db_session_factory() as db:
            db_rule = db.query(BlockedRule).filter(BlockedRule.ip_address == "10.0.0.53").first()
            db_rule.created_at = datetime.now(timezone.utc) - timedelta(seconds=2)
            db_rule.ttl = 1
            db.commit()
        # Reload the rule in memory
        _run(svc._load_from_db())
        expired = _run(svc.expire())
        assert len(expired) == 1
        assert expired[0]["status"] == STATUS_EXPIRED
        assert _run(svc.get_rule(rule["id"]))["status"] == STATUS_EXPIRED

    def test_manual_mode_auto_becomes_pending(self, svc):
        engine_state.set_mode(EngineMode.MANUAL)
        engine_state.set_processor_running(True)
        rule = _run(svc.request_block("10.0.0.54", SOURCE_AUTO_SCORE, "auto", score=95, actor="system"))
        assert rule["status"] == STATUS_PENDING

    def test_assisted_auto_becomes_active(self, svc):
        engine_state.set_mode(EngineMode.ASSISTED)
        engine_state.set_processor_running(True)
        rule = _run(svc.request_block("10.0.0.55", SOURCE_AI, "ai", score=95, actor="system"))
        assert rule["status"] == STATUS_ACTIVE

    def test_manual_source_requires_engine_or_agent(self, svc):
        engine_state.set_mode(EngineMode.ASSISTED)
        with pytest.raises(MitigationError):
            _run(svc.request_block("10.0.0.56", SOURCE_MANUAL, "test", actor="alice"))
        engine_state.set_processor_running(True)
        rule = _run(svc.request_block("10.0.0.56", SOURCE_MANUAL, "test", actor="alice"))
        assert rule["status"] == STATUS_ACTIVE

    def test_concurrent_requests_single_rule(self, svc):
        engine_state.set_processor_running(True)
        ip = "10.0.0.60"
        results = []
        errors = []

        async def worker():
            try:
                results.append(await svc.request_block(ip, SOURCE_MANUAL, "conc", actor="alice"))
            except Exception as exc:
                errors.append(exc)

        async def run_concurrent():
            tasks = [worker() for _ in range(10)]
            await asyncio.gather(*tasks)

        _run(run_concurrent())

        assert not errors
        ids = {r["id"] for r in results}
        assert len(ids) == 1
        rules = _run(svc.list_rules())
        rules = [r for r in rules if r["ip_address"] == ip]
        assert len(rules) == 1
