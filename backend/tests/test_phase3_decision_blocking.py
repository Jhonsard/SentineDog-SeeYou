"""
Tests Phase 3 : chaine decision -> mitigation -> pare-feu.

Verifie :
- ACTIVE seulement si score >= seuil ET arbre = block (D1).
- La decision retournee reflete le statut reel de la regle.
- Un reseau prive reste bloquable s'il n'est pas dans PROTECTED_IPS (D2).
- Un blocage automatique n'expire pas seul, ttl = 0 (D3).
- Le blocage manuel (MCP) ne fabrique ni score ni avis d'arbre.
"""
import os
import tempfile
import asyncio

import pytest
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker

from app.core.engine_state import engine_state, EngineMode
from app.engine.firewall import FirewallManager, ProtectedIPError
from app.services.decision_engine import (
    DecisionEngine, AGENT_BLOCK, AGENT_ALERT,
    DECISION_AUTO, DECISION_PENDING, DECISION_NONE,
)
from app.services.mitigation_service import (
    MitigationService, SOURCE_AUTO_SCORE, SOURCE_MCP,
    STATUS_ACTIVE, STATUS_PENDING,
)
from app.services.risk_scorer import RiskScore
from app.db.models import Base
import app.services.decision_engine as decision_module


class _FailingFirewall(FirewallManager):
    """Pare-feu dont le blocage echoue toujours (simule un refus iptables)."""

    async def block_ip(self, ip_address: str, reason: str = "test") -> bool:
        return False


@pytest.fixture
def svc():
    fd, path = tempfile.mkstemp(suffix=".db")
    os.close(fd)
    engine = create_engine(f"sqlite:///{path}", connect_args={"check_same_thread": False})
    Base.metadata.create_all(engine)
    Session = sessionmaker(bind=engine)
    fw = FirewallManager()
    fw.dry_run = True
    service = MitigationService(db_session_factory=Session, fw=fw)
    yield service
    engine.dispose()
    os.unlink(path)


@pytest.fixture(autouse=True)
def restore_state(monkeypatch):
    previous_mode = engine_state.mode
    previous_processor = engine_state.processor_running
    engine_state.set_mode(EngineMode.ASSISTED)
    engine_state.set_processor_running(True)
    yield
    engine_state.set_mode(previous_mode)
    engine_state.set_processor_running(previous_processor)


def _run(coro):
    return asyncio.run(coro)


def _score(value: int) -> RiskScore:
    return RiskScore(score=value, contributions={"heuristiques": value}, sources_available=2)


def _evaluate(svc, monkeypatch, ip, score, agent_action, **kwargs):
    monkeypatch.setattr(decision_module, "mitigation_service", svc)
    return _run(DecisionEngine().evaluate(ip=ip, score_result=score,
                                          agent_action=agent_action, **kwargs))


class TestDecisionChain:
    def test_score_and_tree_block_gives_active(self, svc, monkeypatch):
        res = _evaluate(svc, monkeypatch, "10.0.0.50", _score(95), AGENT_BLOCK)
        assert res["decision"] == DECISION_AUTO
        assert res["rule_status"] == STATUS_ACTIVE
        rule = svc.get_rule(res["mitigation_id"])
        assert rule["status"] == STATUS_ACTIVE

    def test_score_high_tree_not_block_gives_pending(self, svc, monkeypatch):
        res = _evaluate(svc, monkeypatch, "10.0.0.51", _score(95), AGENT_ALERT)
        assert res["decision"] == DECISION_PENDING
        assert res["rule_status"] == STATUS_PENDING
        assert svc.get_rule(res["mitigation_id"])["status"] == STATUS_PENDING

    def test_tree_block_without_score_gives_no_block(self, svc, monkeypatch):
        res = _evaluate(svc, monkeypatch, "10.0.0.52", _score(40), AGENT_BLOCK)
        assert res["decision"] == DECISION_NONE
        assert res["mitigation_id"] is None
        assert svc.list_rules() == []

    def test_firewall_failure_is_reported_as_pending(self, monkeypatch):
        fd, path = tempfile.mkstemp(suffix=".db")
        os.close(fd)
        engine = create_engine(f"sqlite:///{path}", connect_args={"check_same_thread": False})
        Base.metadata.create_all(engine)
        service = MitigationService(db_session_factory=sessionmaker(bind=engine),
                                    fw=_FailingFirewall())
        try:
            res = _evaluate(service, monkeypatch, "10.0.0.53", _score(95), AGENT_BLOCK)
            assert res["decision"] == DECISION_PENDING
            assert res["rule_status"] == STATUS_PENDING
        finally:
            engine.dispose()
            os.unlink(path)

    def test_protected_cidr_refused(self, svc, monkeypatch):
        svc.fw.protected_ips.append("10.9.0.0/16")
        res = _evaluate(svc, monkeypatch, "10.9.1.20", _score(95), AGENT_BLOCK)
        assert res["decision"] == DECISION_NONE
        assert res["mitigation_id"] is None
        assert svc.list_rules() == []

    def test_private_ip_blockable_when_not_protected(self, svc, monkeypatch):
        svc.fw.protected_ips.append("10.9.0.0/16")
        res = _evaluate(svc, monkeypatch, "10.8.1.20", _score(95), AGENT_BLOCK)
        assert res["decision"] == DECISION_AUTO


class TestBlockPolicy:
    def test_auto_block_has_no_ttl(self, svc, monkeypatch):
        res = _evaluate(svc, monkeypatch, "10.0.0.60", _score(95), AGENT_BLOCK)
        assert svc.get_rule(res["mitigation_id"])["ttl"] == 0
        assert _run(svc.expire()) == []

    def test_manual_block_keeps_configured_ttl(self, svc):
        rule = _run(svc.request_block("10.0.0.61", SOURCE_MCP, "manuel", actor="agent"))
        assert rule["status"] == STATUS_ACTIVE
        assert rule["ttl"] > 0

    def test_manual_block_needs_no_score_nor_tree(self, svc, monkeypatch):
        no_score = RiskScore(score=0, contributions={}, sources_available=0)
        res = _evaluate(svc, monkeypatch, "10.0.0.62", no_score, AGENT_ALERT,
                        source=SOURCE_MCP, manual=True)
        assert res["decision"] == DECISION_AUTO
        assert svc.get_rule(res["mitigation_id"])["score"] is None


class TestFirewallProtection:
    def test_is_protected_exact_and_cidr(self):
        fw = FirewallManager()
        fw.protected_ips = ["127.0.0.1", "10.9.0.0/16"]
        assert fw.is_protected("127.0.0.1") is True
        assert fw.is_protected("10.9.4.5") is True
        assert fw.is_protected("10.8.4.5") is False

    def test_block_protected_raises(self):
        fw = FirewallManager()
        fw.protected_ips = ["10.9.0.0/16"]
        fw.dry_run = True
        with pytest.raises(ProtectedIPError):
            _run(fw.block_ip("10.9.1.1", "test"))
