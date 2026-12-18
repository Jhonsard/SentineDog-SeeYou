import os
import time
from unittest.mock import MagicMock, patch

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker, Session
from sqlalchemy.pool import StaticPool

from app.db.models import Base, User
from app.core.config import Settings
from app.main import app
from app.core.dependencies import get_db
from app.core.auth_utils import get_password_hash
from app.engine.feature_extractor import FeatureExtractor
from app.services.ai_decision_service import AIDecisionService


# Override config for tests
class AISettings(Settings):
    AI_MODE_ENABLED: bool = True
    AI_CONFIDENCE_THRESHOLD: float = 0.85
    AI_MAX_DECISIONS_PER_MINUTE: int = 30


@pytest.fixture(scope="module", autouse=True)
def override_settings():
    """Override app settings for tests."""
    test_settings = AISettings()
    with patch("app.api.endpoints.ai.settings", test_settings):
        with patch("app.services.ai_decision_service.settings", test_settings):
            yield


@pytest.fixture(scope="module")
def db():
    engine = create_engine(
        "sqlite://",
        connect_args={"check_same_thread": False},
        poolclass=StaticPool,
    )
    Base.metadata.create_all(engine)
    SessionLocal = sessionmaker(bind=engine)
    yield SessionLocal
    Base.metadata.drop_all(engine)


@pytest.fixture(scope="module")
def client(db):
    def override_get_db():
        yield db()

    app.dependency_overrides[get_db] = override_get_db
    with TestClient(app) as c:
        yield c
    app.dependency_overrides.clear()


@pytest.fixture(scope="module")
def admin_token(client: TestClient, db):
    response = client.post(
        "/api/v1/auth/token",
        data={"username": "admin", "password": "admin123"},
        headers={"Content-Type": "application/x-www-form-urlencoded"},
    )
    if response.status_code != 200:
        # create admin in test database
        from app.db.models import User
        from app.core.auth_utils import get_password_hash
        test_db = db()
        try:
            test_db.add(User(username="admin", email="admin@test.com", hashed_password=get_password_hash("admin123"), role="admin", is_active=True))
            test_db.commit()
        except Exception:
            test_db.rollback()
        finally:
            test_db.close()
        response = client.post(
            "/api/v1/auth/token",
            data={"username": "admin", "password": "admin123"},
            headers={"Content-Type": "application/x-www-form-urlencoded"},
        )
    return response.json()["access_token"]


def test_feature_extractor_shape():
    extractor = FeatureExtractor()
    arr = extractor.extract("192.168.1.10", context={"protocol": "TCP", "packet_length": 64})
    assert arr.shape == (20,)
    assert arr.min() >= 0.0
    assert arr.max() <= 1.0







def test_decide_requires_auth(client: TestClient, admin_token: str):
    resp = client.post("/api/v1/ai/decide", json={"ip": "192.168.1.10"})
    assert resp.status_code in (401, 403)


def test_decide_returns_decision(client: TestClient, admin_token: str):
    resp = client.post(
        "/api/v1/ai/decide",
        json={"ip": "192.168.1.10"},
        headers={"Authorization": f"Bearer {admin_token}"},
    )
    assert resp.status_code == 200
    data = resp.json()
    assert "action" in data
    assert "confidence" in data




def test_rate_limit_on_decide(client: TestClient, admin_token: str):
    # AI_MAX_DECISIONS_PER_MINUTE = 30 in test settings
    # Make 31 requests to trigger rate limiting
    for _ in range(31):
        resp = client.post(
            "/api/v1/ai/decide",
            json={"ip": "192.168.1.10"},
            headers={"Authorization": f"Bearer {admin_token}"},
        )
    # The 31st request should be rate limited
    assert resp.status_code == 429


def test_status_endpoint_ok(client: TestClient, admin_token: str):
    resp = client.get("/api/v1/ai/status", headers={"Authorization": f"Bearer {admin_token}"})
    assert resp.status_code == 200
    assert isinstance(resp.json(), dict)


def test_alignment_endpoint_ok(client: TestClient, admin_token: str):
    resp = client.get("/api/v1/ai/alignment", headers={"Authorization": f"Bearer {admin_token}"})
    assert resp.status_code == 200
    assert isinstance(resp.json(), dict)


def test_decide_without_flow_is_manual(client: TestClient, admin_token: str):
    # IP sans flux réel : aucune donnée fabriquée, donc aucune décision automatique
    resp = client.post(
        "/api/v1/ai/decide",
        json={"ip": "203.0.113.77"},
        headers={"Authorization": f"Bearer {admin_token}"},
    )
    assert resp.status_code == 200
    assert resp.json()["action"] == "manual"


def test_feedback_endpoint_removed(client: TestClient, admin_token: str):
    # The feedback endpoint exists but requires human_action field
    # Empty body should return 422 (validation error)
    resp = client.post("/api/v1/ai/feedback", json={},
                       headers={"Authorization": f"Bearer {admin_token}"})
    assert resp.status_code == 422


def test_ai_decision_service_fallback():
    # Test that AIDecisionService falls back to manual when Decision Tree is not loaded
    service = AIDecisionService()
    import asyncio
    result = asyncio.run(service.evaluate_ip("10.0.0.1"))
    # Should return manual action with some reason (either invalid_ip or no flow)
    assert result["action"] == "manual"
    assert "reason" in result
