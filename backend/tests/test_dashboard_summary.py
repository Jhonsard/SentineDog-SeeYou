"""
Tests pour l'endpoint GET /api/v1/dashboard/summary (Chantier A).
"""
import pytest
from datetime import datetime, timezone, timedelta
from unittest.mock import AsyncMock, MagicMock, patch
from fastapi.testclient import TestClient
from fastapi import HTTPException, status

from app.main import app
from app.db.models import Alert, BlockedRule, User
from app.core.dependencies import get_db, get_current_admin_user, get_current_active_user


@pytest.fixture
def client():
    """Client de test FastAPI."""
    return TestClient(app)


@pytest.fixture
def admin_user():
    """Utilisateur admin mock."""
    user = MagicMock(spec=User)
    user.username = "admin"
    user.role = "admin"
    user.is_active = True
    return user


@pytest.fixture(autouse=True)
def override_db():
    """Override get_db pour toutes les tests."""
    mock_session = MagicMock()

    def override_get_db():
        yield mock_session

    app.dependency_overrides[get_db] = override_get_db
    yield mock_session
    app.dependency_overrides.pop(get_db, None)


def test_dashboard_summary_unauthorized(client):
    """Test : 401 sans jeton d'authentification."""
    response = client.get("/api/v1/dashboard/summary")
    assert response.status_code == 401


def test_dashboard_summary_forbidden_non_admin(client, admin_user, override_db):
    """Test : 403 pour utilisateur non-admin."""
    # Override get_current_active_user to return a non-admin user
    non_admin_user = MagicMock(spec=User)
    non_admin_user.username = "regular"
    non_admin_user.role = "user"
    non_admin_user.is_active = True

    app.dependency_overrides[get_current_active_user] = lambda: non_admin_user
    response = client.get("/api/v1/dashboard/summary")
    app.dependency_overrides.pop(get_current_active_user, None)

    assert response.status_code == 403


def test_dashboard_summary_success(client, admin_user, override_db):
    """Test : réponse correcte avec données de test."""
    # Override both get_current_active_user and get_current_admin_user
    app.dependency_overrides[get_current_active_user] = lambda: admin_user
    app.dependency_overrides[get_current_admin_user] = lambda: admin_user

    # Mock query chain: db.query(...).filter(...).scalar()
    # We need to mock the query object returned by db.query()
    mock_query = MagicMock()
    # scalar() is called 5 times: total, 24h, active, pending, open_incidents
    mock_query.scalar.side_effect = [908, 150, 4, 5, 3]
    # filter() returns the same query object for chaining
    mock_query.filter.return_value = mock_query

    override_db.query.return_value = mock_query

    # Mock pour sniffer_running
    with patch("app.api.endpoints.dashboard.getattr") as mock_getattr:
        mock_engine = MagicMock()
        mock_engine.sniffer_running = False
        mock_getattr.return_value = mock_engine

        response = client.get("/api/v1/dashboard/summary")

    # Clean up overrides
    app.dependency_overrides.pop(get_current_active_user, None)
    app.dependency_overrides.pop(get_current_admin_user, None)

    assert response.status_code == 200
    data = response.json()

    assert data["total_alerts"] == 908
    assert data["alerts_24h"] == 150
    assert data["blocked_active"] == 4
    assert data["blocked_pending"] == 5
    assert data["open_incidents"] == 3
    assert data["sniffer_running"] is False


def test_dashboard_summary_sniffer_running_true(client, admin_user, override_db):
    """Test : sniffer_running = True quand le sniffer est actif."""
    app.dependency_overrides[get_current_active_user] = lambda: admin_user
    app.dependency_overrides[get_current_admin_user] = lambda: admin_user

    mock_query = MagicMock()
    mock_query.scalar.side_effect = [100, 20, 2, 1, 1]
    mock_query.filter.return_value = mock_query
    override_db.query.return_value = mock_query

    with patch("app.api.endpoints.dashboard.getattr") as mock_getattr:
        mock_engine = MagicMock()
        mock_engine.sniffer_running = True
        mock_getattr.return_value = mock_engine

        response = client.get("/api/v1/dashboard/summary")

    app.dependency_overrides.pop(get_current_active_user, None)
    app.dependency_overrides.pop(get_current_admin_user, None)

    assert response.status_code == 200
    data = response.json()
    assert data["sniffer_running"] is True


def test_dashboard_summary_no_engine(client, admin_user, override_db):
    """Test : sniffer_running = False quand pas de moteur."""
    app.dependency_overrides[get_current_active_user] = lambda: admin_user
    app.dependency_overrides[get_current_admin_user] = lambda: admin_user

    mock_query = MagicMock()
    mock_query.scalar.side_effect = [100, 20, 2, 1, 1]
    mock_query.filter.return_value = mock_query
    override_db.query.return_value = mock_query

    with patch("app.api.endpoints.dashboard.getattr") as mock_getattr:
        mock_getattr.return_value = None  # Pas de moteur

        response = client.get("/api/v1/dashboard/summary")

    app.dependency_overrides.pop(get_current_active_user, None)
    app.dependency_overrides.pop(get_current_admin_user, None)

    assert response.status_code == 200
    data = response.json()
    assert data["sniffer_running"] is False


if __name__ == "__main__":
    pytest.main([__file__, "-v"])