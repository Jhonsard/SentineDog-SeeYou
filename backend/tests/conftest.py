


import pytest
from app.core.rate_limiter import limiter


@pytest.fixture(autouse=True)
def _reset_rate_limiter():
    """Quota SlowAPI neuf avant chaque test, limiter actif (tests uniquement)."""
    try:
        limiter.reset()
    except Exception:
        pass
    yield
