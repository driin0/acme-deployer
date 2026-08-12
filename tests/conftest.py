import importlib
import os
import pytest
from pathlib import Path
from cryptography.fernet import Fernet


@pytest.fixture(autouse=True)
def _reset_locale():
    """Start every test in English.

    The loaded locale is module-global in app.i18n, so a test that loads
    Italian leaves it loaded for whatever runs next. That makes any assertion
    on a user-facing string depend on test order — which is how
    test_test_connection_bad_token began failing in the suite while passing on
    its own. Tests that want Italian still call load_locale('it') themselves.
    """
    from app.i18n import load_locale
    load_locale("en")
    yield


@pytest.fixture
def fernet_key() -> str:
    return Fernet.generate_key().decode()


@pytest.fixture
def tmp_data_dir(tmp_path, fernet_key, monkeypatch) -> Path:
    monkeypatch.setenv("ACME_SECRET_KEY", fernet_key)
    monkeypatch.setenv("SESSION_SECRET_KEY", "test-session-secret-" + fernet_key[:32])
    monkeypatch.setenv("DATA_DIR", str(tmp_path))
    monkeypatch.setenv("TRUSTED_HOSTS", "*")
    monkeypatch.setenv("SESSION_COOKIE_SECURE", "false")
    # Most legacy tests don't exercise CSRF; tests that DO test CSRF set
    # CSRF_DISABLED=false explicitly via their own monkeypatch.
    monkeypatch.setenv("CSRF_DISABLED", "true")
    monkeypatch.setenv("RATE_LIMIT_DISABLED", "true")
    # Reset slowapi state in case it was constructed with enabled=True earlier.
    try:
        from app.auth import limiter
        limiter.enabled = False
        limiter.reset()
    except Exception:
        pass
    import app.state
    monkeypatch.setattr(app.state, "_engine", None)
    # Force re-import of app.main so middleware picks up env vars set above.
    if "app.main" in list(__import__("sys").modules):
        importlib.reload(__import__("app.main", fromlist=["app"]))
    yield tmp_path
    # Reset engine after test, ensuring subsequent get_engine() calls (e.g.,
    # after monkeypatch.undo()) can create a new engine with correct DATA_DIR
    import app.state
    app.state._engine = None
