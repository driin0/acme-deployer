import importlib
import pytest


def _reload_main():
    import app.main
    return importlib.reload(app.main)


def test_session_secret_required(monkeypatch, tmp_path):
    monkeypatch.delenv("SESSION_SECRET_KEY", raising=False)
    monkeypatch.setenv("ACME_SECRET_KEY", "Paf8MDLaz38aqWA2ik8xsygZu0aIbHyhX2o2E76r7tM=")
    monkeypatch.setenv("DATA_DIR", str(tmp_path))
    with pytest.raises(RuntimeError, match="SESSION_SECRET_KEY"):
        _reload_main()


def test_session_secret_default_rejected(monkeypatch, tmp_path):
    monkeypatch.setenv("SESSION_SECRET_KEY", "dev-secret-change-in-production")
    monkeypatch.setenv("ACME_SECRET_KEY", "Paf8MDLaz38aqWA2ik8xsygZu0aIbHyhX2o2E76r7tM=")
    monkeypatch.setenv("DATA_DIR", str(tmp_path))
    with pytest.raises(RuntimeError, match="default"):
        _reload_main()


def test_session_cookie_hardened_by_default(monkeypatch, tmp_path):
    monkeypatch.setenv("SESSION_SECRET_KEY", "test-real-secret-" + "x" * 40)
    monkeypatch.setenv("ACME_SECRET_KEY", "Paf8MDLaz38aqWA2ik8xsygZu0aIbHyhX2o2E76r7tM=")
    monkeypatch.setenv("DATA_DIR", str(tmp_path))
    monkeypatch.delenv("SESSION_COOKIE_SECURE", raising=False)
    monkeypatch.setenv("TRUSTED_HOSTS", "*")
    main = _reload_main()
    # Inspect the SessionMiddleware kwargs registered on the app
    sess_mw = next(
        m for m in main.app.user_middleware
        if m.cls.__name__ == "SessionMiddleware"
    )
    assert sess_mw.kwargs.get("https_only") is True
    assert sess_mw.kwargs.get("same_site") == "strict"


def test_session_cookie_secure_can_be_disabled_for_dev(monkeypatch, tmp_path):
    monkeypatch.setenv("SESSION_SECRET_KEY", "test-real-secret-" + "x" * 40)
    monkeypatch.setenv("ACME_SECRET_KEY", "Paf8MDLaz38aqWA2ik8xsygZu0aIbHyhX2o2E76r7tM=")
    monkeypatch.setenv("DATA_DIR", str(tmp_path))
    monkeypatch.setenv("SESSION_COOKIE_SECURE", "false")
    monkeypatch.setenv("TRUSTED_HOSTS", "*")
    main = _reload_main()
    sess_mw = next(
        m for m in main.app.user_middleware
        if m.cls.__name__ == "SessionMiddleware"
    )
    assert sess_mw.kwargs.get("https_only") is False


def test_trusted_host_middleware_registered(monkeypatch, tmp_path):
    monkeypatch.setenv("SESSION_SECRET_KEY", "test-real-secret-" + "x" * 40)
    monkeypatch.setenv("ACME_SECRET_KEY", "Paf8MDLaz38aqWA2ik8xsygZu0aIbHyhX2o2E76r7tM=")
    monkeypatch.setenv("DATA_DIR", str(tmp_path))
    monkeypatch.setenv("TRUSTED_HOSTS", "acme.example.com,localhost")
    main = _reload_main()
    th_mw = next(
        (m for m in main.app.user_middleware
         if m.cls.__name__ == "TrustedHostMiddleware"),
        None,
    )
    assert th_mw is not None
    assert "acme.example.com" in th_mw.kwargs.get("allowed_hosts", [])
    assert "localhost" in th_mw.kwargs.get("allowed_hosts", [])
