import importlib
import logging
import re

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


# What Docker Compose hands the app for a 0.2.0 .env.sample line left empty,
# `KEY=    # comment`: with nothing before the `#`, the comment is the value.
_SAMPLE_COMMENTS = {
    "SESSION_SECRET_KEY": "# required: run 'python -c \"import secrets; print(secrets.token_urlsafe(48))\"' — must NOT be the example default",
    "ACME_SECRET_KEY": "# required: run 'python -c \"from cryptography.fernet import Fernet; print(Fernet.generate_key().decode())\"'",
    "TRUSTED_HOSTS": "# required in production: comma-separated allowed Host header values (e.g. acme-deployer.example.com). Use '*' for local dev.",
    "MS365_TENANT_ID": "# required for M365 wizards: your Entra ID tenant ID (GUID); also enforced as audience for OAuth tokens",
}


def _startup_env(monkeypatch, tmp_path, **values):
    monkeypatch.setenv("SESSION_SECRET_KEY", "test-real-secret-" + "x" * 40)
    monkeypatch.setenv("ACME_SECRET_KEY", "Paf8MDLaz38aqWA2ik8xsygZu0aIbHyhX2o2E76r7tM=")
    monkeypatch.setenv("DATA_DIR", str(tmp_path))
    monkeypatch.setenv("TRUSTED_HOSTS", "localhost")
    for name, value in values.items():
        monkeypatch.setenv(name, value)


@pytest.mark.parametrize("name", ["SESSION_SECRET_KEY", "ACME_SECRET_KEY", "TRUSTED_HOSTS"])
def test_required_variable_holding_a_sample_comment_refuses_to_start(monkeypatch, tmp_path, name):
    # A SESSION_SECRET_KEY left empty used to start with the comment — public
    # text — as its signing key.
    _startup_env(monkeypatch, tmp_path, **{name: _SAMPLE_COMMENTS[name]})
    with pytest.raises(RuntimeError, match=name):
        _reload_main()


def test_comment_behind_leading_spaces_is_still_refused(monkeypatch, tmp_path):
    # `docker run --env-file` keeps everything after the '=', spaces included.
    _startup_env(monkeypatch, tmp_path,
                 SESSION_SECRET_KEY="             " + _SAMPLE_COMMENTS["SESSION_SECRET_KEY"])
    with pytest.raises(RuntimeError, match="SESSION_SECRET_KEY"):
        _reload_main()


def test_optional_variable_holding_a_sample_comment_is_treated_as_unset(monkeypatch, tmp_path):
    # The Microsoft 365 features are optional: a working install must keep
    # starting, and must not pin its tenant to a sentence.
    _startup_env(monkeypatch, tmp_path, MS365_TENANT_ID=_SAMPLE_COMMENTS["MS365_TENANT_ID"])
    _reload_main()
    from app.ms365.tenant import assert_tenant_match, expected_tenant_id
    assert expected_tenant_id() == ""
    assert_tenant_match("00000000-0000-0000-0000-000000000001")  # does not raise


@pytest.mark.parametrize("entry", ["192.168.1.*", "*nas.local", "nas.*.local"])
def test_invalid_trusted_host_pattern_refuses_to_start(monkeypatch, tmp_path, entry):
    # Starlette only checks these when it builds the middleware stack, on the
    # first request — so a bad entry used to start fine and then answer every
    # request, /health included, with a 500.
    _startup_env(monkeypatch, tmp_path, TRUSTED_HOSTS=f"localhost,{entry}")
    with pytest.raises(RuntimeError, match=re.escape(entry)):
        _reload_main()


@pytest.mark.parametrize("value, expected", [
    ("*", ["*"]),
    ("*.example.com, localhost", ["*.example.com", "localhost"]),
    ("localhost,192.168.1.20,nas.local", ["localhost", "192.168.1.20", "nas.local"]),
])
def test_valid_trusted_host_patterns_start(monkeypatch, tmp_path, value, expected):
    _startup_env(monkeypatch, tmp_path, TRUSTED_HOSTS=value)
    main = _reload_main()
    th_mw = next(m for m in main.app.user_middleware if m.cls.__name__ == "TrustedHostMiddleware")
    assert th_mw.kwargs["allowed_hosts"] == expected


@pytest.mark.parametrize("value", ["", " , "])
def test_empty_trusted_hosts_refuses_to_start(monkeypatch, tmp_path, value):
    # An empty allowlist rejects every host, the healthcheck's too.
    _startup_env(monkeypatch, tmp_path, TRUSTED_HOSTS=value)
    with pytest.raises(RuntimeError, match="TRUSTED_HOSTS"):
        _reload_main()


@pytest.mark.parametrize("value, warns", [
    ("acme.example.com", True),
    ("acme.example.com,localhost", False),
    ("*", False),
])
def test_warns_when_healthcheck_host_is_not_trusted(monkeypatch, tmp_path, caplog, value, warns):
    # The shipped healthcheck calls http://localhost:48210/health.
    _startup_env(monkeypatch, tmp_path, TRUSTED_HOSTS=value)
    with caplog.at_level(logging.WARNING):
        _reload_main()
    assert any("healthcheck" in r.getMessage() for r in caplog.records) is warns
