"""Integration tests for the UI router via FastAPI TestClient."""
import pytest
from fastapi.testclient import TestClient
from sqlalchemy.orm import Session


@pytest.fixture
def client(tmp_data_dir):
    from app.main import app
    from app.state import create_tables
    create_tables()
    with TestClient(app) as c:
        yield c


@pytest.fixture
def authed_client(tmp_data_dir):
    from app.auth import hash_password
    from app.main import app
    from app.state import User, create_tables, get_engine
    create_tables()
    with Session(get_engine()) as db:
        db.add(User(username="admin", password_hash=hash_password("a-strong-passphrase"), totp_secret=None))
        db.commit()
    with TestClient(app) as c:
        c.post(
            "/auth/login",
            data={"username": "admin", "password": "a-strong-passphrase"},
            follow_redirects=False,
        )
        yield c


def test_login_page_renders(client):
    resp = client.get("/login")
    assert resp.status_code == 200
    assert "csrf-token" in resp.text


def test_setup_page_404_without_token(client):
    resp = client.get("/setup?token=nope")
    assert resp.status_code == 404


def test_dashboard_requires_auth(client):
    resp = client.get("/", follow_redirects=False)
    assert resp.status_code == 302
    assert "/login" in resp.headers.get("location", "")


def test_dashboard_renders_when_authed(authed_client):
    resp = authed_client.get("/")
    assert resp.status_code == 200


def test_certificates_list_renders(authed_client):
    resp = authed_client.get("/certificates")
    assert resp.status_code == 200


def test_settings_page_renders(authed_client):
    resp = authed_client.get("/settings")
    assert resp.status_code == 200


def test_settings_save_persists(authed_client):
    resp = authed_client.post(
        "/ui/settings",
        data={
            "acme_email": "ops@example.com",
            "renewal_threshold_days": "20",
            "check_time": "03:30",
            "language": "en",
        },
        follow_redirects=False,
    )
    assert resp.status_code == 303
    from app.config import _invalidate_config_cache, load_config
    _invalidate_config_cache()
    cfg = load_config()
    assert cfg.settings.acme_email == "ops@example.com"
    assert cfg.settings.renewal_threshold_days == 20
    assert cfg.settings.check_time == "03:30"


def test_notifications_page_renders(authed_client):
    resp = authed_client.get("/notifications")
    assert resp.status_code == 200


def test_backup_page_renders(authed_client):
    resp = authed_client.get("/backup")
    assert resp.status_code == 200


def test_logs_page_renders(authed_client):
    resp = authed_client.get("/logs")
    assert resp.status_code == 200


def test_logs_partial_returns_html(authed_client):
    resp = authed_client.get("/ui/logs/partial")
    assert resp.status_code == 200
    assert "<table>" in resp.text


# ── /profile (Account: 2FA + password) ────────────────────────────────────────

def test_profile_requires_auth(client):
    resp = client.get("/profile", follow_redirects=False)
    assert resp.status_code == 302


def test_profile_renders_both_cards(authed_client):
    resp = authed_client.get("/profile")
    assert resp.status_code == 200
    # Both card titles must appear on the unified Account page
    assert "totp" in resp.text.lower() or "2FA" in resp.text or "Two-factor" in resp.text
    assert "password" in resp.text.lower()


def test_legacy_totp_url_redirects_to_profile(authed_client):
    resp = authed_client.get("/profile/totp", follow_redirects=False)
    assert resp.status_code == 302
    assert resp.headers["location"] == "/profile"


def test_legacy_password_url_redirects_to_profile(authed_client):
    resp = authed_client.get("/profile/password", follow_redirects=False)
    assert resp.status_code == 302
    assert resp.headers["location"] == "/profile"


def test_password_change_rejects_wrong_current(authed_client):
    resp = authed_client.post(
        "/profile/password",
        data={
            "current": "WRONG-current-password",
            "new_password": "another-strong-passphrase",
            "new_password2": "another-strong-passphrase",
        },
    )
    assert resp.status_code == 400
    assert "incorrect" in resp.text.lower() or "non è corretta" in resp.text


def test_password_change_rejects_mismatch(authed_client):
    resp = authed_client.post(
        "/profile/password",
        data={
            "current": "a-strong-passphrase",
            "new_password": "another-strong-passphrase",
            "new_password2": "DIFFERENT-passphrase",
        },
    )
    assert resp.status_code == 400


def test_password_change_rejects_short(authed_client):
    resp = authed_client.post(
        "/profile/password",
        data={
            "current": "a-strong-passphrase",
            "new_password": "short",
            "new_password2": "short",
        },
    )
    assert resp.status_code == 400
    assert "12" in resp.text


def test_password_change_rejects_same_as_current(authed_client):
    resp = authed_client.post(
        "/profile/password",
        data={
            "current": "a-strong-passphrase",
            "new_password": "a-strong-passphrase",
            "new_password2": "a-strong-passphrase",
        },
    )
    assert resp.status_code == 400


def test_password_change_succeeds_and_persists(authed_client, tmp_data_dir):
    from sqlalchemy.orm import Session
    from app.auth import verify_password
    from app.state import User, get_engine

    resp = authed_client.post(
        "/profile/password",
        data={
            "current": "a-strong-passphrase",
            "new_password": "a-brand-new-strong-passphrase",
            "new_password2": "a-brand-new-strong-passphrase",
        },
        follow_redirects=False,
    )
    assert resp.status_code == 303
    assert resp.headers["location"] == "/profile?password_ok=1"
    with Session(get_engine()) as db:
        u = db.query(User).filter_by(username="admin").first()
        assert verify_password("a-brand-new-strong-passphrase", u.password_hash)
        assert not verify_password("a-strong-passphrase", u.password_hash)


# ── Backup restore ────────────────────────────────────────────────────────────

def test_backup_restore_page_renders(authed_client, tmp_data_dir):
    resp = authed_client.get("/backup/restore")
    assert resp.status_code == 200


def test_backup_restore_validate_rejects_missing_key(authed_client, tmp_data_dir):
    resp = authed_client.post(
        "/ui/backup/restore/validate",
        data={"source": "upload", "key_hex": ""},
        files={"backup_file": ("b.enc", b"x", "application/octet-stream")},
    )
    assert resp.status_code == 400


def test_backup_restore_roundtrip_validate_apply(authed_client, tmp_data_dir):
    """End-to-end: encrypt a config snapshot with a known key, upload + validate +
    apply via the restore UI, verify config.yaml on disk reflects the backup."""
    import json
    from app.backup.crypto import encrypt_bytes, generate_backup_key, key_to_hex_display
    from app.config import _invalidate_config_cache, AppConfig, save_config, load_config

    # Seed: a known config to be replaced
    cfg = AppConfig()
    cfg.settings.acme_email = "before@example.com"
    save_config(cfg)
    _invalidate_config_cache()

    # Build a synthetic backup payload with a different config
    new_cfg = AppConfig()
    new_cfg.settings.acme_email = "after@example.com"
    new_cfg.settings.renewal_threshold_days = 21
    plaintext = new_cfg.model_dump_json(by_alias=True).encode()
    key = generate_backup_key()
    encrypted = encrypt_bytes(plaintext, key)

    # Validate
    resp = authed_client.post(
        "/ui/backup/restore/validate",
        data={"source": "upload", "key_hex": key_to_hex_display(key)},
        files={"backup_file": ("b.enc", encrypted, "application/octet-stream")},
    )
    assert resp.status_code == 200
    assert "after@example.com" not in resp.text  # the diff page only shows counts

    # Apply
    resp2 = authed_client.post("/ui/backup/restore/apply", follow_redirects=False)
    assert resp2.status_code == 303

    _invalidate_config_cache()
    restored = load_config()
    assert restored.settings.acme_email == "after@example.com"
    assert restored.settings.renewal_threshold_days == 21


# ── DNS provider: "Other / Manual" custom flow ────────────────────────────────

def test_dns_providers_create_custom(authed_client, tmp_data_dir):
    from app.config import _invalidate_config_cache, decrypt_value, load_config

    resp = authed_client.post(
        "/dns-providers",
        data={
            "name": "Bunny prod",
            "type": "__other__",
            "custom_type": "bunny",
            "custom_env_0": "BUNNY_API_KEY",
            "custom_value_0": "secret-token-abc",
            "custom_env_1": "BUNNY_PROPAGATION_TIMEOUT",
            "custom_value_1": "120",
        },
        follow_redirects=False,
    )
    assert resp.status_code == 303
    _invalidate_config_cache()
    cfg = load_config()
    cred = next((c for c in cfg.dns_provider_credentials if c.name == "Bunny prod"), None)
    assert cred is not None
    assert cred.type == "bunny"
    assert decrypt_value(cred.credentials["BUNNY_API_KEY"]) == "secret-token-abc"
    assert decrypt_value(cred.credentials["BUNNY_PROPAGATION_TIMEOUT"]) == "120"


def test_dns_providers_custom_appears_in_cert_picker(authed_client, tmp_data_dir):
    from app.config import (
        DnsProviderCredential, _invalidate_config_cache,
        encrypt_value, load_config, save_config,
    )
    cfg = load_config()
    cfg.dns_provider_credentials.append(DnsProviderCredential(
        id="abc12345", name="My Bunny", type="bunny",
        credentials={"BUNNY_API_KEY": encrypt_value("x")},
    ))
    save_config(cfg)
    _invalidate_config_cache()

    resp = authed_client.get("/certificates/new")
    assert resp.status_code == 200
    # The custom 'bunny' code must appear as an option, marked configured.
    assert 'value="bunny"' in resp.text
    assert 'data-configured="true"' in resp.text
