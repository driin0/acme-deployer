"""Integration tests for the Fortinet device router."""
import pytest
from fastapi.testclient import TestClient
from sqlalchemy.orm import Session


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


def test_fortinet_list_renders_empty(authed_client):
    resp = authed_client.get("/fortinet/devices")
    assert resp.status_code == 200


def test_fortinet_new_form_renders(authed_client):
    resp = authed_client.get("/fortinet/devices/new")
    assert resp.status_code == 200
    assert 'name="host"' in resp.text
    assert 'name="api_token"' in resp.text


def test_fortinet_create_persists(authed_client, tmp_data_dir):
    from app.config import _invalidate_config_cache, decrypt_value, load_config

    resp = authed_client.post(
        "/ui/fortinet/devices",
        data={
            "name": "FG-prod",
            "host": "192.0.2.10",
            "port": "443",
            "api_token": "supersecret-token",
            "vdom": "root",
            "tls_mode": "system",
        },
        follow_redirects=False,
    )
    assert resp.status_code == 303
    _invalidate_config_cache()
    cfg = load_config()
    dev = next((d for d in cfg.fortinet_devices if d.name == "FG-prod"), None)
    assert dev is not None
    assert dev.host == "192.0.2.10"
    assert dev.port == 443
    assert dev.vdom == "root"
    assert dev.tls_mode == "system"
    assert decrypt_value(dev.api_token) == "supersecret-token"


def test_fortinet_create_rejects_missing_host(authed_client):
    resp = authed_client.post(
        "/ui/fortinet/devices",
        data={"name": "x", "api_token": "tok"},
    )
    assert resp.status_code == 422


def test_fortinet_create_rejects_missing_token(authed_client):
    resp = authed_client.post(
        "/ui/fortinet/devices",
        data={"name": "x", "host": "192.0.2.10"},
    )
    assert resp.status_code == 422


def test_fortinet_edit_404_for_unknown_id(authed_client):
    resp = authed_client.get("/fortinet/devices/nonexistent/edit")
    assert resp.status_code == 404


def test_fortinet_delete_returns_empty_html(authed_client):
    resp = authed_client.request("DELETE", "/ui/fortinet/devices/never-existed")
    assert resp.status_code == 200


def test_fortinet_delete_unlinks_cert_targets(authed_client, tmp_data_dir):
    """Deleting a device should remove FortinetTarget references from certs."""
    from app.config import (
        Certificate, FortinetDevice, FortinetTarget,
        _invalidate_config_cache, encrypt_value, load_config, save_config,
    )
    cfg = load_config()
    cfg.fortinet_devices.append(FortinetDevice(
        id="abc", name="t", host="192.0.2.10", port=443,
        api_token=encrypt_value("tok"),
    ))
    cfg.certificates.append(Certificate(
        name="mycert", domains=["example.com"], dns_provider="cloudflare",
        targets=[FortinetTarget(device_id="abc", as_admin_cert=True)],
    ))
    save_config(cfg)
    _invalidate_config_cache()

    resp = authed_client.request("DELETE", "/ui/fortinet/devices/abc")
    assert resp.status_code == 200
    _invalidate_config_cache()
    cfg2 = load_config()
    assert all(d.id != "abc" for d in cfg2.fortinet_devices)
    cert = next(c for c in cfg2.certificates if c.name == "mycert")
    assert all(getattr(t, "device_id", None) != "abc" for t in cert.targets)


def test_fortinet_appears_in_cert_edit_form(authed_client, tmp_data_dir):
    from app.config import (
        FortinetDevice, _invalidate_config_cache,
        encrypt_value, load_config, save_config,
    )
    cfg = load_config()
    cfg.fortinet_devices.append(FortinetDevice(
        id="fg01", name="MyForti", host="192.0.2.10", port=443,
        api_token=encrypt_value("tok"),
    ))
    save_config(cfg)
    _invalidate_config_cache()

    resp = authed_client.get("/certificates/new")
    assert resp.status_code == 200
    assert "MyForti" in resp.text
    assert 'name="fortinet_id" value="fg01"' in resp.text
    assert 'name="fortinet_admin_fg01"' in resp.text
    assert 'name="fortinet_sslvpn_fg01"' in resp.text


@pytest.mark.parametrize("before,kept", [("system", False), ("tofu", True)])
def test_switching_to_tofu_starts_from_a_fresh_pin(authed_client, before, kept):
    """A pin left from an earlier TOFU period names a certificate the appliance
    may have replaced since. Saving a device already in TOFU must keep it."""
    from app.config import (
        FortinetDevice, _invalidate_config_cache, encrypt_value, load_config, save_config,
    )
    from app.fortinet.tls import pinned_cert_path

    cfg = load_config()
    cfg.fortinet_devices.append(FortinetDevice(
        id="abc", name="t", host="192.0.2.10",
        api_token=encrypt_value("tok"), tls_mode=before,
    ))
    save_config(cfg)
    _invalidate_config_cache()
    pin = pinned_cert_path("abc", "192.0.2.10")
    pin.write_text("old pin")

    resp = authed_client.post(
        "/ui/fortinet/devices/abc",
        data={"name": "t", "host": "192.0.2.10", "port": "443", "tls_mode": "tofu"},
        follow_redirects=False,
    )
    assert resp.status_code == 303
    assert pin.exists() is kept
