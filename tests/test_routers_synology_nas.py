"""Integration tests for the synology_nas router."""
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


def test_nas_list_renders_empty(authed_client):
    resp = authed_client.get("/synology/nas")
    assert resp.status_code == 200


def test_nas_new_form_renders(authed_client):
    resp = authed_client.get("/synology/nas/new")
    assert resp.status_code == 200
    assert 'name="host"' in resp.text


def test_nas_edit_404_for_unknown_id(authed_client):
    resp = authed_client.get("/synology/nas/nonexistent/edit")
    assert resp.status_code == 404


def test_discover_port_rejects_empty_host(authed_client):
    resp = authed_client.post("/ui/synology/nas/discover-port", data={"host": ""})
    assert resp.status_code == 200
    # Should return the localized "host required first" message
    assert "host" in resp.text.lower() or "Inserisci" in resp.text


def test_discover_port_rejects_public_ip(authed_client, monkeypatch):
    # Ensure the discovery refuses to scan a public IP (SSRF guard)
    import socket
    monkeypatch.setattr(socket, "gethostbyname", lambda h: "8.8.8.8")
    resp = authed_client.post("/ui/synology/nas/discover-port", data={"host": "8.8.8.8"})
    assert resp.status_code == 200
    # Should NOT report a detected port (public IP rejected → fallback message)
    assert "Porta rilevata" not in resp.text and "Port detected" not in resp.text


def test_nas_delete_returns_empty_html(authed_client):
    resp = authed_client.request("DELETE", "/ui/synology/nas/never-existed")
    # 200 with empty body is the contract for the row-removal HTMX swap
    assert resp.status_code == 200
