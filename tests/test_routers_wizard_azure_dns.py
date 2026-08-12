"""Integration tests for the azure_dns wizard router (intro + start + tenant guard)."""
from unittest.mock import patch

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


def test_wizard_intro_renders(authed_client):
    resp = authed_client.get("/azure-dns/wizard")
    assert resp.status_code == 200


def test_wizard_start_requires_name(authed_client):
    resp = authed_client.post("/azure-dns/wizard/start", data={})
    assert resp.status_code == 400


def test_wizard_start_initiates_device_flow(authed_client):
    fake_flow = {
        "user_code": "ABCD1234",
        "verification_uri": "https://microsoft.com/devicelogin",
        "device_code": "fake",
    }
    with patch(
        "app.routers.wizard_azure_dns.initiate_device_flow",
        return_value=fake_flow,
    ):
        resp = authed_client.post(
            "/azure-dns/wizard/start",
            data={"name": "myzone"},
            follow_redirects=False,
        )
    assert resp.status_code == 303
    assert resp.headers["location"] == "/azure-dns/wizard/device"


def test_wizard_device_redirects_when_no_state(authed_client):
    resp = authed_client.get("/azure-dns/wizard/device", follow_redirects=False)
    assert resp.status_code == 303
    assert resp.headers["location"] == "/azure-dns/wizard"


def test_wizard_poll_returns_no_state_when_session_empty(authed_client):
    resp = authed_client.get("/azure-dns/wizard/poll")
    assert resp.status_code == 200
    body = resp.json()
    assert body["status"] == "error"
    assert body["error"] == "no_state"


def test_credentials_list_redirects_to_dns_providers(authed_client):
    resp = authed_client.get("/azure-dns/credentials", follow_redirects=False)
    assert resp.status_code == 302
    assert resp.headers["location"] == "/dns-providers"
