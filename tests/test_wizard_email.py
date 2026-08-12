import pytest
from unittest.mock import patch
from fastapi.testclient import TestClient


@pytest.fixture
def client(tmp_data_dir, monkeypatch):
    from app.main import app
    from app.auth import require_auth
    app.dependency_overrides[require_auth] = lambda: 1
    with TestClient(app, raise_server_exceptions=False) as c:
        yield c
    app.dependency_overrides.pop(require_auth, None)


def test_email_wizard_intro_returns_200(client):
    resp = client.get("/notifications/email/wizard")
    assert resp.status_code == 200


def test_email_wizard_start_redirects(client):
    mock_flow = {
        "user_code": "XY123",
        "verification_uri": "https://microsoft.com/devicelogin",
        "device_code": "dc",
        "interval": 5,
        "expires_in": 900,
    }
    with patch("app.routers.wizard_email.initiate_device_flow", return_value=mock_flow):
        resp = client.post(
            "/notifications/email/wizard/start",
            data={"from_address": "notify@example.com"},
            follow_redirects=False,
        )
    assert resp.status_code in (302, 303, 307)
    assert "/device" in resp.headers["location"]


def test_email_wizard_poll_no_state_returns_error(client):
    resp = client.get("/notifications/email/wizard/poll")
    data = resp.json()
    assert data["status"] in ("pending", "error")


def test_email_wizard_powershell_snippet_contains_client_id(client, tmp_data_dir):
    import yaml
    (tmp_data_dir / "config.yaml").write_text(yaml.dump({
        "notifiers": {"email": {"graph_client_id": "test-gid",
                                "from": "notify@example.com"}}
    }))
    resp = client.get("/notifications/email/wizard/powershell")
    assert resp.status_code == 200
    assert "test-gid" in resp.text
    assert "notify@example.com" in resp.text


def test_email_reset_intro_returns_200(client):
    resp = client.get("/notifications/email/reset")
    assert resp.status_code == 200
