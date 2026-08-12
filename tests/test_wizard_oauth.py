import pytest
from unittest.mock import patch, MagicMock
from fastapi.testclient import TestClient


@pytest.fixture
def client(tmp_data_dir):
    from app.main import app
    from app.auth import require_auth
    app.dependency_overrides[require_auth] = lambda: 1
    with TestClient(app, raise_server_exceptions=False) as c:
        yield c
    app.dependency_overrides.pop(require_auth, None)


def test_oauth_wizard_intro_returns_200(client):
    resp = client.get("/settings/oauth/wizard")
    assert resp.status_code == 200
    assert "wizard" in resp.text.lower() or "oauth" in resp.text.lower()


def test_oauth_wizard_start_redirects_to_device(client):
    mock_flow = {
        "user_code": "ABCD1234",
        "verification_uri": "https://microsoft.com/devicelogin",
        "device_code": "dev-code",
        "interval": 5,
        "expires_in": 900,
    }
    with patch("app.routers.wizard_oauth.initiate_device_flow", return_value=mock_flow):
        resp = client.post("/settings/oauth/wizard/start", follow_redirects=False)
    assert resp.status_code in (302, 303, 307)
    assert "/device" in resp.headers["location"]


def test_oauth_wizard_poll_returns_pending_when_no_state(client):
    resp = client.get("/settings/oauth/wizard/poll")
    assert resp.status_code == 200
    data = resp.json()
    assert data["status"] in ("pending", "error")


def test_oauth_wizard_done_page_returns_200(client, tmp_data_dir):
    import yaml
    (tmp_data_dir / "config.yaml").write_text(yaml.dump({
        "auth": {
            "oauth_enabled": True,
            "oauth_client_id": "test-client-id",
            "oauth_sp_object_id": "test-sp-id",
        }
    }))
    resp = client.get("/settings/oauth/wizard/done")
    assert resp.status_code == 200
    assert "portal.azure.com" in resp.text


def test_oauth_reset_intro_returns_200(client):
    resp = client.get("/settings/oauth/reset")
    assert resp.status_code == 200
