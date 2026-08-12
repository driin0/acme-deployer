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


def test_sharepoint_wizard_intro_returns_200(client):
    resp = client.get("/backup/sharepoint/wizard")
    assert resp.status_code == 200


def test_sharepoint_wizard_start_redirects(client):
    mock_flow = {
        "user_code": "ZZ999",
        "verification_uri": "https://microsoft.com/devicelogin",
        "device_code": "dc",
        "interval": 5,
        "expires_in": 900,
    }
    with patch("app.routers.wizard_sharepoint.initiate_device_flow",
               return_value=mock_flow):
        resp = client.post(
            "/backup/sharepoint/wizard/start",
            data={"library": "Backups"},
            follow_redirects=False,
        )
    assert resp.status_code in (302, 303, 307)
    assert "/device" in resp.headers["location"]


def test_sharepoint_wizard_poll_no_state(client):
    resp = client.get("/backup/sharepoint/wizard/poll")
    data = resp.json()
    assert data["status"] in ("pending", "error")


def test_sharepoint_sites_deduplication():
    from app.ms365.sharepoint import list_sites
    raw_response = {
        "value": [{
            "hitsContainers": [{
                "hits": [
                    {"resource": {"id": "site1", "displayName": "Alpha", "webUrl": "https://a"}},
                    {"resource": {"id": "site1", "displayName": "Alpha", "webUrl": "https://a"}},
                    {"resource": {"id": "site2", "displayName": "Beta", "webUrl": "https://b"}},
                ]
            }]
        }]
    }
    with patch("app.ms365.sharepoint.requests.post") as mock_post:
        mock_post.return_value.json.return_value = raw_response
        mock_post.return_value.raise_for_status.return_value = None
        sites = list_sites("fake-token")
    assert len(sites) == 2
    assert sites[0]["name"] == "Alpha"
    assert sites[1]["name"] == "Beta"


def test_sharepoint_reset_intro_returns_200(client):
    resp = client.get("/backup/sharepoint/reset")
    assert resp.status_code == 200
