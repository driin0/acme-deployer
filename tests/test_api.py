import pytest
from fastapi.testclient import TestClient
from app.state import get_engine, User
from app.auth import hash_password
from sqlalchemy.orm import Session


@pytest.fixture
def client(tmp_data_dir):
    from app.main import app
    return TestClient(app)


def test_health(client):
    resp = client.get("/health")
    assert resp.status_code == 200
    assert resp.json()["status"] == "ok"


@pytest.fixture
def authed_client(tmp_data_dir):
    from app.main import app
    from app.state import create_tables
    create_tables()
    with Session(get_engine()) as db:
        db.add(User(username="admin", password_hash=hash_password("pass"), totp_secret=None))
        db.commit()
    client = TestClient(app)
    resp = client.post("/auth/login", data={"username": "admin", "password": "pass"})
    assert resp.history[-1].status_code == 303
    return client


def test_api_status_requires_auth(client):
    resp = client.get("/api/status")
    assert resp.status_code == 401


def test_api_status_ok(authed_client):
    resp = authed_client.get("/api/status")
    assert resp.status_code == 200
    assert "certificates" in resp.json()


def test_api_certificates_empty(authed_client):
    resp = authed_client.get("/api/certificates")
    assert resp.status_code == 200
    assert resp.json() == []
