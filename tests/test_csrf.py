import re

import pytest
from fastapi.testclient import TestClient
from sqlalchemy.orm import Session


@pytest.fixture
def client(tmp_data_dir, monkeypatch):
    monkeypatch.setenv("CSRF_DISABLED", "false")
    from app.main import app
    from app.state import create_tables
    create_tables()
    return TestClient(app)


def _csrf_from_login_page(client) -> str:
    page = client.get("/login").text
    m = re.search(r'name="csrf-token"\s+content="([^"]+)"', page)
    assert m, "csrf-token meta tag missing from /login"
    return m.group(1)


def test_get_requests_do_not_require_csrf(client):
    resp = client.get("/health")
    assert resp.status_code == 200


def test_oauth_callback_post_exempt_from_csrf(client):
    # POST /auth/oauth/callback would normally need CSRF, but we exempt it
    # because it's the Microsoft redirect target. Method may be 405 (only GET defined),
    # but it must NOT be 403 from CSRF.
    resp = client.post("/auth/oauth/callback", data={})
    assert resp.status_code != 403


def test_post_without_csrf_token_rejected(client):
    resp = client.post("/auth/login", data={"username": "x", "password": "y"})
    assert resp.status_code == 403
    assert resp.json().get("error") == "csrf_failed"


def test_post_with_valid_csrf_header_accepted(client):
    token = _csrf_from_login_page(client)
    resp = client.post(
        "/auth/login",
        data={"username": "x", "password": "y"},
        headers={"X-CSRF-Token": token},
        follow_redirects=False,
    )
    # Bad creds → 303 redirect to /login?error=1, NOT 403
    assert resp.status_code == 303


def test_post_with_valid_csrf_form_field_accepted(client):
    token = _csrf_from_login_page(client)
    resp = client.post(
        "/auth/login",
        data={"username": "x", "password": "y", "csrf_token": token},
        follow_redirects=False,
    )
    assert resp.status_code == 303


def test_post_with_wrong_csrf_token_rejected(client):
    client.get("/login")
    resp = client.post(
        "/auth/login",
        data={"username": "x", "password": "y"},
        headers={"X-CSRF-Token": "wrong-token-not-matching-session"},
    )
    assert resp.status_code == 403
