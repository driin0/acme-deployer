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


BROWSER = {"Accept": "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8"}


def test_another_apps_session_cookie_does_not_replace_ours(client):
    # Cookies are scoped by host, not port: on a NAS, any other app at the same
    # address naming its cookie "session" — Flask's and Starlette's default —
    # overwrote this one, and the next form post failed.
    token = _csrf_from_login_page(client)
    domain = next(c.domain for c in client.cookies.jar)
    client.cookies.set("session", "another-app-on-the-same-host", domain=domain)
    resp = client.post(
        "/auth/login",
        data={"username": "x", "password": "y", "csrf_token": token},
        follow_redirects=False,
    )
    assert resp.status_code == 303


def test_browser_form_with_a_stale_token_goes_back_to_the_form(client):
    client.get("/login")
    resp = client.post(
        "/auth/login",
        data={"username": "x", "password": "y", "csrf_token": "stale"},
        headers={**BROWSER, "Referer": "http://testserver/login"},
        follow_redirects=False,
    )
    assert resp.status_code == 303
    assert resp.headers["location"] == "/login?csrf=expired"


def test_return_keeps_the_forms_own_query(client):
    # The setup form lives at /setup?token=…; losing the token loses the page.
    client.get("/login")
    resp = client.post(
        "/setup",
        data={"csrf_token": "stale"},
        headers={**BROWSER, "Referer": "http://testserver/setup?token=abc&csrf=expired"},
        follow_redirects=False,
    )
    assert resp.headers["location"] == "/setup?token=abc&csrf=expired"


@pytest.mark.parametrize("secure, reason", [("true", "cookie"), ("false", "expired")])
def test_a_missing_session_cookie_is_blamed_on_secure_cookies_over_http(client, monkeypatch, secure, reason):
    # SESSION_COOKIE_SECURE=true on a plain-http install: the browser refuses the
    # cookie, so every post arrives without one.
    monkeypatch.setenv("SESSION_COOKIE_SECURE", secure)
    resp = client.post(
        "/auth/login",
        data={"username": "x", "password": "y", "csrf_token": "from-a-page-whose-cookie-was-refused"},
        headers={**BROWSER, "Referer": "http://testserver/login"},
        follow_redirects=False,
    )
    assert resp.headers["location"] == f"/login?csrf={reason}"


@pytest.mark.parametrize("referer", [
    "http://evil.example/login",
    "http://testserver//evil.example/login",
    "http://testserver/\\evil.example/login",
    None,
])
def test_return_never_leaves_the_app(client, referer):
    client.get("/login")
    headers = dict(BROWSER)
    if referer:
        headers["Referer"] = referer
    resp = client.post("/auth/login", data={"csrf_token": "stale"}, headers=headers, follow_redirects=False)
    assert resp.headers["location"] == "/login?csrf=expired"


def test_htmx_request_keeps_the_json_error(client):
    client.get("/login")
    resp = client.post(
        "/auth/login",
        data={"username": "x", "password": "y"},
        headers={**BROWSER, "HX-Request": "true", "X-CSRF-Token": "wrong"},
    )
    assert resp.status_code == 403
    assert resp.json()["error"] == "csrf_failed"


def test_login_page_explains_a_refused_cookie(client):
    assert "SESSION_COOKIE_SECURE=false" in client.get("/login?csrf=cookie").text
    assert "try again" in client.get("/login?csrf=expired").text
    assert "SESSION_COOKIE_SECURE" not in client.get("/login").text


def test_unknown_reason_is_neither_shown_nor_reflected(client):
    page = client.get("/login?csrf=%3Cscript%3Ealert(1)%3C/script%3E").text
    assert "<script>alert(1)" not in page
    assert 'role="alert"' not in page
