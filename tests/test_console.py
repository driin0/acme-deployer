import pytest
from datetime import datetime, timezone
from fastapi.testclient import TestClient
from sqlalchemy.orm import Session
from app.auth import hash_password
from app.config import AppConfig, save_config
from app.state import get_engine, create_tables, RenewalRun, RunStep, User
from app.i18n import load_locale
from app.routers.api import _console_html


def _seed(status="running"):
    create_tables()
    with Session(get_engine()) as db:
        run = RenewalRun(status=status, triggered_by="scheduler")
        db.add(run); db.commit(); db.refresh(run)
        db.add(RunStep(run_id=run.id, cert_name="*.example.com", phase="renew",
                       label="Rinnovo certificato", status="ok", detail="DNS-01 ionos",
                       started_at=datetime.now(timezone.utc),
                       finished_at=datetime.now(timezone.utc)))
        db.add(RunStep(run_id=run.id, cert_name="*.example.com", phase="deploy",
                       label="megait: import certificato", status="running",
                       detail="attesa restart nginx…",
                       started_at=datetime.now(timezone.utc)))
        db.commit()
        return run.id


def test_console_renders_active_run_with_fast_poll(tmp_data_dir):
    load_locale("it")
    _seed(status="running")
    html = _console_html(run_id=None)
    assert "Rinnovo certificato" in html
    assert "megait: import certificato" in html
    assert "attesa restart nginx" in html
    assert "every 1500ms" in html  # fast polling while running


def test_console_finished_run_polls_slowly(tmp_data_dir):
    load_locale("it")
    _seed(status="success")
    html = _console_html(run_id=None)
    assert "every 5s" in html  # idle: still polls to catch new runs


def test_console_pinned_finished_run_has_no_poll(tmp_data_dir):
    load_locale("it")
    rid = _seed(status="success")
    html = _console_html(run_id=rid)
    assert "every 1500ms" not in html
    assert "every 5s" not in html


def test_console_idle_no_runs(tmp_data_dir):
    load_locale("it")
    create_tables()
    html = _console_html(run_id=None)
    assert "nessun run recente" in html


def test_console_oob_carries_hx_swap_oob_attribute(tmp_data_dir):
    load_locale("it")
    create_tables()
    html = _console_html(run_id=None, oob=True)
    assert 'hx-swap-oob="true"' in html


def test_console_without_oob_has_no_swap_oob(tmp_data_dir):
    load_locale("it")
    _seed(status="running")
    html = _console_html(run_id=None)  # oob defaults to False
    assert "hx-swap-oob" not in html


def test_console_collapse_cookie_pref_wins_over_active(tmp_data_dir):
    load_locale("it")
    _seed(status="running")  # active run auto-expands by default
    assert "console-dock--collapsed" not in _console_html(run_id=None)
    # an explicit user collapse (cookie "1") wins even while a run is active
    assert "console-dock--collapsed" in _console_html(run_id=None, collapsed_pref="1")


def test_console_collapse_default_idle_collapsed_expand_pref_wins(tmp_data_dir):
    load_locale("it")
    _seed(status="success")  # idle/finished run collapses by default
    assert "console-dock--collapsed" in _console_html(run_id=None)
    # an explicit user expand (cookie "0") wins even when idle
    assert "console-dock--collapsed" not in _console_html(run_id=None, collapsed_pref="0")


# ── HTTP-level coverage for GET /api/console ────────────────────────────────
# _console_html() above is only the rendering helper; these fixtures mirror
# tests/test_api.py's `client` / `authed_client` so the actual route (auth
# dependency + FastAPI's run_id query-param parsing) is exercised too.

@pytest.fixture
def client(tmp_data_dir):
    from app.main import app
    return TestClient(app)


@pytest.fixture
def authed_client(tmp_data_dir):
    from app.main import app
    create_tables()
    with Session(get_engine()) as db:
        db.add(User(username="admin", password_hash=hash_password("pass"), totp_secret=None))
        db.commit()
    client = TestClient(app)
    resp = client.post("/auth/login", data={"username": "admin", "password": "pass"})
    assert resp.history[-1].status_code == 303
    return client


def test_console_route_requires_auth_and_renders_for_authed_client(client, authed_client):
    # Config's language drives load_locale() inside the /console route
    # itself (unlike _console_html tests above, which set the locale
    # directly) — pin it to "it" so the translated status branch is covered.
    cfg = AppConfig()
    cfg.settings.language = "it"
    save_config(cfg)

    _seed(status="running")

    resp = client.get("/api/console")
    assert resp.status_code == 401

    resp = authed_client.get("/api/console")
    assert resp.status_code == 200
    assert "Rinnovo certificato" in resp.text
    assert "in corso" in resp.text
