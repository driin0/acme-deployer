import pytest
from fastapi.testclient import TestClient
from sqlalchemy.orm import Session


@pytest.fixture
def client(tmp_data_dir):
    from app.main import app
    from app.state import create_tables
    create_tables()
    return TestClient(app)


@pytest.fixture
def admin_user(tmp_data_dir):
    from app.auth import hash_password
    from app.state import User, create_tables, get_engine
    create_tables()
    with Session(get_engine()) as db:
        u = User(
            username="admin",
            password_hash=hash_password("correct-horse-battery-staple"),
            totp_secret=None,
        )
        db.add(u)
        db.commit()


# ── Password policy ───────────────────────────────────────────────────────────

def test_password_policy_rejects_short(tmp_data_dir):
    from app.auth import validate_password_policy
    with pytest.raises(ValueError, match="at least 12"):
        validate_password_policy("short")


def test_password_policy_accepts_strong(tmp_data_dir):
    from app.auth import validate_password_policy
    validate_password_policy("a-strong-passphrase-here")  # no exception


def test_setup_rejects_weak_password(client, tmp_data_dir):
    # Generate a setup token first
    from app.auth import generate_setup_token
    token = generate_setup_token()
    resp = client.post(
        "/setup",
        data={"token": token, "username": "admin", "password": "abc", "password2": "abc"},
        follow_redirects=False,
    )
    # Should NOT redirect to login (would mean success); should re-render setup
    assert resp.status_code != 303


# ── TOTP secret encryption ────────────────────────────────────────────────────

def test_totp_secret_stored_encrypted(tmp_data_dir):
    from app.auth import enable_totp_for_user, hash_password
    from app.state import User, create_tables, get_engine
    create_tables()
    with Session(get_engine()) as db:
        u = User(username="x", password_hash=hash_password("a-strong-passphrase"))
        db.add(u)
        db.commit()
        uid = u.id
    secret = enable_totp_for_user(uid)
    assert isinstance(secret, str) and len(secret) >= 16
    with Session(get_engine()) as db:
        u = db.get(User, uid)
        assert u.totp_secret is not None
        assert u.totp_secret.startswith("ENC:"), \
            f"totp_secret must be encrypted at rest, got {u.totp_secret!r}"


def test_totp_login_works_with_encrypted_secret(tmp_data_dir):
    """Login flow must decrypt totp_secret transparently."""
    import pyotp
    from app.auth import enable_totp_for_user, hash_password, verify_password
    from app.state import User, create_tables, get_engine
    create_tables()
    with Session(get_engine()) as db:
        u = User(username="x", password_hash=hash_password("a-strong-passphrase"))
        db.add(u)
        db.commit()
        uid = u.id
    plain_secret = enable_totp_for_user(uid)
    code = pyotp.TOTP(plain_secret).now()

    from app.auth import user_totp_verify
    with Session(get_engine()) as db:
        u = db.get(User, uid)
        assert user_totp_verify(u, code) is True
        assert user_totp_verify(u, "000000") is False


# ── Rate limiting ─────────────────────────────────────────────────────────────

def test_login_rate_limit_after_many_attempts(client, admin_user, tmp_data_dir, monkeypatch):
    monkeypatch.setenv("CSRF_DISABLED", "true")
    # Re-enable the limiter for this test only
    monkeypatch.setenv("RATE_LIMIT_DISABLED", "false")
    from app.auth import limiter
    limiter.enabled = True
    limiter.reset()
    # 6 wrong-password attempts within a minute should hit the limiter
    for _ in range(5):
        resp = client.post(
            "/auth/login",
            data={"username": "admin", "password": "wrong"},
            follow_redirects=False,
        )
        # Each one is allowed (303 redirect to /login?error=1)
        assert resp.status_code == 303
    resp = client.post(
        "/auth/login",
        data={"username": "admin", "password": "wrong"},
        follow_redirects=False,
    )
    # 6th attempt: blocked
    assert resp.status_code == 429
