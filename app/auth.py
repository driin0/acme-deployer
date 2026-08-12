import logging
import os
import uuid
import bcrypt
import pyotp
import msal as _msal
from pathlib import Path
from datetime import datetime, timezone, timedelta
from fastapi import APIRouter, Depends, Form, HTTPException, Request
from fastapi.responses import RedirectResponse
from slowapi import Limiter
from slowapi.errors import RateLimitExceeded
from slowapi.util import get_remote_address
from sqlalchemy.orm import Session
from starlette.requests import Request as StarletteRequest

from app.config import decrypt_value, encrypt_value, is_encrypted
from app.i18n import t

logger = logging.getLogger(__name__)


# ── Rate limiter (configured for 5 login attempts per minute per IP) ──────────
# Set RATE_LIMIT_DISABLED=true to bypass (for unit tests not exercising it).

limiter = Limiter(
    key_func=get_remote_address,
    enabled=os.environ.get("RATE_LIMIT_DISABLED", "").lower() != "true",
)


# ── Password ──────────────────────────────────────────────────────────────────

PASSWORD_MIN_LENGTH = 12


def hash_password(password: str) -> str:
    return bcrypt.hashpw(password.encode(), bcrypt.gensalt()).decode()


def verify_password(password: str, hashed: str) -> bool:
    return bcrypt.checkpw(password.encode(), hashed.encode())


def validate_password_policy(password: str) -> None:
    """Raise ValueError if password does not meet minimum requirements."""
    if not isinstance(password, str) or len(password) < PASSWORD_MIN_LENGTH:
        raise ValueError(t('err.password_too_short', n=PASSWORD_MIN_LENGTH))


# ── TOTP ──────────────────────────────────────────────────────────────────────

def generate_totp_secret() -> str:
    return pyotp.random_base32()


def verify_totp(secret: str, code: str) -> bool:
    return pyotp.TOTP(secret).verify(code, valid_window=1)


def _decrypt_totp_secret(stored: str | None) -> str | None:
    """totp_secret in DB may be plaintext (legacy) or ENC:... (new)."""
    if not stored:
        return None
    return decrypt_value(stored)


def user_totp_verify(user, code: str) -> bool:
    """Verify a TOTP code against the user's stored secret (handles encryption)."""
    plain = _decrypt_totp_secret(user.totp_secret)
    if not plain:
        return False
    return verify_totp(plain, code)


def enable_totp_for_user(user_id: int) -> str:
    """Generate a fresh secret, encrypt it, store on user, and return the
    plaintext (so the caller can render the QR code once)."""
    from app.state import User, get_engine
    plain = generate_totp_secret()
    with Session(get_engine()) as db:
        u = db.get(User, user_id)
        if not u:
            raise ValueError(f"user {user_id} not found")
        u.totp_secret = encrypt_value(plain)
        db.commit()
    return plain


def disable_totp_for_user(user_id: int) -> None:
    from app.state import User, get_engine
    with Session(get_engine()) as db:
        u = db.get(User, user_id)
        if u:
            u.totp_secret = None
            db.commit()


def totp_provisioning_uri(user_name: str, secret: str, issuer: str = "acme-deployer") -> str:
    return pyotp.TOTP(secret).provisioning_uri(name=user_name, issuer_name=issuer)


# ── Setup token (module-level, single-worker safe) ────────────────────────────

_setup_token: dict = {"token": None, "expires": None}


def generate_setup_token() -> str:
    token = str(uuid.uuid4())
    _setup_token["token"] = token
    _setup_token["expires"] = datetime.now(timezone.utc) + timedelta(hours=1)
    return token


def consume_setup_token(token: str) -> bool:
    if not _setup_token["token"]:
        return False
    if _setup_token["token"] != token:
        return False
    if datetime.now(timezone.utc) > _setup_token["expires"]:
        return False
    _setup_token["token"] = None
    _setup_token["expires"] = None
    return True


def print_setup_token_if_needed() -> None:
    from app.state import User, get_engine
    with Session(get_engine()) as db:
        if db.query(User).count() > 0:
            return
    token = generate_setup_token()
    logger.warning("No users found. Setup token: %s (expires in 1 hour)", token)


# ── Session helpers ───────────────────────────────────────────────────────────

def get_current_user_id(request: Request) -> int | None:
    return request.session.get("user_id")


def require_auth(request: Request):
    user_id = get_current_user_id(request)
    if not user_id and not request.session.get("user"):
        if request.url.path.startswith("/api/"):
            raise HTTPException(status_code=401, detail=t('err.not_authenticated'))
        raise HTTPException(
            status_code=302,
            headers={"location": f"/login?next={request.url.path}"},
        )
    return user_id


# ── Auth routes ───────────────────────────────────────────────────────────────

auth_router = APIRouter()


@auth_router.post("/auth/login")
@limiter.limit("5/minute")
async def login(
    request: Request,
    username: str = Form(...),
    password: str = Form(...),
    totp_code: str = Form(default=""),
):
    from app.state import User, get_engine
    client_ip = get_remote_address(request)
    with Session(get_engine()) as db:
        user = db.query(User).filter_by(username=username).first()
    if not user or not verify_password(password, user.password_hash):
        logger.warning("login failed: username=%r ip=%s reason=bad_credentials", username, client_ip)
        return RedirectResponse("/login?error=1", status_code=303)
    if user.totp_secret and not user_totp_verify(user, totp_code):
        logger.warning("login failed: username=%r ip=%s reason=bad_totp", username, client_ip)
        return RedirectResponse("/login?error=1", status_code=303)
    logger.info("login ok: username=%r ip=%s", username, client_ip)
    request.session["user_id"] = user.id
    next_url = request.query_params.get("next", "/")
    return RedirectResponse(next_url, status_code=303)


@auth_router.get("/auth/logout")
async def logout(request: Request):
    request.session.clear()
    return RedirectResponse("/login", status_code=303)


_OAUTH_SCOPES = ["User.Read"]
_REDIRECT_PATH = "/auth/oauth/callback"


def _redirect_uri(request: Request) -> str:
    base = os.environ.get("APP_BASE_URL", "").rstrip("/")
    if base:
        return f"{base}{_REDIRECT_PATH}"
    return str(request.url_for("oauth_callback"))


def _get_msal_app(cfg) -> "_msal.ConfidentialClientApplication":
    key_pem = Path(cfg.auth.oauth_cert_key_path).read_bytes()
    return _msal.ConfidentialClientApplication(
        client_id=cfg.auth.oauth_client_id,
        authority=f"https://login.microsoftonline.com/{cfg.auth.oauth_tenant_id}",
        client_credential={
            "thumbprint": cfg.auth.oauth_cert_thumbprint,
            "private_key": key_pem,
        },
    )


@auth_router.get("/auth/oauth/login")
async def oauth_login(request: Request):
    from app.config import load_config
    cfg = load_config()
    msal_app = _get_msal_app(cfg)
    flow = msal_app.initiate_auth_code_flow(
        _OAUTH_SCOPES, redirect_uri=_redirect_uri(request)
    )
    request.session["oauth_flow"] = flow
    return RedirectResponse(flow["auth_uri"])


@auth_router.get("/auth/oauth/callback", name="oauth_callback")
async def oauth_callback(request: Request):
    from app.config import load_config

    cfg = load_config()
    msal_app = _get_msal_app(cfg)
    flow = request.session.pop("oauth_flow", None)
    if not flow:
        raise HTTPException(status_code=400, detail=t('err.oauth_session'))
    result = msal_app.acquire_token_by_auth_code_flow(flow, dict(request.query_params))
    if "error" in result:
        raise HTTPException(status_code=401, detail=result.get("error_description", result["error"]))
    claims = result.get("id_token_claims", {})
    email = claims.get("preferred_username") or claims.get("email") or ""
    allowed = cfg.auth.oauth_allowed_domain or ""
    email_domain = email.lower().split("@")[-1]
    if allowed and email_domain != allowed.lower():
        raise HTTPException(status_code=403, detail=t('err.domain_not_allowed'))
    request.session["user"] = {"email": email, "name": claims.get("name", email)}
    return RedirectResponse(url="/")
