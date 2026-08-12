import logging
import os
from contextlib import asynccontextmanager
from fastapi import FastAPI

logging.basicConfig(
    level=os.environ.get("LOG_LEVEL", "INFO").upper(),
    format="%(asctime)s [%(levelname)s] %(name)s: %(message)s",
)
from fastapi.staticfiles import StaticFiles
from app.templating import Jinja2Templates
from starlette.middleware.sessions import SessionMiddleware
from starlette.middleware.trustedhost import TrustedHostMiddleware
from app.csrf import CSRFMiddleware
from app.state import create_tables
from slowapi import _rate_limit_exceeded_handler
from slowapi.errors import RateLimitExceeded


_REJECTED_SESSION_SECRETS = {
    "",
    "dev-secret-change-in-production",
    "dev-session-secret-key-change-in-prod-1234567890",
}


def _get_session_secret() -> str:
    secret = os.environ.get("SESSION_SECRET_KEY", "")
    if not secret:
        raise RuntimeError(
            "SESSION_SECRET_KEY environment variable is required. "
            "Generate one with: python -c \"import secrets; print(secrets.token_urlsafe(48))\""
        )
    if secret in _REJECTED_SESSION_SECRETS:
        raise RuntimeError(
            "SESSION_SECRET_KEY is set to a known default value — refusing to start. "
            "Generate a real secret with: python -c \"import secrets; print(secrets.token_urlsafe(48))\""
        )
    return secret


def _get_trusted_hosts() -> list[str]:
    raw = os.environ.get("TRUSTED_HOSTS", "localhost,127.0.0.1").strip()
    return [h.strip() for h in raw.split(",") if h.strip()]


def _session_cookie_secure() -> bool:
    return os.environ.get("SESSION_COOKIE_SECURE", "true").lower() != "false"


async def _startup_renewal() -> None:
    import asyncio
    await asyncio.sleep(2)  # let uvicorn finish binding before hitting the DB
    from app.engine import RenewalEngine
    await RenewalEngine().check_and_renew("startup")


@asynccontextmanager
async def lifespan(app: FastAPI):
    import asyncio
    create_tables()
    from app.auth import print_setup_token_if_needed
    print_setup_token_if_needed()
    from app.engine import reap_orphan_renewal_runs
    reap_orphan_renewal_runs()
    from app.config import load_config
    from app.i18n import load_locale
    from app.scheduler import start_scheduler, stop_scheduler
    cfg = load_config()
    load_locale(cfg.settings.language)
    start_scheduler(cfg.settings.check_time)
    asyncio.create_task(_startup_renewal())
    yield
    stop_scheduler()


app = FastAPI(title="acme-deployer", lifespan=lifespan)

from app.routers.api import router as api_router
from app.auth import auth_router
from app.routers.ui import router as ui_router
from app.routers.wizard_oauth import router as wizard_oauth_router
from app.routers.wizard_email import router as wizard_email_router
from app.routers.wizard_sharepoint import router as wizard_sharepoint_router
from app.routers.wizard_azure_dns import router as wizard_azure_dns_router
from app.routers.synology_nas import router as synology_nas_router
from app.routers.fortinet_devices import router as fortinet_devices_router
from app.routers.dns_providers import router as dns_providers_router
app.include_router(api_router)
app.include_router(auth_router)
app.include_router(ui_router)
app.include_router(wizard_oauth_router)
app.include_router(wizard_email_router)
app.include_router(wizard_sharepoint_router)
app.include_router(wizard_azure_dns_router)
app.include_router(synology_nas_router)
app.include_router(fortinet_devices_router)
app.include_router(dns_providers_router)

# Middleware order: outermost is added LAST. We want
#   request → TrustedHost → Session → CSRF → app
# so SessionMiddleware must be installed before CSRFMiddleware (CSRF needs the session),
# and TrustedHostMiddleware should run first.
from app.auth import limiter as _login_limiter
app.state.limiter = _login_limiter
app.add_exception_handler(RateLimitExceeded, _rate_limit_exceeded_handler)

app.add_middleware(CSRFMiddleware)
app.add_middleware(
    SessionMiddleware,
    secret_key=_get_session_secret(),
    https_only=_session_cookie_secure(),
    same_site="strict",
)
app.add_middleware(TrustedHostMiddleware, allowed_hosts=_get_trusted_hosts())

app.mount("/static", StaticFiles(directory="app/static"), name="static")
templates = Jinja2Templates(directory="app/templates")


@app.get("/health")
async def health():
    return {"status": "ok"}
