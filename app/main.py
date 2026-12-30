import logging
import os
from contextlib import asynccontextmanager
from fastapi import FastAPI

logging.basicConfig(
    level=os.environ.get("LOG_LEVEL", "INFO").upper(),
    format="%(asctime)s [%(levelname)s] %(name)s: %(message)s",
)
# httpx logs every request URL at INFO, and some URLs are secrets: a webhook
# address, a DSM session id. Set here so LOG_LEVEL=DEBUG does not bring it back.
logging.getLogger("httpx").setLevel(logging.WARNING)
logging.getLogger("httpcore").setLevel(logging.WARNING)
from fastapi.staticfiles import StaticFiles
from app.templating import Jinja2Templates
from starlette.middleware.sessions import SessionMiddleware
from starlette.middleware.trustedhost import TrustedHostMiddleware
from app.csrf import CSRFMiddleware, SESSION_COOKIE, session_cookie_secure
from app.state import create_tables
from slowapi import _rate_limit_exceeded_handler
from slowapi.errors import RateLimitExceeded

logger = logging.getLogger(__name__)

# A .env line such as `KEY=    # comment` reaches us as "# comment": Docker
# Compose only strips a comment that follows a value. Nothing legitimate in
# these variables starts with '#'.
_REQUIRED_VARS = ("SESSION_SECRET_KEY", "ACME_SECRET_KEY", "TRUSTED_HOSTS")
_OPTIONAL_VARS = ("MS365_TENANT_ID", "MS365_BOOTSTRAP_CLIENT_ID", "APP_BASE_URL")


def _is_comment(name: str) -> bool:
    return os.environ.get(name, "").lstrip().startswith("#")


def _check_env_comments() -> None:
    required = [name for name in _REQUIRED_VARS if _is_comment(name)]
    if required:
        raise RuntimeError(
            f"{', '.join(required)}: the value is a comment, not a setting — a .env line "
            "with nothing before the '#' passes the comment itself. Set a real value, "
            "and keep comments on lines of their own."
        )
    for name in _OPTIONAL_VARS:
        if _is_comment(name):
            logger.warning(
                "%s holds a comment instead of a value; treating it as unset. "
                "Remove the comment from that line of .env.", name,
            )
            os.environ[name] = ""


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
    hosts = [h.strip() for h in raw.split(",") if h.strip()]
    if not hosts:
        raise RuntimeError(
            "TRUSTED_HOSTS is empty, so every request would be rejected. List the "
            "names or addresses the app is opened at, e.g. localhost,192.168.1.20"
        )
    for host in hosts:
        # Starlette's own rule. It enforces it only when the middleware stack is
        # built, on the first request, so a bad entry would start fine and then
        # fail every request.
        if "*" in host[1:] or (host.startswith("*") and host != "*" and not host.startswith("*.")):
            raise RuntimeError(
                f"TRUSTED_HOSTS entry {host!r} is not a valid host pattern. Use exact "
                "names or addresses, '*.example.com' for subdomains, or '*' for any host."
            )
    if "*" not in hosts and "localhost" not in hosts:
        logger.warning(
            "TRUSTED_HOSTS does not include localhost: the container healthcheck "
            "calls http://localhost:48210/health and will be rejected."
        )
    return hosts


async def _startup_renewal() -> None:
    import asyncio
    await asyncio.sleep(2)  # let uvicorn finish binding before hitting the DB
    from app.engine import RenewalEngine
    await RenewalEngine().check_and_renew("startup")


@asynccontextmanager
async def lifespan(app: FastAPI):
    import asyncio
    from app.config import ensure_data_dir_writable
    ensure_data_dir_writable()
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


_check_env_comments()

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
    session_cookie=SESSION_COOKIE,
    https_only=session_cookie_secure(),
    same_site="strict",
)
app.add_middleware(TrustedHostMiddleware, allowed_hosts=_get_trusted_hosts())

app.mount("/static", StaticFiles(directory="app/static"), name="static")
templates = Jinja2Templates(directory="app/templates")


@app.get("/health")
async def health():
    return {"status": "ok"}
