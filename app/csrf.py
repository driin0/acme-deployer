"""CSRF protection middleware (double-submit pattern with session-stored token).

Token is generated per-session and required on POST/PUT/PATCH/DELETE either as
the X-CSRF-Token header (HTMX/AJAX) or the csrf_token form field (HTML forms).
GET/HEAD/OPTIONS/TRACE and a small allowlist (OAuth callback, healthcheck) are
exempt.

Set env var CSRF_DISABLED=true to bypass enforcement (for unit tests that
don't exercise the auth flow). Token generation still runs so templates work.
"""
import hmac
import os
import secrets

from jinja2 import pass_context
from markupsafe import Markup
from starlette.middleware.base import BaseHTTPMiddleware
from starlette.requests import Request
from starlette.responses import JSONResponse, Response

CSRF_SESSION_KEY = "csrf_token"
CSRF_HEADER = "x-csrf-token"
CSRF_FORM_FIELD = "csrf_token"
SAFE_METHODS = {"GET", "HEAD", "OPTIONS", "TRACE"}
EXEMPT_PATHS = {"/health", "/auth/oauth/callback"}


def _csrf_enforced() -> bool:
    return os.environ.get("CSRF_DISABLED", "").lower() != "true"


def get_or_create_csrf_token(request: Request) -> str:
    token = request.session.get(CSRF_SESSION_KEY)
    if not token:
        token = secrets.token_urlsafe(32)
        request.session[CSRF_SESSION_KEY] = token
    return token


def csrf_input(request: Request) -> Markup:
    token = get_or_create_csrf_token(request)
    return Markup(
        f'<input type="hidden" name="{CSRF_FORM_FIELD}" value="{token}">'
    )


@pass_context
def csrf_input_jinja(ctx) -> Markup:
    return csrf_input(ctx["request"])


@pass_context
def csrf_token_jinja(ctx) -> str:
    return get_or_create_csrf_token(ctx["request"])


class CSRFMiddleware(BaseHTTPMiddleware):
    async def dispatch(self, request: Request, call_next) -> Response:
        path = request.url.path

        # Prime the session token on safe requests so forms can include it.
        if path not in EXEMPT_PATHS and "session" in request.scope:
            try:
                get_or_create_csrf_token(request)
            except (AssertionError, KeyError):
                pass

        if request.method in SAFE_METHODS or path in EXEMPT_PATHS:
            return await call_next(request)

        if not _csrf_enforced():
            return await call_next(request)

        session_token = request.session.get(CSRF_SESSION_KEY) if "session" in request.scope else None
        if not session_token:
            return self._reject("missing session token")

        sent = request.headers.get(CSRF_HEADER)
        if not sent:
            content_type = request.headers.get("content-type", "")
            if content_type.startswith("application/x-www-form-urlencoded") or \
               content_type.startswith("multipart/form-data"):
                # Cache the body so downstream handlers can re-read it.
                body = await request.body()

                async def _receive():
                    return {"type": "http.request", "body": body, "more_body": False}

                request._receive = _receive
                form = await request.form()
                value = form.get(CSRF_FORM_FIELD)
                sent = value if isinstance(value, str) else None

        if not sent or not hmac.compare_digest(str(sent), session_token):
            return self._reject("csrf token mismatch")

        return await call_next(request)

    def _reject(self, reason: str) -> Response:
        return JSONResponse(
            {"error": "csrf_failed", "reason": reason}, status_code=403
        )
