import logging
import os
from pathlib import Path
from fastapi import APIRouter, Depends, Request
from fastapi.responses import HTMLResponse, JSONResponse, RedirectResponse
from app.templating import Jinja2Templates

from app.auth import require_auth
from app.config import _get_data_dir, load_config, save_config
from app.i18n import t, load_locale
from app.ms365.device_code import initiate_device_flow, acquire_token
from app.routers._wizard_base import WizardSession

logger = logging.getLogger(__name__)

router = APIRouter()
templates = Jinja2Templates(directory="app/templates")

_SCOPES = [
    "Application.ReadWrite.All",
    "AppRoleAssignment.ReadWrite.All",
    "DelegatedPermissionGrant.ReadWrite.All",
    "User.Read",
]
_WIZ_KEY = "oauth_wizard_id"
_RESET_KEY = "oauth_reset_id"


def _ctx(request: Request, active: str = "settings") -> dict:
    cfg = load_config()
    load_locale(cfg.settings.language)
    return {"active": active, "user_id": request.session.get("user_id") or request.session.get("user"), "t": t}


# ── Setup wizard ──────────────────────────────────────────────────────────────

@router.get("/settings/oauth/wizard", response_class=HTMLResponse)
async def oauth_wizard_intro(request: Request, _=Depends(require_auth)):
    WizardSession.gc()
    ctx = _ctx(request)
    cfg = load_config()
    ctx["already_configured"] = bool(cfg.auth.oauth_client_id)
    return templates.TemplateResponse(request, "oauth_wizard/intro.html", ctx)


@router.post("/settings/oauth/wizard/start")
async def oauth_wizard_start(request: Request, _=Depends(require_auth)):
    flow = initiate_device_flow(_SCOPES)
    WizardSession(request, _WIZ_KEY).save({"step": "device", "flow": flow})
    return RedirectResponse("/settings/oauth/wizard/device", status_code=303)


@router.get("/settings/oauth/wizard/device", response_class=HTMLResponse)
async def oauth_wizard_device(request: Request, _=Depends(require_auth)):
    state = WizardSession(request, _WIZ_KEY).load()
    if not state or state.get("step") != "device":
        return RedirectResponse("/settings/oauth/wizard", status_code=303)
    ctx = _ctx(request)
    ctx.update({
        "verification_uri": state["flow"]["verification_uri"],
        "user_code": state["flow"]["user_code"],
        "poll_url": "/settings/oauth/wizard/poll",
        "done_url": "/settings/oauth/wizard/creating",
    })
    return templates.TemplateResponse(request, "wizard/device.html", ctx)


@router.get("/settings/oauth/wizard/poll")
async def oauth_wizard_poll(request: Request, _=Depends(require_auth)):
    state = WizardSession(request, _WIZ_KEY).load()
    if not state or state.get("step") != "device":
        return JSONResponse({"status": "error", "error": "no_state",
                             "error_description": t('wizard.session_expired')})
    result = acquire_token(state["flow"])
    if result["status"] == "complete":
        from app.ms365.tenant import assert_tenant_match
        tenant_id = result["id_token_claims"].get("tid", "")
        assert_tenant_match(tenant_id)
        WizardSession(request, _WIZ_KEY).save({
            "step": "creating",
            "token": result["access_token"],
            "user_oid": result["id_token_claims"].get("oid", ""),
            "tenant_id": tenant_id,
        })
    elif result["status"] == "redeemed":
        # Token was already consumed by a previous poll — check if we already advanced
        current = WizardSession(request, _WIZ_KEY).load()
        if current.get("step") == "creating":
            result = {"status": "complete"}
        else:
            result = {"status": "error", "error": "session_expired",
                      "error_description": t('wizard.session_expired_restart')}
    return JSONResponse(result)


@router.get("/settings/oauth/wizard/creating", response_class=HTMLResponse)
async def oauth_wizard_creating_get(request: Request, _=Depends(require_auth)):
    state = WizardSession(request, _WIZ_KEY).load()
    if not state or state.get("step") != "creating":
        return RedirectResponse("/settings/oauth/wizard", status_code=303)
    ctx = _ctx(request)
    return templates.TemplateResponse(request, "oauth_wizard/creating.html", ctx)


@router.post("/settings/oauth/wizard/creating")
async def oauth_wizard_creating_post(request: Request, _=Depends(require_auth)):
    from fastapi import HTTPException
    from app.ms365.graph import (
        assign_user, create_app_registration, create_service_principal,
        enable_assignment_required, generate_cert, grant_delegated_consent,
    )
    state = WizardSession(request, _WIZ_KEY).load()
    if not state or state.get("step") != "creating":
        return RedirectResponse("/settings/oauth/wizard", status_code=303)

    token = state["token"]
    user_oid = state["user_oid"]
    tenant_id = state["tenant_id"]

    base = os.environ.get("APP_BASE_URL", "").rstrip("/") or str(request.base_url).rstrip("/")
    redirect_uri = f"{base}/auth/oauth/callback"

    cert_pem, key_pem, thumbprint = generate_cert("acme-deployer-oauth", years=20)
    key_path = _get_data_dir() / "acme-deployer-oauth.key"
    key_path.write_bytes(key_pem.encode())
    os.chmod(key_path, 0o600)
    try:
        app_info = create_app_registration(
            token, "acme-deployer-oauth", cert_pem,
            redirect_uris=[redirect_uri],
        )
        sp_id = create_service_principal(token, app_info["client_id"])
        enable_assignment_required(token, sp_id)
        grant_delegated_consent(token, sp_id, ["User.Read", "offline_access"])
        if user_oid:
            assign_user(token, sp_id, user_oid)
    except Exception as e:
        try:
            key_path.unlink(missing_ok=True)
        except Exception:
            logger.warning("oauth wizard cleanup: key_path unlink failed", exc_info=True)
        raise HTTPException(status_code=500, detail=str(e))

    cfg = load_config()
    cfg.auth.oauth_client_id = app_info["client_id"]
    cfg.auth.oauth_app_object_id = app_info["app_object_id"]
    cfg.auth.oauth_sp_object_id = sp_id
    cfg.auth.oauth_tenant_id = tenant_id
    cfg.auth.oauth_cert_thumbprint = thumbprint
    cfg.auth.oauth_cert_key_path = str(key_path)
    cfg.auth.oauth_enabled = True
    save_config(cfg)
    WizardSession(request, _WIZ_KEY).clear()
    return RedirectResponse("/settings/oauth/wizard/done", status_code=303)


@router.get("/settings/oauth/wizard/done", response_class=HTMLResponse)
async def oauth_wizard_done(request: Request, _=Depends(require_auth)):
    ctx = _ctx(request)
    cfg = load_config()
    ctx["client_id"] = cfg.auth.oauth_client_id
    ctx["sp_object_id"] = cfg.auth.oauth_sp_object_id
    if cfg.auth.oauth_client_id and cfg.auth.oauth_sp_object_id:
        ctx["portal_url"] = (
            "https://portal.azure.com/#blade/Microsoft_AAD_IAM/ManagedAppMenuBlade"
            f"/Users/appId/{cfg.auth.oauth_client_id}"
            f"/objectId/{cfg.auth.oauth_sp_object_id}"
        )
    return templates.TemplateResponse(request, "oauth_wizard/done.html", ctx)


# ── Reset flow ────────────────────────────────────────────────────────────────

@router.get("/settings/oauth/reset", response_class=HTMLResponse)
async def oauth_reset_intro(request: Request, _=Depends(require_auth)):
    ctx = _ctx(request)
    cfg = load_config()
    ctx["client_id"] = cfg.auth.oauth_client_id
    return templates.TemplateResponse(request, "oauth_wizard/reset_confirm.html", ctx)


@router.post("/settings/oauth/reset/start")
async def oauth_reset_start(request: Request, _=Depends(require_auth)):
    flow = initiate_device_flow(_SCOPES)
    WizardSession(request, _RESET_KEY).save({"step": "device", "flow": flow})
    return RedirectResponse("/settings/oauth/reset/device", status_code=303)


@router.get("/settings/oauth/reset/device", response_class=HTMLResponse)
async def oauth_reset_device(request: Request, _=Depends(require_auth)):
    state = WizardSession(request, _RESET_KEY).load()
    if not state or state.get("step") != "device":
        return RedirectResponse("/settings/oauth/reset", status_code=303)
    ctx = _ctx(request)
    ctx.update({
        "verification_uri": state["flow"]["verification_uri"],
        "user_code": state["flow"]["user_code"],
        "poll_url": "/settings/oauth/reset/poll",
        "done_url": "/settings/oauth/reset/confirm",
    })
    return templates.TemplateResponse(request, "wizard/device.html", ctx)


@router.get("/settings/oauth/reset/poll")
async def oauth_reset_poll(request: Request, _=Depends(require_auth)):
    state = WizardSession(request, _RESET_KEY).load()
    if not state or state.get("step") != "device":
        return JSONResponse({"status": "error", "error": "no_state",
                             "error_description": t('wizard.session_expired')})
    result = acquire_token(state["flow"])
    if result["status"] == "complete":
        from app.ms365.tenant import assert_tenant_match
        assert_tenant_match(result["id_token_claims"].get("tid", ""))
        WizardSession(request, _RESET_KEY).save({
            "step": "confirm",
            "token": result["access_token"],
        })
    elif result["status"] == "redeemed":
        # Token was already consumed by a previous poll — check if we already advanced
        current = WizardSession(request, _RESET_KEY).load()
        if current.get("step") == "confirm":
            result = {"status": "complete"}
        else:
            result = {"status": "error", "error": "session_expired",
                      "error_description": t('wizard.session_expired_restart')}
    return JSONResponse(result)


@router.get("/settings/oauth/reset/confirm", response_class=HTMLResponse)
async def oauth_reset_confirm_get(request: Request, _=Depends(require_auth)):
    from app.ms365.graph import delete_app_registration
    state = WizardSession(request, _RESET_KEY).load()
    if not state or state.get("step") != "confirm":
        return RedirectResponse("/settings/oauth/reset", status_code=303)

    cfg = load_config()
    token = state["token"]
    if cfg.auth.oauth_app_object_id:
        try:
            delete_app_registration(token, cfg.auth.oauth_app_object_id)
        except Exception:
            logger.warning("oauth reset: delete_app_registration failed", exc_info=True)
    key_path = cfg.auth.oauth_cert_key_path
    if key_path:
        Path(key_path).unlink(missing_ok=True)

    cfg.auth.oauth_enabled = False
    cfg.auth.oauth_client_id = ""
    cfg.auth.oauth_app_object_id = ""
    cfg.auth.oauth_sp_object_id = ""
    cfg.auth.oauth_tenant_id = ""
    cfg.auth.oauth_cert_thumbprint = ""
    cfg.auth.oauth_cert_key_path = ""
    save_config(cfg)
    WizardSession(request, _RESET_KEY).clear()
    return RedirectResponse("/settings/oauth/reset/complete", status_code=303)


@router.get("/settings/oauth/reset/complete", response_class=HTMLResponse)
async def oauth_reset_complete(request: Request, _=Depends(require_auth)):
    ctx = _ctx(request)
    return templates.TemplateResponse(request, "oauth_wizard/reset_complete.html", ctx)
