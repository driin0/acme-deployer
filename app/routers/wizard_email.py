import logging
import os
from pathlib import Path
from fastapi import APIRouter, Depends, HTTPException, Request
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
]
_WIZ_KEY = "email_wizard_id"
_RESET_KEY = "email_reset_id"


def _ctx(request: Request) -> dict:
    cfg = load_config()
    load_locale(cfg.settings.language)
    return {"active": "notifications", "user_id": request.session.get("user_id") or request.session.get("user"), "t": t}


# ── Setup wizard ──────────────────────────────────────────────────────────────

@router.get("/notifications/email/wizard", response_class=HTMLResponse)
async def email_wizard_intro(request: Request, _=Depends(require_auth)):
    WizardSession.gc()
    ctx = _ctx(request)
    cfg = load_config()
    ctx["already_configured"] = bool(cfg.notifiers.email.graph_client_id)
    return templates.TemplateResponse(request, "email_wizard/intro.html", ctx)


@router.post("/notifications/email/wizard/start")
async def email_wizard_start(request: Request, _=Depends(require_auth)):
    form = await request.form()
    from_address = form.get("from_address", "")
    flow = initiate_device_flow(_SCOPES)
    WizardSession(request, _WIZ_KEY).save({"step": "device", "flow": flow, "from_address": from_address})
    return RedirectResponse("/notifications/email/wizard/device", status_code=303)


@router.get("/notifications/email/wizard/device", response_class=HTMLResponse)
async def email_wizard_device(request: Request, _=Depends(require_auth)):
    state = WizardSession(request, _WIZ_KEY).load()
    if not state or state.get("step") != "device":
        return RedirectResponse("/notifications/email/wizard", status_code=303)
    ctx = _ctx(request)
    ctx.update({
        "verification_uri": state["flow"]["verification_uri"],
        "user_code": state["flow"]["user_code"],
        "poll_url": "/notifications/email/wizard/poll",
        "done_url": "/notifications/email/wizard/creating",
    })
    return templates.TemplateResponse(request, "wizard/device.html", ctx)


@router.get("/notifications/email/wizard/poll")
async def email_wizard_poll(request: Request, _=Depends(require_auth)):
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
            "tenant_id": tenant_id,
            "from_address": state.get("from_address", ""),
        })
    elif result["status"] == "redeemed":
        current = WizardSession(request, _WIZ_KEY).load()
        if current.get("step") == "creating":
            result = {"status": "complete"}
        else:
            result = {"status": "error", "error": "session_expired",
                      "error_description": t('wizard.session_expired_restart')}
    return JSONResponse(result)


@router.get("/notifications/email/wizard/creating", response_class=HTMLResponse)
async def email_wizard_creating_get(request: Request, _=Depends(require_auth)):
    state = WizardSession(request, _WIZ_KEY).load()
    if not state or state.get("step") != "creating":
        return RedirectResponse("/notifications/email/wizard", status_code=303)
    ctx = _ctx(request)
    return templates.TemplateResponse(request, "email_wizard/creating.html", ctx)


@router.post("/notifications/email/wizard/creating")
async def email_wizard_creating_post(request: Request, _=Depends(require_auth)):
    from app.ms365.graph import (
        add_mail_send_permission, create_app_registration,
        create_service_principal, generate_cert,
    )
    state = WizardSession(request, _WIZ_KEY).load()
    if not state or state.get("step") != "creating":
        return RedirectResponse("/notifications/email/wizard", status_code=303)

    token = state["token"]
    tenant_id = state["tenant_id"]
    from_address = state.get("from_address", "")

    cert_pem, key_pem, thumbprint = generate_cert("acme-deployer-email", years=20)
    key_path = _get_data_dir() / "acme-deployer-email.key"
    key_path.write_bytes(key_pem.encode())
    os.chmod(key_path, 0o600)
    try:
        app_info = create_app_registration(token, "acme-deployer-email", cert_pem)
        sp_id = create_service_principal(token, app_info["client_id"])
        add_mail_send_permission(token, app_info["app_object_id"], sp_id)
    except Exception as e:
        try:
            key_path.unlink(missing_ok=True)
        except Exception:
            logger.warning("email wizard cleanup: key_path unlink failed", exc_info=True)
        raise HTTPException(status_code=500, detail=str(e))

    cfg = load_config()
    cfg.notifiers.email.graph_tenant_id = tenant_id
    cfg.notifiers.email.graph_client_id = app_info["client_id"]
    cfg.notifiers.email.graph_app_object_id = app_info["app_object_id"]
    cfg.notifiers.email.graph_sp_object_id = sp_id
    cfg.notifiers.email.graph_cert_thumbprint = thumbprint
    cfg.notifiers.email.graph_cert_key_path = str(key_path)
    if from_address:
        cfg.notifiers.email.from_address = from_address
    cfg.notifiers.email.method = "graph"
    cfg.notifiers.email.enabled = True
    save_config(cfg)
    WizardSession(request, _WIZ_KEY).save({**state, "step": "powershell",
                                   "client_id": app_info["client_id"]})
    return RedirectResponse("/notifications/email/wizard/powershell", status_code=303)


@router.get("/notifications/email/wizard/powershell", response_class=HTMLResponse)
async def email_wizard_powershell(request: Request, _=Depends(require_auth)):
    ctx = _ctx(request)
    cfg = load_config()
    ctx["graph_client_id"] = cfg.notifiers.email.graph_client_id
    ctx["from_address"] = cfg.notifiers.email.from_address
    return templates.TemplateResponse(request, "email_wizard/powershell.html", ctx)


@router.post("/notifications/email/wizard/powershell-done")
async def email_wizard_powershell_done(request: Request, _=Depends(require_auth)):
    return RedirectResponse("/notifications/email/wizard/test", status_code=303)


@router.get("/notifications/email/wizard/test", response_class=HTMLResponse)
async def email_wizard_test_get(request: Request, _=Depends(require_auth)):
    ctx = _ctx(request)
    cfg = load_config()
    ctx["to_addresses"] = cfg.notifiers.email.to
    ctx["error"] = request.query_params.get("error")
    return templates.TemplateResponse(request, "email_wizard/test.html", ctx)


@router.post("/notifications/email/wizard/test-send")
async def email_wizard_test_send(request: Request, _=Depends(require_auth)):
    from app.notifiers.base import NotificationPayload
    from app.notifiers.graph import GraphNotifier
    form = await request.form()
    to_raw = form.get("to", "")
    to = [e.strip() for e in to_raw.split(",") if e.strip()]
    cfg = load_config()
    cfg.notifiers.email.to = to
    save_config(cfg)
    try:
        GraphNotifier(cfg.notifiers.email).send(
            NotificationPayload(
                results=[{"cert": "test.example.com", "status": "renewed"}],
                config=cfg,
            )
        )
    except Exception as e:
        return RedirectResponse(
            f"/notifications/email/wizard/test?error={str(e)[:100]}", status_code=303
        )
    return RedirectResponse("/notifications/email/wizard/done", status_code=303)


@router.get("/notifications/email/wizard/done", response_class=HTMLResponse)
async def email_wizard_done(request: Request, _=Depends(require_auth)):
    WizardSession(request, _WIZ_KEY).clear()
    ctx = _ctx(request)
    return templates.TemplateResponse(request, "email_wizard/done.html", ctx)


# ── Reset flow ────────────────────────────────────────────────────────────────

@router.get("/notifications/email/reset", response_class=HTMLResponse)
async def email_reset_intro(request: Request, _=Depends(require_auth)):
    ctx = _ctx(request)
    cfg = load_config()
    ctx["graph_client_id"] = cfg.notifiers.email.graph_client_id
    return templates.TemplateResponse(request, "email_wizard/reset_confirm.html", ctx)


@router.post("/notifications/email/reset/start")
async def email_reset_start(request: Request, _=Depends(require_auth)):
    flow = initiate_device_flow(_SCOPES)
    WizardSession(request, _RESET_KEY).save({"step": "device", "flow": flow})
    return RedirectResponse("/notifications/email/reset/device", status_code=303)


@router.get("/notifications/email/reset/device", response_class=HTMLResponse)
async def email_reset_device(request: Request, _=Depends(require_auth)):
    state = WizardSession(request, _RESET_KEY).load()
    if not state or state.get("step") != "device":
        return RedirectResponse("/notifications/email/reset", status_code=303)
    ctx = _ctx(request)
    ctx.update({
        "verification_uri": state["flow"]["verification_uri"],
        "user_code": state["flow"]["user_code"],
        "poll_url": "/notifications/email/reset/poll",
        "done_url": "/notifications/email/reset/confirm",
    })
    return templates.TemplateResponse(request, "wizard/device.html", ctx)


@router.get("/notifications/email/reset/poll")
async def email_reset_poll(request: Request, _=Depends(require_auth)):
    state = WizardSession(request, _RESET_KEY).load()
    if not state or state.get("step") != "device":
        return JSONResponse({"status": "error", "error": "no_state",
                             "error_description": t('wizard.session_expired')})
    result = acquire_token(state["flow"])
    if result["status"] == "complete":
        WizardSession(request, _RESET_KEY).save({"step": "confirm", "token": result["access_token"]})
    elif result["status"] == "redeemed":
        current = WizardSession(request, _RESET_KEY).load()
        if current.get("step") == "confirm":
            result = {"status": "complete"}
        else:
            result = {"status": "error", "error": "session_expired",
                      "error_description": t('wizard.session_expired_reset')}
    return JSONResponse(result)


@router.get("/notifications/email/reset/confirm")
async def email_reset_confirm(request: Request, _=Depends(require_auth)):
    from app.ms365.graph import delete_app_registration
    state = WizardSession(request, _RESET_KEY).load()
    if not state or state.get("step") != "confirm":
        return RedirectResponse("/notifications/email/reset", status_code=303)

    cfg = load_config()
    token = state["token"]
    if cfg.notifiers.email.graph_app_object_id:
        try:
            delete_app_registration(token, cfg.notifiers.email.graph_app_object_id)
        except Exception:
            logger.warning("email reset: delete_app_registration failed", exc_info=True)
    key_path = cfg.notifiers.email.graph_cert_key_path
    if key_path:
        Path(key_path).unlink(missing_ok=True)

    cfg.notifiers.email.method = "smtp"
    cfg.notifiers.email.enabled = False
    cfg.notifiers.email.from_address = ""
    cfg.notifiers.email.to = []
    cfg.notifiers.email.graph_client_id = ""
    cfg.notifiers.email.graph_tenant_id = ""
    cfg.notifiers.email.graph_app_object_id = ""
    cfg.notifiers.email.graph_sp_object_id = ""
    cfg.notifiers.email.graph_cert_thumbprint = ""
    cfg.notifiers.email.graph_cert_key_path = ""
    save_config(cfg)
    WizardSession(request, _RESET_KEY).clear()
    return RedirectResponse("/notifications/email/reset/complete", status_code=303)


@router.get("/notifications/email/reset/complete", response_class=HTMLResponse)
async def email_reset_complete(request: Request, _=Depends(require_auth)):
    ctx = _ctx(request)
    return templates.TemplateResponse(request, "email_wizard/reset_complete.html", ctx)
