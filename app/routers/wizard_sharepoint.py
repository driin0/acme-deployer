import logging
import json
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
    "Sites.FullControl.All",
    "Sites.Read.All",
]
_WIZ_KEY = "sharepoint_wizard_id"
_RESET_KEY = "sharepoint_reset_id"


def _ctx(request: Request) -> dict:
    cfg = load_config()
    load_locale(cfg.settings.language)
    return {"active": "backup", "user_id": request.session.get("user_id") or request.session.get("user"), "t": t}


# ── Setup wizard ──────────────────────────────────────────────────────────────

@router.get("/backup/sharepoint/wizard", response_class=HTMLResponse)
async def sp_wizard_intro(request: Request, _=Depends(require_auth)):
    WizardSession.gc()
    ctx = _ctx(request)
    cfg = load_config()
    sp = cfg.backup.sharepoint
    ctx["already_configured"] = bool(sp.client_id and sp.site_id and sp.drive_id)
    ctx["site_name"] = sp.site_name
    return templates.TemplateResponse(request, "sharepoint_wizard/intro.html", ctx)


@router.post("/backup/sharepoint/wizard/start")
async def sp_wizard_start(request: Request, _=Depends(require_auth)):
    form = await request.form()
    library = form.get("library", "Backups/AcmeDeployer")
    flow = initiate_device_flow(_SCOPES)
    WizardSession(request, _WIZ_KEY).save({"step": "device", "flow": flow, "library": library})
    return RedirectResponse("/backup/sharepoint/wizard/device", status_code=303)


@router.get("/backup/sharepoint/wizard/device", response_class=HTMLResponse)
async def sp_wizard_device(request: Request, _=Depends(require_auth)):
    state = WizardSession(request, _WIZ_KEY).load()
    if not state or state.get("step") != "device":
        return RedirectResponse("/backup/sharepoint/wizard", status_code=303)
    ctx = _ctx(request)
    ctx.update({
        "verification_uri": state["flow"]["verification_uri"],
        "user_code": state["flow"]["user_code"],
        "poll_url": "/backup/sharepoint/wizard/poll",
        "done_url": "/backup/sharepoint/wizard/creating",
    })
    return templates.TemplateResponse(request, "wizard/device.html", ctx)


@router.get("/backup/sharepoint/wizard/poll")
async def sp_wizard_poll(request: Request, _=Depends(require_auth)):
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
            "library": state.get("library", "Backups/AcmeDeployer"),
        })
    elif result["status"] == "redeemed":
        current = WizardSession(request, _WIZ_KEY).load()
        if current.get("step") in ("creating", "sites"):
            result = {"status": "complete"}
        else:
            result = {"status": "error", "error": "session_expired",
                      "error_description": t('wizard.session_expired_restart')}
    return JSONResponse(result)


@router.get("/backup/sharepoint/wizard/creating", response_class=HTMLResponse)
async def sp_wizard_creating_get(request: Request, _=Depends(require_auth)):
    state = WizardSession(request, _WIZ_KEY).load()
    if not state or state.get("step") != "creating":
        return RedirectResponse("/backup/sharepoint/wizard", status_code=303)
    ctx = _ctx(request)
    return templates.TemplateResponse(request, "sharepoint_wizard/creating.html", ctx)


@router.post("/backup/sharepoint/wizard/creating")
async def sp_wizard_creating_post(request: Request, _=Depends(require_auth)):
    from app.ms365.graph import (
        create_app_registration, create_service_principal, generate_cert,
    )
    from app.ms365.sharepoint import add_sites_selected
    state = WizardSession(request, _WIZ_KEY).load()
    if not state or state.get("step") != "creating":
        return RedirectResponse("/backup/sharepoint/wizard", status_code=303)

    token = state["token"]
    tenant_id = state["tenant_id"]
    library = state.get("library", "Backups/AcmeDeployer")

    cert_pem, key_pem, thumbprint = generate_cert("acme-deployer-sharepoint", years=20)
    key_path = _get_data_dir() / "acme-deployer-sharepoint.key"
    key_path.write_bytes(key_pem.encode())
    os.chmod(key_path, 0o600)
    try:
        app_info = create_app_registration(token, "acme-deployer-sharepoint", cert_pem)
        sp_id = create_service_principal(token, app_info["client_id"])
        add_sites_selected(token, sp_id)
    except Exception as e:
        try:
            key_path.unlink(missing_ok=True)
        except Exception:
            logger.warning("sharepoint wizard cleanup: key_path unlink failed", exc_info=True)
        raise HTTPException(status_code=500, detail=str(e))

    WizardSession(request, _WIZ_KEY).save({
        "step": "sites",
        "token": token,
        "client_id": app_info["client_id"],
        "tenant_id": tenant_id,
        "app_object_id": app_info["app_object_id"],
        "sp_object_id": sp_id,
        "cert_thumbprint": thumbprint,
        "cert_key_path": str(key_path),
        "library": library,
    })
    return RedirectResponse("/backup/sharepoint/wizard/sites", status_code=303)


@router.get("/backup/sharepoint/wizard/sites", response_class=HTMLResponse)
async def sp_wizard_sites(request: Request, _=Depends(require_auth)):
    from app.ms365.sharepoint import list_sites
    state = WizardSession(request, _WIZ_KEY).load()
    if not state or state.get("step") != "sites":
        return RedirectResponse("/backup/sharepoint/wizard", status_code=303)
    ctx = _ctx(request)
    sites = list_sites(state["token"])
    ctx["sites_json"] = json.dumps(sites)
    return templates.TemplateResponse(request, "sharepoint_wizard/sites.html", ctx)


@router.post("/backup/sharepoint/wizard/select")
async def sp_wizard_select(request: Request, _=Depends(require_auth)):
    from app.ms365.sharepoint import grant_site_access
    form = await request.form()
    site_id = form.get("site_id", "")
    site_name = form.get("site_name", "")
    if not site_id:
        raise HTTPException(status_code=400, detail=t('spw.no_site_selected'))
    state = WizardSession(request, _WIZ_KEY).load()
    if not state or state.get("step") != "sites":
        return RedirectResponse("/backup/sharepoint/wizard", status_code=303)

    from app.backup.crypto import generate_backup_key

    drive_id = grant_site_access(state["token"], site_id, state["client_id"])

    cfg = load_config()
    cfg.backup.sharepoint.tenant_id = state["tenant_id"]
    cfg.backup.sharepoint.client_id = state["client_id"]
    cfg.backup.sharepoint.app_object_id = state["app_object_id"]
    cfg.backup.sharepoint.sp_object_id = state["sp_object_id"]
    cfg.backup.sharepoint.cert_thumbprint = state["cert_thumbprint"]
    cfg.backup.sharepoint.cert_key_path = state["cert_key_path"]
    cfg.backup.sharepoint.site_id = site_id
    cfg.backup.sharepoint.site_name = site_name
    cfg.backup.sharepoint.drive_id = drive_id
    cfg.backup.sharepoint.library = state.get("library", "Backups/AcmeDeployer")
    # Generate the dedicated backup encryption key the first time we configure
    # SharePoint. If one already exists from a previous setup we keep it so
    # historical backups stay decryptable.
    if not cfg.backup.sharepoint.backup_encryption_key:
        cfg.backup.sharepoint.backup_encryption_key = generate_backup_key()
    cfg.backup.sharepoint.enabled = True
    save_config(cfg)

    # Move to the key-confirm step instead of /done. Operator MUST acknowledge
    # they saved the key before the wizard completes.
    WizardSession(request, _WIZ_KEY).save({"step": "key"})
    return RedirectResponse("/backup/sharepoint/wizard/key", status_code=303)


@router.get("/backup/sharepoint/wizard/key", response_class=HTMLResponse)
async def sp_wizard_key(request: Request, _=Depends(require_auth)):
    from app.backup.crypto import key_to_hex_display

    state = WizardSession(request, _WIZ_KEY).load()
    if not state or state.get("step") != "key":
        return RedirectResponse("/backup/sharepoint/wizard", status_code=303)
    cfg = load_config()
    enc_key = cfg.backup.sharepoint.backup_encryption_key
    if not enc_key:
        return RedirectResponse("/backup/sharepoint/wizard", status_code=303)
    ctx = _ctx(request)
    ctx["key_hex"] = key_to_hex_display(enc_key)
    ctx["error"] = state.get("error")
    return templates.TemplateResponse(request, "sharepoint_wizard/key.html", ctx)


@router.post("/backup/sharepoint/wizard/key/confirm")
async def sp_wizard_key_confirm(request: Request, _=Depends(require_auth)):
    state = WizardSession(request, _WIZ_KEY).load()
    if not state or state.get("step") != "key":
        return RedirectResponse("/backup/sharepoint/wizard", status_code=303)
    form = await request.form()
    if not form.get("key_saved"):
        WizardSession(request, _WIZ_KEY).save({
            **state, "error": t("sharepoint.key.must_confirm"),
        })
        return RedirectResponse("/backup/sharepoint/wizard/key", status_code=303)
    WizardSession(request, _WIZ_KEY).clear()
    return RedirectResponse("/backup/sharepoint/wizard/done", status_code=303)


@router.get("/backup/sharepoint/wizard/key/emergency-kit")
async def sp_wizard_emergency_kit(request: Request, _=Depends(require_auth)):
    """Download the backup encryption key as a plain-text emergency kit."""
    from datetime import datetime, timezone
    from fastapi.responses import Response
    from app.backup.crypto import emergency_kit_text

    cfg = load_config()
    enc_key = cfg.backup.sharepoint.backup_encryption_key
    if not enc_key:
        raise HTTPException(status_code=404, detail=t('backup.err.no_key'))
    generated_at = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC")
    content = emergency_kit_text(enc_key, generated_at)
    logger.info("emergency-kit downloaded (wizard)")
    return Response(
        content=content,
        media_type="text/plain; charset=utf-8",
        headers={
            "Content-Disposition": 'attachment; filename="acme-deployer-emergency-kit.txt"',
            "Cache-Control": "no-store",
        },
    )


@router.get("/backup/sharepoint/wizard/done", response_class=HTMLResponse)
async def sp_wizard_done(request: Request, _=Depends(require_auth)):
    ctx = _ctx(request)
    cfg = load_config()
    ctx["site_name"] = cfg.backup.sharepoint.site_name
    ctx["library"] = cfg.backup.sharepoint.library
    ctx["error"] = request.query_params.get("error")
    ctx["ok"] = request.query_params.get("ok")
    return templates.TemplateResponse(request, "sharepoint_wizard/done.html", ctx)


@router.post("/backup/sharepoint/wizard/test")
async def sp_wizard_test(request: Request, _=Depends(require_auth)):
    from app.backup.sharepoint import run_backup
    try:
        run_backup()
    except Exception as e:
        return RedirectResponse(
            f"/backup/sharepoint/wizard/done?error={str(e)[:100]}", status_code=303
        )
    return RedirectResponse("/backup/sharepoint/wizard/done?ok=1", status_code=303)


# ── Reset flow ────────────────────────────────────────────────────────────────

@router.get("/backup/sharepoint/reset", response_class=HTMLResponse)
async def sp_reset_intro(request: Request, _=Depends(require_auth)):
    ctx = _ctx(request)
    cfg = load_config()
    ctx["client_id"] = cfg.backup.sharepoint.client_id
    ctx["site_name"] = cfg.backup.sharepoint.site_name
    return templates.TemplateResponse(request, "sharepoint_wizard/reset_confirm.html", ctx)


@router.post("/backup/sharepoint/reset/start")
async def sp_reset_start(request: Request, _=Depends(require_auth)):
    flow = initiate_device_flow(_SCOPES)
    WizardSession(request, _RESET_KEY).save({"step": "device", "flow": flow})
    return RedirectResponse("/backup/sharepoint/reset/device", status_code=303)


@router.get("/backup/sharepoint/reset/device", response_class=HTMLResponse)
async def sp_reset_device(request: Request, _=Depends(require_auth)):
    state = WizardSession(request, _RESET_KEY).load()
    if not state or state.get("step") != "device":
        return RedirectResponse("/backup/sharepoint/reset", status_code=303)
    ctx = _ctx(request)
    ctx.update({
        "verification_uri": state["flow"]["verification_uri"],
        "user_code": state["flow"]["user_code"],
        "poll_url": "/backup/sharepoint/reset/poll",
        "done_url": "/backup/sharepoint/reset/confirm",
    })
    return templates.TemplateResponse(request, "wizard/device.html", ctx)


@router.get("/backup/sharepoint/reset/poll")
async def sp_reset_poll(request: Request, _=Depends(require_auth)):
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


@router.get("/backup/sharepoint/reset/confirm")
async def sp_reset_confirm(request: Request, _=Depends(require_auth)):
    from app.ms365.graph import delete_app_registration
    from app.ms365.sharepoint import revoke_site_access
    state = WizardSession(request, _RESET_KEY).load()
    if not state or state.get("step") != "confirm":
        return RedirectResponse("/backup/sharepoint/reset", status_code=303)

    cfg = load_config()
    sp = cfg.backup.sharepoint
    token = state["token"]

    if sp.site_id and sp.client_id:
        try:
            revoke_site_access(token, sp.site_id, sp.client_id)
        except Exception:
            logger.warning("sharepoint reset: revoke_site_access failed", exc_info=True)
    if sp.app_object_id:
        try:
            delete_app_registration(token, sp.app_object_id)
        except Exception:
            logger.warning("sharepoint reset: delete_app_registration failed", exc_info=True)
    if sp.cert_key_path:
        Path(sp.cert_key_path).unlink(missing_ok=True)

    cfg.backup.sharepoint = type(sp)()
    save_config(cfg)
    WizardSession(request, _RESET_KEY).clear()
    return RedirectResponse("/backup/sharepoint/reset/complete", status_code=303)


@router.get("/backup/sharepoint/reset/complete", response_class=HTMLResponse)
async def sp_reset_complete(request: Request, _=Depends(require_auth)):
    ctx = _ctx(request)
    return templates.TemplateResponse(request, "sharepoint_wizard/reset_complete.html", ctx)
