import os
import uuid as _uuid
from pathlib import Path
from fastapi import APIRouter, Depends, HTTPException, Request
from fastapi.responses import HTMLResponse, JSONResponse, RedirectResponse
from app.templating import Jinja2Templates

from app.auth import require_auth
from app.config import AzureDnsCredential, _get_data_dir, load_config, save_config
from app.i18n import t, load_locale
from app.ms365.device_code import acquire_token, acquire_token_with_arm, initiate_device_flow
from app.routers._wizard_base import WizardSession

router = APIRouter()
templates = Jinja2Templates(directory="app/templates")

_GRAPH_SCOPES = ["Application.ReadWrite.All", "AppRoleAssignment.ReadWrite.All"]
_ARM_SCOPES = ["https://management.azure.com/.default"]
_WIZ_KEY = "azure_dns_wizard_id"
_ADD_ZONES_KEY = "azure_dns_add_zones_id"
_CLEANUP_KEY = "azure_dns_cleanup_id"


def _ctx(request: Request) -> dict:
    cfg = load_config()
    load_locale(cfg.settings.language)
    return {
        "active": "dns_providers",
        "user_id": request.session.get("user_id") or request.session.get("user"),
        "t": t,
    }


# ── Credentials list ──────────────────────────────────────────────────────────

@router.get("/azure-dns/credentials", response_class=HTMLResponse)
async def azure_dns_credentials(request: Request, _=Depends(require_auth)):
    WizardSession.gc()
    return RedirectResponse("/dns-providers", status_code=302)


@router.delete("/azure-dns/credentials/{cred_id}")
async def azure_dns_delete_credential(
    cred_id: str, request: Request, _=Depends(require_auth)
):
    cfg = load_config()
    cred = next((c for c in cfg.azure_dns_credentials if c.id == cred_id), None)
    if not cred:
        raise HTTPException(status_code=404)
    if cred.pfx_path:
        Path(cred.pfx_path).unlink(missing_ok=True)
    cfg.azure_dns_credentials = [c for c in cfg.azure_dns_credentials if c.id != cred_id]
    save_config(cfg)
    return HTMLResponse("")


# ── New credential wizard ─────────────────────────────────────────────────────

@router.get("/azure-dns/wizard", response_class=HTMLResponse)
async def azure_dns_wizard_intro(request: Request, _=Depends(require_auth)):
    from app.routers.dns_providers import _safe_next
    ctx = _ctx(request)
    ctx["next_url"] = _safe_next(request.query_params.get("next", ""))
    return templates.TemplateResponse(request, "azure_dns_wizard/intro.html", ctx)


@router.post("/azure-dns/wizard/start")
async def azure_dns_wizard_start(request: Request, _=Depends(require_auth)):
    from app.routers.dns_providers import _safe_next
    form = await request.form()
    name = (form.get("name") or "").strip()
    if not name:
        raise HTTPException(status_code=400, detail=t('azw.name_required'))
    flow = initiate_device_flow(_GRAPH_SCOPES)
    WizardSession(request, _WIZ_KEY).save({
        "step": "device", "flow": flow, "name": name,
        "next_url": _safe_next(form.get("next_url", "")),
    })
    return RedirectResponse("/azure-dns/wizard/device", status_code=303)


@router.get("/azure-dns/wizard/device", response_class=HTMLResponse)
async def azure_dns_wizard_device(request: Request, _=Depends(require_auth)):
    state = WizardSession(request, _WIZ_KEY).load()
    if not state or state.get("step") != "device":
        return RedirectResponse("/azure-dns/wizard", status_code=303)
    ctx = _ctx(request)
    ctx.update({
        "verification_uri": state["flow"]["verification_uri"],
        "user_code": state["flow"]["user_code"],
        "poll_url": "/azure-dns/wizard/poll",
        "done_url": "/azure-dns/wizard/creating",
    })
    return templates.TemplateResponse(request, "wizard/device.html", ctx)


@router.get("/azure-dns/wizard/poll")
async def azure_dns_wizard_poll(request: Request, _=Depends(require_auth)):
    state = WizardSession(request, _WIZ_KEY).load()
    if not state or state.get("step") != "device":
        return JSONResponse({"status": "error", "error": "no_state",
                             "error_description": t('wizard.session_expired')})
    result = acquire_token_with_arm(state["flow"])
    if result["status"] == "complete":
        from app.ms365.tenant import assert_tenant_match
        tenant_id = result["id_token_claims"].get("tid", "")
        assert_tenant_match(tenant_id)
        WizardSession(request, _WIZ_KEY).save({
            "step": "creating",
            "token": result["access_token"],
            "arm_token": result.get("arm_token"),
            "tenant_id": tenant_id,
            "name": state.get("name", ""),
        })
    elif result["status"] == "redeemed":
        current = WizardSession(request, _WIZ_KEY).load()
        if current.get("step") in ("creating", "subscription", "zones"):
            result = {"status": "complete"}
        else:
            result = {"status": "error", "error": "session_expired",
                      "error_description": t('wizard.session_expired_restart')}
    return JSONResponse(result)


@router.get("/azure-dns/wizard/creating", response_class=HTMLResponse)
async def azure_dns_wizard_creating_get(request: Request, _=Depends(require_auth)):
    state = WizardSession(request, _WIZ_KEY).load()
    if not state or state.get("step") != "creating":
        return RedirectResponse("/azure-dns/wizard", status_code=303)
    ctx = _ctx(request)
    return templates.TemplateResponse(request, "azure_dns_wizard/creating.html", ctx)


@router.post("/azure-dns/wizard/creating")
async def azure_dns_wizard_creating_post(request: Request, _=Depends(require_auth)):
    from app.ms365.graph import create_app_registration, create_service_principal, generate_cert
    from app.ms365.pfx import generate_legacy_pfx

    state = WizardSession(request, _WIZ_KEY).load()
    if not state or state.get("step") != "creating":
        return RedirectResponse("/azure-dns/wizard", status_code=303)

    token = state["token"]
    name = state["name"]
    data_dir = _get_data_dir()

    cert_pem, key_pem, thumbprint = generate_cert(f"acme-deployer-azuredns-{name}", years=20)
    pfx_path = data_dir / f"azuredns-{name}.pfx"
    try:
        generate_legacy_pfx(cert_pem, key_pem, pfx_path)
        os.chmod(pfx_path, 0o600)
    except Exception as e:
        raise HTTPException(status_code=500, detail=f"{t('azw.pfx_failed')} {e}")

    try:
        app_info = create_app_registration(
            token, f"acme-deployer-azuredns-{name}", cert_pem
        )
        sp_id = create_service_principal(token, app_info["client_id"])
    except Exception as e:
        pfx_path.unlink(missing_ok=True)
        raise HTTPException(status_code=500, detail=str(e))

    WizardSession(request, _WIZ_KEY).save({
        "step": "subscription",
        "arm_token": state.get("arm_token"),
        "tenant_id": state["tenant_id"],
        "name": name,
        "client_id": app_info["client_id"],
        "app_object_id": app_info["app_object_id"],
        "sp_object_id": sp_id,
        "cert_thumbprint": thumbprint,
        "pfx_path": str(pfx_path),
    })
    return RedirectResponse("/azure-dns/wizard/subscription", status_code=303)


@router.get("/azure-dns/wizard/subscription", response_class=HTMLResponse)
async def azure_dns_wizard_subscription(request: Request, _=Depends(require_auth)):
    from app.azure.arm import ArmClient, ArmError

    state = WizardSession(request, _WIZ_KEY).load()
    if not state or state.get("step") != "subscription":
        return RedirectResponse("/azure-dns/wizard", status_code=303)
    ctx = _ctx(request)
    subscriptions = []
    if state.get("arm_token"):
        try:
            subscriptions = ArmClient(state["arm_token"]).list_subscriptions()
        except ArmError:
            pass
    ctx["subscriptions"] = subscriptions
    return templates.TemplateResponse(request, "azure_dns_wizard/subscription.html", ctx)


@router.post("/azure-dns/wizard/subscription")
async def azure_dns_wizard_subscription_post(request: Request, _=Depends(require_auth)):
    form = await request.form()
    subscription_id = (form.get("subscription_id") or "").strip()
    if not subscription_id:
        raise HTTPException(status_code=400, detail=t('azw.subscription_required'))
    state = WizardSession(request, _WIZ_KEY).load()
    if not state or state.get("step") != "subscription":
        return RedirectResponse("/azure-dns/wizard", status_code=303)
    state["subscription_id"] = subscription_id
    state["step"] = "zones"
    WizardSession(request, _WIZ_KEY).save(state)
    return RedirectResponse("/azure-dns/wizard/zones", status_code=303)


@router.get("/azure-dns/wizard/zones", response_class=HTMLResponse)
async def azure_dns_wizard_zones(request: Request, _=Depends(require_auth)):
    from app.azure.arm import ArmClient, ArmError

    state = WizardSession(request, _WIZ_KEY).load()
    if not state or state.get("step") != "zones":
        return RedirectResponse("/azure-dns/wizard", status_code=303)
    ctx = _ctx(request)
    zones = []
    error = None
    if state.get("arm_token"):
        try:
            zones = ArmClient(state["arm_token"]).list_dns_zones(state["subscription_id"])
        except ArmError as e:
            error = str(e)
    ctx["zones"] = zones
    ctx["error"] = error
    ctx["post_url"] = "/azure-dns/wizard/zones"
    ctx["cancel_url"] = "/azure-dns/wizard/subscription"
    ctx["existing_zones"] = []
    return templates.TemplateResponse(request, "azure_dns_wizard/zones.html", ctx)


@router.post("/azure-dns/wizard/zones")
async def azure_dns_wizard_zones_post(request: Request, _=Depends(require_auth)):
    from app.azure.arm import ArmClient, ArmError

    form = await request.form()
    selected = form.getlist("zone_id")
    state = WizardSession(request, _WIZ_KEY).load()
    if not state or state.get("step") != "zones":
        return RedirectResponse("/azure-dns/wizard", status_code=303)

    if selected and state.get("arm_token"):
        client = ArmClient(state["arm_token"])
        for zone_id in selected:
            try:
                client.create_role_assignment(
                    scope=zone_id,
                    principal_id=state["sp_object_id"],
                    role_definition_id="befefa01-2a29-4197-83a8-272ff33ce314",
                )
            except ArmError:
                pass

    zone_names = [z.split("/")[-1] for z in selected]

    cred_id = _uuid.uuid4().hex[:12]
    cfg = load_config()
    cfg.azure_dns_credentials.append(
        AzureDnsCredential(
            id=cred_id,
            name=state["name"],
            tenant_id=state["tenant_id"],
            client_id=state["client_id"],
            app_object_id=state["app_object_id"],
            sp_object_id=state["sp_object_id"],
            cert_thumbprint=state["cert_thumbprint"],
            pfx_path=state["pfx_path"],
            subscription_id=state["subscription_id"],
            dns_zones=zone_names,
        )
    )
    save_config(cfg)
    next_url = state.get("next_url", "")
    WizardSession(request, _WIZ_KEY).clear()
    from urllib.parse import quote
    suffix = f"?next={quote(next_url)}" if next_url else ""
    return RedirectResponse(f"/azure-dns/wizard/done{suffix}", status_code=303)


@router.get("/azure-dns/wizard/done", response_class=HTMLResponse)
async def azure_dns_wizard_done(request: Request, _=Depends(require_auth)):
    from app.routers.dns_providers import _safe_next
    ctx = _ctx(request)
    cfg = load_config()
    ctx["credentials"] = [c.model_dump() for c in cfg.azure_dns_credentials]
    ctx["next_url"] = _safe_next(request.query_params.get("next", ""))
    return templates.TemplateResponse(request, "azure_dns_wizard/done.html", ctx)


# ── Add zones to existing credential ─────────────────────────────────────────

@router.get("/azure-dns/credentials/{cred_id}/add-zones", response_class=HTMLResponse)
async def azure_dns_add_zones_intro(
    cred_id: str, request: Request, _=Depends(require_auth)
):
    cfg = load_config()
    cred = next((c for c in cfg.azure_dns_credentials if c.id == cred_id), None)
    if not cred:
        raise HTTPException(status_code=404)
    ctx = _ctx(request)
    ctx["cred"] = cred.model_dump()
    return templates.TemplateResponse(request, "azure_dns_wizard/add_zones_intro.html", ctx)


@router.post("/azure-dns/credentials/{cred_id}/add-zones/start")
async def azure_dns_add_zones_start(
    cred_id: str, request: Request, _=Depends(require_auth)
):
    cfg = load_config()
    if not any(c.id == cred_id for c in cfg.azure_dns_credentials):
        raise HTTPException(status_code=404)
    flow = initiate_device_flow(_ARM_SCOPES)
    WizardSession(request, _ADD_ZONES_KEY).save({
        "step": "device",
        "flow": flow,
        "cred_id": cred_id,
    })
    return RedirectResponse(
        f"/azure-dns/credentials/{cred_id}/add-zones/device", status_code=303
    )


@router.get(
    "/azure-dns/credentials/{cred_id}/add-zones/device", response_class=HTMLResponse
)
async def azure_dns_add_zones_device(
    cred_id: str, request: Request, _=Depends(require_auth)
):
    state = WizardSession(request, _ADD_ZONES_KEY).load()
    if not state or state.get("step") != "device" or state.get("cred_id") != cred_id:
        return RedirectResponse(
            f"/azure-dns/credentials/{cred_id}/add-zones", status_code=303
        )
    ctx = _ctx(request)
    ctx.update({
        "verification_uri": state["flow"]["verification_uri"],
        "user_code": state["flow"]["user_code"],
        "poll_url": f"/azure-dns/credentials/{cred_id}/add-zones/poll",
        "done_url": f"/azure-dns/credentials/{cred_id}/add-zones/zones",
    })
    return templates.TemplateResponse(request, "wizard/device.html", ctx)


@router.get("/azure-dns/credentials/{cred_id}/add-zones/poll")
async def azure_dns_add_zones_poll(
    cred_id: str, request: Request, _=Depends(require_auth)
):
    state = WizardSession(request, _ADD_ZONES_KEY).load()
    if not state or state.get("step") != "device" or state.get("cred_id") != cred_id:
        return JSONResponse({"status": "error", "error": "no_state",
                             "error_description": t('wizard.session_expired')})
    result = acquire_token(state["flow"])
    if result["status"] == "complete":
        WizardSession(request, _ADD_ZONES_KEY).save({
            "step": "zones",
            "arm_token": result["access_token"],
            "cred_id": cred_id,
        })
    elif result["status"] == "redeemed":
        current = WizardSession(request, _ADD_ZONES_KEY).load()
        if current.get("step") == "zones":
            result = {"status": "complete"}
        else:
            result = {"status": "error", "error": "session_expired",
                      "error_description": t('wizard.session_expired_restart')}
    return JSONResponse(result)


@router.get(
    "/azure-dns/credentials/{cred_id}/add-zones/zones", response_class=HTMLResponse
)
async def azure_dns_add_zones_zones(
    cred_id: str, request: Request, _=Depends(require_auth)
):
    from app.azure.arm import ArmClient, ArmError

    state = WizardSession(request, _ADD_ZONES_KEY).load()
    if not state or state.get("step") != "zones" or state.get("cred_id") != cred_id:
        return RedirectResponse(
            f"/azure-dns/credentials/{cred_id}/add-zones", status_code=303
        )
    cfg = load_config()
    cred = next((c for c in cfg.azure_dns_credentials if c.id == cred_id), None)
    if not cred:
        raise HTTPException(status_code=404)
    ctx = _ctx(request)
    zones = []
    error = None
    try:
        zones = ArmClient(state["arm_token"]).list_dns_zones(cred.subscription_id)
    except ArmError as e:
        error = str(e)
    ctx["zones"] = zones
    ctx["error"] = error
    ctx["post_url"] = f"/azure-dns/credentials/{cred_id}/add-zones/zones"
    ctx["cancel_url"] = f"/azure-dns/credentials/{cred_id}/add-zones"
    ctx["existing_zones"] = cred.dns_zones
    return templates.TemplateResponse(request, "azure_dns_wizard/zones.html", ctx)


@router.post("/azure-dns/credentials/{cred_id}/add-zones/zones")
async def azure_dns_add_zones_zones_post(
    cred_id: str, request: Request, _=Depends(require_auth)
):
    from app.azure.arm import ArmClient, ArmError

    form = await request.form()
    selected = form.getlist("zone_id")
    state = WizardSession(request, _ADD_ZONES_KEY).load()
    if not state or state.get("step") != "zones" or state.get("cred_id") != cred_id:
        return RedirectResponse(
            f"/azure-dns/credentials/{cred_id}/add-zones", status_code=303
        )
    cfg = load_config()
    cred = next((c for c in cfg.azure_dns_credentials if c.id == cred_id), None)
    if not cred:
        raise HTTPException(status_code=404)

    if selected:
        client = ArmClient(state["arm_token"])
        for zone_id in selected:
            try:
                client.create_role_assignment(
                    scope=zone_id,
                    principal_id=cred.sp_object_id,
                    role_definition_id="befefa01-2a29-4197-83a8-272ff33ce314",
                )
            except ArmError:
                pass

    new_names = [z.split("/")[-1] for z in selected]
    cred.dns_zones = list(dict.fromkeys(cred.dns_zones + new_names))
    save_config(cfg)
    WizardSession(request, _ADD_ZONES_KEY).clear()
    return RedirectResponse("/dns-providers", status_code=303)


# ── Cleanup (delete from Azure + locally) ────────────────────────────────────

@router.get("/azure-dns/credentials/{cred_id}/cleanup", response_class=HTMLResponse)
async def azure_dns_cleanup_intro(
    cred_id: str, request: Request, _=Depends(require_auth)
):
    cfg = load_config()
    cred = next((c for c in cfg.azure_dns_credentials if c.id == cred_id), None)
    if not cred:
        raise HTTPException(status_code=404)
    ctx = _ctx(request)
    ctx["cred"] = cred.model_dump()
    ctx["error"] = request.query_params.get("error")
    return templates.TemplateResponse(request, "azure_dns_wizard/cleanup_intro.html", ctx)


@router.post("/azure-dns/credentials/{cred_id}/cleanup/start")
async def azure_dns_cleanup_start(
    cred_id: str, request: Request, _=Depends(require_auth)
):
    cfg = load_config()
    if not any(c.id == cred_id for c in cfg.azure_dns_credentials):
        raise HTTPException(status_code=404)
    flow = initiate_device_flow(_GRAPH_SCOPES)
    WizardSession(request, _CLEANUP_KEY).save({"step": "device", "flow": flow, "cred_id": cred_id})
    return RedirectResponse(f"/azure-dns/credentials/{cred_id}/cleanup/device", status_code=303)


@router.get("/azure-dns/credentials/{cred_id}/cleanup/device", response_class=HTMLResponse)
async def azure_dns_cleanup_device(
    cred_id: str, request: Request, _=Depends(require_auth)
):
    state = WizardSession(request, _CLEANUP_KEY).load()
    if not state or state.get("step") != "device" or state.get("cred_id") != cred_id:
        return RedirectResponse(f"/azure-dns/credentials/{cred_id}/cleanup", status_code=303)
    ctx = _ctx(request)
    ctx.update({
        "verification_uri": state["flow"]["verification_uri"],
        "user_code": state["flow"]["user_code"],
        "poll_url": f"/azure-dns/credentials/{cred_id}/cleanup/poll",
        "done_url": f"/azure-dns/credentials/{cred_id}/cleanup/complete",
    })
    return templates.TemplateResponse(request, "wizard/device.html", ctx)


@router.get("/azure-dns/credentials/{cred_id}/cleanup/poll")
async def azure_dns_cleanup_poll(
    cred_id: str, request: Request, _=Depends(require_auth)
):
    state = WizardSession(request, _CLEANUP_KEY).load()
    if not state or state.get("step") != "device" or state.get("cred_id") != cred_id:
        return JSONResponse({"status": "error", "error": "no_state",
                             "error_description": t('wizard.session_expired')})
    result = acquire_token(state["flow"])
    if result["status"] == "complete":
        WizardSession(request, _CLEANUP_KEY).save({
            "step": "ready",
            "token": result["access_token"],
            "cred_id": cred_id,
        })
    elif result["status"] == "redeemed":
        current = WizardSession(request, _CLEANUP_KEY).load()
        if current.get("step") == "ready":
            result = {"status": "complete"}
        else:
            result = {"status": "error", "error": "session_expired",
                      "error_description": t('wizard.session_expired_restart')}
    return JSONResponse(result)


@router.get("/azure-dns/credentials/{cred_id}/cleanup/complete", response_class=HTMLResponse)
async def azure_dns_cleanup_complete(
    cred_id: str, request: Request, _=Depends(require_auth)
):
    state = WizardSession(request, _CLEANUP_KEY).load()
    if not state or state.get("step") != "ready" or state.get("cred_id") != cred_id:
        return RedirectResponse(f"/azure-dns/credentials/{cred_id}/cleanup", status_code=303)

    cfg = load_config()
    cred = next((c for c in cfg.azure_dns_credentials if c.id == cred_id), None)
    if not cred:
        WizardSession(request, _CLEANUP_KEY).clear()
        return RedirectResponse("/dns-providers", status_code=303)

    try:
        from app.ms365.graph import delete_app_registration
        delete_app_registration(state["token"], cred.app_object_id)
    except Exception as e:
        WizardSession(request, _CLEANUP_KEY).clear()
        from urllib.parse import quote
        return RedirectResponse(
            f"/azure-dns/credentials/{cred_id}/cleanup?error={quote(str(e)[:200])}",
            status_code=303,
        )

    if cred.pfx_path:
        Path(cred.pfx_path).unlink(missing_ok=True)
    cfg.azure_dns_credentials = [c for c in cfg.azure_dns_credentials if c.id != cred_id]
    save_config(cfg)
    WizardSession(request, _CLEANUP_KEY).clear()
    return RedirectResponse("/dns-providers", status_code=303)
