"""CRUD for Fortinet devices, mirrored after the Synology NAS router but
much simpler: no 2FA, no port discovery, no service discovery."""
from __future__ import annotations

import logging
import uuid

from fastapi import APIRouter, Depends, HTTPException, Request
from fastapi.responses import HTMLResponse, RedirectResponse

from app.auth import require_auth
from app.config import (
    FortinetDevice, decrypt_value, encrypt_value, load_config, save_config,
)
from app.i18n import load_locale, t
from app.templating import Jinja2Templates

logger = logging.getLogger(__name__)
router = APIRouter()
templates = Jinja2Templates(directory="app/templates")


def _safe_next(url: str) -> str:
    return url if url and url.startswith("/") and not url.startswith("//") else ""


def _ctx(request: Request) -> dict:
    cfg = load_config()
    load_locale(cfg.settings.language)
    return {
        "active": "fortinet_devices",
        "user_id": request.session.get("user_id") or request.session.get("user"),
        "t": t,
    }


@router.get("/fortinet/devices", response_class=HTMLResponse)
async def fortinet_list(request: Request, _=Depends(require_auth)):
    ctx = _ctx(request)
    cfg = load_config()
    ctx["devices"] = [d.model_dump() for d in cfg.fortinet_devices]
    ctx["notice"] = request.query_params.get("notice", "")
    ctx["test_result"] = request.session.pop("fortinet_test_result", None)
    return templates.TemplateResponse(request, "fortinet_devices/list.html", ctx)


@router.get("/fortinet/devices/new", response_class=HTMLResponse)
async def fortinet_new(request: Request, _=Depends(require_auth)):
    ctx = _ctx(request)
    ctx["device"] = None
    ctx["error"] = None
    ctx["form"] = {}
    ctx["next_url"] = _safe_next(request.query_params.get("next", ""))
    return templates.TemplateResponse(request, "fortinet_devices/form.html", ctx)


@router.get("/fortinet/devices/{device_id}/edit", response_class=HTMLResponse)
async def fortinet_edit(device_id: str, request: Request, _=Depends(require_auth)):
    cfg = load_config()
    dev = next((d for d in cfg.fortinet_devices if d.id == device_id), None)
    if not dev:
        raise HTTPException(404)
    ctx = _ctx(request)
    ctx["device"] = dev.model_dump()
    ctx["error"] = None
    ctx["form"] = {}
    return templates.TemplateResponse(request, "fortinet_devices/form.html", ctx)


def _device_from_form(form, existing: FortinetDevice | None) -> tuple[FortinetDevice | None, str]:
    """Parse a Fortinet device form. Returns (device, error)."""
    name = (form.get("name") or "").strip()
    host = (form.get("host") or "").strip()
    port_raw = form.get("port", "443")
    api_token_raw = (form.get("api_token") or "").strip()
    vdom = (form.get("vdom") or "").strip()
    tls_mode_raw = (form.get("tls_mode") or "tofu").strip()
    if tls_mode_raw not in ("system", "tofu", "off"):
        tls_mode_raw = "tofu"

    if not host:
        return None, t("fortinet.error.host_required")
    if not name:
        name = host

    try:
        port = int(port_raw)
        if not (1 <= port <= 65535):
            port = 443
    except (ValueError, TypeError):
        port = 443

    if api_token_raw:
        token_enc = encrypt_value(api_token_raw)
    elif existing and existing.api_token:
        token_enc = existing.api_token
    else:
        return None, t("fortinet.error.token_required")

    return FortinetDevice(
        id=existing.id if existing else uuid.uuid4().hex[:8],
        name=name,
        host=host,
        port=port,
        api_token=token_enc,
        vdom=vdom,
        tls_mode=tls_mode_raw,
    ), ""


@router.post("/ui/fortinet/devices")
async def fortinet_create(request: Request, _=Depends(require_auth)):
    form = await request.form()
    next_url = _safe_next(form.get("next_url", ""))
    dev, error = _device_from_form(form, existing=None)
    if error:
        ctx = _ctx(request)
        ctx["device"] = None
        ctx["error"] = error
        ctx["form"] = dict(form)
        ctx["next_url"] = next_url
        return templates.TemplateResponse(
            request, "fortinet_devices/form.html", ctx, status_code=422,
        )
    cfg = load_config()
    cfg.fortinet_devices.append(dev)
    save_config(cfg)
    return RedirectResponse(next_url or "/fortinet/devices", status_code=303)


@router.post("/ui/fortinet/devices/{device_id}")
async def fortinet_update(device_id: str, request: Request, _=Depends(require_auth)):
    cfg = load_config()
    existing = next((d for d in cfg.fortinet_devices if d.id == device_id), None)
    if not existing:
        raise HTTPException(404)
    form = await request.form()
    dev, error = _device_from_form(form, existing=existing)
    if error:
        ctx = _ctx(request)
        ctx["device"] = existing.model_dump()
        ctx["error"] = error
        ctx["form"] = dict(form)
        return templates.TemplateResponse(
            request, "fortinet_devices/form.html", ctx, status_code=422,
        )
    dev.id = device_id
    idx = next(i for i, d in enumerate(cfg.fortinet_devices) if d.id == device_id)
    cfg.fortinet_devices[idx] = dev
    save_config(cfg)
    if dev.tls_mode == "tofu" and existing.tls_mode != "tofu":
        # A pin from an earlier TOFU period may name a cert replaced since.
        from app.fortinet.tls import clear_pinned
        clear_pinned(device_id, dev.host)
    return RedirectResponse("/fortinet/devices", status_code=303)


@router.delete("/ui/fortinet/devices/{device_id}")
async def fortinet_delete(device_id: str, _=Depends(require_auth)):
    cfg = load_config()
    dev = next((d for d in cfg.fortinet_devices if d.id == device_id), None)
    cfg.fortinet_devices = [d for d in cfg.fortinet_devices if d.id != device_id]
    # Also remove any cert target referencing this device
    for cert in cfg.certificates:
        cert.targets = [
            tgt for tgt in cert.targets
            if not (getattr(tgt, "type", None) == "fortinet"
                    and getattr(tgt, "device_id", None) == device_id)
        ]
    save_config(cfg)
    if dev:
        from app.fortinet.tls import clear_pinned
        clear_pinned(device_id, dev.host)
    return HTMLResponse("")


@router.post("/ui/fortinet/devices/{device_id}/test", response_class=HTMLResponse)
async def fortinet_test(device_id: str, request: Request, _=Depends(require_auth)):
    """Run a connectivity + auth probe and show the result inline."""
    from html import escape

    from app.targets.fortinet import TestResult, fortinet_test_connection
    cfg = load_config()
    dev = next((d for d in cfg.fortinet_devices if d.id == device_id), None)
    if not dev:
        result = TestResult(
            ok=False, severity="err",
            title=t("fortinet.test.not_found"),
        )
    else:
        result = await fortinet_test_connection(dev)
        logger.info(
            "fortinet test %s: ok=%s severity=%s msg=%s",
            dev.host, result.ok, result.severity, result.message,
        )

    icon = {"ok": "✓", "warn": "!", "err": "✗"}[result.severity]
    parts = [
        f'<div class="fortinet-test-result fortinet-test-result--{result.severity}">',
        f'  <span class="fortinet-test-result-icon" aria-hidden="true">{icon}</span>',
        '  <div class="fortinet-test-result-body">',
        f'    <div class="fortinet-test-result-title">{escape(result.title)}</div>',
    ]
    if result.detail:
        parts.append(
            f'    <div class="fortinet-test-result-detail">{escape(result.detail)}</div>'
        )
    if result.suggestion:
        parts.append(
            f'    <div class="fortinet-test-result-suggestion">→ {escape(result.suggestion)}</div>'
        )
    parts += ['  </div>', '</div>']
    return HTMLResponse("\n".join(parts))
