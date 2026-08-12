import logging

from fastapi import APIRouter, BackgroundTasks, Depends, Form, Request

logger = logging.getLogger(__name__)
from fastapi.responses import HTMLResponse, RedirectResponse
from app.templating import Jinja2Templates
from app.auth import require_auth
from app.i18n import t, load_locale
from app.config import load_config, save_config

router = APIRouter()
templates = Jinja2Templates(directory="app/templates")


def _parse_synology_targets(form, existing_targets):
    from app.config import SynologyTarget
    targets = []
    # new format: nas_id checkboxes
    seen_nas_ids: set = set()
    for key, value in form.multi_items():
        if key == "nas_id" and value and value not in seen_nas_ids:
            seen_nas_ids.add(value)
            as_default = f"nas_default_{value}" in form
            services = [v.strip() for v in form.getlist(f"nas_services_{value}") if v.strip()]
            targets.append(SynologyTarget(nas_id=value, as_default=as_default, services=services))
    # legacy inline format (for certs created before NAS management).
    # existing_targets may contain non-Synology targets too (Fortinet, …) so
    # the lookup below is defensive on the field access.
    idx = 0
    while f"target_host_{idx}" in form:
        host = (form.get(f"target_host_{idx}") or "").strip()
        if host:
            from app.config import encrypt_value
            try:
                port = int(form.get(f"target_port_{idx}", 5001))
            except (ValueError, TypeError):
                port = 5001
            username = (form.get(f"target_user_{idx}") or "").strip()
            password_raw = (form.get(f"target_pass_{idx}") or "").strip()
            as_default = f"target_default_{idx}" in form
            existing = next(
                (t for t in existing_targets
                 if getattr(t, "type", None) == "synology"
                 and not getattr(t, "nas_id", "")
                 and getattr(t, "host", "") == host),
                None,
            )
            if password_raw:
                password = encrypt_value(password_raw)
            elif existing and existing.password:
                password = existing.password
            else:
                password = ""
            targets.append(SynologyTarget(
                host=host, port=port, username=username, password=password,
                device_id=existing.device_id if existing else "",
                as_default=as_default,
            ))
        idx += 1
    return targets


def _parse_fortinet_targets(form):
    """Read fortinet_id checkboxes + per-id assignment toggles."""
    from app.config import FortinetTarget
    targets = []
    seen: set = set()
    for key, value in form.multi_items():
        if key == "fortinet_id" and value and value not in seen:
            seen.add(value)
            targets.append(FortinetTarget(
                device_id=value,
                as_admin_cert=f"fortinet_admin_{value}" in form,
                as_ssl_vpn_cert=f"fortinet_sslvpn_{value}" in form,
            ))
    return targets


def _targets_display(targets):
    """Return display-ready dicts for Synology targets only.

    Fortinet targets are surfaced separately via _fortinet_targets_display.
    """
    from app.config import load_config
    cfg = load_config()
    nas_map = {n.id: n for n in (cfg.synology_nas or [])}
    result = []
    for t in targets:
        if getattr(t, "type", None) != "synology":
            continue
        if t.nas_id:
            nas = nas_map.get(t.nas_id)
            result.append({
                "nas_id": t.nas_id,
                "nas_name": nas.name if nas else t.nas_id,
                "as_default": t.as_default,
                "services": t.services,
                "is_inline": False,
            })
        else:
            result.append({
                "nas_id": "",
                "host": t.host,
                "port": t.port,
                "username": t.username,
                "password_set": bool(t.password),
                "as_default": t.as_default,
                "is_inline": True,
            })
    return result


def _fortinet_targets_display(targets):
    """Return display-ready dicts for Fortinet targets."""
    out = []
    for t in targets:
        if getattr(t, "type", None) == "fortinet":
            out.append({
                "device_id": t.device_id,
                "as_admin_cert": t.as_admin_cert,
                "as_ssl_vpn_cert": t.as_ssl_vpn_cert,
            })
    return out


def template_context(request: Request, active: str = "") -> dict:
    cfg = load_config()
    load_locale(cfg.settings.language)
    user_id = request.session.get("user_id") or request.session.get("user")
    sidebar_nas_list = [{"id": n.id, "name": n.name} for n in (cfg.synology_nas or [])]
    return {"active": active, "user_id": user_id, "t": t, "sidebar_nas_list": sidebar_nas_list}


from app.engine import get_cert_expiry, lego_cert_path
from datetime import datetime, timezone


@router.get("/", response_class=HTMLResponse)
async def dashboard(request: Request, _=Depends(require_auth)):
    ctx = template_context(request, "dashboard")
    cfg = load_config()
    now = datetime.now(timezone.utc)
    certs = []
    for cert in cfg.certificates:
        expiry = get_cert_expiry(lego_cert_path(cert.domains[0])) if cert.domains else None
        if expiry is None:
            status = "unknown"
        elif expiry < now:
            status = "expired"
        elif (expiry - now).days <= cfg.settings.renewal_threshold_days:
            status = "expiring"
        else:
            status = "valid"
        certs.append({
            "name": cert.name, "domains": cert.domains, "status": status,
            "expires": expiry.strftime("%Y-%m-%d") if expiry else None,
        })
    ctx["certs"] = certs
    return templates.TemplateResponse(request, "dashboard.html", ctx)


@router.get("/certificates", response_class=HTMLResponse)
async def certificates_list(request: Request, _=Depends(require_auth)):
    ctx = template_context(request, "certificates")
    cfg = load_config()
    cred_name_map: dict[str, str] = {}
    for c in cfg.azure_dns_credentials:
        cred_name_map[c.id] = c.name
    for c in cfg.dns_provider_credentials:
        cred_name_map[c.id] = c.name
    ctx["certs"] = [
        {
            "name": c.name,
            "domains": c.domains,
            "dns_provider": c.dns_provider,
            "credential_name": cred_name_map.get(c.dns_credential_id, ""),
        }
        for c in cfg.certificates
    ]
    return templates.TemplateResponse(request, "certificates.html", ctx)


def _build_dns_credentials(cfg) -> list[dict]:
    result = []
    for c in cfg.azure_dns_credentials:
        result.append({"id": c.id, "name": c.name, "type": "azuredns"})
    for c in cfg.dns_provider_credentials:
        result.append({"id": c.id, "name": c.name, "type": c.type})
    return result


def _annotate_and_sort_providers(providers: list[dict], cfg) -> list[dict]:
    """Mark each provider as configured/available, then sort 'configured first'.

    A provider is 'configured' when at least one credential of that type
    exists. Provider codes that appear only in saved credentials (custom
    providers configured via "Other / Manual") are also surfaced here so
    the certificate-edit picker can select them.
    """
    configured: set[str] = set()
    if cfg.azure_dns_credentials:
        configured.add("azuredns")
    for c in cfg.dns_provider_credentials:
        if c.type:
            configured.add(c.type)

    known_codes = {p["code"] for p in providers}
    out = []
    # Hide the "Other / Manual" sentinel from the cert picker — it's only
    # meaningful inside the dns-provider creation form.
    for p in providers:
        if p["code"] == "__other__":
            continue
        out.append({**p, "is_configured": p["code"] in configured})

    # Custom providers saved with a free-form code: surface them with the
    # code as both `code` and `name` so the picker can select them.
    for code in sorted(configured - known_codes):
        out.append({
            "code": code,
            "name": code,  # operator typed it as a slug; display verbatim
            "docs_url": f"https://go-acme.github.io/lego/dns/{code}/",
            "fields": [],
            "is_configured": True,
        })

    out.sort(key=lambda p: (not p["is_configured"], p["name"].lower()))
    return out


@router.get("/certificates/new", response_class=HTMLResponse)
async def certificate_new(request: Request, _=Depends(require_auth)):
    import json
    from pathlib import Path
    ctx = template_context(request, "certificates")
    providers = json.loads(Path("providers.json").read_text())
    cfg = load_config()
    ctx["cert"] = None
    ctx["providers"] = _annotate_and_sort_providers(providers, cfg)
    ctx["dns_credentials"] = _build_dns_credentials(cfg)
    ctx["dns_credential_id"] = ""
    ctx["targets_display"] = []
    ctx["fortinet_targets_display"] = []
    ctx["synology_nas"] = [n.model_dump() for n in cfg.synology_nas]
    ctx["fortinet_devices"] = [d.model_dump() for d in cfg.fortinet_devices]
    return templates.TemplateResponse(request, "certificate_edit.html", ctx)


@router.post("/ui/certificates")
async def certificate_create(request: Request, _=Depends(require_auth)):
    form = await request.form()
    cfg = load_config()
    from app.config import Certificate, encrypt_value
    dns_credential_id = (form.get("dns_credential_id") or "").strip()
    targets = _parse_synology_targets(form, []) + _parse_fortinet_targets(form)
    cert = Certificate(
        name=form["name"],
        domains=[d.strip() for d in form["domains"].split(",") if d.strip()],
        dns_provider=form["dns_provider"],
        dns_env={},
        dns_credential_id=dns_credential_id,
        targets=targets,
    )
    cfg.certificates.append(cert)
    save_config(cfg)
    return RedirectResponse("/certificates", status_code=303)


@router.get("/certificates/{name}/edit", response_class=HTMLResponse)
async def certificate_edit(name: str, request: Request, _=Depends(require_auth)):
    import json
    from pathlib import Path
    cfg = load_config()
    cert = next((c for c in cfg.certificates if c.name == name), None)
    if not cert:
        from fastapi import HTTPException
        raise HTTPException(status_code=404)
    providers = json.loads(Path("providers.json").read_text())
    ctx = template_context(request, "certificates")
    ctx["cert"] = cert
    ctx["providers"] = _annotate_and_sort_providers(providers, cfg)
    ctx["dns_credentials"] = _build_dns_credentials(cfg)
    ctx["dns_credential_id"] = cert.dns_credential_id
    ctx["targets_display"] = _targets_display(cert.targets)
    ctx["fortinet_targets_display"] = _fortinet_targets_display(cert.targets)
    ctx["synology_nas"] = [n.model_dump() for n in cfg.synology_nas]
    ctx["fortinet_devices"] = [d.model_dump() for d in cfg.fortinet_devices]
    return templates.TemplateResponse(request, "certificate_edit.html", ctx)


@router.post("/ui/certificates/{name}")
async def certificate_update(name: str, request: Request, _=Depends(require_auth)):
    from app.config import Certificate, encrypt_value
    cfg = load_config()
    existing = next((c for c in cfg.certificates if c.name == name), None)
    if not existing:
        from fastapi import HTTPException
        raise HTTPException(status_code=404)
    form = await request.form()
    dns_credential_id = (form.get("dns_credential_id") or "").strip()
    existing.domains = [d.strip() for d in form["domains"].split(",") if d.strip()]
    existing.dns_provider = form["dns_provider"]
    existing.dns_env = {}
    existing.dns_credential_id = dns_credential_id
    existing.targets = (
        _parse_synology_targets(form, existing.targets)
        + _parse_fortinet_targets(form)
    )
    save_config(cfg)
    return RedirectResponse("/certificates", status_code=303)


@router.delete("/ui/certificates/{name}")
async def certificate_delete(name: str, delete_files: bool = False, _=Depends(require_auth)):
    cfg = load_config()
    if delete_files:
        cert = next((c for c in cfg.certificates if c.name == name), None)
        if cert and cert.domains:
            from app.engine import lego_cert_path, lego_key_path, lego_chain_path
            safe = cert.domains[0].replace("*.", "_.")
            for p in [lego_cert_path(cert.domains[0]), lego_key_path(cert.domains[0]),
                      lego_chain_path(cert.domains[0]),
                      lego_cert_path(cert.domains[0]).parent / f"{safe}.json"]:
                p.unlink(missing_ok=True)
    cfg.certificates = [c for c in cfg.certificates if c.name != name]
    save_config(cfg)
    return HTMLResponse("")


@router.get("/login", response_class=HTMLResponse)
async def login_page(request: Request):
    cfg = load_config()
    load_locale(cfg.settings.language)
    ctx = {"t": t, "user_id": None, "active": "",
           "error": request.query_params.get("error"),
           "oauth_enabled": cfg.auth.oauth_enabled}
    return templates.TemplateResponse(request, "login.html", ctx)


@router.get("/setup", response_class=HTMLResponse)
async def setup_page(request: Request, token: str = ""):
    from app.auth import _setup_token
    if not token or _setup_token["token"] != token:
        from fastapi import HTTPException
        raise HTTPException(404)
    cfg = load_config()
    load_locale(cfg.settings.language)
    return templates.TemplateResponse(request, "setup.html",
        {"t": t, "user_id": None, "active": "",
         "token": token, "error": None})


@router.post("/setup")
async def setup_submit(request: Request):
    from app.auth import consume_setup_token, hash_password, validate_password_policy
    from app.state import get_engine, User
    from sqlalchemy.orm import Session
    form = await request.form()
    token = form.get("token", "")
    if not consume_setup_token(token):
        from fastapi import HTTPException
        raise HTTPException(400, t('err.setup_token_invalid'))

    def _re_render(error_msg: str):
        cfg = load_config()
        load_locale(cfg.settings.language)
        # Re-issue the token so the form can be resubmitted
        from app.auth import generate_setup_token
        new_token = generate_setup_token()
        return templates.TemplateResponse(request, "setup.html",
            {"t": t, "user_id": None, "active": "",
             "token": new_token, "error": error_msg})

    if form["password"] != form["password2"]:
        return _re_render(t('password.mismatch'))
    try:
        validate_password_policy(form["password"])
    except ValueError as e:
        return _re_render(str(e))
    with Session(get_engine()) as db:
        db.add(User(username=form["username"],
                    password_hash=hash_password(form["password"]),
                    totp_secret=None))
        db.commit()
    return RedirectResponse("/login", status_code=303)


# ── Account profile (TOTP + password change) ────────────────────────────────

@router.get("/profile", response_class=HTMLResponse)
async def profile_page(request: Request, _=Depends(require_auth)):
    """Single 'Account' page hosting both 2FA status and password change."""
    from app.auth import get_current_user_id
    from app.state import User, get_engine
    from sqlalchemy.orm import Session as _S
    user_id = get_current_user_id(request)
    totp_enabled = False
    username = ""
    if user_id:
        with _S(get_engine()) as db:
            u = db.get(User, user_id)
            totp_enabled = bool(u and u.totp_secret)
            username = u.username if u else ""
    ctx = template_context(request, "profile")
    ctx["totp_enabled"] = totp_enabled
    ctx["username"] = username
    ctx["password_success"] = request.query_params.get("password_ok") == "1"
    ctx["password_error"] = None
    return templates.TemplateResponse(request, "profile.html", ctx)


@router.get("/profile/totp", response_class=RedirectResponse)
async def totp_status_redirect(_=Depends(require_auth)) -> RedirectResponse:
    """Backwards-compat: TOTP status is now part of /profile."""
    return RedirectResponse("/profile", status_code=302)


@router.get("/profile/password", response_class=RedirectResponse)
async def password_change_redirect(_=Depends(require_auth)) -> RedirectResponse:
    """Backwards-compat: password form is now part of /profile."""
    return RedirectResponse("/profile", status_code=302)


@router.post("/profile/totp/enroll")
async def totp_enroll_start(request: Request, _=Depends(require_auth)):
    """Generate a fresh TOTP secret and render the QR code page (without
    persisting to the user yet — user must verify a code first)."""
    import io
    import qrcode
    import qrcode.image.svg
    from app.auth import generate_totp_secret, get_current_user_id, totp_provisioning_uri
    from app.state import User, get_engine
    from sqlalchemy.orm import Session as _S

    user_id = get_current_user_id(request)
    with _S(get_engine()) as db:
        u = db.get(User, user_id)
        username = u.username if u else "user"

    secret = generate_totp_secret()
    request.session["pending_totp_secret"] = secret

    uri = totp_provisioning_uri(username, secret)
    # SVG backend avoids the Pillow runtime dep; the result is crisp at any size.
    img = qrcode.make(uri, image_factory=qrcode.image.svg.SvgPathImage, box_size=10)
    buf = io.BytesIO()
    img.save(buf)
    qr_svg = buf.getvalue().decode("utf-8")

    ctx = template_context(request, "profile")
    ctx["secret"] = secret
    ctx["qr_svg"] = qr_svg
    return templates.TemplateResponse(request, "totp_enroll.html", ctx)


@router.post("/profile/totp/verify")
async def totp_enroll_verify(request: Request, _=Depends(require_auth)):
    from app.auth import (
        enable_totp_for_user, get_current_user_id, verify_totp,
    )
    user_id = get_current_user_id(request)
    form = await request.form()
    code = (form.get("code") or "").strip()
    secret = request.session.get("pending_totp_secret", "")
    if not secret or not verify_totp(secret, code):
        ctx = template_context(request, "settings")
        ctx["error"] = t('err.invalid_code')
        ctx["secret"] = secret
        return templates.TemplateResponse(request, "totp_enroll.html", ctx, status_code=400)
    # Persist (encrypted) and clear pending
    request.session.pop("pending_totp_secret", None)
    # Persist the verified secret rather than re-generating one.
    from app.config import encrypt_value
    from app.state import User, get_engine
    from sqlalchemy.orm import Session as _S
    with _S(get_engine()) as db:
        u = db.get(User, user_id)
        if u:
            u.totp_secret = encrypt_value(secret)
            db.commit()
    return RedirectResponse("/profile", status_code=303)


@router.post("/profile/totp/disable")
async def totp_disable(request: Request, _=Depends(require_auth)):
    from app.auth import disable_totp_for_user, get_current_user_id
    user_id = get_current_user_id(request)
    if user_id:
        disable_totp_for_user(user_id)
    return RedirectResponse("/profile", status_code=303)


# ── Self password change ─────────────────────────────────────────────────────

@router.post("/profile/password", response_model=None)
async def password_change_submit(
    request: Request,
    _=Depends(require_auth),
    current: str = Form(...),
    new_password: str = Form(...),
    new_password2: str = Form(...),
):
    from app.auth import (
        get_current_user_id, hash_password, validate_password_policy, verify_password,
    )
    from app.state import User, get_engine
    from sqlalchemy.orm import Session as _S

    user_id = get_current_user_id(request)

    def _re_render(error: str):
        # Re-render the profile page with the inline error on the password card,
        # preserving the user's TOTP state.
        totp_enabled = False
        username = ""
        with _S(get_engine()) as db:
            u = db.get(User, user_id) if user_id else None
            if u:
                totp_enabled = bool(u.totp_secret)
                username = u.username
        ctx = template_context(request, "profile")
        ctx["totp_enabled"] = totp_enabled
        ctx["username"] = username
        ctx["password_success"] = False
        ctx["password_error"] = error
        ctx["password_focus"] = True
        return templates.TemplateResponse(
            request, "profile.html", ctx, status_code=400
        )

    with _S(get_engine()) as db:
        user = db.get(User, user_id) if user_id else None
        if not user:
            return _re_render(t("password.user_not_found"))
        if not verify_password(current, user.password_hash):
            return _re_render(t("password.wrong_current"))
        if new_password != new_password2:
            return _re_render(t("password.mismatch"))
        try:
            validate_password_policy(new_password)
        except ValueError as e:
            return _re_render(str(e))
        if verify_password(new_password, user.password_hash):
            return _re_render(t("password.same_as_current"))
        user.password_hash = hash_password(new_password)
        db.commit()
    return RedirectResponse("/profile?password_ok=1", status_code=303)


import subprocess as _sp
import time as _time
import httpx as _httpx

_lego_latest_cache: dict = {"version": None, "fetched_at": 0.0}
_LEGO_CACHE_TTL = 3600  # 1 hour


def _lego_installed_version() -> str:
    try:
        out = _sp.check_output(["lego", "--version"], stderr=_sp.STDOUT, text=True, timeout=5)
        # output: "lego version 4.21.0 linux/amd64 ..."
        for part in out.split():
            if part[0].isdigit():
                return part
    except Exception:
        pass
    return "—"


async def _lego_latest_version() -> str:
    now = _time.monotonic()
    if _lego_latest_cache["version"] and now - _lego_latest_cache["fetched_at"] < _LEGO_CACHE_TTL:
        return _lego_latest_cache["version"]
    try:
        async with _httpx.AsyncClient(timeout=8) as client:
            resp = await client.get(
                "https://api.github.com/repos/go-acme/lego/releases/latest",
                headers={"Accept": "application/vnd.github+json"},
            )
            tag = resp.json().get("tag_name", "")
            version = tag.lstrip("v") or "—"
    except Exception:
        version = "—"
    _lego_latest_cache["version"] = version
    _lego_latest_cache["fetched_at"] = now
    return version


@router.get("/ui/lego/version", response_class=HTMLResponse)
async def lego_version(_=Depends(require_auth)):
    installed = _lego_installed_version()
    latest = await _lego_latest_version()
    up_to_date = installed == latest
    if up_to_date:
        indicator = f'<span class="badge badge-ok" style="font-size:0.75rem">{t("settings.lego.up_to_date")}</span>'
    elif latest == "—":
        indicator = f'<span style="color:var(--text-subtle); font-size:0.8rem">{t("settings.lego.check_failed")}</span>'
    else:
        indicator = f'<span class="badge badge-expiring" style="font-size:0.75rem">{t("settings.lego.available", version=latest)}</span>'
    return HTMLResponse(
        f'<span class="mono" style="font-size:0.875rem">{installed}</span>'
        f'<span style="color:var(--border)">·</span>'
        f'{indicator}'
    )


@router.get("/settings", response_class=HTMLResponse)
async def settings_page(request: Request, _=Depends(require_auth)):
    ctx = template_context(request, "settings")
    cfg = load_config()
    ctx["cfg"] = cfg
    if cfg.auth.oauth_client_id and cfg.auth.oauth_sp_object_id:
        ctx["portal_url"] = (
            "https://portal.azure.com/#blade/Microsoft_AAD_IAM/ManagedAppMenuBlade"
            f"/Users/appId/{cfg.auth.oauth_client_id}"
            f"/objectId/{cfg.auth.oauth_sp_object_id}"
        )
    else:
        ctx["portal_url"] = None
    return templates.TemplateResponse(request, "settings.html", ctx)


@router.post("/ui/settings")
async def settings_save(
    request: Request,
    _=Depends(require_auth),
    acme_email: str = Form(""),
    renewal_threshold_days: int = Form(30),
    check_time: str = Form("02:00"),
    language: str = Form("en"),
) -> RedirectResponse:
    cfg = load_config()
    cfg.settings.acme_email = acme_email
    cfg.settings.renewal_threshold_days = renewal_threshold_days
    cfg.settings.check_time = check_time
    cfg.settings.language = language
    save_config(cfg)
    from app.scheduler import start_scheduler
    start_scheduler(cfg.settings.check_time)
    return RedirectResponse("/settings", status_code=303)


@router.get("/logs", response_class=HTMLResponse)
async def logs_page(request: Request, _=Depends(require_auth)):
    ctx = template_context(request, "logs")
    return templates.TemplateResponse(request, "logs.html", ctx)


@router.get("/ui/logs/partial", response_class=HTMLResponse)
async def logs_partial(request: Request, _=Depends(require_auth)):
    from app.state import get_engine, RenewalRun
    from sqlalchemy.orm import Session
    cfg = load_config()
    load_locale(cfg.settings.language)
    with Session(get_engine()) as db:
        runs = db.query(RenewalRun).order_by(RenewalRun.started_at.desc()).limit(20).all()
    rows = ""
    for r in runs:
        rows += (
            "<tr><td>"
            f"{r.started_at.strftime('%Y-%m-%d %H:%M') if r.started_at else '-'}"
            f"</td><td>{r.triggered_by}</td>"
            f"<td><span class='badge badge-{r.status}'>{r.status}</span></td>"
            "<td>"
            '<button type="button" class="btn btn-sm btn-secondary"'
            f' hx-get="/api/console?run_id={r.id}"'
            ' hx-target="#console-dock" hx-swap="outerHTML"'
            f' title="{t("console.title")}">▸</button>'
            "</td></tr>"
        )
    return HTMLResponse(
        f"<table><thead><tr><th>{t('logs.col.time')}</th>"
        f"<th>{t('logs.col.triggered_by')}</th>"
        f"<th>{t('logs.col.status')}</th><th></th></tr></thead>"
        f"<tbody>{rows}</tbody></table>"
    )


@router.get("/notifications", response_class=HTMLResponse)
async def notifications_page(request: Request, _=Depends(require_auth)):
    ctx = template_context(request, "notifications")
    ctx["cfg"] = load_config()
    return templates.TemplateResponse(request, "notifications.html", ctx)


@router.post("/ui/notifications")
async def notifications_save(request: Request, _=Depends(require_auth)):
    from app.config import encrypt_value
    form = await request.form()
    cfg = load_config()
    cfg.notifiers.email.enabled = "email_enabled" in form
    cfg.notifiers.email.method = form.get("email_method", "smtp")
    cfg.notifiers.email.smtp_host = form.get("smtp_host", "")
    cfg.notifiers.email.smtp_port = int(form.get("smtp_port", 587))
    cfg.notifiers.email.smtp_user = form.get("smtp_user", "")
    if form.get("smtp_password"):
        cfg.notifiers.email.smtp_password = encrypt_value(form["smtp_password"])
    cfg.notifiers.email.from_address = form.get("from_address", "")
    cfg.notifiers.email.to = [e.strip() for e in form.get("to", "").split(",") if e.strip()]
    cfg.notifiers.webhook.enabled = "webhook_enabled" in form
    cfg.notifiers.webhook.url = form.get("webhook_url", "")
    if form.get("webhook_secret"):
        cfg.notifiers.webhook.secret = encrypt_value(form["webhook_secret"])
    save_config(cfg)
    return RedirectResponse("/notifications", status_code=303)


@router.get("/backup", response_class=HTMLResponse)
async def backup_page(request: Request, _=Depends(require_auth)):
    ctx = template_context(request, "backup")
    ctx["cfg"] = load_config()
    return templates.TemplateResponse(request, "backup.html", ctx)


@router.post("/ui/backup")
async def backup_save(request: Request, _=Depends(require_auth)):
    form = await request.form()
    cfg = load_config()
    cfg.backup.sharepoint.enabled = "sp_enabled" in form
    try:
        cfg.backup.sharepoint.max_backups = max(0, int(form.get("max_backups", 10)))
    except (ValueError, TypeError):
        pass
    save_config(cfg)
    return RedirectResponse("/backup", status_code=303)


@router.post("/ui/backup/run")
async def backup_run(request: Request, _=Depends(require_auth)):
    from app.backup.sharepoint import run_backup
    try:
        run_backup()
        return HTMLResponse(f"<span style='color:var(--success)'>{t('backup.done')}</span>")
    except Exception as e:
        return HTMLResponse(f"<span style='color:var(--danger)'>{t('common.error_prefix')} {str(e)[:120]}</span>")


# ── Backup restore ──────────────────────────────────────────────────────────

@router.get("/backup/restore", response_class=HTMLResponse)
async def backup_restore_page(request: Request, _=Depends(require_auth)):
    """Browse SharePoint backups + offer manual upload + paste key."""
    ctx = template_context(request, "backup")
    cfg = load_config()
    sp = cfg.backup.sharepoint
    ctx["sp_configured"] = bool(sp.client_id and sp.site_id and sp.drive_id)
    ctx["files"] = []
    ctx["sp_error"] = None
    if ctx["sp_configured"]:
        try:
            from app.backup.sharepoint import list_files
            ctx["files"] = list_files()
        except Exception as e:
            ctx["sp_error"] = str(e)[:200]
    return templates.TemplateResponse(request, "backup_restore.html", ctx)


def _parse_backup_payload(encrypted: bytes, key_hex: str) -> dict:
    """Decrypt with the given hex key, return parsed config dict.
    Raises ValueError on bad key / corrupted data / invalid JSON."""
    import json
    from app.backup.crypto import decrypt_bytes, hex_display_to_key
    try:
        key = hex_display_to_key(key_hex)
    except (ValueError, Exception) as e:
        raise ValueError(f"{t('backup.err.invalid_key')} {e}")
    try:
        plaintext = decrypt_bytes(encrypted, key)
    except ValueError:
        # crypto.py stays free of i18n; the message the operator reads is chosen here
        raise ValueError(t('backup.err.wrong_key'))
    try:
        return json.loads(plaintext)
    except json.JSONDecodeError as e:
        raise ValueError(f"{t('backup.err.not_json')} {e}")


def _diff_summary(old_cfg, new_data: dict) -> dict:
    """Compute a high-level diff between current config and a parsed backup."""
    summary = {
        "settings_changed": False,
        "certificates": {"current": len(old_cfg.certificates), "backup": 0},
        "synology_nas": {"current": len(old_cfg.synology_nas), "backup": 0},
        "azure_dns_credentials": {
            "current": len(old_cfg.azure_dns_credentials), "backup": 0,
        },
        "dns_provider_credentials": {
            "current": len(old_cfg.dns_provider_credentials), "backup": 0,
        },
    }
    summary["certificates"]["backup"] = len(new_data.get("certificates", []))
    summary["synology_nas"]["backup"] = len(new_data.get("synology_nas", []))
    summary["azure_dns_credentials"]["backup"] = len(
        new_data.get("azure_dns_credentials", []))
    summary["dns_provider_credentials"]["backup"] = len(
        new_data.get("dns_provider_credentials", []))
    new_settings = new_data.get("settings", {})
    summary["settings_changed"] = (
        new_settings.get("acme_email") != old_cfg.settings.acme_email
        or new_settings.get("renewal_threshold_days") != old_cfg.settings.renewal_threshold_days
        or new_settings.get("check_time") != old_cfg.settings.check_time
    )
    return summary


@router.post("/ui/backup/restore/validate", response_class=HTMLResponse, response_model=None)
async def backup_restore_validate(request: Request, _=Depends(require_auth)):
    """Decrypt + parse the uploaded/selected backup and show a diff summary."""
    form = await request.form()
    key_hex = (form.get("key_hex") or "").strip()
    source = (form.get("source") or "").strip()
    sp_filename = (form.get("sp_filename") or "").strip()
    if not key_hex:
        return HTMLResponse(
            f'<p style="color:var(--danger)">{t("restore.error_no_key")}</p>',
            status_code=400,
        )

    encrypted: bytes
    try:
        if source == "upload":
            upload = form.get("backup_file")
            if not upload or not hasattr(upload, "read"):
                raise ValueError(t("restore.error_no_file"))
            encrypted = await upload.read()
        elif source == "sharepoint":
            if not sp_filename:
                raise ValueError(t("restore.error_no_filename"))
            encrypted = await _download_sp_backup(sp_filename)
        else:
            raise ValueError("invalid source")
    except Exception as e:
        return HTMLResponse(
            f'<p style="color:var(--danger)">{t("restore.error_fetch", error=str(e)[:200])}</p>',
            status_code=400,
        )

    try:
        backup_data = _parse_backup_payload(encrypted, key_hex)
    except ValueError as e:
        return HTMLResponse(
            f'<p style="color:var(--danger)">{t("restore.error_decrypt", error=str(e)[:200])}</p>',
            status_code=400,
        )

    cfg = load_config()
    summary = _diff_summary(cfg, backup_data)

    # Stash the validated payload in the session (small, transient — same
    # pattern used by the wizards) so the Apply step doesn't need to re-upload.
    import base64 as _b64
    request.session["restore_payload_b64"] = _b64.b64encode(encrypted).decode("ascii")
    request.session["restore_key_hex"] = key_hex

    ctx = template_context(request, "backup")
    ctx["summary"] = summary
    ctx["filename"] = sp_filename or (form.get("backup_file").filename if source == "upload" else "uploaded.enc")
    return templates.TemplateResponse(request, "backup_restore_diff.html", ctx)


async def _download_sp_backup(filename: str) -> bytes:
    """Pull a single backup file from SharePoint by filename."""
    from urllib.parse import quote
    import httpx
    from app.backup.sharepoint import _get_token
    cfg = load_config()
    sp = cfg.backup.sharepoint
    encoded = quote(f"{sp.library.strip('/')}/{filename}", safe="/")
    url = f"https://graph.microsoft.com/v1.0/drives/{sp.drive_id}/root:/{encoded}:/content"
    async with httpx.AsyncClient(timeout=60) as client:
        resp = await client.get(url, headers={"Authorization": f"Bearer {_get_token()}"})
    resp.raise_for_status()
    return resp.content


@router.post("/ui/backup/restore/apply", response_model=None)
async def backup_restore_apply(request: Request, _=Depends(require_auth)):
    """Replace config.yaml with the previously-validated backup payload."""
    import base64 as _b64
    from app.config import _invalidate_config_cache, AppConfig, save_config

    payload_b64 = request.session.pop("restore_payload_b64", None)
    key_hex = request.session.pop("restore_key_hex", None)
    if not payload_b64 or not key_hex:
        return RedirectResponse("/backup/restore?error=session", status_code=303)

    encrypted = _b64.b64decode(payload_b64)
    try:
        backup_data = _parse_backup_payload(encrypted, key_hex)
        new_cfg = AppConfig.model_validate(backup_data)
    except Exception as e:
        return RedirectResponse(
            f"/backup/restore?error={str(e)[:200]}", status_code=303,
        )

    save_config(new_cfg)
    _invalidate_config_cache()
    # Reload scheduler in case check_time changed
    try:
        from app.scheduler import start_scheduler
        start_scheduler(new_cfg.settings.check_time)
    except Exception:
        logger.exception("restore: scheduler reload failed")
    logger.warning("config restored from backup by user_id=%s", request.session.get("user_id"))
    return RedirectResponse("/backup/restore?ok=1", status_code=303)


# ── Backup encryption key management ────────────────────────────────────────

@router.post("/ui/backup/key/show", response_class=HTMLResponse)
async def backup_key_show(
    request: Request,
    _=Depends(require_auth),
    password: str = Form(...),
):
    """Reveal the current backup key after re-authenticating with the user's
    own login password. Returns an HTMX-swappable fragment."""
    from app.auth import get_current_user_id, verify_password
    from app.backup.crypto import key_to_hex_display
    from app.state import User, get_engine
    from sqlalchemy.orm import Session as _S

    user_id = get_current_user_id(request)
    with _S(get_engine()) as db:
        user = db.get(User, user_id) if user_id else None
    if not user or not verify_password(password, user.password_hash):
        return HTMLResponse(
            f'<p style="color:var(--danger); font-size:0.85rem">{t("backup.key.wrong_password")}</p>',
            status_code=400,
        )
    cfg = load_config()
    enc = cfg.backup.sharepoint.backup_encryption_key
    if not enc:
        return HTMLResponse(
            f'<p style="color:var(--text-muted); font-size:0.85rem">{t("backup.key.not_configured")}</p>'
        )
    logger.info("backup key shown to user_id=%s", user_id)
    key_hex = key_to_hex_display(enc)
    return HTMLResponse(
        f'<div class="backup-key-display" style="margin-top:0.75rem">'
        f'<code class="backup-key-value">{key_hex}</code>'
        f'<button type="button" class="btn btn-secondary backup-key-copy" '
        f'data-copy="{key_hex}" data-copied-label="{t("common.copied")}">'
        f'<span class="backup-key-copy-label">{t("common.copy")}</span>'
        f'</button>'
        f'</div>'
    )


@router.post("/ui/backup/key/rotate", response_class=HTMLResponse)
async def backup_key_rotate(
    request: Request,
    _=Depends(require_auth),
    password: str = Form(...),
):
    """Generate a new backup key. Old backups stay encrypted with the old key
    (operator must keep the previous emergency-kit if they want to restore
    historical backups)."""
    from app.auth import get_current_user_id, verify_password
    from app.backup.crypto import generate_backup_key
    from app.state import User, get_engine
    from sqlalchemy.orm import Session as _S

    user_id = get_current_user_id(request)
    with _S(get_engine()) as db:
        user = db.get(User, user_id) if user_id else None
    if not user or not verify_password(password, user.password_hash):
        return HTMLResponse(
            f'<p style="color:var(--danger); font-size:0.85rem">{t("backup.key.wrong_password")}</p>',
            status_code=400,
        )
    cfg = load_config()
    cfg.backup.sharepoint.backup_encryption_key = generate_backup_key()
    save_config(cfg)
    logger.warning("backup key ROTATED by user_id=%s — older backups are now decryptable only with the previous key", user_id)
    return HTMLResponse(
        f'<p style="color:var(--success); font-size:0.85rem">{t("backup.key.rotated")}</p>'
        f'<p style="color:var(--warning-text); font-size:0.82rem; margin-top:0.4rem">{t("backup.key.rotated_warning")}</p>'
    )


@router.get("/ui/backup/key/emergency-kit")
async def backup_key_emergency_kit(request: Request, _=Depends(require_auth)):
    """Re-download the emergency kit (no password — operator is already
    logged-in). Same content as the wizard download."""
    from datetime import datetime, timezone
    from fastapi.responses import Response
    from app.auth import get_current_user_id
    from app.backup.crypto import emergency_kit_text

    cfg = load_config()
    enc = cfg.backup.sharepoint.backup_encryption_key
    if not enc:
        from fastapi import HTTPException
        raise HTTPException(status_code=404, detail=t('backup.err.no_key'))
    generated_at = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC")
    content = emergency_kit_text(enc, generated_at)
    logger.info("emergency-kit re-downloaded by user_id=%s", get_current_user_id(request))
    return Response(
        content=content,
        media_type="text/plain; charset=utf-8",
        headers={
            "Content-Disposition": 'attachment; filename="acme-deployer-emergency-kit.txt"',
            "Cache-Control": "no-store",
        },
    )


@router.get("/ui/backup/files", response_class=HTMLResponse)
async def backup_files(request: Request, _=Depends(require_auth)):
    from app.backup.sharepoint import list_files
    from datetime import datetime, timezone

    def _fmt_size(b: int) -> str:
        if b < 1024: return f"{b} B"
        if b < 1024 ** 2: return f"{b/1024:.1f} KB"
        return f"{b/1024**2:.1f} MB"

    def _fmt_date(iso: str) -> str:
        try:
            dt = datetime.fromisoformat(iso.replace("Z", "+00:00")).astimezone()
            return dt.strftime("%d/%m/%Y %H:%M")
        except Exception:
            return iso

    try:
        files = list_files()
    except Exception as e:
        return HTMLResponse(f"<span style='color:var(--danger); font-size:0.875rem'>{t('common.error_prefix')} {str(e)[:140]}</span>")

    if not files:
        return HTMLResponse(f"<span style='color:var(--text-muted); font-size:0.875rem'>{t('backup.none_found')}</span>")

    rows = ""
    for f in files:
        name = f.get("name", "")
        size = _fmt_size(f.get("size", 0))
        date = _fmt_date(f.get("lastModifiedDateTime", ""))
        rows += (
            f'<div style="display:flex;align-items:center;justify-content:space-between;'
            f'padding:0.5rem 0.75rem;background:var(--bg);border-radius:var(--radius-sm);gap:1rem">'
            f'<span class="mono" style="font-size:0.8rem;overflow:hidden;text-overflow:ellipsis;white-space:nowrap">{name}</span>'
            f'<span style="font-size:0.8rem;color:var(--text-muted);white-space:nowrap;flex-shrink:0">{size} · {date}</span>'
            f'</div>'
        )
    return HTMLResponse(f'<div style="display:flex;flex-direction:column;gap:0.375rem">{rows}</div>')
