import logging
import uuid
import httpx
from fastapi import APIRouter, Depends, HTTPException, Request

logger = logging.getLogger(__name__)
from fastapi.responses import HTMLResponse, RedirectResponse
from app.templating import Jinja2Templates

from app.auth import require_auth
from app.config import SynologyNas, decrypt_value, encrypt_value, load_config, save_config
from app.i18n import t, load_locale
from app.synology.tls import ensure_pinned, synology_client

router = APIRouter()
templates = Jinja2Templates(directory="app/templates")


def _safe_next(url: str) -> str:
    return url if url and url.startswith("/") and not url.startswith("//") else ""


def _ctx(request: Request) -> dict:
    cfg = load_config()
    load_locale(cfg.settings.language)
    return {
        "active": "synology_nas",
        "user_id": request.session.get("user_id") or request.session.get("user"),
        "t": t,
    }


@router.get("/synology/nas", response_class=HTMLResponse)
async def nas_list(request: Request, _=Depends(require_auth)):
    ctx = _ctx(request)
    cfg = load_config()
    ctx["nas_list"] = [n.model_dump() for n in cfg.synology_nas]
    ctx["notice"] = request.query_params.get("notice", "")
    return templates.TemplateResponse(request, "synology_nas/list.html", ctx)


@router.get("/synology/nas/new", response_class=HTMLResponse)
async def nas_new(request: Request, _=Depends(require_auth)):
    ctx = _ctx(request)
    ctx["nas"] = None
    ctx["error"] = None
    ctx["form"] = {}
    ctx["next_url"] = _safe_next(request.query_params.get("next", ""))
    return templates.TemplateResponse(request, "synology_nas/form.html", ctx)


@router.post("/ui/synology/nas")
async def nas_create(request: Request, _=Depends(require_auth)):
    form = await request.form()
    cfg = load_config()
    next_url = _safe_next(form.get("next_url", ""))
    nas, error, warning = await _nas_from_form(form, existing=None)
    if error:
        ctx = _ctx(request)
        ctx["nas"] = None
        ctx["error"] = error
        ctx["form"] = dict(form)
        ctx["next_url"] = next_url
        return templates.TemplateResponse(request, "synology_nas/form.html", ctx, status_code=422)
    cfg.synology_nas.append(nas)
    save_config(cfg)
    # TOFU: pin the DSM cert now, while we know it's reachable.
    await ensure_pinned(nas.id, nas.host, nas.port)
    if next_url:
        return RedirectResponse(next_url, status_code=303)
    redirect = "/synology/nas"
    if warning:
        from urllib.parse import quote
        redirect += f"?notice={quote(warning)}"
    return RedirectResponse(redirect, status_code=303)


@router.get("/synology/nas/{nas_id}/edit", response_class=HTMLResponse)
async def nas_edit(nas_id: str, request: Request, _=Depends(require_auth)):
    cfg = load_config()
    nas = next((n for n in cfg.synology_nas if n.id == nas_id), None)
    if not nas:
        raise HTTPException(404)
    ctx = _ctx(request)
    ctx["nas"] = nas.model_dump()
    ctx["error"] = None
    ctx["form"] = {}
    return templates.TemplateResponse(request, "synology_nas/form.html", ctx)


@router.post("/ui/synology/nas/discover-port", response_class=HTMLResponse)
async def discover_port(request: Request, _=Depends(require_auth)):
    form = await request.form()
    host = (form.get("host") or "").strip()
    if not host:
        return HTMLResponse(f'<span style="color:var(--danger)">{t("synology.host_required_first")}</span>')
    port = await _discover_https_port(host)
    if port:
        # OOB swap updates the port input, main content shows the result message
        oob = f'<input name="port" type="number" id="port-input" value="{port}" style="min-width:0" hx-swap-oob="outerHTML:#port-input">'
        msg = f'<span style="color:var(--success)">{t("synology.port_detected", port=port)}</span>'
        return HTMLResponse(msg + oob)
    return HTMLResponse(f'<span style="color:var(--warning)">{t("synology.port_detection_failed")}</span>')


@router.post("/ui/synology/nas/{nas_id}")
async def nas_update(nas_id: str, request: Request, _=Depends(require_auth)):
    form = await request.form()
    cfg = load_config()
    existing = next((n for n in cfg.synology_nas if n.id == nas_id), None)
    if not existing:
        raise HTTPException(404)
    nas, error, warning = await _nas_from_form(form, existing=existing)
    if error:
        ctx = _ctx(request)
        ctx["nas"] = existing.model_dump()
        ctx["error"] = error
        ctx["form"] = dict(form)
        return templates.TemplateResponse(request, "synology_nas/form.html", ctx, status_code=422)
    nas.id = nas_id
    idx = next(i for i, n in enumerate(cfg.synology_nas) if n.id == nas_id)
    cfg.synology_nas[idx] = nas
    save_config(cfg)
    # If host or port changed, a stale pinned cert would now mismatch — drop it
    # and let the next call re-pin via TOFU.
    from app.synology.tls import clear_pinned
    if existing.host != nas.host or existing.port != nas.port:
        clear_pinned(nas_id, existing.host)
    await ensure_pinned(nas.id, nas.host, nas.port)
    redirect = "/synology/nas"
    if warning:
        from urllib.parse import quote
        redirect += f"?notice={quote(warning)}"
    return RedirectResponse(redirect, status_code=303)


@router.get("/ui/synology/nas/{nas_id}/services", response_class=HTMLResponse)
async def nas_services(nas_id: str, selected: str = "", _=Depends(require_auth)):
    from app.config import load_config, decrypt_value
    cfg = load_config()
    nas = next((n for n in cfg.synology_nas if n.id == nas_id), None)

    def _wrap(content: str) -> HTMLResponse:
        return HTMLResponse(f'<div id="svc-area-{nas_id}">{content}</div>')

    if not nas:
        return _wrap(f'<span style="color:var(--danger)">{t("synology.nas_not_found")}</span>')

    base_url = f"https://{nas.host}:{nas.port}/webapi"
    login_params = {
        "api": "SYNO.API.Auth", "version": 6, "method": "login",
        "format": "sid", "account": nas.username,
        "passwd": decrypt_value(nas.password),
    }
    if nas.device_id:
        login_params["device_id"] = decrypt_value(nas.device_id)
        login_params["device_name"] = "acme-deployer"

    await ensure_pinned(nas.id, nas.host, nas.port)
    try:
        async with synology_client(nas.id, nas.host, nas.port, timeout=15) as client:
            resp = await client.get(f"{base_url}/auth.cgi", params=login_params)
            login_data = resp.json()
    except Exception as exc:
        return _wrap(f'<span style="color:var(--danger)">{t("synology.unreachable", error=exc)}</span>')

    if not login_data.get("success"):
        code = login_data.get("error", {}).get("code")
        return _wrap(f'<span style="color:var(--danger)">{t("synology.login_failed", code=code)}</span>')

    sid = login_data["data"]["sid"]
    selected_set = {s.strip() for s in selected.split(",") if s.strip()}

    try:
        async with synology_client(nas.id, nas.host, nas.port, timeout=15) as client:
            resp = await client.get(
                f"{base_url}/entry.cgi",
                params={"api": "SYNO.Core.Certificate.CRT", "method": "list", "version": 1, "_sid": sid},
            )
            list_data = resp.json()
    finally:
        await _syno_logout(base_url, sid)

    if not list_data.get("success"):
        code = list_data.get("error", {}).get("code")
        return _wrap(f'<span style="color:var(--danger)">{t("synology.services_unavailable", code=code)}</span>')

    service_index: dict[str, dict] = {}
    for cert in list_data.get("data", {}).get("certificates", []):
        for svc in cert.get("services", []):
            key = svc.get("subscriber") or svc.get("service")
            if key and key not in service_index:
                service_index[key] = svc

    if not service_index:
        return _wrap(f'<span style="color:var(--text-muted)">{t("synology.no_services")}</span>')

    def _esc(s: str) -> str:
        return s.replace("&", "&amp;").replace('"', "&quot;").replace("<", "&lt;").replace(">", "&gt;")

    items_html = ""
    for key, svc in sorted(service_index.items(), key=lambda x: (x[1].get("display_name") or x[0]).lower()):
        display = _esc(svc.get("display_name") or key)
        checked = "checked" if key in selected_set else ""
        items_html += (
            f'<label class="service-pill">'
            f'<input type="checkbox" name="nas_services_{nas_id}" value="{_esc(key)}" {checked}>'
            f'{display}</label>'
        )

    return _wrap(f'<div style="display:flex;flex-wrap:wrap;gap:0.4rem">{items_html}</div>')


@router.delete("/ui/synology/nas/{nas_id}")
async def nas_delete(nas_id: str, _=Depends(require_auth)):
    cfg = load_config()
    nas = next((n for n in cfg.synology_nas if n.id == nas_id), None)
    cfg.synology_nas = [n for n in cfg.synology_nas if n.id != nas_id]
    for cert in cfg.certificates:
        cert.targets = [target for target in cert.targets if target.nas_id != nas_id]
    save_config(cfg)
    if nas:
        from app.synology.tls import clear_pinned
        clear_pinned(nas_id, nas.host)
    return HTMLResponse("")


_DSM_COMMON_PORTS = (5001, 5000, 8001, 8000, 443, 8443)


def _is_lan_host(host: str) -> tuple[bool, str | None]:
    """SSRF guard: returns (allowed, resolved_ip).

    Only RFC1918 / unique-local addresses are allowed. Loopback and
    link-local are rejected (they could reach in-container services or
    metadata endpoints).
    """
    import ipaddress
    import socket

    try:
        resolved = socket.gethostbyname(host)
        ip = ipaddress.ip_address(resolved)
    except (OSError, ValueError) as exc:
        logger.info("port-scan: refusing %r — DNS/parse error: %s", host, exc)
        return False, None

    if ip.is_loopback or ip.is_link_local or ip.is_multicast:
        logger.info("port-scan: refusing %s (%s) — loopback/link-local/multicast", host, resolved)
        return False, resolved
    if not ip.is_private:
        logger.info("port-scan: refusing %s (%s) — public address", host, resolved)
        return False, resolved
    return True, resolved


async def _check_dsm_port(client: httpx.AsyncClient, host: str, port: int) -> bool:
    try:
        resp = await client.get(
            f"https://{host}:{port}/webapi/query.cgi",
            params={"api": "SYNO.API.Info", "version": "1", "method": "query"},
        )
        return resp.status_code == 200 and resp.json().get("success") is True
    except Exception:
        return False


async def _discover_https_port(host: str) -> int | None:
    """Discover the DSM HTTPS port on a LAN host.

    Three-phase strategy, optimised for the typical case (DSM on a default
    or near-default port):
      1. Fast path — concurrent HTTPS probe of 6 well-known DSM ports.
         Returns in < 1s on a healthy LAN if the NAS is on a common port.
      2. TCP open-port sweep across 1-65535 (1000 concurrent, 150ms timeout,
         8s overall budget). Fast on a typical NAS that has only a handful
         of ports open.
      3. HTTPS probe on the open ports, in parallel — first match wins.

    SSRF is bounded by _is_lan_host — only RFC1918 hosts are scanned.
    """
    import asyncio

    allowed, resolved = _is_lan_host(host)
    if not allowed:
        return None

    # ── Phase 1: fast path on common DSM ports ──────────────────────────
    async with httpx.AsyncClient(verify=False, timeout=2) as client:
        results = await asyncio.gather(
            *(_check_dsm_port(client, host, p) for p in _DSM_COMMON_PORTS),
            return_exceptions=True,
        )
    for port, ok in zip(_DSM_COMMON_PORTS, results):
        if ok is True:
            logger.info("port-scan: %s — DSM on common port %d (fast path)", host, port)
            return port

    # ── Phase 2: full TCP sweep ─────────────────────────────────────────
    sem = asyncio.Semaphore(1000)
    open_ports: list[int] = []

    async def _tcp_probe(port: int) -> None:
        async with sem:
            try:
                _, writer = await asyncio.wait_for(
                    asyncio.open_connection(host, port), timeout=0.15
                )
                writer.close()
                try:
                    await writer.wait_closed()
                except Exception:
                    pass
                open_ports.append(port)
            except (OSError, asyncio.TimeoutError):
                pass

    tasks = [asyncio.create_task(_tcp_probe(p)) for p in range(1, 65536)]
    _, pending = await asyncio.wait(tasks, timeout=8.0)
    for t in pending:
        t.cancel()
    if pending:
        await asyncio.gather(*pending, return_exceptions=True)

    # Drop the common ports — they were already disproven by phase 1.
    candidates = [p for p in open_ports if p not in _DSM_COMMON_PORTS]
    if not candidates:
        logger.info("port-scan: %s (%s) — no DSM-shaped open ports found", host, resolved)
        return None

    logger.info(
        "port-scan: %s (%s) — %d candidate open ports, probing for DSM",
        host, resolved, len(candidates),
    )

    # ── Phase 3: HTTPS probe in parallel; first hit wins ────────────────
    async with httpx.AsyncClient(verify=False, timeout=2) as client:
        probe_tasks = {
            asyncio.create_task(_check_dsm_port(client, host, p)): p
            for p in candidates
        }
        try:
            for done in asyncio.as_completed(probe_tasks):
                ok = await done
                if ok:
                    # Find the port belonging to this completed task
                    for task, port in probe_tasks.items():
                        if task.done() and task.result() is True:
                            logger.info("port-scan: %s — DSM detected on port %d", host, port)
                            return port
        finally:
            for task in probe_tasks:
                if not task.done():
                    task.cancel()

    logger.info("port-scan: %s — open ports found but none responded as DSM", host)
    return None


_CRED_ERROR_KEYS = {
    400: "synology.cred_error.bad_creds",
    401: "synology.cred_error.account_disabled",
    402: "synology.cred_error.permission_denied",
    403: "synology.cred_error.bad_otp",
    404: "synology.cred_error.bad_backup_code",
    405: "synology.cred_error.account_locked",
    406: "synology.cred_error.otp_required",
}


def _cred_error_msg(code) -> str:
    key = _CRED_ERROR_KEYS.get(code)
    if key:
        return t(key)
    return t("synology.cred_error.generic", code=code)


async def _syno_logout(base_url: str, sid: str) -> None:
    # Logout is a best-effort cleanup; if the cert isn't pinned yet (early
    # discovery flow) we don't want this call to fail loudly.
    try:
        async with httpx.AsyncClient(verify=False, timeout=10) as client:
            await client.get(f"{base_url}/auth.cgi", params={
                "api": "SYNO.API.Auth", "version": 6, "method": "logout", "_sid": sid,
            })
    except Exception:
        pass


async def _nas_from_form(form, existing: SynologyNas | None) -> tuple[SynologyNas | None, str, str]:
    """Parse form, validate credentials, optionally set up 2FA device token.

    Returns (nas, error, warning).
    error   → non-empty means save must be blocked (wrong credentials, bad OTP).
    warning → non-empty means save succeeded but with a caveat (unreachable, 2FA not set up).
    """
    host = (form.get("host") or "").strip()
    port_raw = form.get("port", "5001")
    username = (form.get("username") or "").strip()
    password_raw = (form.get("password") or "").strip()
    name = (form.get("name") or host).strip()
    otp_code = (form.get("otp_code") or "").strip()

    if not host or not username:
        return None, t("synology.host_username_required"), ""

    try:
        port = int(port_raw)
        if not (1 <= port <= 65535):
            port = 5001
    except (ValueError, TypeError):
        port = 5001

    if password_raw:
        password_enc = encrypt_value(password_raw)
    elif existing and existing.password:
        password_enc = existing.password
    else:
        return None, t("synology.password_required"), ""

    device_id_enc = existing.device_id if existing else ""
    requires_2fa = existing.requires_2fa if existing else False
    warning = ""

    async def _do_login(p: int, extra_params: dict) -> tuple[dict | None, str]:
        """Try login on host:p; on timeout retry once on the same port; on
        network error fall back to port discovery.
        Returns (data, effective_base_url). data=None means unreachable.

        DSM auth.cgi can take >15s under LDAP/AD/2FA policy or on a busy NAS,
        so we use a generous 60s timeout. A single retry covers transient
        timeouts (DSM rate-limiter, brief CPU spike).
        """
        login_params = {
            "api": "SYNO.API.Auth", "version": 6, "method": "login",
            "format": "sid", "account": username,
            "passwd": decrypt_value(password_enc),
            **extra_params,
        }

        async def _attempt(target_port: int) -> dict | None:
            url = f"https://{host}:{target_port}/webapi/auth.cgi"
            # During onboarding the cert isn't pinned yet — TOFU happens
            # after the form succeeds. Accept verify=False here.
            async with httpx.AsyncClient(verify=False, timeout=60) as client:
                resp = await client.get(url, params=login_params)
                return resp.json()

        # Primary attempt
        try:
            return await _attempt(p), f"https://{host}:{p}/webapi"
        except httpx.ReadTimeout as exc:
            logger.warning("_do_login %s:%s primary timed out — retrying once: %s", host, p, exc)
            try:
                return await _attempt(p), f"https://{host}:{p}/webapi"
            except Exception as exc2:
                logger.warning("_do_login %s:%s retry failed: %s: %s", host, p, type(exc2).__name__, exc2)
        except Exception as exc:
            logger.warning("_do_login %s:%s primary attempt failed: %s: %s", host, p, type(exc).__name__, exc)

        # Fall back to port discovery if the primary port wasn't reachable at all.
        discovered = await _discover_https_port(host)
        if discovered and discovered != p:
            try:
                return await _attempt(discovered), f"https://{host}:{discovered}/webapi"
            except Exception as exc:
                logger.warning("_do_login %s:%s discovery-retry failed: %s: %s", host, discovered, type(exc).__name__, exc)
        return None, f"https://{host}:{p}/webapi"

    if otp_code:
        data, base_url = await _do_login(port, {
            "otp_code": otp_code,
            "device_name": "acme-deployer",
            "enable_device_token": "yes",
        })
        if data is None:
            warning = t("synology.unreachable_partial", host=host, port=port)
        else:
            discovered_port = int(base_url.split(":")[2].split("/")[0])
            if discovered_port != port:
                warning = t("synology.port_corrected", old=port, new=discovered_port)
                port = discovered_port
            if not data.get("success"):
                return None, _cred_error_msg(data.get("error", {}).get("code")), ""
            requires_2fa = True
            raw_device_id = data["data"].get("did") or data["data"].get("device_id", "")
            if raw_device_id:
                device_id_enc = encrypt_value(raw_device_id)
            await _syno_logout(base_url, data["data"]["sid"])
    else:
        data, base_url = await _do_login(port, {})
        if data is None:
            warning = t("synology.unreachable_no_otp", host=host, port=port)
        else:
            discovered_port = int(base_url.split(":")[2].split("/")[0])
            if discovered_port != port:
                warning = t("synology.port_corrected", old=port, new=discovered_port)
                port = discovered_port
            if data.get("success"):
                requires_2fa = False
                await _syno_logout(base_url, data["data"]["sid"])
            else:
                code = data.get("error", {}).get("code")
                if code in (403, 406):
                    requires_2fa = True
                    warning = t("synology.otp_required_setup")
                else:
                    return None, _cred_error_msg(code), ""

    nas = SynologyNas(
        id=existing.id if existing else str(uuid.uuid4())[:8],
        name=name,
        host=host,
        port=port,
        username=username,
        password=password_enc,
        device_id=device_id_enc,
        requires_2fa=requires_2fa,
    )
    return nas, "", warning
