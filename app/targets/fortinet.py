"""Deploy a renewed cert to a FortiGate appliance via the FortiOS REST API.

Auth: long-lived API token (System -> Administrators -> REST API admin).
The token is sent as `Authorization: Bearer <token>` on every request.

Operations:
  1. Import the leaf cert + private key into the device's local certificate
     store (POST /api/v2/monitor/vpn-certificate/local/import).
  2. Optionally bind the new cert to:
       - the admin GUI (PUT /api/v2/cmdb/system/global { "admin-server-cert": ... })
       - the SSL-VPN listener (PUT /api/v2/cmdb/vpn.ssl/settings { "servercert": ... })

Cert naming: `acme-<cert_name>-YYYYMMDD-HHMMSS` so each upload is
a fresh entry; the previous one stays in the cmdb until the operator
trims it. We don't auto-delete because other policies (SSL inspection,
explicit references) may still point at the previous cert.
"""
from __future__ import annotations

import hashlib
import logging
from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Literal

import httpx

from app.config import FortinetDevice, FortinetTarget, decrypt_value, load_config
from app.fortinet.tls import (
    add_pinned, ensure_pinned, fortinet_verify, settle_pinned,
)
from app.i18n import t
from app.steps import NullStepRecorder
from app.targets.base import DeployTarget

logger = logging.getLogger(__name__)


@dataclass
class TestResult:
    """Structured result of a Fortinet connection probe.

    `severity` drives the rendering color: 'ok' (green), 'warn' (amber, for
    fixable misconfigurations like wrong TLS mode or revoked token), 'err'
    (red, for hard failures like unreachable host).
    """
    ok: bool
    severity: Literal["ok", "warn", "err"]
    title: str
    detail: str | None = None
    suggestion: str | None = None

    @property
    def message(self) -> str:
        """Flattened single-line form (used in tests / logs / fallback)."""
        parts = [self.title]
        if self.detail:
            parts.append(self.detail)
        if self.suggestion:
            parts.append(self.suggestion)
        return " — ".join(parts)


def _resolve_device(cfg: FortinetTarget) -> FortinetDevice:
    if not cfg.device_id:
        raise ValueError("FortinetTarget without device_id")
    app_cfg = load_config()
    dev = next((d for d in app_cfg.fortinet_devices if d.id == cfg.device_id), None)
    if dev is None:
        raise ValueError(f"Saved Fortinet device {cfg.device_id!r} not found in config")
    return dev


def _client(device: FortinetDevice, timeout: float = 30.0) -> httpx.AsyncClient:
    headers = {
        "Authorization": f"Bearer {decrypt_value(device.api_token)}",
        "Content-Type": "application/json",
    }
    return httpx.AsyncClient(
        verify=fortinet_verify(device.tls_mode, device.id, device.host),
        timeout=timeout,
        headers=headers,
    )


def _params(device: FortinetDevice) -> dict[str, str]:
    """Common query params: vdom selection."""
    return {"vdom": device.vdom} if device.vdom else {}


# FortiOS cuts longer certificate names without an error.
_CERTNAME_MAX = 35


def _certname(cert_name: str, now: datetime) -> str:
    """Name for one upload, with the timestamp always whole.

    A cert name that does not fit is shortened and given a short hash, so two
    names sharing a beginning stay distinct.
    """
    suffix = now.strftime("-%Y%m%d-%H%M%S")
    room = _CERTNAME_MAX - len("acme-") - len(suffix)
    if len(cert_name) > room:
        digest = hashlib.sha256(cert_name.encode()).hexdigest()[:4]
        cert_name = f"{cert_name[:room - 5]}-{digest}"
    return f"acme-{cert_name}{suffix}"


class FortinetDeployer(DeployTarget):
    def __init__(self, cfg: FortinetTarget, cert_name: str, primary_domain: str):
        self.cfg = cfg
        self.device = _resolve_device(cfg)
        self.cert_name = cert_name
        self.primary_domain = primary_domain
        self.base_url = f"https://{self.device.host}:{self.device.port}/api/v2"

    async def deploy(self, recorder=None) -> None:
        recorder = recorder or NullStepRecorder()
        host = self.device.host
        # TOFU: pin the leaf cert on first contact so subsequent calls
        # verify against it (no-op for tls_mode in {"system","off"}).
        if self.device.tls_mode == "tofu":
            await ensure_pinned(self.device.id, self.device.host, self.device.port)
        with recorder.step("deploy", t("step.forti.import", host=host)):
            new_certname = await self._import_cert()
        # The admin cert is the one the REST API itself serves: from the switch
        # on, every call meets the new cert, so the pin has to know it already.
        move_pin = self.cfg.as_admin_cert and self.device.tls_mode == "tofu"
        if move_pin:
            from app.engine import lego_cert_path

            cert_pem = lego_cert_path(self.primary_domain).read_text()
            add_pinned(self.device.id, host, cert_pem)
        if self.cfg.as_admin_cert:
            with recorder.step("deploy", t("step.forti.admin", host=host)):
                await self._set_admin_cert(new_certname)
        if self.cfg.as_ssl_vpn_cert:
            with recorder.step("deploy", t("step.forti.sslvpn", host=host)):
                await self._set_ssl_vpn_cert(new_certname)
        if move_pin:
            await settle_pinned(self.device.id, host, self.device.port, cert_pem)
        logger.info(
            "fortinet deploy ok: device=%s certname=%s admin=%s sslvpn=%s",
            self.device.host, new_certname,
            self.cfg.as_admin_cert, self.cfg.as_ssl_vpn_cert,
        )

    # ── REST helpers ─────────────────────────────────────────────────

    async def _import_cert(self) -> str:
        """Create / replace a local certificate via the CMDB endpoint.

        POST /api/v2/cmdb/vpn.certificate/local with {name, certificate,
        private-key, range} works on FortiOS 7.x and accepts PEM directly
        (no PKCS12 conversion needed). If a cert with the same name
        already exists the POST returns non-200 and we PUT to update.
        """
        from app.engine import lego_cert_path, lego_key_path

        cert_pem = lego_cert_path(self.primary_domain).read_text()
        key_pem = lego_key_path(self.primary_domain).read_text()

        certname = _certname(self.cert_name, datetime.now(timezone.utc))

        payload = {
            "name": certname,
            "certificate": cert_pem,
            "private-key": key_pem,
            "range": "vdom" if self.device.vdom else "global",
        }

        async with _client(self.device) as client:
            resp = await client.post(
                f"{self.base_url}/cmdb/vpn.certificate/local",
                params=_params(self.device),
                json=payload,
            )
            if resp.status_code != 200:
                # Treat the most likely cause (name already exists) by
                # falling back to PUT to update the entry in place.
                resp_put = await client.put(
                    f"{self.base_url}/cmdb/vpn.certificate/local/{certname}",
                    params=_params(self.device),
                    json=payload,
                )
                if resp_put.status_code == 200:
                    return certname
                _raise_on_fortigate_error(resp, "cert import")  # surface the original error
        return certname

    async def _set_admin_cert(self, certname: str) -> None:
        async with _client(self.device) as client:
            resp = await client.put(
                f"{self.base_url}/cmdb/system/global",
                params=_params(self.device),
                json={"admin-server-cert": certname},
            )
        _raise_on_fortigate_error(resp, "set admin-server-cert")

    async def _set_ssl_vpn_cert(self, certname: str) -> None:
        async with _client(self.device) as client:
            resp = await client.put(
                f"{self.base_url}/cmdb/vpn.ssl/settings",
                params=_params(self.device),
                json={"servercert": certname},
            )
        _raise_on_fortigate_error(resp, "set ssl-vpn servercert")


def _raise_on_fortigate_error(resp: "httpx.Response", op: str) -> None:
    """Surface FortiOS-shaped errors with the appliance-side status fields,
    not the raw httpx body that includes serial / build noise.

    A typical 424 body looks like:
      {"http_method":"POST","status":"error","http_status":424,
       "vdom":"root","path":"vpn-certificate","name":"local","action":"import",
       "serial":"FGT...","version":"v7.4.11","build":2878}

    The useful bit is status + http_status + a hint based on the path/action.
    """
    if resp.status_code == 200:
        try:
            data = resp.json()
        except Exception:
            return
        status = (data.get("status") or "").lower()
        if status in ("success", ""):
            return
        raise RuntimeError(
            f"FortiGate {op}: appliance returned status={status!r} ({data.get('http_status')})"
        )

    hint = ""
    try:
        data = resp.json()
        path = data.get("path") or ""
        action = data.get("action") or ""
        if resp.status_code == 424 and path == "vpn-certificate":
            hint = (
                " — the appliance refused the certificate payload. Verify "
                "that the cert and private key match and that the API token "
                "profile has write access to vpn-certificate."
            )
        elif resp.status_code == 401:
            hint = " — authentication failed; check the API token."
        elif resp.status_code == 403:
            hint = " — forbidden; the API user's profile lacks permissions on " + (path or "this path")
        elif resp.status_code == 404:
            hint = f" — endpoint not found ({path}/{action}); check FortiOS version compatibility"
        msg = (
            f"FortiGate {op}: HTTP {resp.status_code} "
            f"(path={path}, action={action}){hint}"
        )
    except Exception:
        msg = f"FortiGate {op}: HTTP {resp.status_code} {resp.text[:200].strip()}"
    raise RuntimeError(msg)


def _extract_fortios_version(payload: dict) -> str:
    """Pick the firmware version from a /monitor/system/status response.

    The exact key depends on FortiOS version; older firmwares put it in
    `results.version`, newer ones in `results.version_full` or under
    `results.firmware`. Walk a short list of known paths.
    """
    results = (payload.get("results") or {}) if isinstance(payload, dict) else {}
    candidates = [
        results.get("version"),
        results.get("version_full"),
        (results.get("firmware") or {}).get("version") if isinstance(results.get("firmware"), dict) else None,
        payload.get("version"),
        payload.get("build"),
    ]
    for v in candidates:
        if v:
            return str(v)
    return ""


def _friendly_connect_error(exc: Exception, device: FortinetDevice) -> TestResult:
    """Translate raw httpx/ssl exception messages into a structured TestResult.

    Splits each diagnostic into title (what), detail (why), suggestion
    (what to do). Severity is 'warn' when the operator can fix it from the
    edit form (e.g. wrong tls_mode), 'err' for true network failures.
    """
    msg = str(exc).lower()
    cls = type(exc).__name__

    if "certificate_verify_failed" in msg or "ssl: certificate" in msg:
        if device.tls_mode == "system" and "has expired" in msg:
            return TestResult(
                ok=False, severity="warn",
                title=t('fortinet.diag.tls_verify_failed'),
                detail=t('fortinet.diag.tls_expired'),
                suggestion=t('fortinet.diag.tls_expired_use_tofu'),
            )
        if device.tls_mode == "system":
            return TestResult(
                ok=False, severity="warn",
                title=t('fortinet.diag.tls_verify_failed'),
                detail=t('fortinet.diag.tls_not_trusted'),
                suggestion=t('fortinet.diag.tls_switch_tofu'),
            )
        if device.tls_mode == "tofu":
            return TestResult(
                ok=False, severity="err",
                title=t('fortinet.diag.pin_mismatch'),
                detail=t('fortinet.diag.pin_changed'),
                suggestion=t('fortinet.diag.pin_readd'),
            )
        return TestResult(ok=False, severity="err", title=t('fortinet.diag.tls_verify_failed'))

    if "name or service not known" in msg or "could not resolve" in msg \
       or "nodename nor servname" in msg or "name resolution" in msg:
        return TestResult(
            ok=False, severity="err",
            title=t('fortinet.diag.cannot_resolve', host=device.host),
            suggestion=t('fortinet.diag.check_hostname'),
        )

    if "connection refused" in msg:
        return TestResult(
            ok=False, severity="err",
            title=t('fortinet.diag.conn_refused', host=device.host, port=device.port),
            suggestion=t('fortinet.diag.wrong_port'),
        )

    if "no route to host" in msg or "network is unreachable" in msg:
        return TestResult(
            ok=False, severity="err",
            title=t('fortinet.diag.no_route', host=device.host),
            suggestion=t('fortinet.diag.check_network'),
        )

    if "timed out" in msg or "timeout" in cls.lower():
        return TestResult(
            ok=False, severity="err",
            title=t('fortinet.diag.timeout', host=device.host, port=device.port),
            suggestion=t('fortinet.diag.no_response'),
        )

    # Last resort: keep the message short and drop the C-level location info
    raw = str(exc).split("\n")[0]
    raw = raw.replace("(_ssl.c:1010)", "").strip()
    if len(raw) > 140:
        raw = raw[:137] + "…"
    return TestResult(
        ok=False, severity="err",
        title=f"Unreachable ({cls})",
        detail=raw or None,
    )


async def fortinet_test_connection(device: FortinetDevice) -> TestResult:
    """Lightweight reachability/auth probe used by the device form.

    GET /api/v2/monitor/system/status returns basic device info and
    requires a valid token, so a 200 confirms both reachability and auth.
    Pins the leaf cert (TOFU) on first contact when tls_mode='tofu'.
    """
    if device.tls_mode == "tofu":
        await ensure_pinned(device.id, device.host, device.port)

    url = f"https://{device.host}:{device.port}/api/v2/monitor/system/status"
    try:
        async with _client(device, timeout=10) as client:
            resp = await client.get(url, params=_params(device))
    except Exception as exc:
        return _friendly_connect_error(exc, device)
    if resp.status_code == 401:
        return TestResult(
            ok=False, severity="warn",
            title=t('fortinet.diag.auth_failed'),
            detail=t('fortinet.diag.token_rejected'),
            suggestion=t('fortinet.diag.token_regenerate'),
        )
    if resp.status_code == 403:
        return TestResult(
            ok=False, severity="warn",
            title=t('fortinet.diag.forbidden'),
            detail=t('fortinet.diag.profile_permissions'),
            suggestion=t('fortinet.diag.profile_set_rw'),
        )
    if resp.status_code != 200:
        snippet = resp.text[:140].strip()
        return TestResult(
            ok=False, severity="err",
            title=t('fortinet.diag.http_status', status=resp.status_code),
            detail=snippet or None,
        )
    try:
        data = resp.json()
        results = data.get("results", {}) or {}
        hostname = (
            results.get("hostname")
            or results.get("system_name")
            or data.get("hostname")
            or device.host
        )
        version = _extract_fortios_version(data)
        detail = f"FortiOS {version}" if version else None
        return TestResult(
            ok=True, severity="ok",
            title=f"Connected to {hostname}",
            detail=detail,
        )
    except Exception:
        return TestResult(ok=True, severity="ok", title="Connected")
