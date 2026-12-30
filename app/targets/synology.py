import json
import logging
import time

import httpx

from app.config import SynologyNas, SynologyTarget as SynoCfg, decrypt_value, encrypt_value
from app.i18n import t
from app.steps import NullStepRecorder
from app.synology.tls import ensure_pinned, synology_client
from app.targets.base import DeployTarget

logger = logging.getLogger(__name__)

# Importing a cert makes DSM restart nginx and reload every service bound to
# the (default) cert, which drops the in-flight HTTP connection before it can
# reply. Waiting the full response timeout on that dead connection wastes ~60s;
# instead we bound the POST briefly and then poll for the cert to reappear, so
# the visible time tracks the NAS's real work rather than a fixed timeout.
_IMPORT_POST_TIMEOUT = 20    # seconds to wait for the import POST reply
_IMPORT_POLL_ATTEMPTS = 20   # verify polls after a dropped connection
_IMPORT_POLL_DELAY = 2.0     # seconds between verify polls


def _resolve_nas(cfg: SynoCfg) -> SynologyNas:
    """Return a SynologyNas populated from either the global NAS list or inline fields."""
    if cfg.nas_id:
        from app.config import load_config
        app_cfg = load_config()
        nas = next((n for n in app_cfg.synology_nas if n.id == cfg.nas_id), None)
        if nas is None:
            raise ValueError(f"Saved NAS '{cfg.nas_id}' not found in config")
        return nas
    # backward compat: build a NAS object from inline fields
    return SynologyNas(
        id="",
        name=cfg.host,
        host=cfg.host,
        port=cfg.port,
        username=cfg.username,
        password=cfg.password,
        device_id=cfg.device_id,
    )


class SynologyDeployer(DeployTarget):
    def __init__(self, cfg: SynoCfg, cert_name: str, primary_domain: str):
        self.cfg = cfg
        self.nas = _resolve_nas(cfg)
        self.cert_name = cert_name
        self.primary_domain = primary_domain
        self.base_url = f"https://{self.nas.host}:{self.nas.port}/webapi"

    async def deploy(self, recorder=None) -> None:
        recorder = recorder or NullStepRecorder()
        host = self.nas.host
        # TOFU: pin the DSM cert on first contact, verify against it thereafter.
        await ensure_pinned(self.nas.id, self.nas.host, self.nas.port)
        with recorder.step("deploy", t("step.syno.login", host=host)):
            session = await self._login()
        await self._save_device_id(session["device_id"])
        dsm_cert_id = self._get_saved_cert_id()
        with recorder.step("deploy", t("step.syno.import", host=host)) as s:
            new_id = await self._import_cert(session, dsm_cert_id, step=s)
        self._save_cert_id(new_id)
        if self.cfg.services:
            with recorder.step("deploy", t("step.syno.services", host=host)):
                await self._assign_services(session, new_id)
        await self._logout(session["sid"])

    async def _login(self) -> dict:
        # POST body, never the query string: URLs end up in logs.
        params = {
            "api": "SYNO.API.Auth", "version": 6, "method": "login",
            "format": "sid", "account": self.nas.username,
            "passwd": decrypt_value(self.nas.password),
        }
        if self.nas.device_id:
            params["device_id"] = decrypt_value(self.nas.device_id)
            params["device_name"] = "acme-deployer"
        async with synology_client(self.nas.id, self.nas.host, self.nas.port, timeout=30) as client:
            resp = await client.post(f"{self.base_url}/auth.cgi", data=params)
            data = resp.json()
        if not data.get("success"):
            raise Exception(f"Synology login failed: code={data.get('error', {}).get('code')} response={data}")
        logger.info("synology login ok host=%s", self.nas.host)
        return {
            "sid": data["data"]["sid"],
            # DSM 7 returns device token as "did"; older versions used "device_id"
            "device_id": data["data"].get("did") or data["data"].get("device_id", ""),
        }

    async def _import_cert(self, session: dict, existing_id: str = "", step=None) -> str:
        from app.engine import lego_cert_path, lego_key_path, lego_chain_path
        key_path = lego_key_path(self.primary_domain)
        cert_path = lego_cert_path(self.primary_domain)
        chain_path = lego_chain_path(self.primary_domain)
        files = {
            "key": ("key.pem", key_path.read_bytes(), "application/octet-stream"),
            "cert": ("cert.pem", cert_path.read_bytes(), "application/octet-stream"),
            "inter_cert": ("chain.pem", chain_path.read_bytes(), "application/octet-stream"),
        }
        params = {
            "api": "SYNO.Core.Certificate", "method": "import", "version": 1,
            "_sid": session["sid"],
        }
        form = {"desc": self.cert_name}
        if self.cfg.as_default:
            form["as_default"] = "true"
        async def _post(form_data: dict) -> dict:
            async with synology_client(self.nas.id, self.nas.host, self.nas.port,
                                       timeout=_IMPORT_POST_TIMEOUT) as client:
                r = await client.post(
                    f"{self.base_url}/entry.cgi", params=params, data=form_data, files=files,
                )
                return r.json()

        async def _import_once(form_data: dict) -> dict:
            # DSM restarts nginx + reloads every bound service on import, which
            # drops the in-flight connection before it replies. Rather than
            # block on that dead connection, bound the POST briefly and then
            # poll for the cert to reappear — the visible time then tracks the
            # NAS's real work instead of a fixed timeout ceiling.
            t0 = time.monotonic()
            try:
                result = await _post(form_data)
                logger.info("synology import to %s: replied in %.1fs (no restart drop)",
                            self.nas.host, time.monotonic() - t0)
                return result
            except (httpx.ReadTimeout, httpx.WriteTimeout, httpx.RemoteProtocolError) as exc:
                logger.warning(
                    "synology import to %s: connection dropped after %.1fs (%s); "
                    "polling for the cert to reappear",
                    self.nas.host, time.monotonic() - t0, type(exc).__name__,
                )
                if step is not None:
                    step.detail(t("step.syno.import.waiting"))
                cid = await self._find_cert_id_by_desc(started_at=t0)
                if cid is not None:
                    logger.info(
                        "synology import to %s: cert %r confirmed present %.1fs after POST start",
                        self.nas.host, self.cert_name, time.monotonic() - t0,
                    )
                    return {"success": True, "data": {"id": cid}}
                raise

        if existing_id:
            form["id"] = existing_id
            result = await _import_once(form)
            if not result.get("success"):
                # Stale cert ID — DSM no longer has it; retry as new import
                logger.warning("cert ID %r not found on DSM, retrying as new import", existing_id)
                form.pop("id")
                result = await _import_once(form)
        else:
            result = await _import_once(form)

        if not result.get("success"):
            raise Exception(f"Certificate import failed: code={result.get('error', {}).get('code')} response={result}")
        return result["data"].get("id", existing_id)

    async def _find_cert_id_by_desc(self, attempts: int = _IMPORT_POLL_ATTEMPTS,
                                    delay: float = _IMPORT_POLL_DELAY,
                                    started_at: float | None = None) -> str | None:
        """DSM id of the cert whose description matches self.cert_name, else None.

        Used to confirm an import whose HTTP reply was lost to the post-import
        nginx restart. Polls (logging in each round, retrying while the web
        server is still down) until the cert appears, and logs how long that
        actually took — measured from the POST start when `started_at` is given.
        """
        import asyncio
        ref = started_at if started_at is not None else time.monotonic()
        for _ in range(attempts):
            await asyncio.sleep(delay)
            try:
                session = await self._login()
            except Exception:
                logger.debug("synology %s: web server not back yet at %.1fs",
                             self.nas.host, time.monotonic() - ref)
                continue  # web server likely still restarting
            try:
                async with synology_client(
                    self.nas.id, self.nas.host, self.nas.port, timeout=20
                ) as client:
                    resp = await client.get(
                        f"{self.base_url}/entry.cgi",
                        params={"api": "SYNO.Core.Certificate.CRT", "method": "list",
                                "version": 1, "_sid": session["sid"]},
                    )
                    certs = resp.json().get("data", {}).get("certificates", [])
                for cert in certs:
                    if cert.get("desc") == self.cert_name:
                        logger.info("synology %s: cert visible %.1fs after POST start",
                                    self.nas.host, time.monotonic() - ref)
                        return cert.get("id")
            except Exception:
                pass
            finally:
                try:
                    await self._logout(session["sid"])
                except Exception:
                    pass
        return None

    async def _assign_services(self, session: dict, cert_id: str) -> None:
        # Re-login with SynoToken — required for CSRF-protected APIs
        tok_params = {
            "api": "SYNO.API.Auth", "version": 6, "method": "login",
            "format": "sid", "account": self.nas.username,
            "passwd": decrypt_value(self.nas.password),
            "enable_syno_token": "yes",
        }
        if self.nas.device_id:
            tok_params["device_id"] = decrypt_value(self.nas.device_id)
            tok_params["device_name"] = "acme-deployer"
        async with synology_client(self.nas.id, self.nas.host, self.nas.port, timeout=30) as client:
            tok_resp = await client.post(f"{self.base_url}/auth.cgi", data=tok_params)
            tok_data = tok_resp.json()
        if not tok_data.get("success"):
            logger.warning("SynoToken login failed; service assignment skipped: %s", tok_data)
            return
        tok_sid = tok_data["data"]["sid"]
        syno_token = (
            tok_data["data"].get("synotoken")
            or tok_data["data"].get("SynoToken")
            or tok_data["data"].get("syno_token")
            or ""
        )
        headers = {"X-SYNO-TOKEN": syno_token} if syno_token else {}

        try:
            # Build service lookup from CRT list
            async with synology_client(self.nas.id, self.nas.host, self.nas.port, timeout=30) as client:
                resp = await client.get(
                    f"{self.base_url}/entry.cgi",
                    params={"api": "SYNO.Core.Certificate.CRT", "method": "list",
                            "version": 1, "_sid": tok_sid},
                    headers=headers,
                )
                list_data = resp.json()

            if not list_data.get("success"):
                logger.warning("CRT list failed (code=%s); service assignment skipped", list_data.get('error', {}).get('code'))
                return

            # service_index: key -> (svc_obj, old_cert_id)
            service_index: dict[str, tuple[dict, str]] = {}
            for cert in list_data.get("data", {}).get("certificates", []):
                for svc in cert.get("services", []):
                    for key in (svc.get("subscriber"), svc.get("service"), svc.get("display_name")):
                        if key and key not in service_index:
                            service_index[key] = (svc, cert.get("id", ""))

            settings_list = []
            display_names = []
            for svc_name in self.cfg.services:
                entry = service_index.get(svc_name)
                if not entry:
                    logger.warning("service %r not found on %s; skipped", svc_name, self.nas.host)
                    continue
                svc_obj, old_id = entry
                if old_id == cert_id:
                    continue  # already assigned, skip (avoids DSM 6 bug that removes the default service)
                _svc_keys = [
                    "display_name", "display_name_i18n", "isPkg", "owner",
                    "service", "subscriber", "multiple_cert", "user_setable",
                ]
                settings_list.append({
                    "service": {k: svc_obj[k] for k in _svc_keys if k in svc_obj},
                    "old_id": old_id,
                    "id": cert_id,
                })
                display_names.append(svc_obj.get("display_name") or svc_name)

            if not settings_list:
                logger.info("no services to update for %s on %s", self.cert_name, self.nas.host)
                return

            async with synology_client(self.nas.id, self.nas.host, self.nas.port, timeout=30) as client:
                resp = await client.post(
                    f"{self.base_url}/entry.cgi",
                    params={"_sid": tok_sid},
                    data={
                        "api": "SYNO.Core.Certificate.Service",
                        "method": "set",
                        "version": "1",
                        "settings": json.dumps(settings_list, separators=(",", ":")),
                    },
                    headers=headers,
                )
                result = resp.json()
        finally:
            await self._logout(tok_sid)

        if not result.get("success"):
            code = result.get("error", {}).get("code")
            logger.warning("service assignment failed code=%s on %s; verify %r has certificate management privileges (Control Panel -> User -> Edit -> Applications)", code, self.nas.host, self.nas.username)
            return
        err_settings = result.get("data", {}).get("err_settings") or []
        if err_settings:
            failed = [e.get("service", {}).get("display_name") or str(e) for e in err_settings]
            logger.warning("%d service(s) rejected by DSM on %s: %s", len(err_settings), self.nas.host, ', '.join(failed))
        ok_count = len(settings_list) - len(err_settings)
        if ok_count > 0:
            ok_names = [n for n in display_names if n not in failed] if err_settings else display_names
            logger.info("assigned %d service(s) to %s on %s: %s", ok_count, self.cert_name, self.nas.host, ', '.join(ok_names))

    async def _logout(self, sid: str) -> None:
        async with synology_client(self.nas.id, self.nas.host, self.nas.port, timeout=10) as client:
            await client.post(
                f"{self.base_url}/auth.cgi",
                data={"api": "SYNO.API.Auth", "version": 6, "method": "logout", "_sid": sid}
            )

    def _get_saved_cert_id(self) -> str:
        from app.state import get_engine, SynologyCertId
        from sqlalchemy.orm import Session
        with Session(get_engine()) as db:
            row = db.query(SynologyCertId).filter_by(
                cert_name=self.cert_name, host=self.nas.host
            ).first()
            return row.dsm_cert_id if row else ""

    def _save_cert_id(self, cert_id: str) -> None:
        from app.state import get_engine, SynologyCertId
        from sqlalchemy.orm import Session
        from datetime import datetime, timezone
        with Session(get_engine()) as db:
            row = db.query(SynologyCertId).filter_by(
                cert_name=self.cert_name, host=self.nas.host
            ).first()
            if row:
                row.dsm_cert_id = cert_id
                row.updated_at = datetime.now(timezone.utc)
            else:
                db.add(SynologyCertId(
                    cert_name=self.cert_name, host=self.nas.host, dsm_cert_id=cert_id
                ))
            db.commit()

    async def _save_device_id(self, device_id: str) -> None:
        current = decrypt_value(self.nas.device_id) if self.nas.device_id else ""
        if not device_id or device_id == current:
            return
        from app.config import load_config, save_config
        cfg = load_config()
        if self.cfg.nas_id:
            # save to global NAS object
            for nas in cfg.synology_nas:
                if nas.id == self.cfg.nas_id:
                    nas.device_id = encrypt_value(device_id)
        else:
            # backward compat: save inline in cert target (first match only)
            for cert in cfg.certificates:
                for target in cert.targets:
                    if target.type == "synology" and target.host == self.nas.host:
                        target.device_id = encrypt_value(device_id)
                        break
        save_config(cfg)
