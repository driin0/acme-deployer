import asyncio
import logging
import os
import re
import subprocess
import tempfile
from pathlib import Path
from datetime import datetime, timezone, timedelta

from app.config import get_lego_path, decrypt_value, AppConfig, Certificate, load_config
from app.i18n import t as _t

logger = logging.getLogger(__name__)

# Module-level mutex serializing renewal runs (scheduler + manual + startup).
# Two parallel `lego` invocations on the same --path corrupt account.json
# and certificates/.
_renewal_lock = asyncio.Lock()

# RFC-compliant DNS hostname regex, with optional "*." wildcard prefix.
# Each label: 1-63 chars, no leading/trailing hyphen.
_DOMAIN_RE = re.compile(
    r"^(\*\.)?(?!-)[a-z0-9-]{1,63}(?<!-)(\.(?!-)[a-z0-9-]{1,63}(?<!-))+$"
)


def _validate_domain(domain: str) -> str:
    """Reject anything that isn't a plain DNS name. Returns the lowercased domain.

    Why: lego_cert_path() builds a filesystem path from this. Without a strict
    check, '../../etc/passwd' or 'foo/bar' would escape the certs directory.
    """
    if not isinstance(domain, str):
        raise ValueError("invalid domain (not a string)")
    d = domain.strip().lower()
    if not _DOMAIN_RE.match(d):
        raise ValueError(f"invalid domain: {domain!r}")
    return d


def _resolve_dns_env(cert: "Certificate", cfg: "AppConfig") -> dict[str, str]:
    """Return DNS env vars for a cert: from referenced credential or inline dns_env."""
    if not cert.dns_credential_id:
        return cert.dns_env

    cred = next((c for c in cfg.dns_provider_credentials if c.id == cert.dns_credential_id), None)
    if cred:
        return cred.credentials

    az = next((c for c in cfg.azure_dns_credentials if c.id == cert.dns_credential_id), None)
    if az:
        return {
            "AZURE_CLIENT_ID": az.client_id,
            "AZURE_TENANT_ID": az.tenant_id,
            "AZURE_SUBSCRIPTION_ID": az.subscription_id,
            "AZURE_CLIENT_CERTIFICATE_PATH": az.pfx_path,
        }

    return cert.dns_env


def _resolve_account_file(cert: "Certificate", cfg: "AppConfig") -> str:
    """The decrypted account file of the credential a cert references, or "".

    Resolved here, beside _resolve_dns_env, rather than inside run_lego:
    run_lego is handed everything it needs and never loads config itself.
    """
    if not cert.dns_credential_id:
        return ""
    cred = next((c for c in cfg.dns_provider_credentials
                 if c.id == cert.dns_credential_id), None)
    return decrypt_value(cred.account_file) if cred and cred.account_file else ""


def _safe_cert_filename(domain: str) -> str:
    return _validate_domain(domain).replace("*.", "_.")


def lego_cert_path(domain: str) -> Path:
    return get_lego_path() / "certificates" / f"{_safe_cert_filename(domain)}.crt"


def lego_key_path(domain: str) -> Path:
    return get_lego_path() / "certificates" / f"{_safe_cert_filename(domain)}.key"


def lego_chain_path(domain: str) -> Path:
    return get_lego_path() / "certificates" / f"{_safe_cert_filename(domain)}.issuer.crt"


def reap_orphan_renewal_runs(stale_after_minutes: int = 60) -> int:
    """Mark RenewalRun rows stuck in 'running' for too long as 'failed'.

    Called at startup to recover from container kills mid-renewal.
    Returns the number of rows reaped.
    """
    from sqlalchemy.orm import Session
    from app.state import RenewalRun, RunStep, get_engine as get_db_engine

    cutoff = datetime.now(timezone.utc) - timedelta(minutes=stale_after_minutes)
    reaped = 0
    with Session(get_db_engine()) as db:
        stale = db.query(RenewalRun).filter(
            RenewalRun.status == "running",
            RenewalRun.started_at < cutoff,
        ).all()
        for run in stale:
            run.status = "failed"
            run.finished_at = datetime.now(timezone.utc)
            db.query(RunStep).filter(
                RunStep.run_id == run.id, RunStep.status == "running"
            ).update({"status": "failed", "finished_at": datetime.now(timezone.utc)})
            reaped += 1
        db.commit()
    return reaped


def get_cert_expiry(cert_path: Path) -> datetime | None:
    if not cert_path.exists():
        return None
    from cryptography import x509
    cert = x509.load_pem_x509_certificate(cert_path.read_bytes())
    return cert.not_valid_after_utc


def run_lego(
    domains: list[str],
    email: str,
    dns_provider: str,
    dns_env: dict[str, str],
    action: str = "run",
    force: bool = False,
    account_file: str = "",
) -> tuple[bool, str]:
    # lego v5 restructured the CLI: `run` is the single get-or-renew command
    # (the standalone `renew` subcommand was removed) and every operational
    # flag moved from global scope onto the `run` subcommand — so they must
    # come *after* `run`. A leading `--accept-tos` (as in lego v4) now errors
    # with "flag provided but not defined". _process_cert already gates on
    # expiry before calling us, so --renew-force makes lego (re)issue
    # unconditionally, replacing the old `renew --days N` threshold trick.
    # `action`/`force` are kept for call-site compatibility but no longer
    # select a subcommand.
    cmd = ["lego", "run", "--accept-tos", "--email", email,
           "--dns", dns_provider, "--path", str(get_lego_path())]
    resolvers = os.environ.get("LEGO_DNS_RESOLVERS", "").strip()
    if resolvers:
        cmd.extend(["--dns.resolvers", resolvers])
    for domain in domains:
        cmd.extend(["--domains", domain])
    # --renew-force: (re)issue unconditionally (the engine already gates on
    #   expiry before calling us).
    # --ari-disable: lego v5 sends an ARI `replaces` field on renewal; Let's
    #   Encrypt rejects it with "403 :: requester account did not request the
    #   certificate being replaced" when the existing cert was issued under a
    #   different ACME account (e.g. imported/migrated certs). We manage
    #   renewal timing ourselves, so ARI adds nothing and only breaks here.
    # --no-random-sleep: lego otherwise sleeps a random delay (up to several
    #   minutes) before renewing, which can exceed the 300s subprocess
    #   timeout below and abort an otherwise-valid renewal.
    cmd.extend(["--renew-force", "--ari-disable", "--no-random-sleep"])

    env = {**os.environ}
    for k, v in dns_env.items():
        env[k] = decrypt_value(v)

    # An uploaded account file is held encrypted in config.yaml and never
    # written to a persistent path: lego needs a real file, so it gets a
    # 0600 temp one that is removed in the finally below — exceptions and
    # the 300s timeout included. It also overrides any configured
    # ACME_DNS_STORAGE_PATH: if a file was uploaded it is the source of
    # truth, and a stale path must not win.
    #
    # Note that lego WOULD write to this file if it had to register an
    # account for a domain the file does not cover, and that write is
    # discarded with the temp file. That cannot happen against a server that
    # does not expose acme-dns' /register: lego fails loudly instead of
    # silently losing state. This is the intended behaviour, not a
    # limitation to remove.
    tmp_account = None
    if account_file:
        fd, tmp_account = tempfile.mkstemp(prefix="acmedns-", suffix=".json")
        with os.fdopen(fd, "w") as fh:
            fh.write(account_file)
        os.chmod(tmp_account, 0o600)
        env["ACME_DNS_STORAGE_PATH"] = tmp_account

    logger.info("lego cmd: %s", " ".join(cmd))
    try:
        result = subprocess.run(cmd, capture_output=True, text=True, env=env, timeout=300)
        output = result.stdout + result.stderr
        # 500, matching what _process_cert stores on the CertificateEvent:
        # lego's first 200 characters are the "Obtaining bundled SAN
        # certificate" banner and the solver line, so a failure was cut off
        # exactly where its reason began.
        logger.info("lego exit=%s output=%s", result.returncode, output[:500])
        return result.returncode == 0, output
    except subprocess.TimeoutExpired:
        logger.error("lego timed out after 300s")
        return False, "lego process timed out after 300 seconds"
    finally:
        if tmp_account:
            try:
                os.unlink(tmp_account)
            except OSError:
                logger.warning("could not remove %s", tmp_account)


class RenewalEngine:
    def __init__(self, config: AppConfig | None = None):
        self.config = config or load_config()
        from app.state import create_tables
        create_tables()

    async def check_and_renew(self, triggered_by: str = "scheduler") -> list[dict]:
        async with _renewal_lock:
            return await self._check_and_renew_locked(triggered_by)

    async def _check_and_renew_locked(self, triggered_by: str) -> list[dict]:
        cfg = self.config
        from app.state import get_engine as get_db_engine, RenewalRun, CertificateEvent
        from sqlalchemy.orm import Session

        db_engine = get_db_engine()

        with Session(db_engine) as db:
            run = RenewalRun(status="running", triggered_by=triggered_by)
            db.add(run)
            db.commit()
            db.refresh(run)
            run_id = run.id

        results = []
        for cert in cfg.certificates:
            result = await self._process_cert(
                cert, cfg.settings.renewal_threshold_days,
                cfg.settings.acme_email, run_id
            )
            results.append(result)

        final_status = "success"
        if any(r["status"] == "failed" for r in results):
            final_status = "failed" if all(r["status"] == "failed" for r in results) else "partial"

        with Session(db_engine) as db:
            run = db.get(RenewalRun, run_id)
            run.status = final_status
            run.finished_at = datetime.now(timezone.utc)
            db.commit()

        if any(r["status"] == "renewed" for r in results):
            self._notify(results, cfg)
            try:
                from app.backup.sharepoint import run_backup
                run_backup()
            except Exception:
                logger.exception("backup failed")

        return results

    async def _process_cert(
        self, cert: Certificate, threshold_days: int, email: str, run_id: int,
        force: bool = False,
    ) -> dict:
        from app.state import get_engine as get_db_engine, CertificateEvent
        from sqlalchemy.orm import Session

        db_engine = get_db_engine()
        from app.steps import StepRecorder
        recorder = StepRecorder(run_id, cert.name)

        cert_file = lego_cert_path(cert.domains[0])
        expiry = get_cert_expiry(cert_file)
        now = datetime.now(timezone.utc)
        needs_renewal = expiry is None or expiry - now < timedelta(days=threshold_days)

        if not needs_renewal and not force:
            recorder.step("renew", _t("step.renew")).skip(
                _t("step.renew.skipped", date=expiry.strftime("%Y-%m-%d") if expiry else "—"))
            with Session(db_engine) as db:
                db.add(CertificateEvent(
                    run_id=run_id, cert_name=cert.name,
                    status="skipped", message=f"Expires {expiry}"
                ))
                db.commit()
            return {"cert": cert.name, "status": "skipped"}

        import asyncio
        dns_env = _resolve_dns_env(cert, self.config)
        account_file = _resolve_account_file(cert, self.config)
        renew_step = recorder.step(
            "renew", _t("step.renew"),
            detail=_t("step.renew.detail", provider=cert.dns_provider),
        )
        success, output = await asyncio.to_thread(
            run_lego, cert.domains, email, cert.dns_provider, dns_env, "run", force,
            account_file=account_file,
        )
        if success:
            renew_step.ok()
        else:
            renew_step.fail(_t("step.renew.failed"))
        status = "renewed" if success else "failed"

        with Session(db_engine) as db:
            db.add(CertificateEvent(
                run_id=run_id, cert_name=cert.name,
                status=status, message=output[:500],
                renewed_at=now if success else None
            ))
            db.commit()

        deploy_errors = []
        if success:
            try:
                await self._deploy_targets(cert, deploy_errors, recorder)
            except Exception as e:
                logger.exception("deploy failed for cert %s", cert.name)
                deploy_errors.append(str(e))

        return {"cert": cert.name, "status": status, "output": output, "deploy_errors": deploy_errors}

    async def _deploy_targets(self, cert: Certificate, errors: list, recorder=None) -> None:
        from app.steps import NullStepRecorder
        recorder = recorder or NullStepRecorder()
        for target in cert.targets:
            if target.type == "synology":
                from app.targets.synology import SynologyDeployer
                deployer = SynologyDeployer(target, cert.name, cert.domains[0])
                try:
                    await deployer.deploy(recorder)
                    logger.info("deployed %s to Synology %s", cert.name, deployer.nas.host)
                except Exception as e:
                    msg = f"Synology {deployer.nas.host}: {type(e).__name__}: {e}".rstrip(": ")
                    logger.error("deploy error: %s", msg, exc_info=True)
                    errors.append(msg)
            elif target.type == "fortinet":
                from app.targets.fortinet import FortinetDeployer
                deployer = FortinetDeployer(target, cert.name, cert.domains[0])
                try:
                    await deployer.deploy(recorder)
                    logger.info("deployed %s to Fortinet device %s", cert.name, target.device_id)
                except Exception as e:
                    msg = f"Fortinet {target.device_id}: {e}"
                    logger.error("deploy error: %s", msg, exc_info=True)
                    errors.append(msg)

    def _notify(self, results: list[dict], cfg: AppConfig) -> None:
        from app.notifiers.base import NotificationPayload, dispatch_notifiers
        payload = NotificationPayload(results=results, config=cfg)
        dispatch_notifiers(payload, cfg)
