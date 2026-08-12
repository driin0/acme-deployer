import logging

from fastapi import APIRouter, Depends, BackgroundTasks, HTTPException, Request
from app.templating import Jinja2Templates
from app.auth import require_auth

logger = logging.getLogger(__name__)
from app.config import load_config
from app.state import get_engine, RenewalRun, CertificateEvent
from app.engine import get_cert_expiry, lego_cert_path
from app.i18n import t, load_locale
from sqlalchemy.orm import Session
from datetime import datetime, timezone

templates = Jinja2Templates(directory="app/templates")

router = APIRouter(prefix="/api", dependencies=[Depends(require_auth)])


@router.get("/status")
async def status():
    cfg = load_config()
    certs = []
    for cert in cfg.certificates:
        if not cert.domains:
            continue
        expiry = get_cert_expiry(lego_cert_path(cert.domains[0]))
        now = datetime.now(timezone.utc)
        if expiry is None:
            cert_status = "unknown"
        elif expiry < now:
            cert_status = "expired"
        elif (expiry - now).days <= cfg.settings.renewal_threshold_days:
            cert_status = "expiring"
        else:
            cert_status = "valid"
        certs.append({
            "name": cert.name,
            "domains": cert.domains,
            "status": cert_status,
            "expires": expiry.isoformat() if expiry else None,
        })
    return {"certificates": certs}


@router.get("/certificates")
async def list_certificates():
    cfg = load_config()
    return [
        {"name": c.name, "domains": c.domains, "dns_provider": c.dns_provider}
        for c in cfg.certificates
    ]


@router.get("/certificates/{name}")
async def get_certificate(name: str):
    cfg = load_config()
    cert = next((c for c in cfg.certificates if c.name == name), None)
    if not cert:
        raise HTTPException(404, t('err.cert_not_found'))
    expiry = get_cert_expiry(lego_cert_path(cert.domains[0])) if cert.domains else None
    return {
        "name": cert.name,
        "domains": cert.domains,
        "dns_provider": cert.dns_provider,
        "expires": expiry.isoformat() if expiry else None,
    }


@router.post("/renew")
async def renew_all(background_tasks: BackgroundTasks):
    from app.engine import RenewalEngine
    background_tasks.add_task(RenewalEngine().check_and_renew, "api")
    return {"status": "renewal started"}


async def _run_renew_one(name: str, run_id: int, cfg) -> None:
    from app.engine import RenewalEngine
    from app.state import get_engine as _ge, RenewalRun
    from sqlalchemy.orm import Session
    cert = next((c for c in cfg.certificates if c.name == name), None)
    if not cert:
        return
    engine = RenewalEngine(cfg)
    result = await engine._process_cert(
        cert, cfg.settings.renewal_threshold_days, cfg.settings.acme_email, run_id,
        force=True,
    )
    db_engine = _ge()
    with Session(db_engine) as db:
        run = db.get(RenewalRun, run_id)
        if run:
            run.status = result["status"]
            run.finished_at = datetime.now(timezone.utc)
            db.commit()


def _compute_cert_status(cert, cfg, now: datetime) -> tuple[str, datetime | None]:
    """Return (status, expiry) for a single Certificate."""
    primary = cert.domains[0] if cert.domains else ""
    expiry = get_cert_expiry(lego_cert_path(primary)) if primary else None
    if expiry is None:
        return "unknown", None
    if expiry < now:
        return "expired", expiry
    if (expiry - now).days <= cfg.settings.renewal_threshold_days:
        return "expiring", expiry
    return "valid", expiry


def _all_certs_status(cfg) -> list[dict]:
    """Snapshot of every cert's status, used to re-render the dashboard
    stats-grid OOB after a single-cert renewal/deploy completes."""
    now = datetime.now(timezone.utc)
    out = []
    for c in cfg.certificates:
        status, _ = _compute_cert_status(c, cfg, now)
        out.append({"name": c.name, "domains": c.domains, "status": status})
    return out


def _cert_row_html(name: str, cfg, t, run_id: int = 0, polling: bool = False, error_output: str = "", deploy_ok: bool = False) -> str:
    cert_obj = next((c for c in cfg.certificates if c.name == name), None)
    now = datetime.now(timezone.utc)
    if cert_obj:
        row_status, expiry = _compute_cert_status(cert_obj, cfg, now)
    else:
        row_status, expiry = "unknown", None
    if polling:
        row_status = "renewing"
    cert_data = {
        "name": name,
        "domains": cert_obj.domains if cert_obj else [],
        "status": row_status,
        "expires": expiry.strftime("%Y-%m-%d") if expiry else None,
        "poll_run_id": run_id if polling else 0,
    }
    row_html = templates.get_template("partials/cert_row.html").render(
        cert=cert_data, t=t, error_output=error_output, deploy_ok=deploy_ok
    )
    if polling:
        return row_html

    # Final state of an action — OOB-refresh the dashboard's stats-grid so
    # the Valid / Expiring / Total counters update without a page reload.
    stats_html = templates.get_template("partials/stats_grid.html").render(
        certs=_all_certs_status(cfg), t=t, oob=True,
    )
    # And, when the action succeeded, fire a toast OOB. Toasts go to a
    # fixed container outside the table layout so a successful render
    # doesn't leave a phantom empty row behind after the message fades.
    toast_html = ""
    if deploy_ok:
        toast_html = templates.get_template("partials/toast.html").render(
            message=t("cert.deploy_ok"), variant="success",
        )
    return row_html + stats_html + toast_html


@router.post("/renew/{name}")
async def renew_one(name: str, request: Request, background_tasks: BackgroundTasks):
    from app.state import RenewalRun
    from sqlalchemy.orm import Session
    from fastapi.responses import HTMLResponse
    cfg = load_config()
    cert = next((c for c in cfg.certificates if c.name == name), None)
    if not cert:
        raise HTTPException(404, t('err.cert_not_found'))
    load_locale(cfg.settings.language)
    db_engine = get_engine()
    with Session(db_engine) as db:
        run = RenewalRun(status="running", triggered_by="api")
        db.add(run)
        db.commit()
        db.refresh(run)
        run_id = run.id
    background_tasks.add_task(_run_renew_one, name, run_id, cfg)
    return HTMLResponse(
        _cert_row_html(name, cfg, t, run_id=run_id, polling=True)
        + _console_html(run_id=None, oob=True,
                        collapsed_pref=request.cookies.get("console_collapsed"))
    )


@router.get("/renew/{name}/poll/{run_id}")
async def poll_renew(name: str, run_id: int):
    from app.state import RenewalRun, CertificateEvent
    from sqlalchemy.orm import Session
    from fastapi.responses import HTMLResponse
    cfg = load_config()
    load_locale(cfg.settings.language)
    db_engine = get_engine()
    error_output = ""
    with Session(db_engine) as db:
        run = db.get(RenewalRun, run_id)
        if run and run.status == "running":
            return HTMLResponse(_cert_row_html(name, cfg, t, run_id=run_id, polling=True))
        if run:
            event = (
                db.query(CertificateEvent)
                .filter(CertificateEvent.run_id == run_id, CertificateEvent.cert_name == name)
                .first()
            )
            if event and event.status == "failed":
                error_output = event.message or ""
    return HTMLResponse(_cert_row_html(name, cfg, t, polling=False, error_output=error_output))


@router.post("/deploy/{name}")
async def deploy_one(name: str, request: Request, background_tasks: BackgroundTasks):
    from fastapi.responses import HTMLResponse
    cfg = load_config()
    load_locale(cfg.settings.language)
    cert = next((c for c in cfg.certificates if c.name == name), None)
    if not cert:
        raise HTTPException(404, t('err.cert_not_found'))

    primary_domain = cert.domains[0] if cert.domains else ""
    cert_path = lego_cert_path(primary_domain)
    expiry = get_cert_expiry(cert_path)
    now = datetime.now(timezone.utc)

    if expiry is None or expiry <= now:
        # Cert missing or expired — fall back to full renewal with polling
        with Session(get_engine()) as db:
            run = RenewalRun(status="running", triggered_by="api")
            db.add(run)
            db.commit()
            db.refresh(run)
            run_id = run.id
        background_tasks.add_task(_run_renew_one, name, run_id, cfg)
        return HTMLResponse(_cert_row_html(name, cfg, t, run_id=run_id, polling=True))

    from app.steps import StepRecorder
    db_engine = get_engine()
    with Session(db_engine) as db:
        run = RenewalRun(status="running", triggered_by="deploy")
        db.add(run); db.commit(); db.refresh(run)
        run_id = run.id
    recorder = StepRecorder(run_id, cert.name)

    errors = []
    for target in cert.targets:
        if target.type == "synology":
            from app.targets.synology import SynologyDeployer
            deployer = SynologyDeployer(target, cert.name, primary_domain)
            try:
                await deployer.deploy(recorder)
                logger.info("deploy-only %s to Synology %s ok", cert.name, deployer.nas.host)
            except Exception as e:
                msg = f"Synology {deployer.nas.host}: {type(e).__name__}: {e}".rstrip(": ")
                logger.error("deploy-only error: %s", msg, exc_info=True)
                errors.append(msg)
        elif target.type == "fortinet":
            from app.targets.fortinet import FortinetDeployer
            deployer = FortinetDeployer(target, cert.name, primary_domain)
            try:
                await deployer.deploy(recorder)
                logger.info("deploy-only %s to Fortinet %s ok", cert.name, target.device_id)
            except Exception as e:
                msg = f"Fortinet {target.device_id}: {e}"
                logger.error("deploy-only error: %s", msg, exc_info=True)
                errors.append(msg)

    with Session(db_engine) as db:
        run = db.get(RenewalRun, run_id)
        if run:
            run.status = "failed" if errors else "success"
            run.finished_at = datetime.now(timezone.utc)
            db.commit()
    error_output = "\n".join(errors) if errors else ""
    return HTMLResponse(
        _cert_row_html(name, cfg, t, polling=False, error_output=error_output, deploy_ok=not bool(errors))
        + _console_html(run_id=None, oob=True,
                        collapsed_pref=request.cookies.get("console_collapsed"))
    )


_GLYPH = {"ok": "✓", "failed": "✗", "running": "▸", "skipped": "⃠"}


def _step_view(s) -> dict:
    dur = ""
    if s.finished_at and s.started_at:
        secs = int((s.finished_at - s.started_at).total_seconds())
        if secs >= 1:
            dur = f"{secs}s"
    return {
        "glyph": _GLYPH.get(s.status, "•"),
        "time": s.started_at.strftime("%H:%M:%S") if s.started_at else "",
        "label": s.label, "detail": s.detail, "status": s.status, "duration": dur,
    }


def _console_html(run_id: int | None, oob: bool = False,
                  collapsed_pref: str | None = None) -> str:
    from app.state import RunStep
    db_engine = get_engine()
    with Session(db_engine) as db:
        pinned = run_id is not None
        if pinned:
            run = db.get(RenewalRun, run_id)
        else:
            run = (db.query(RenewalRun).filter(RenewalRun.status == "running")
                     .order_by(RenewalRun.started_at.desc()).first()
                   or db.query(RenewalRun).order_by(RenewalRun.started_at.desc()).first())
        steps, cert_names = [], []
        if run:
            rows = db.query(RunStep).filter(RunStep.run_id == run.id).order_by(RunStep.id).all()
            steps = [_step_view(s) for s in rows]
            cert_names = sorted({s.cert_name for s in rows})
        run_data = None
        active = False
        if run:
            active = run.status == "running"
            run_data = {"id": run.id, "triggered_by": run.triggered_by, "status": run.status}
    if pinned:
        poll = None
    elif active:
        poll = "every 1500ms"
    else:
        poll = "every 5s"
    head_status = "running" if active else (run_data["status"] if run_data else "idle")
    # Collapse is decided server-side so it survives every polling swap (the
    # dock element is replaced on each poll — reapplying the class client-side
    # races and makes a collapsed dock pop back open). An explicit user choice
    # (cookie "1"/"0") always wins; with no choice, auto-expand only while a
    # run is active or when a specific run was opened from history.
    if collapsed_pref == "1":
        collapsed = True
    elif collapsed_pref == "0":
        collapsed = False
    else:
        collapsed = not (active or pinned)
    return templates.get_template("partials/console.html").render(
        t=t, run=run_data, steps=steps, cert_names=cert_names,
        poll=poll, pinned=pinned, head_status=head_status, oob=oob,
        collapsed=collapsed,
    )


@router.get("/console")
async def console(request: Request, run_id: int | None = None):
    from fastapi.responses import HTMLResponse
    cfg = load_config(); load_locale(cfg.settings.language)
    pref = request.cookies.get("console_collapsed")
    return HTMLResponse(_console_html(run_id, collapsed_pref=pref))


@router.get("/runs")
async def list_runs():
    with Session(get_engine()) as db:
        runs = db.query(RenewalRun).order_by(RenewalRun.started_at.desc()).limit(50).all()
        return [
            {
                "id": r.id,
                "started_at": r.started_at.isoformat() if r.started_at else None,
                "status": r.status,
                "triggered_by": r.triggered_by,
            }
            for r in runs
        ]


@router.get("/runs/{run_id}")
async def get_run(run_id: int):
    with Session(get_engine()) as db:
        run = db.get(RenewalRun, run_id)
        if not run:
            raise HTTPException(404, t('err.run_not_found'))
        events = [
            {"cert_name": e.cert_name, "status": e.status, "message": e.message}
            for e in run.events
        ]
        return {
            "id": run.id,
            "status": run.status,
            "triggered_by": run.triggered_by,
            "started_at": run.started_at.isoformat() if run.started_at else None,
            "finished_at": run.finished_at.isoformat() if run.finished_at else None,
            "events": events,
        }
