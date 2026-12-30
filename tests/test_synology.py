import pytest
import respx
import httpx
from app.targets.synology import SynologyDeployer
from app.config import SynologyTarget as SynoCfg


@pytest.fixture
def syno_cfg():
    return SynoCfg(
        host="nas.example.com", port=5001,
        username="acme-deployer", password="plain-pass",
        device_id="", as_default=False, services=["DSM"]
    )


@respx.mock
@pytest.mark.asyncio
async def test_login_returns_session(syno_cfg, tmp_data_dir):
    respx.post("https://nas.example.com:5001/webapi/auth.cgi").mock(
        return_value=httpx.Response(200, json={
            "success": True,
            "data": {"sid": "test-sid", "synotoken": "test-token", "device_id": "dev-123"}
        })
    )
    target = SynologyDeployer(syno_cfg, "test-cert", "example.com")
    session = await target._login()
    assert session["sid"] == "test-sid"
    assert session["device_id"] == "dev-123"


@respx.mock
@pytest.mark.asyncio
async def test_login_raises_on_failure(syno_cfg, tmp_data_dir):
    respx.post("https://nas.example.com:5001/webapi/auth.cgi").mock(
        return_value=httpx.Response(200, json={"success": False, "error": {"code": 400}})
    )
    target = SynologyDeployer(syno_cfg, "test-cert", "example.com")
    with pytest.raises(Exception, match="Synology login failed"):
        await target._login()


@respx.mock
@pytest.mark.asyncio
async def test_import_timeout_but_cert_landed_is_success(syno_cfg, tmp_data_dir, monkeypatch):
    """DSM restarts nginx on import and often drops the HTTP reply. If the cert
    is actually present afterward, the import must be treated as success rather
    than surfacing an (empty) ReadTimeout."""
    import asyncio
    from app.engine import lego_cert_path, lego_key_path, lego_chain_path
    for p in (lego_cert_path("example.com"), lego_key_path("example.com"),
              lego_chain_path("example.com")):
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_bytes(b"dummy")

    # The import POST is dropped mid-request (nginx restart).
    respx.post("https://nas.example.com:5001/webapi/entry.cgi").mock(
        side_effect=httpx.ReadTimeout("")
    )
    # Verification re-login succeeds and the CRT list shows our cert landed.
    respx.post("https://nas.example.com:5001/webapi/auth.cgi").mock(
        return_value=httpx.Response(200, json={"success": True,
                                               "data": {"sid": "s", "device_id": "d"}})
    )
    respx.get("https://nas.example.com:5001/webapi/entry.cgi").mock(
        return_value=httpx.Response(200, json={"success": True, "data": {"certificates": [
            {"desc": "test-cert", "id": "cert-99"},
        ]}})
    )
    async def _nosleep(*a, **k):
        return None
    monkeypatch.setattr(asyncio, "sleep", _nosleep)

    target = SynologyDeployer(syno_cfg, "test-cert", "example.com")
    cert_id = await target._import_cert({"sid": "s", "device_id": "d"})
    assert cert_id == "cert-99"


@respx.mock
@pytest.mark.asyncio
async def test_import_timeout_and_cert_absent_reraises(syno_cfg, tmp_data_dir, monkeypatch):
    """If the cert is NOT present after a dropped import, it's a real failure."""
    import asyncio
    from app.engine import lego_cert_path, lego_key_path, lego_chain_path
    for p in (lego_cert_path("example.com"), lego_key_path("example.com"),
              lego_chain_path("example.com")):
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_bytes(b"dummy")

    respx.post("https://nas.example.com:5001/webapi/entry.cgi").mock(
        side_effect=httpx.ReadTimeout("")
    )
    respx.post("https://nas.example.com:5001/webapi/auth.cgi").mock(
        return_value=httpx.Response(200, json={"success": True,
                                               "data": {"sid": "s", "device_id": "d"}})
    )
    respx.get("https://nas.example.com:5001/webapi/entry.cgi").mock(
        return_value=httpx.Response(200, json={"success": True, "data": {"certificates": []}})
    )
    async def _nosleep(*a, **k):
        return None
    monkeypatch.setattr(asyncio, "sleep", _nosleep)

    target = SynologyDeployer(syno_cfg, "test-cert", "example.com")
    with pytest.raises(httpx.ReadTimeout):
        await target._import_cert({"sid": "s", "device_id": "d"})


@respx.mock
@pytest.mark.asyncio
async def test_deploy_emits_steps(syno_cfg, tmp_data_dir):
    from app.state import get_engine, create_tables, RenewalRun, RunStep
    from app.steps import StepRecorder
    from app.i18n import load_locale
    from sqlalchemy.orm import Session
    from app.engine import lego_cert_path, lego_key_path, lego_chain_path
    load_locale("it"); create_tables()
    for p in (lego_cert_path("example.com"), lego_key_path("example.com"),
              lego_chain_path("example.com")):
        p.parent.mkdir(parents=True, exist_ok=True); p.write_bytes(b"dummy")

    respx.post("https://nas.example.com:5001/webapi/auth.cgi").mock(
        return_value=httpx.Response(200, json={"success": True,
                                               "data": {"sid": "s", "device_id": "d"}}))
    respx.post("https://nas.example.com:5001/webapi/entry.cgi").mock(
        return_value=httpx.Response(200, json={"success": True, "data": {"id": "cert-1"}}))
    # CRT list for _assign_services
    respx.get("https://nas.example.com:5001/webapi/entry.cgi").mock(
        return_value=httpx.Response(200, json={"success": True, "data": {"certificates": []}}))

    with Session(get_engine()) as db:
        run = RenewalRun(status="running", triggered_by="test")
        db.add(run); db.commit(); db.refresh(run); rid = run.id

    # syno_cfg has services=["DSM"] -> _assign_services runs; force no-op by
    # returning an empty cert list above (no matching service -> no update).
    target = SynologyDeployer(syno_cfg, "test-cert", "example.com")
    await target.deploy(StepRecorder(rid, "test-cert"))

    with Session(get_engine()) as db:
        labels = [s.label for s in db.query(RunStep).filter(RunStep.run_id == rid).all()]
    assert any("login" in l for l in labels)
    assert any("import" in l for l in labels)
