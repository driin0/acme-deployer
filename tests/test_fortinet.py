import pytest
import respx
import httpx
from unittest.mock import patch


@respx.mock
@pytest.mark.asyncio
async def test_fortinet_deploy_emits_import_step(tmp_data_dir):
    from sqlalchemy.orm import Session
    from app.state import get_engine, create_tables, RenewalRun, RunStep
    from app.steps import StepRecorder
    from app.i18n import load_locale
    from app.config import AppConfig, FortinetDevice, FortinetTarget, encrypt_value
    from app.targets.fortinet import FortinetDeployer
    from app.engine import lego_cert_path, lego_key_path
    load_locale("it"); create_tables()

    # _import_cert reads the leaf cert + key (no chain for Fortinet).
    for p in (lego_cert_path("example.com"), lego_key_path("example.com")):
        p.parent.mkdir(parents=True, exist_ok=True); p.write_text("PEM")

    dev = FortinetDevice(id="dev1", name="FW", host="fw.example.com", port=443,
                         api_token=encrypt_value("tok"), tls_mode="off")  # 'off' -> no TOFU
    tgt = FortinetTarget(device_id="dev1")
    cfg = AppConfig(fortinet_devices=[dev])

    respx.post("https://fw.example.com:443/api/v2/cmdb/vpn.certificate/local").mock(
        return_value=httpx.Response(200, json={"status": "success"}))

    with Session(get_engine()) as db:
        run = RenewalRun(status="running", triggered_by="test")
        db.add(run); db.commit(); db.refresh(run); rid = run.id

    # FortinetDeployer.__init__ resolves the device via load_config(); patch it.
    with patch("app.targets.fortinet.load_config", return_value=cfg):
        target = FortinetDeployer(tgt, "test-cert", "example.com")
        await target.deploy(StepRecorder(rid, "test-cert"))

    with Session(get_engine()) as db:
        steps = db.query(RunStep).filter(RunStep.run_id == rid).all()
    assert any("import" in s.label and s.status == "ok" for s in steps)
