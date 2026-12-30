"""Integration tests for app/routers/api.py."""
import pytest
import respx
import httpx
from fastapi.testclient import TestClient
from sqlalchemy.orm import Session


@pytest.fixture
def authed_client(tmp_data_dir):
    from app.auth import hash_password
    from app.main import app
    from app.state import User, create_tables, get_engine
    create_tables()
    with Session(get_engine()) as db:
        db.add(User(username="admin", password_hash=hash_password("a-strong-passphrase"), totp_secret=None))
        db.commit()
    with TestClient(app) as c:
        c.post(
            "/auth/login",
            data={"username": "admin", "password": "a-strong-passphrase"},
            follow_redirects=False,
        )
        yield c


def _seed_cert_and_config(primary_domain: str = "example.com") -> None:
    """Configure a certificate with one Synology target, and drop a
    not-yet-expired cert/key/chain on disk so deploy_one's expiry check
    takes the deploy-only branch rather than the renewal fallback."""
    from datetime import datetime, timedelta, timezone
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import rsa
    from cryptography.x509.oid import NameOID
    from app.config import AppConfig, Certificate, SynologyTarget, save_config
    from app.engine import lego_cert_path, lego_key_path, lego_chain_path

    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    subj = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, primary_domain)])
    cert = (
        x509.CertificateBuilder()
        .subject_name(subj).issuer_name(subj)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(datetime.now(timezone.utc))
        .not_valid_after(datetime.now(timezone.utc) + timedelta(days=60))
        .sign(key, hashes.SHA256())
    )

    cp = lego_cert_path(primary_domain)
    kp = lego_key_path(primary_domain)
    chp = lego_chain_path(primary_domain)
    cp.parent.mkdir(parents=True, exist_ok=True)
    cp.write_bytes(cert.public_bytes(serialization.Encoding.PEM))
    kp.write_bytes(key.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.NoEncryption(),
    ))
    chp.write_bytes(b"dummy-chain")

    cfg = AppConfig()
    cfg.certificates.append(Certificate(
        name="test-cert",
        domains=[primary_domain],
        targets=[SynologyTarget(
            host="nas.example.com", port=5001,
            username="acme-deployer", password="plain-pass",
            device_id="", as_default=False, services=[],
        )],
    ))
    save_config(cfg)


@respx.mock
def test_deploy_creates_run_with_steps(authed_client, tmp_data_dir):
    _seed_cert_and_config()

    respx.post("https://nas.example.com:5001/webapi/auth.cgi").mock(
        return_value=httpx.Response(200, json={
            "success": True, "data": {"sid": "s", "device_id": "d"},
        })
    )
    respx.post("https://nas.example.com:5001/webapi/entry.cgi").mock(
        return_value=httpx.Response(200, json={"success": True, "data": {"id": "cert-1"}})
    )

    resp = authed_client.post("/api/deploy/test-cert")
    assert resp.status_code == 200

    from app.state import get_engine, RenewalRun, RunStep
    with Session(get_engine()) as db:
        run = db.query(RenewalRun).filter(RenewalRun.triggered_by == "deploy").first()
        assert run is not None
        assert run.status == "success"
        assert run.finished_at is not None
        steps = db.query(RunStep).filter(RunStep.run_id == run.id).all()
        labels = [s.label for s in steps]
        assert any("login" in l for l in labels)
        assert any("import" in l for l in labels)
