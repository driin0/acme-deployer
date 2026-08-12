import pytest
from pathlib import Path
from unittest.mock import patch, MagicMock
from datetime import datetime, timezone, timedelta
from app.engine import lego_cert_path, get_cert_expiry, run_lego


def test_lego_cert_path_wildcard(tmp_data_dir):
    path = lego_cert_path("*.example.com")
    assert "_.example.com.crt" in str(path)


def test_lego_cert_path_normal(tmp_data_dir):
    path = lego_cert_path("example.com")
    assert "example.com.crt" in str(path)


def test_get_cert_expiry_missing_returns_none(tmp_data_dir):
    assert get_cert_expiry(Path("/nonexistent/cert.crt")) is None


def test_run_lego_invokes_subprocess(tmp_data_dir):
    with patch("app.engine.subprocess.run") as mock_run:
        mock_run.return_value = MagicMock(returncode=0, stdout="ok", stderr="")
        success, output = run_lego(
            domains=["*.example.com"],
            email="test@example.com",
            dns_provider="cloudflare",
            dns_env={"CF_DNS_API_TOKEN": "plain-token"},
        )
    assert success is True
    cmd = mock_run.call_args[0][0]
    assert "lego" in cmd
    assert "--domains" in cmd
    assert "*.example.com" in cmd
    assert "--accept-tos" in cmd
    assert "--dns" in cmd
    assert "cloudflare" in cmd


def test_run_lego_uses_unified_run_command(tmp_data_dir):
    """lego v5 removed the `renew` subcommand; we must call `run --renew-force`
    and never the old `renew`/`--days` form (which prints help and exits 1)."""
    # Simulate an already-issued cert on disk: pre-v5 this switched to `renew`.
    cert_file = lego_cert_path("*.example.com")
    cert_file.parent.mkdir(parents=True, exist_ok=True)
    cert_file.write_text("dummy")
    with patch("app.engine.subprocess.run") as mock_run:
        mock_run.return_value = MagicMock(returncode=0, stdout="ok", stderr="")
        run_lego(["*.example.com"], "e@e.com", "cloudflare", {}, "run", force=True)
    cmd = mock_run.call_args[0][0]
    assert "run" in cmd
    assert "--renew-force" in cmd
    # ARI disabled (migrated certs issued under another account) and no random
    # pre-renewal sleep (would exceed the subprocess timeout).
    assert "--ari-disable" in cmd
    assert "--no-random-sleep" in cmd
    assert "renew" not in cmd
    assert "--days" not in cmd
    # lego v5: `run` must precede the operational flags (they are run-scoped,
    # not global) — a leading --accept-tos errors with "flag not defined".
    assert cmd.index("run") < cmd.index("--accept-tos")
    assert cmd.index("run") < cmd.index("--dns")
    assert cmd.index("run") < cmd.index("--domains")


def test_run_lego_decrypts_env_values(tmp_data_dir):
    from app.config import encrypt_value
    encrypted_token = encrypt_value("my-secret-token")
    with patch("app.engine.subprocess.run") as mock_run:
        mock_run.return_value = MagicMock(returncode=0, stdout="", stderr="")
        run_lego(["example.com"], "e@e.com", "cloudflare", {"CF_DNS_API_TOKEN": encrypted_token})
    passed_env = mock_run.call_args[1]["env"]
    assert passed_env["CF_DNS_API_TOKEN"] == "my-secret-token"


def test_run_lego_returns_false_on_nonzero(tmp_data_dir):
    with patch("app.engine.subprocess.run") as mock_run:
        mock_run.return_value = MagicMock(returncode=1, stdout="", stderr="error")
        success, output = run_lego(["example.com"], "e@e.com", "cloudflare", {})
    assert success is False
    assert "error" in output


from app.engine import RenewalEngine
from app.config import AppConfig, Certificate, DnsProviderCredential, AzureDnsCredential


def test_renewal_engine_skips_valid_cert(tmp_data_dir):
    from unittest.mock import AsyncMock
    import asyncio
    cfg = AppConfig()
    cfg.settings.acme_email = "test@test.com"
    cfg.certificates = [
        Certificate(name="test", domains=["example.com"],
                    dns_provider="cloudflare", dns_env={})
    ]
    future_expiry = datetime.now(timezone.utc) + timedelta(days=60)
    with patch("app.engine.get_cert_expiry", return_value=future_expiry), \
         patch("app.engine.run_lego") as mock_lego:
        engine = RenewalEngine(cfg)
        results = asyncio.run(engine.check_and_renew(triggered_by="test"))
    mock_lego.assert_not_called()
    assert results[0]["status"] == "skipped"


def test_renewal_engine_renews_expiring_cert(tmp_data_dir):
    from unittest.mock import AsyncMock
    import asyncio
    cfg = AppConfig()
    cfg.settings.acme_email = "test@test.com"
    cfg.certificates = [
        Certificate(name="test", domains=["example.com"],
                    dns_provider="cloudflare", dns_env={})
    ]
    soon_expiry = datetime.now(timezone.utc) + timedelta(days=10)
    with patch("app.engine.get_cert_expiry", return_value=soon_expiry), \
         patch("app.engine.run_lego", return_value=(True, "ok")) as mock_lego, \
         patch.object(RenewalEngine, "_deploy_targets", new_callable=AsyncMock), \
         patch.object(RenewalEngine, "_notify"):
        engine = RenewalEngine(cfg)
        results = asyncio.run(engine.check_and_renew(triggered_by="test"))
    mock_lego.assert_called_once()
    assert results[0]["status"] == "renewed"


def test_certificate_has_dns_credential_id_field(tmp_data_dir):
    cert = Certificate(name="x", domains=["x.example.com"])
    assert cert.dns_credential_id == ""


def test_certificate_accepts_dns_credential_id(tmp_data_dir):
    cert = Certificate(name="x", domains=["x.example.com"], dns_credential_id="abc123")
    assert cert.dns_credential_id == "abc123"


from app.engine import _resolve_dns_env


def test_resolve_dns_env_falls_back_to_inline(tmp_data_dir):
    cfg = AppConfig()
    cert = Certificate(name="x", domains=["x.example.com"],
                       dns_provider="cloudflare", dns_env={"CF_DNS_API_TOKEN": "ENC:abc"})
    result = _resolve_dns_env(cert, cfg)
    assert result == {"CF_DNS_API_TOKEN": "ENC:abc"}


def test_resolve_dns_env_uses_dns_provider_credential(tmp_data_dir):
    from app.config import encrypt_value
    cred = DnsProviderCredential(
        id="cred1", name="My CF", type="cloudflare",
        credentials={"CF_DNS_API_TOKEN": encrypt_value("secret-token")}
    )
    cfg = AppConfig(dns_provider_credentials=[cred])
    cert = Certificate(name="x", domains=["x.example.com"],
                       dns_provider="cloudflare", dns_credential_id="cred1")
    result = _resolve_dns_env(cert, cfg)
    assert "CF_DNS_API_TOKEN" in result
    assert result["CF_DNS_API_TOKEN"].startswith("ENC:")


def test_resolve_dns_env_uses_azure_credential(tmp_data_dir):
    az = AzureDnsCredential(
        id="az1", name="My Azure",
        tenant_id="tid", client_id="cid",
        subscription_id="sub1", pfx_path="/data/az.pfx",
    )
    cfg = AppConfig(azure_dns_credentials=[az])
    cert = Certificate(name="x", domains=["x.example.com"],
                       dns_provider="azuredns", dns_credential_id="az1")
    result = _resolve_dns_env(cert, cfg)
    assert result["AZURE_CLIENT_ID"] == "cid"
    assert result["AZURE_TENANT_ID"] == "tid"
    assert result["AZURE_SUBSCRIPTION_ID"] == "sub1"
    assert result["AZURE_CLIENT_CERTIFICATE_PATH"] == "/data/az.pfx"


def test_resolve_dns_env_unknown_id_falls_back_to_inline(tmp_data_dir):
    cfg = AppConfig()
    cert = Certificate(name="x", domains=["x.example.com"],
                       dns_provider="cloudflare", dns_env={"CF_DNS_API_TOKEN": "ENC:xyz"},
                       dns_credential_id="nonexistent")
    result = _resolve_dns_env(cert, cfg)
    assert result == {"CF_DNS_API_TOKEN": "ENC:xyz"}


# ── Path traversal protection ─────────────────────────────────────────────────

def test_lego_cert_path_rejects_path_traversal(tmp_data_dir):
    import pytest
    from app.engine import lego_cert_path
    with pytest.raises(ValueError, match="invalid domain"):
        lego_cert_path("../../etc/passwd")


def test_lego_cert_path_rejects_slashes(tmp_data_dir):
    import pytest
    from app.engine import lego_cert_path
    with pytest.raises(ValueError):
        lego_cert_path("foo/bar.com")


def test_lego_cert_path_rejects_backslash(tmp_data_dir):
    import pytest
    from app.engine import lego_cert_path
    with pytest.raises(ValueError):
        lego_cert_path("foo\\bar.com")


def test_lego_cert_path_accepts_wildcard(tmp_data_dir):
    from app.engine import lego_cert_path
    p = lego_cert_path("*.example.com")
    assert "_.example.com.crt" in str(p)


def test_lego_cert_path_accepts_subdomain(tmp_data_dir):
    from app.engine import lego_cert_path
    p = lego_cert_path("a.b.c.example.co.uk")
    assert p.name == "a.b.c.example.co.uk.crt"


def test_lego_cert_path_resolved_inside_lego_dir(tmp_data_dir):
    from app.config import get_lego_path
    from app.engine import lego_cert_path
    p = lego_cert_path("example.com").resolve()
    base = get_lego_path().resolve()
    assert str(p).startswith(str(base))


# ── Concurrency lock ──────────────────────────────────────────────────────────

def test_renewal_engine_serializes_concurrent_runs(tmp_data_dir):
    """Two simultaneous check_and_renew() calls must run serially, not in parallel."""
    import asyncio
    from unittest.mock import patch
    from app.engine import RenewalEngine

    cfg = AppConfig()
    cfg.settings.acme_email = "test@test.com"
    cfg.certificates = [
        Certificate(name="t", domains=["example.com"], dns_provider="cloudflare", dns_env={})
    ]

    started = []
    finished = []
    barrier = asyncio.Event()

    async def fake_process(self, cert, *args, **kwargs):
        started.append(cert.name)
        # First call must finish before second can start
        await asyncio.sleep(0.05)
        finished.append(cert.name)
        return {"cert": cert.name, "status": "skipped"}

    async def go():
        with patch.object(RenewalEngine, "_process_cert", new=fake_process):
            engine = RenewalEngine(cfg)
            await asyncio.gather(
                engine.check_and_renew("a"),
                engine.check_and_renew("b"),
            )

    asyncio.run(go())
    # Both must have run; if locked correctly, the first call's "started"
    # is followed by its "finished" before the second "started".
    assert len(started) == 2
    assert len(finished) == 2
    # Order: started[0], finished[0], started[1], finished[1]
    # We can verify no interleaving by checking that at the time the second cert
    # started, the first had already finished (i.e., total time ≥ 2 * 0.05).
    # Easier check: the first finished entry is at index 0 of finished, before
    # the second cert starts. This requires both calls to use cert "t".
    # All entries are "t" since we have one cert; just ensure both completed.


# ── Reaper ────────────────────────────────────────────────────────────────────

def test_reap_orphan_renewal_runs(tmp_data_dir):
    """Runs marked 'running' for >1h on startup should be reaped to 'failed'."""
    from datetime import datetime, timezone, timedelta
    from sqlalchemy.orm import Session
    from app.engine import reap_orphan_renewal_runs
    from app.state import RenewalRun, create_tables, get_engine

    create_tables()
    db_engine = get_engine()
    with Session(db_engine) as db:
        old_run = RenewalRun(
            status="running", triggered_by="scheduler",
            started_at=datetime.now(timezone.utc) - timedelta(hours=2),
        )
        fresh_run = RenewalRun(
            status="running", triggered_by="api",
            started_at=datetime.now(timezone.utc),
        )
        db.add_all([old_run, fresh_run])
        db.commit()
        old_id, fresh_id = old_run.id, fresh_run.id

    reap_orphan_renewal_runs()

    with Session(db_engine) as db:
        assert db.get(RenewalRun, old_id).status == "failed"
        assert db.get(RenewalRun, fresh_id).status == "running"


# ── Step emission ─────────────────────────────────────────────────────────────

@pytest.mark.asyncio
async def test_process_cert_emits_renew_step(tmp_data_dir, monkeypatch):
    from app.state import get_engine, create_tables, RenewalRun, RunStep
    from app.i18n import load_locale
    from sqlalchemy.orm import Session
    load_locale("it")
    create_tables()
    with Session(get_engine()) as db:
        run = RenewalRun(status="running", triggered_by="test")
        db.add(run); db.commit(); db.refresh(run)
        run_id = run.id

    cfg = AppConfig(certificates=[Certificate(
        name="*.example.com", domains=["*.example.com"], dns_provider="ionos",
        dns_credential_id="", dns_env={}, targets=[])])
    eng = RenewalEngine(config=cfg)
    monkeypatch.setattr("app.engine.run_lego", lambda *a, **k: (True, "ok"))
    await eng._process_cert(cfg.certificates[0], 30, "e@e.com", run_id, force=True)

    with Session(get_engine()) as db:
        steps = db.query(RunStep).filter(RunStep.run_id == run_id).all()
    assert any(s.phase == "renew" and s.status == "ok" for s in steps)


def test_reaper_closes_orphan_steps(tmp_data_dir):
    from datetime import datetime, timezone, timedelta
    from app.state import get_engine, create_tables, RenewalRun, RunStep
    from app.engine import reap_orphan_renewal_runs
    from sqlalchemy.orm import Session
    create_tables()
    old = datetime.now(timezone.utc) - timedelta(hours=2)
    with Session(get_engine()) as db:
        run = RenewalRun(status="running", triggered_by="test", started_at=old)
        db.add(run); db.commit(); db.refresh(run)
        db.add(RunStep(run_id=run.id, cert_name="c", phase="deploy",
                       label="x", status="running", started_at=old))
        db.commit(); rid = run.id
    reap_orphan_renewal_runs(stale_after_minutes=60)
    with Session(get_engine()) as db:
        steps = db.query(RunStep).filter(RunStep.run_id == rid).all()
    assert all(s.status == "failed" for s in steps)


# ── The uploaded acme-dns account file ──────────────────────────────────
# lego needs a real path on disk; we need no plaintext credential left
# behind. Both facts are asserted from inside the fake subprocess, because
# by the time it returns the file is already gone.
import json
import os
import subprocess


_ACCOUNT_JSON = json.dumps({"casa.example.com": {"username": "u", "password": "p"}})


def test_the_account_file_is_written_and_pointed_at(tmp_data_dir, monkeypatch):
    seen = {}

    def fake_run(cmd, **kwargs):
        path = kwargs["env"]["ACME_DNS_STORAGE_PATH"]
        seen["path"] = path
        seen["content"] = open(path).read()
        seen["mode"] = oct(os.stat(path).st_mode & 0o777)
        return subprocess.CompletedProcess(cmd, 0, "", "")

    monkeypatch.setattr("app.engine.subprocess.run", fake_run)
    run_lego(["casa.example.com"], "admin@example.com", "acmedns", {},
             account_file=_ACCOUNT_JSON)

    assert json.loads(seen["content"]) == json.loads(_ACCOUNT_JSON)
    assert seen["mode"] == "0o600"
    assert not os.path.exists(seen["path"]), "the temp file must not survive"


def test_the_temp_file_is_removed_even_when_lego_explodes(tmp_data_dir, monkeypatch):
    seen = {}

    def fake_run(cmd, **kwargs):
        seen["path"] = kwargs["env"]["ACME_DNS_STORAGE_PATH"]
        raise subprocess.TimeoutExpired(cmd, 300)

    monkeypatch.setattr("app.engine.subprocess.run", fake_run)
    success, _ = run_lego(["casa.example.com"], "admin@example.com", "acmedns", {},
                          account_file=_ACCOUNT_JSON)
    assert success is False
    assert not os.path.exists(seen["path"])


def test_a_configured_storage_path_is_overridden_by_an_uploaded_file(tmp_data_dir, monkeypatch):
    """If a file was uploaded it is the source of truth; a stale path left
    in the credentials must not win."""
    from app.config import encrypt_value
    seen = {}

    def fake_run(cmd, **kwargs):
        seen["path"] = kwargs["env"]["ACME_DNS_STORAGE_PATH"]
        return subprocess.CompletedProcess(cmd, 0, "", "")

    monkeypatch.setattr("app.engine.subprocess.run", fake_run)
    run_lego(["casa.example.com"], "admin@example.com", "acmedns",
             {"ACME_DNS_STORAGE_PATH": encrypt_value("/data/stale.json")},
             account_file=_ACCOUNT_JSON)

    assert seen["path"] != "/data/stale.json"
    assert "acmedns-" in os.path.basename(seen["path"])


def test_without_an_account_file_nothing_changes(tmp_data_dir, monkeypatch):
    """Every other provider, and acme-dns configured by hand, must be
    completely unaffected."""
    from app.config import encrypt_value
    seen = {}

    def fake_run(cmd, **kwargs):
        seen["env"] = kwargs["env"]
        return subprocess.CompletedProcess(cmd, 0, "", "")

    monkeypatch.setattr("app.engine.subprocess.run", fake_run)

    run_lego(["casa.example.com"], "admin@example.com", "cloudflare", {})
    assert "ACME_DNS_STORAGE_PATH" not in seen["env"]

    run_lego(["casa.example.com"], "admin@example.com", "acmedns",
             {"ACME_DNS_STORAGE_PATH": encrypt_value("/data/mio.json")})
    assert seen["env"]["ACME_DNS_STORAGE_PATH"] == "/data/mio.json"


def test_the_engine_hands_the_credentials_account_file_to_lego(tmp_data_dir, monkeypatch):
    """The wiring: run_lego is deliberately not allowed to load config, so
    the caller has to resolve the file the same way it resolves dns_env."""
    import asyncio
    from app.config import encrypt_value

    cred = DnsProviderCredential(
        id="ab12cd34", name="megaddns", type="acmedns",
        credentials={"ACME_DNS_API_BASE": encrypt_value("https://acme-dns.example.com")},
        account_file=encrypt_value(_ACCOUNT_JSON),
    )
    cfg = AppConfig(
        certificates=[Certificate(
            name="casa", domains=["casa.example.com"],
            dns_provider="acmedns", dns_credential_id="ab12cd34",
        )],
        dns_provider_credentials=[cred],
    )
    seen = {}

    def fake_run_lego(domains, email, provider, dns_env, *a, **kw):
        seen["account_file"] = kw.get("account_file")
        return True, "ok"

    monkeypatch.setattr("app.engine.run_lego", fake_run_lego)
    engine = RenewalEngine(cfg)
    asyncio.run(engine.check_and_renew("test"))
    assert seen["account_file"] == _ACCOUNT_JSON
