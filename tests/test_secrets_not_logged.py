"""Credentials must stay out of request URLs and out of the log.

httpx logs every request URL at INFO, and proxies and web servers keep their
own access logs, so a secret in a query string is a secret in several files.
"""
import logging
from urllib.parse import parse_qs

import httpx
import pytest
import respx
from fastapi.testclient import TestClient
from sqlalchemy.orm import Session

from app.config import (
    SynologyNas, SynologyTarget, WebhookConfig, _invalidate_config_cache,
    encrypt_value, load_config, save_config,
)

HOST = "https://nas.example.com:5001"
PASSWORD = "hunter2-password"
DEVICE = "trusted-device-token"
OTP = "987654"


@pytest.fixture
def dsm(tmp_data_dir, monkeypatch):
    """A saved NAS and a fake DSM that records what it receives."""
    async def no_pin(*args, **kwargs):
        return None

    monkeypatch.setattr("app.routers.synology_nas.ensure_pinned", no_pin)
    monkeypatch.setattr("app.targets.synology.ensure_pinned", no_pin)
    cfg = load_config()
    cfg.synology_nas.append(SynologyNas(
        id="nas1", name="nas", host="nas.example.com", port=5001,
        username="deployer", password=encrypt_value(PASSWORD),
        device_id=encrypt_value(DEVICE),
    ))
    save_config(cfg)
    _invalidate_config_cache()
    with respx.mock(assert_all_called=False) as router:
        router.route(url__startswith=f"{HOST}/webapi/auth.cgi").mock(
            return_value=httpx.Response(200, json={
                "success": True, "data": {"sid": "s", "did": DEVICE}}))
        router.route(url__startswith=f"{HOST}/webapi/entry.cgi").mock(
            return_value=httpx.Response(200, json={
                "success": True, "data": {"certificates": []}}))
        yield router


@pytest.fixture
def client(dsm):
    from app.auth import hash_password
    from app.main import app
    from app.state import User, create_tables, get_engine
    create_tables()
    with Session(get_engine()) as db:
        db.add(User(username="admin", password_hash=hash_password("a-strong-passphrase")))
        db.commit()
    with TestClient(app) as c:
        c.post("/auth/login", data={"username": "admin", "password": "a-strong-passphrase"})
        yield c


def _assert_logins_in_body(router, expected: int, **fields):
    logins = []
    for call in router.calls:
        url = str(call.request.url)
        for secret in (PASSWORD, DEVICE, OTP, "passwd"):
            assert secret not in url
        form = parse_qs(call.request.content.decode())
        if form.get("method") == ["login"]:
            assert call.request.method == "POST"
            logins.append(form)
    assert len(logins) == expected
    for form in logins:
        assert form["api"] == ["SYNO.API.Auth"]
        assert form["account"] == ["deployer"]
        assert form["passwd"] == [PASSWORD]
        for key, value in fields.items():
            assert form[key] == [value]


@pytest.mark.asyncio
async def test_deploy_logins_keep_credentials_out_of_the_url(dsm):
    from app.targets.synology import SynologyDeployer
    target = SynologyDeployer(
        SynologyTarget(nas_id="nas1", services=["DSM"]), "c", "example.com")
    session = await target._login()
    await target._assign_services(session, "cert-1")
    _assert_logins_in_body(dsm, 2, device_id=DEVICE)


def test_service_list_keeps_credentials_out_of_the_url(client, dsm):
    assert client.get("/ui/synology/nas/nas1/services").status_code == 200
    _assert_logins_in_body(dsm, 1, device_id=DEVICE)


def test_nas_form_keeps_credentials_and_otp_out_of_the_url(client, dsm):
    resp = client.post("/ui/synology/nas", data={
        "name": "n", "host": "nas.example.com", "port": "5001",
        "username": "deployer", "password": PASSWORD, "otp_code": OTP,
    }, follow_redirects=False)
    assert resp.status_code == 303
    _assert_logins_in_body(dsm, 1, otp_code=OTP)


@pytest.mark.parametrize("level", ["INFO", "DEBUG"])
def test_request_urls_are_not_logged(tmp_data_dir, monkeypatch, caplog, level):
    """Webhook URLs are themselves secrets and cannot move to a body."""
    import importlib
    import app.main
    from app.notifiers.base import NotificationPayload
    from app.notifiers.webhook import WebhookNotifier

    monkeypatch.setenv("LOG_LEVEL", level)
    logging.getLogger("httpx").setLevel(logging.NOTSET)  # as in a fresh process
    importlib.reload(app.main)
    caplog.set_level(level)
    with respx.mock:
        respx.post("https://hooks.example.com/T0KEN").mock(return_value=httpx.Response(200))
        WebhookNotifier(WebhookConfig(url="https://hooks.example.com/T0KEN")).send(
            NotificationPayload(results=[], config=load_config()))
    assert "T0KEN" not in caplog.text


def test_webhook_failure_does_not_reveal_the_url(tmp_data_dir):
    from app.notifiers.base import NotificationPayload
    from app.notifiers.webhook import WebhookNotifier

    with respx.mock:
        respx.post("https://hooks.example.com/T0KEN").mock(return_value=httpx.Response(404))
        with pytest.raises(RuntimeError, match="HTTP 404") as excinfo:
            WebhookNotifier(WebhookConfig(url="https://hooks.example.com/T0KEN")).send(
                NotificationPayload(results=[], config=load_config()))
    assert "T0KEN" not in str(excinfo.value)
    # nor in a chained exception, which a logged traceback would print too
    assert excinfo.value.__cause__ is None and excinfo.value.__context__ is None
