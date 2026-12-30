"""TOFU pinning for Fortinet, exercised with real TLS handshakes on loopback.

A mocked HTTP layer never builds the chain, and both regressions covered here
(expired pin, pin left behind by our own deploy) live in chain verification.
"""
from __future__ import annotations

import contextlib
import socket
import ssl
import stat
import threading
from datetime import datetime, timedelta, timezone

import pytest
import respx
from httpx import Response

from app.config import (
    FortinetDevice, FortinetTarget, _invalidate_config_cache,
    encrypt_value, load_config, save_config,
)
from app.fortinet import tls as ftls


def _make_cert(*, days: int = 30) -> tuple[str, str]:
    """(cert, key) PEMs. Always the same subject, like successive renewals."""
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import ec
    from cryptography.x509.oid import NameOID

    key = ec.generate_private_key(ec.SECP256R1())
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "*.example.com")])
    end = datetime.now(timezone.utc) + timedelta(days=days)
    cert = (
        x509.CertificateBuilder()
        .subject_name(name).issuer_name(name)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(end - timedelta(days=60))
        .not_valid_after(end)
        .sign(key, hashes.SHA256())
    )
    return (
        cert.public_bytes(serialization.Encoding.PEM).decode(),
        key.private_bytes(
            serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
            serialization.NoEncryption(),
        ).decode(),
    )


def _handshake(tmp_path, served: tuple[str, str], client_ctx: ssl.SSLContext) -> None:
    """One TLS handshake against a server presenting `served`; raises on refusal."""
    crt, key = tmp_path / "served.crt", tmp_path / "served.key"
    crt.write_text(served[0])
    key.write_text(served[1])
    server_ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    server_ctx.load_cert_chain(crt, key)

    with socket.create_server(("127.0.0.1", 0)) as listener:
        listener.settimeout(5)

        def serve():
            with contextlib.suppress(OSError):
                conn, _ = listener.accept()
                conn.settimeout(5)
                with conn, server_ctx.wrap_socket(conn, server_side=True) as s:
                    s.recv(1)

        thread = threading.Thread(target=serve, daemon=True)
        thread.start()
        try:
            with socket.create_connection(listener.getsockname(), timeout=5) as raw:
                with client_ctx.wrap_socket(raw, server_hostname="fw.example.com"):
                    pass
        finally:
            thread.join(5)


def _pin(pem: str):
    path = ftls.pinned_cert_path("fg01", "192.0.2.10")
    path.write_text(pem)
    return path


def _verify():
    ctx = ftls.fortinet_verify("tofu", "fg01", "192.0.2.10")
    assert isinstance(ctx, ssl.SSLContext)
    return ctx


def test_expired_cert_matching_the_pin_is_accepted(tmp_data_dir, tmp_path):
    """Regression: replacing an expired certificate is the tool's job, and the
    pin identifies the appliance whatever the dates say."""
    expired = _make_cert(days=-1)
    _pin(expired[0])
    _handshake(tmp_path, expired, _verify())


@pytest.mark.parametrize("days", [30, -1])
def test_cert_other_than_the_pin_is_refused(tmp_data_dir, tmp_path, days):
    _pin(_make_cert()[0])
    with pytest.raises(ssl.SSLCertVerificationError):
        _handshake(tmp_path, _make_cert(days=days), _verify())


def test_add_pinned_trusts_old_and_new(tmp_data_dir, tmp_path):
    old, new, stranger = _make_cert(days=-1), _make_cert(), _make_cert()
    path = _pin(old[0])
    # lego's .crt carries the chain after the leaf: only the leaf is pinned
    ftls.add_pinned("fg01", "192.0.2.10", new[0] + stranger[0])
    ftls.add_pinned("fg01", "192.0.2.10", new[0])  # a retry adds nothing

    assert path.read_text().count("BEGIN CERTIFICATE") == 2
    assert stat.S_IMODE(path.stat().st_mode) == 0o600
    _handshake(tmp_path, old, _verify())
    _handshake(tmp_path, new, _verify())
    with pytest.raises(ssl.SSLCertVerificationError):
        _handshake(tmp_path, stranger, _verify())


def test_add_pinned_without_a_pin_does_nothing(tmp_data_dir):
    """Pinning only the new leaf would refuse the one still being served."""
    ftls.add_pinned("fg01", "192.0.2.10", _make_cert()[0])
    assert not ftls.pinned_cert_path("fg01", "192.0.2.10").exists()


# ── the pin across a deploy ──────────────────────────────────────────


async def _deploy(new, monkeypatch, *, served_after, as_admin=True, admin_status=200):
    """Deploy `new`; returns the pin as it was when the admin cert was switched."""
    from app.engine import lego_cert_path, lego_key_path
    from app.targets.fortinet import FortinetDeployer

    cfg = load_config()
    cfg.fortinet_devices.append(FortinetDevice(
        id="fg01", name="FG", host="192.0.2.10", port=443,
        api_token=encrypt_value("tok"), tls_mode="tofu",
    ))
    save_config(cfg)
    _invalidate_config_cache()
    crt = lego_cert_path("example.com")
    crt.parent.mkdir(parents=True, exist_ok=True)
    crt.write_text(new[0])
    lego_key_path("example.com").write_text(new[1])
    monkeypatch.setattr(ftls, "_fetch_leaf_cert_pem", lambda *a, **k: served_after)

    seen = {}

    def switch(request):
        seen["pin"] = ftls.pinned_cert_path("fg01", "192.0.2.10").read_text()
        return Response(admin_status, json={"status": "success"})

    ok = Response(200, json={"status": "success"})
    target = FortinetTarget(
        device_id="fg01", as_admin_cert=as_admin, as_ssl_vpn_cert=True)
    with respx.mock(base_url="https://192.0.2.10:443", assert_all_called=False) as router:
        router.post("/api/v2/cmdb/vpn.certificate/local").mock(return_value=ok)
        router.put("/api/v2/cmdb/system/global").mock(side_effect=switch)
        router.put("/api/v2/cmdb/vpn.ssl/settings").mock(return_value=ok)
        await FortinetDeployer(target, "c", "example.com").deploy()
    return seen.get("pin")


@pytest.mark.asyncio
async def test_deploy_moves_the_pin_to_the_new_cert(tmp_data_dir, monkeypatch):
    old, new = _make_cert(days=-1), _make_cert()
    path = _pin(old[0])
    during = await _deploy(new, monkeypatch, served_after=new[0])
    assert old[0].strip() in during and new[0].strip() in during
    assert path.read_text().strip() == new[0].strip()


@pytest.mark.asyncio
@pytest.mark.parametrize("still_old", [True, False])
async def test_deploy_keeps_both_until_the_new_cert_is_served(
        tmp_data_dir, monkeypatch, still_old):
    """Old cert still served, or appliance unreachable: drop nothing."""
    old, new = _make_cert(), _make_cert()
    path = _pin(old[0])
    await _deploy(new, monkeypatch, served_after=old[0] if still_old else None)
    assert old[0].strip() in path.read_text() and new[0].strip() in path.read_text()


@pytest.mark.asyncio
async def test_failed_admin_switch_keeps_the_old_pin(tmp_data_dir, monkeypatch):
    old, new = _make_cert(), _make_cert()
    path = _pin(old[0])
    with pytest.raises(RuntimeError):
        await _deploy(new, monkeypatch, served_after=old[0], admin_status=500)
    assert old[0].strip() in path.read_text()


@pytest.mark.asyncio
async def test_deploy_without_admin_cert_leaves_the_pin_alone(tmp_data_dir, monkeypatch):
    old, new = _make_cert(), _make_cert()
    path = _pin(old[0])
    await _deploy(new, monkeypatch, served_after=old[0], as_admin=False)
    assert path.read_text() == old[0]


def test_expired_cert_in_system_mode_is_reported_as_expired():
    from app.i18n import t
    from app.targets.fortinet import _friendly_connect_error

    device = FortinetDevice(id="fg01", host="192.0.2.10", tls_mode="system")
    result = _friendly_connect_error(ssl.SSLCertVerificationError(
        "[SSL: CERTIFICATE_VERIFY_FAILED] certificate verify failed: "
        "certificate has expired (_ssl.c:1010)"), device)
    assert result.detail == t("fortinet.diag.tls_expired")
    assert result.detail != "fortinet.diag.tls_expired"


@pytest.mark.asyncio
async def test_full_deploy_over_tls_replaces_an_expired_cert(tmp_data_dir, tmp_path):
    """The whole sequence against an HTTPS server that, like a FortiGate,
    serves the new certificate as soon as the admin cert is switched."""
    from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

    from app.engine import lego_cert_path, lego_key_path
    from app.targets.fortinet import FortinetDeployer

    old, new = _make_cert(days=-1), _make_cert()
    paths = {}
    for label, pair in (("old", old), ("new", new)):
        paths[label] = (tmp_path / f"{label}.crt", tmp_path / f"{label}.key")
        for path, pem in zip(paths[label], pair):
            path.write_text(pem)
    server_ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    server_ctx.load_cert_chain(*paths["old"])
    calls = []

    class Appliance(BaseHTTPRequestHandler):
        def _answer(self):
            self.rfile.read(int(self.headers["Content-Length"]))
            calls.append(self.path)
            if self.path.endswith("/system/global"):
                server_ctx.load_cert_chain(*paths["new"])
            body = b'{"status": "success"}'
            self.send_response(200)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        do_POST = do_PUT = _answer

        def log_message(self, *args):
            pass

    server = ThreadingHTTPServer(("127.0.0.1", 0), Appliance)
    server.daemon_threads = True
    server.socket = server_ctx.wrap_socket(server.socket, server_side=True)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    try:
        cfg = load_config()
        cfg.fortinet_devices.append(FortinetDevice(
            id="fg01", name="FG", host="127.0.0.1", port=server.server_port,
            api_token=encrypt_value("tok"), tls_mode="tofu",
        ))
        save_config(cfg)
        _invalidate_config_cache()
        crt = lego_cert_path("example.com")
        crt.parent.mkdir(parents=True, exist_ok=True)
        crt.write_text(new[0])
        lego_key_path("example.com").write_text(new[1])
        path = _pin(old[0])
        target = FortinetTarget(
            device_id="fg01", as_admin_cert=True, as_ssl_vpn_cert=True)

        await FortinetDeployer(target, "c", "example.com").deploy()
        assert path.read_text().strip() == new[0].strip()
        # and the next renewal connects with the pin that was left
        await FortinetDeployer(target, "c", "example.com").deploy()
    finally:
        server.shutdown()
        server.server_close()

    assert calls == [
        "/api/v2/cmdb/vpn.certificate/local",
        "/api/v2/cmdb/system/global",
        "/api/v2/cmdb/vpn.ssl/settings",
    ] * 2
