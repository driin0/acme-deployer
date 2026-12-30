"""Unit tests for FortinetDeployer using respx to mock the REST API."""
from __future__ import annotations

import base64
import pytest
import respx
from httpx import Response

from app.config import (
    FortinetDevice, FortinetTarget, _invalidate_config_cache,
    encrypt_value, load_config, save_config,
)


def _seed_device(device_id: str = "fg01"):
    cfg = load_config()
    cfg.fortinet_devices.append(FortinetDevice(
        id=device_id, name="FG-test",
        host="192.0.2.10", port=443,
        api_token=encrypt_value("the-test-token"),
        vdom="",
        tls_mode="off",
    ))
    save_config(cfg)
    _invalidate_config_cache()


def _seed_cert_files(tmp_data_dir, primary_domain: str = "example.com"):
    """Drop a real (self-signed) cert + key pair where the deployer expects them.

    The Fortinet deployer wraps these into a PKCS12 bundle, which requires
    a real RSA key + a real X.509 certificate, so test fakes won't do.
    """
    from datetime import datetime, timedelta, timezone
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import rsa
    from cryptography.x509.oid import NameOID

    from app.engine import lego_cert_path, lego_key_path

    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    subj = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, primary_domain)])
    cert = (
        x509.CertificateBuilder()
        .subject_name(subj).issuer_name(subj)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(datetime.now(timezone.utc))
        .not_valid_after(datetime.now(timezone.utc) + timedelta(days=1))
        .sign(key, hashes.SHA256())
    )

    cp = lego_cert_path(primary_domain)
    kp = lego_key_path(primary_domain)
    cp.parent.mkdir(parents=True, exist_ok=True)
    cp.write_bytes(cert.public_bytes(serialization.Encoding.PEM))
    kp.write_bytes(key.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.NoEncryption(),
    ))
    return cp, kp


@pytest.mark.asyncio
async def test_deploy_imports_cert(tmp_data_dir):
    _seed_device()
    _seed_cert_files(tmp_data_dir)
    from app.targets.fortinet import FortinetDeployer

    target = FortinetTarget(device_id="fg01", as_admin_cert=False, as_ssl_vpn_cert=False)

    with respx.mock(base_url="https://192.0.2.10:443") as router:
        import_route = router.post("/api/v2/cmdb/vpn.certificate/local").mock(
            return_value=Response(200, json={"status": "success"})
        )
        await FortinetDeployer(target, "mycert", "example.com").deploy()

    assert import_route.called
    body = import_route.calls.last.request.read().decode()
    assert '"name":"acme-mycert-' in body
    assert '"range":"global"' in body
    assert '"certificate":"-----BEGIN CERTIFICATE-----' in body
    assert '"private-key":"-----BEGIN PRIVATE KEY-----' in body
    # The Authorization header carries the *decrypted* bearer token
    assert import_route.calls.last.request.headers["authorization"] == "Bearer the-test-token"


@pytest.mark.asyncio
async def test_deploy_with_admin_and_sslvpn_assignment(tmp_data_dir):
    _seed_device()
    _seed_cert_files(tmp_data_dir)
    from app.targets.fortinet import FortinetDeployer

    target = FortinetTarget(device_id="fg01", as_admin_cert=True, as_ssl_vpn_cert=True)

    with respx.mock(base_url="https://192.0.2.10:443") as router:
        router.post("/api/v2/cmdb/vpn.certificate/local").mock(
            return_value=Response(200, json={"status": "success"})
        )
        admin_route = router.put("/api/v2/cmdb/system/global").mock(
            return_value=Response(200, json={"status": "success"})
        )
        ssl_route = router.put("/api/v2/cmdb/vpn.ssl/settings").mock(
            return_value=Response(200, json={"status": "success"})
        )
        await FortinetDeployer(target, "mycert", "example.com").deploy()

    assert admin_route.called
    assert ssl_route.called
    admin_body = admin_route.calls.last.request.read().decode()
    assert '"admin-server-cert":"acme-mycert-' in admin_body
    ssl_body = ssl_route.calls.last.request.read().decode()
    assert '"servercert":"acme-mycert-' in ssl_body


@pytest.mark.asyncio
async def test_deploy_propagates_http_error(tmp_data_dir):
    _seed_device()
    _seed_cert_files(tmp_data_dir)
    from app.targets.fortinet import FortinetDeployer

    target = FortinetTarget(device_id="fg01")

    with respx.mock(base_url="https://192.0.2.10:443") as router:
        # POST returns 401 -> deployer falls back to PUT, which also 401s
        router.post("/api/v2/cmdb/vpn.certificate/local").mock(
            return_value=Response(401, json={
                "http_method": "POST", "status": "error", "http_status": 401,
                "path": "vpn-certificate", "name": "local",
            })
        )
        router.put(url__regex=r"/api/v2/cmdb/vpn\.certificate/local/.*").mock(
            return_value=Response(401, json={
                "http_method": "PUT", "status": "error", "http_status": 401,
                "path": "vpn-certificate", "name": "local",
            })
        )
        with pytest.raises(RuntimeError) as excinfo:
            await FortinetDeployer(target, "mycert", "example.com").deploy()
        assert "HTTP 401" in str(excinfo.value)
        assert "authentication failed" in str(excinfo.value).lower()


@pytest.mark.asyncio
async def test_deploy_falls_back_to_put_on_existing_name(tmp_data_dir):
    """If the certname already exists, POST returns non-200 (typically a 424
    or 'duplicate' error). The deployer retries via PUT to update in place."""
    _seed_device()
    _seed_cert_files(tmp_data_dir)
    from app.targets.fortinet import FortinetDeployer
    target = FortinetTarget(device_id="fg01")

    with respx.mock(base_url="https://192.0.2.10:443") as router:
        post_route = router.post("/api/v2/cmdb/vpn.certificate/local").mock(
            return_value=Response(424, json={
                "http_method": "POST", "status": "error", "http_status": 424,
                "vdom": "root", "path": "vpn-certificate", "name": "local",
            })
        )
        put_route = router.put(url__regex=r"/api/v2/cmdb/vpn\.certificate/local/.*").mock(
            return_value=Response(200, json={"status": "success"})
        )
        await FortinetDeployer(target, "mycert", "example.com").deploy()
        assert post_route.called
        assert put_route.called


@pytest.mark.asyncio
async def test_deploy_propagates_424_when_put_also_fails(tmp_data_dir):
    """When both POST and the PUT fallback fail, surface a friendly hint."""
    _seed_device()
    _seed_cert_files(tmp_data_dir)
    from app.targets.fortinet import FortinetDeployer
    target = FortinetTarget(device_id="fg01")

    with respx.mock(base_url="https://192.0.2.10:443") as router:
        router.post("/api/v2/cmdb/vpn.certificate/local").mock(
            return_value=Response(424, json={
                "http_method": "POST", "status": "error", "http_status": 424,
                "vdom": "root", "path": "vpn-certificate", "name": "local",
                "serial": "FGT60FTK21059891", "version": "v7.4.11", "build": 2878,
            })
        )
        router.put(url__regex=r"/api/v2/cmdb/vpn\.certificate/local/.*").mock(
            return_value=Response(424, json={"status": "error", "http_status": 424,
                                             "path": "vpn-certificate", "name": "local"})
        )
        with pytest.raises(RuntimeError) as excinfo:
            await FortinetDeployer(target, "mycert", "example.com").deploy()
        msg = str(excinfo.value)
        assert "HTTP 424" in msg
        # Friendly hint present, no serial/build noise
        assert "vpn-certificate" in msg
        assert "FGT60FTK21059891" not in msg


@pytest.mark.asyncio
async def test_test_connection_ok(tmp_data_dir):
    from app.targets.fortinet import fortinet_test_connection
    device = FortinetDevice(
        id="fg01", name="t", host="192.0.2.10", port=443,
        api_token=encrypt_value("tok"),
    )
    with respx.mock(base_url="https://192.0.2.10:443") as router:
        router.get("/api/v2/monitor/system/status").mock(
            return_value=Response(200, json={
                "status": "success",
                "results": {"hostname": "fg-test", "version": "v7.6.5"},
            })
        )
        result = await fortinet_test_connection(device)
    assert result.ok is True
    assert result.severity == "ok"
    assert "fg-test" in result.title
    assert result.detail and "7.6.5" in result.detail


@pytest.mark.asyncio
async def test_test_connection_bad_token(tmp_data_dir):
    from app.targets.fortinet import fortinet_test_connection
    device = FortinetDevice(
        id="fg01", name="t", host="192.0.2.10", port=443,
        api_token=encrypt_value("bad"),
    )
    with respx.mock(base_url="https://192.0.2.10:443") as router:
        router.get("/api/v2/monitor/system/status").mock(
            return_value=Response(401, text="Unauthorized")
        )
        result = await fortinet_test_connection(device)
    assert result.ok is False
    assert result.severity == "warn"
    assert "401" in result.title
    # Suggestion guides the operator toward a fix
    assert result.suggestion and "regenerate" in result.suggestion.lower()


@pytest.mark.asyncio
async def test_vdom_param_propagated(tmp_data_dir):
    cfg = load_config()
    cfg.fortinet_devices.append(FortinetDevice(
        id="fg-vdom", name="vd", host="192.0.2.10", port=443,
        api_token=encrypt_value("t"), vdom="root",
        tls_mode="off",
    ))
    save_config(cfg)
    _invalidate_config_cache()
    _seed_cert_files(tmp_data_dir)

    from app.targets.fortinet import FortinetDeployer
    target = FortinetTarget(device_id="fg-vdom")

    with respx.mock(base_url="https://192.0.2.10:443") as router:
        route = router.post("/api/v2/cmdb/vpn.certificate/local").mock(
            return_value=Response(200, json={"status": "success"})
        )
        await FortinetDeployer(target, "c", "example.com").deploy()

    assert route.called
    qs = route.calls.last.request.url.query.decode()
    assert "vdom=root" in qs


@pytest.mark.parametrize("cert_name,expected", [
    ("mycert", "acme-mycert-20261230-140214"),
    ("*.example.com", "acme-*.example.com-20261230-140214"),
    ("a-long-name.example.com", None),
])
def test_certname_keeps_the_whole_timestamp(cert_name, expected):
    """FortiOS cuts names at 35 characters without an error. It used to cut the
    timestamp, so two deploys on one day (or month) asked for the same name."""
    from datetime import datetime, timezone
    from app.targets.fortinet import _certname
    name = _certname(cert_name, datetime(2026, 12, 30, 14, 2, 14, tzinfo=timezone.utc))
    assert len(name) <= 35
    assert name.endswith("-20261230-140214")
    assert name.startswith("acme-")
    if expected:
        assert name == expected


def test_shortened_certnames_stay_distinct():
    from datetime import datetime, timezone
    from app.targets.fortinet import _certname
    now = datetime.now(timezone.utc)
    assert _certname("www.example.com", now) != _certname("www.example.org", now)
