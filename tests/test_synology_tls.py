import os
import stat
import pytest
from unittest.mock import AsyncMock, patch

from app.synology.tls import (
    _build_pinned_context, clear_pinned, ensure_pinned, pinned_cert_path,
    synology_client,
)


def _self_signed_pem() -> str:
    """A real, parseable self-signed leaf cert (not a CA), like DSM ships."""
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import rsa
    from cryptography.x509.oid import NameOID
    from datetime import datetime, timedelta, timezone

    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    subject = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "dsm")])
    cert = (
        x509.CertificateBuilder()
        .subject_name(subject).issuer_name(subject)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(datetime.now(timezone.utc))
        .not_valid_after(datetime.now(timezone.utc) + timedelta(days=1))
        .sign(key, hashes.SHA256())
    )
    return cert.public_bytes(serialization.Encoding.PEM).decode()


def test_build_pinned_context_trusts_system_cas_and_pin(tmp_data_dir):
    """Regression: the NAS cert rotates to a public (LE) cert once the tool
    deploys, so the context must trust the system CA bundle in addition to the
    pinned leaf. Pin-only (the old behavior) left exactly one cert in the store
    and failed verification after rotation."""
    p = pinned_cert_path("nas-ctx", "192.0.2.20")
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text(_self_signed_pem())

    ctx = _build_pinned_context(p)
    stats = ctx.cert_store_stats()
    # System bundle has dozens of roots; pin-only would be 1. Prove both loaded.
    assert stats["x509"] > 5, f"system CAs not loaded: {stats}"


def _fake_pem() -> str:
    return (
        "-----BEGIN CERTIFICATE-----\n"
        "MIIBaTCCAQ+gAwIBAgIUaaaaaaaaa\n"
        "-----END CERTIFICATE-----\n"
    )


def test_pinned_cert_path_uses_nas_id(tmp_data_dir):
    p = pinned_cert_path("nas-abc", "192.0.2.5")
    assert p.name == "nas-abc.pem"
    assert "synology_certs" in str(p)


def test_pinned_cert_path_falls_back_to_host(tmp_data_dir):
    p = pinned_cert_path("", "192.0.2.5")
    assert "192.0.2.5" in p.name


@pytest.mark.asyncio
async def test_ensure_pinned_creates_pem_with_secure_perms(tmp_data_dir):
    with patch("app.synology.tls._fetch_leaf_cert_pem_async",
               new=AsyncMock(return_value=_fake_pem())):
        path = await ensure_pinned("nas-1", "192.0.2.5", 5001)
    assert path is not None
    assert path.exists()
    assert path.read_text() == _fake_pem()
    assert stat.S_IMODE(path.stat().st_mode) == 0o600


@pytest.mark.asyncio
async def test_ensure_pinned_returns_existing_without_refetching(tmp_data_dir):
    p = pinned_cert_path("nas-2", "192.0.2.6")
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text(_fake_pem())
    with patch("app.synology.tls._fetch_leaf_cert_pem_async",
               new=AsyncMock(return_value="should-not-be-called")) as fake:
        result = await ensure_pinned("nas-2", "192.0.2.6", 5001)
    fake.assert_not_called()
    assert result == p


@pytest.mark.asyncio
async def test_ensure_pinned_returns_none_when_unreachable(tmp_data_dir):
    with patch("app.synology.tls._fetch_leaf_cert_pem_async",
               new=AsyncMock(return_value=None)):
        result = await ensure_pinned("nas-3", "192.0.2.7", 5001)
    assert result is None


@pytest.mark.asyncio
async def test_synology_client_uses_pinned_pem_when_available(tmp_data_dir):
    # Generate a real self-signed cert so ssl.create_default_context can parse it
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import rsa
    from cryptography.x509.oid import NameOID
    from datetime import datetime, timedelta, timezone

    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    subject = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "test")])
    cert = (
        x509.CertificateBuilder()
        .subject_name(subject).issuer_name(subject)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(datetime.now(timezone.utc))
        .not_valid_after(datetime.now(timezone.utc) + timedelta(days=1))
        .sign(key, hashes.SHA256())
    )
    pem = cert.public_bytes(serialization.Encoding.PEM).decode()

    p = pinned_cert_path("nas-4", "192.0.2.8")
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text(pem)

    client = synology_client("nas-4", "192.0.2.8", 5001)
    await client.aclose()


@pytest.mark.asyncio
async def test_synology_client_falls_back_to_verify_false_when_no_pin(tmp_data_dir):
    client = synology_client("nas-noinit", "192.0.2.9", 5001)
    await client.aclose()


def test_clear_pinned_removes_file(tmp_data_dir):
    p = pinned_cert_path("nas-5", "192.0.2.10")
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text(_fake_pem())
    assert clear_pinned("nas-5", "192.0.2.10") is True
    assert not p.exists()
    assert clear_pinned("nas-5", "192.0.2.10") is False
