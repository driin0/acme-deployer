"""TOFU TLS pinning for Fortinet appliances — same pattern as app/synology/tls.

FortiGate ships with a self-signed cert by default (or any cert not in the
public CA chain). 'verify=True' fails with CERTIFICATE_VERIFY_FAILED;
'verify=False' loses MITM protection. TOFU is the safe middle ground for
LAN/management traffic.

Unlike the Synology helper, only pinned leaves are trusted, never the system
CAs. Two things follow from that:
  - Validity dates are ignored: the pin names one exact certificate, and an
    expired one is precisely what this tool has to be able to replace.
  - When a deploy replaces the admin certificate, the pin must follow it. The
    new leaf is added before the switch (add_pinned) and the old one dropped
    once the appliance is seen serving the new one (settle_pinned).

See app/synology/tls.py for the original implementation.
"""
from __future__ import annotations

import asyncio
import logging
import os
import re
import socket
import ssl
from pathlib import Path
from typing import Optional

import httpx

logger = logging.getLogger(__name__)

# X509_V_FLAG_NO_CHECK_TIME from OpenSSL's x509_vfy.h; the ssl module does not
# export it.
_X509_NO_CHECK_TIME = 0x200000

_PEM_CERT_RE = re.compile(
    r"-----BEGIN CERTIFICATE-----.+?-----END CERTIFICATE-----", re.DOTALL,
)


def _certs_dir() -> Path:
    from app.config import _get_data_dir

    p = _get_data_dir() / "fortinet_certs"
    p.mkdir(parents=True, exist_ok=True)
    try:
        os.chmod(p, 0o700)
    except OSError:
        pass
    return p


def pinned_cert_path(device_id: str, host: str) -> Path:
    key = device_id or host.replace(":", "_").replace("/", "_") or "unknown"
    return _certs_dir() / f"{key}.pem"


def _fetch_leaf_cert_pem(host: str, port: int, timeout: float = 5.0) -> Optional[str]:
    ctx = ssl.create_default_context()
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    try:
        with socket.create_connection((host, port), timeout=timeout) as sock:
            with ctx.wrap_socket(sock, server_hostname=host) as ssock:
                der = ssock.getpeercert(binary_form=True)
                if not der:
                    return None
                return ssl.DER_cert_to_PEM_cert(der)
    except (OSError, ssl.SSLError) as e:
        logger.warning("TOFU fetch failed for %s:%s: %s", host, port, e)
        return None


def _write_pin(path: Path, pem: str) -> None:
    tmp = path.with_suffix(".tmp")
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w") as f:
        f.write(pem)
    tmp.replace(path)
    os.chmod(path, 0o600)


async def ensure_pinned(device_id: str, host: str, port: int) -> Optional[Path]:
    path = pinned_cert_path(device_id, host)
    if path.exists() and path.stat().st_size > 0:
        return path
    pem = await asyncio.to_thread(_fetch_leaf_cert_pem, host, port)
    if not pem:
        return None
    _write_pin(path, pem)
    logger.info("Pinned Fortinet cert for device_id=%r host=%s port=%s", device_id, host, port)
    return path


def _ders(pem: str) -> list[bytes]:
    return [ssl.PEM_cert_to_DER_cert(c) for c in _PEM_CERT_RE.findall(pem)]


def add_pinned(device_id: str, host: str, cert_pem: str) -> None:
    """Also trust the leaf (first certificate) of `cert_pem`.

    Does nothing without an existing pin: pinning only the new leaf would
    refuse the certificate the appliance is still serving.
    """
    path = pinned_cert_path(device_id, host)
    if not path.exists() or path.stat().st_size == 0:
        return
    pinned = _ders(path.read_text())
    leaf = _ders(cert_pem)[0]
    if leaf not in pinned:
        _write_pin(path, "".join(map(ssl.DER_cert_to_PEM_cert, [*pinned, leaf])))


async def settle_pinned(device_id: str, host: str, port: int, cert_pem: str) -> None:
    """Drop every pin but the leaf of `cert_pem`, once the appliance serves it.

    Until then (switch not applied yet, appliance unreachable) nothing is
    dropped, so a later run can still connect either way.
    """
    path = pinned_cert_path(device_id, host)
    if not path.exists():
        return
    leaf = _ders(cert_pem)[0]
    served = await asyncio.to_thread(_fetch_leaf_cert_pem, host, port)
    if served and ssl.PEM_cert_to_DER_cert(served) == leaf:
        _write_pin(path, ssl.DER_cert_to_PEM_cert(leaf))
        logger.info("Pin moved to the deployed cert for device_id=%r host=%s", device_id, host)


def clear_pinned(device_id: str, host: str) -> bool:
    path = pinned_cert_path(device_id, host)
    if path.exists():
        path.unlink(missing_ok=True)
        return True
    return False


def _build_pinned_context(pem_path: Path) -> ssl.SSLContext:
    ctx = ssl.create_default_context(cafile=str(pem_path))
    # Hostname mismatch is fine: pinning the leaf is what protects us.
    ctx.check_hostname = False
    partial_chain = getattr(ssl, "VERIFY_X509_PARTIAL_CHAIN", 0)
    if partial_chain:
        ctx.verify_flags |= partial_chain
    # Safe only because this context trusts nothing but pinned certificates.
    ctx.verify_flags |= _X509_NO_CHECK_TIME
    return ctx


def fortinet_verify(tls_mode: str, device_id: str, host: str) -> bool | ssl.SSLContext:
    """Return the `verify` value for httpx based on the configured mode.

    - "system" → True (use the host CA store; works if the appliance has a
      publicly-signed cert)
    - "tofu"   → SSLContext loading the pinned leaf cert; falls back to
      verify=False if no pin yet (caller should ensure_pinned first)
    - "off"    → False (no verification — discouraged)
    """
    if tls_mode == "off":
        return False
    if tls_mode == "tofu":
        path = pinned_cert_path(device_id, host)
        if path.exists() and path.stat().st_size > 0:
            try:
                return _build_pinned_context(path)
            except (ssl.SSLError, OSError) as exc:
                logger.warning(
                    "pinned cert load failed for %s (%s); falling back to verify=False: %s",
                    host, path, exc,
                )
                return False
        return False
    # default "system"
    return True
