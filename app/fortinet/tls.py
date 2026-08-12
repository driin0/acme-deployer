"""TOFU TLS pinning for Fortinet appliances — same pattern as app/synology/tls.

FortiGate ships with a self-signed cert by default (or any cert not in the
public CA chain). 'verify=True' fails with CERTIFICATE_VERIFY_FAILED;
'verify=False' loses MITM protection. TOFU is the safe middle ground for
LAN/management traffic.

See app/synology/tls.py for the original implementation.
"""
from __future__ import annotations

import asyncio
import logging
import os
import socket
import ssl
from pathlib import Path
from typing import Optional

import httpx

logger = logging.getLogger(__name__)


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


async def ensure_pinned(device_id: str, host: str, port: int) -> Optional[Path]:
    path = pinned_cert_path(device_id, host)
    if path.exists() and path.stat().st_size > 0:
        return path
    pem = await asyncio.to_thread(_fetch_leaf_cert_pem, host, port)
    if not pem:
        return None
    tmp = path.with_suffix(".tmp")
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    try:
        with os.fdopen(fd, "w") as f:
            f.write(pem)
    except Exception:
        os.close(fd)
        raise
    tmp.replace(path)
    os.chmod(path, 0o600)
    logger.info("Pinned Fortinet cert for device_id=%r host=%s port=%s", device_id, host, port)
    return path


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
