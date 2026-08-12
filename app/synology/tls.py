"""TLS cert pinning for Synology DSM (TOFU).

DSM ships with a self-signed cert by default. Verifying it requires either
disabling TLS (verify=False, what we used to do) or pinning the cert.

Approach: Trust On First Use (TOFU).
  - First connection to a NAS: fetch the leaf cert via raw socket, save as PEM
    under data/synology_certs/<nas_id>.pem (mode 0o600 on the directory).
  - Subsequent connections: verify the DSM cert against BOTH the pinned PEM
    AND the system CA bundle. This is the key subtlety: acme-deployer's whole
    job is to install a publicly-trusted (Let's Encrypt) cert on the NAS, so
    the NAS cert is *expected* to rotate away from the pinned self-signed leaf.
    Once it does, the pin goes stale and pin-only verification fails with
    "unable to get local issuer certificate" — breaking discovery/deploy on
    the tool's own certs. Trusting the system CAs alongside the pin means the
    self-signed phase is covered by the pin and the post-deploy phase (and all
    future renewals) is covered by the public trust store.
  - If the pinned PEM does not exist yet, the helper falls back to verify=False
    AND saves the leaf cert atomically — that's the TOFU step.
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


def _certs_dir(data_dir: Path) -> Path:
    p = data_dir / "synology_certs"
    p.mkdir(parents=True, exist_ok=True)
    try:
        os.chmod(p, 0o700)
    except OSError:
        pass
    return p


def pinned_cert_path(nas_id: str, host: str) -> Path:
    """PEM path for a NAS. Falls back to host-keyed path when nas_id is empty
    (legacy inline targets that have no id)."""
    from app.config import _get_data_dir

    key = nas_id or host.replace(":", "_").replace("/", "_") or "unknown"
    return _certs_dir(_get_data_dir()) / f"{key}.pem"


def _fetch_leaf_cert_pem(host: str, port: int, timeout: float = 5.0) -> Optional[str]:
    """Connect once with verify=False to grab the leaf cert and return as PEM."""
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


async def _fetch_leaf_cert_pem_async(host: str, port: int) -> Optional[str]:
    return await asyncio.to_thread(_fetch_leaf_cert_pem, host, port)


async def ensure_pinned(nas_id: str, host: str, port: int) -> Optional[Path]:
    """Make sure a pinned PEM exists for this NAS; create via TOFU if missing.

    Returns the PEM path on success, or None if TOFU could not complete (host
    unreachable). Caller may then fall back to verify=False for that one call.
    """
    path = pinned_cert_path(nas_id, host)
    if path.exists() and path.stat().st_size > 0:
        return path
    pem = await _fetch_leaf_cert_pem_async(host, port)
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
    logger.info("Pinned DSM cert for nas_id=%r host=%s port=%s", nas_id, host, port)
    return path


def clear_pinned(nas_id: str, host: str) -> bool:
    """Delete the pinned PEM (e.g. after the NAS rotates its cert)."""
    path = pinned_cert_path(nas_id, host)
    if path.exists():
        path.unlink(missing_ok=True)
        return True
    return False


def _build_pinned_context(pem_path: Path) -> ssl.SSLContext:
    """Build an SSLContext that trusts the pinned leaf cert AND the system CAs.

    Two trust anchors are needed because the NAS cert rotates over the tool's
    lifecycle:
      - Self-signed phase (before acme-deployer runs): DSM ships a self-signed
        cert that is NOT marked as a CA (no basicConstraints CA:TRUE). OpenSSL
        refuses to use such a cert as a trust anchor unless
        VERIFY_X509_PARTIAL_CHAIN is set — that flag lets any cert in the store
        anchor a chain, which is what makes leaf pinning work.
      - Public-CA phase (after acme-deployer installs a Let's Encrypt cert, and
        across every subsequent renewal): the pinned self-signed leaf no longer
        matches, so verification must fall through to the system trust store.

    Loading the system defaults first and then adding the pinned leaf gives a
    trust store of {public roots} ∪ {pinned leaf}; either can validate the
    connection. Without the system CAs, pin-only verification raised
    CERTIFICATE_VERIFY_FAILED ("unable to get local issuer certificate") the
    moment the tool rotated the NAS cert.
    """
    ctx = ssl.create_default_context()  # loads the system CA bundle
    ctx.load_verify_locations(cafile=str(pem_path))  # + the pinned DSM leaf
    # DSM cert SAN rarely matches the IP we use to reach it; the pin (or public
    # CA) is what protects us, hostname mismatch is irrelevant here.
    ctx.check_hostname = False
    partial_chain = getattr(ssl, "VERIFY_X509_PARTIAL_CHAIN", 0)
    if partial_chain:
        ctx.verify_flags |= partial_chain
    return ctx


def synology_client(
    nas_id: str,
    host: str,
    port: int,
    *,
    timeout: float = 30.0,
) -> httpx.AsyncClient:
    """Return an AsyncClient configured to verify against the pinned PEM if
    available, else verify=False (only acceptable for TOFU/initial-touch calls).

    This function is sync; it does NOT perform TOFU. Callers that need to ensure
    a pin exists should `await ensure_pinned(...)` first.
    """
    path = pinned_cert_path(nas_id, host)
    if path.exists() and path.stat().st_size > 0:
        try:
            ctx = _build_pinned_context(path)
            return httpx.AsyncClient(verify=ctx, timeout=timeout)
        except (ssl.SSLError, OSError) as exc:
            logger.warning(
                "pinned cert load failed for %s (%s); falling back to verify=False: %s",
                host, path, exc,
            )
    return httpx.AsyncClient(verify=False, timeout=timeout)
