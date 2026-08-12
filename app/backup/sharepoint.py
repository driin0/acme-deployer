import logging
import msal
import httpx
from pathlib import Path
from datetime import datetime, timezone
from app.backup.crypto import encrypt_bytes
from app.config import load_config, _get_fernet

logger = logging.getLogger(__name__)


def _backup_cipher_key() -> str:
    """Return the Fernet key to use for backup encryption.

    Prefers the dedicated SharePointConfig.backup_encryption_key. Falls
    back to ACME_SECRET_KEY for installs that pre-date the wizard step
    that generates the dedicated key — historical backups remain
    decryptable with the project key.
    """
    cfg = load_config()
    enc = cfg.backup.sharepoint.backup_encryption_key
    if enc:
        return enc
    import os
    return os.environ["ACME_SECRET_KEY"]


def _get_token() -> str:
    cfg = load_config()
    sp = cfg.backup.sharepoint
    private_key = Path(sp.cert_key_path).read_bytes()
    app = msal.ConfidentialClientApplication(
        client_id=sp.client_id,
        authority=f"https://login.microsoftonline.com/{sp.tenant_id}",
        client_credential={
            "thumbprint": sp.cert_thumbprint,
            "private_key": private_key,
        },
    )
    result = app.acquire_token_for_client(["https://graph.microsoft.com/.default"])
    if "access_token" not in result:
        raise RuntimeError(f"Graph token error: {result.get('error_description')}")
    return result["access_token"]


def _delete_file(drive_id: str, item_id: str, token: str) -> None:
    httpx.delete(
        f"https://graph.microsoft.com/v1.0/drives/{drive_id}/items/{item_id}",
        headers={"Authorization": f"Bearer {token}"},
        timeout=15,
    ).raise_for_status()


def _list_files_with_token(token: str, drive_id: str, library: str) -> list[dict]:
    """List backup files. Returns [] (logged) if the folder doesn't exist yet
    rather than raising — callers (UI, cleanup) treat 'no folder' the same as
    'no files'."""
    # Graph: percent-encode the path so 'Backups/AcmeDeployer' with sub-folders
    # is reachable. urllib.parse.quote with safe='/' keeps the path separators.
    from urllib.parse import quote
    encoded = quote(library.strip("/"), safe="/")
    url = f"https://graph.microsoft.com/v1.0/drives/{drive_id}/root:/{encoded}:/children"
    resp = httpx.get(
        url,
        headers={"Authorization": f"Bearer {token}"},
        params={"$select": "id,name,size,lastModifiedDateTime"},
        timeout=15,
    )
    if resp.status_code in (404, 401, 403):
        # Folder not created yet (404) or read perm not (yet) propagated.
        # The first PUT will create the folder implicitly; subsequent listings
        # will succeed.
        logger.info("list_files: %s on %s — treating as empty folder", resp.status_code, url)
        return []
    resp.raise_for_status()
    files = resp.json().get("value", [])
    files.sort(key=lambda f: f.get("lastModifiedDateTime", ""), reverse=True)
    return files


def list_files() -> list[dict]:
    """Return backup files from SharePoint, newest first."""
    cfg = load_config()
    sp = cfg.backup.sharepoint
    return _list_files_with_token(_get_token(), sp.drive_id, sp.library)


def run_backup() -> None:
    cfg = load_config()
    sp = cfg.backup.sharepoint
    if not sp.enabled:
        return

    config_json = cfg.model_dump_json(by_alias=True).encode("utf-8")
    encrypted = encrypt_bytes(config_json, _backup_cipher_key())
    # Local time (TZ env var on the container, defaults to Europe/Rome).
    # The .astimezone() call drops the UTC tag and emits the wall-clock time
    # the user expects to see in the filename.
    timestamp = datetime.now(timezone.utc).astimezone().strftime("%Y%m%d-%H%M%S")
    filename = f"acme-deployer-backup-{timestamp}.enc"

    token = _get_token()
    httpx.put(
        f"https://graph.microsoft.com/v1.0/drives/{sp.drive_id}/root:/{sp.library}/{filename}:/content",
        content=encrypted,
        headers={
            "Authorization": f"Bearer {token}",
            "Content-Type": "application/octet-stream",
        },
        timeout=30,
    ).raise_for_status()

    if sp.max_backups > 0:
        try:
            files = _list_files_with_token(token, sp.drive_id, sp.library)
        except Exception:
            logger.warning("backup cleanup: list_files failed; skipping rotation", exc_info=True)
            files = []
        for old in files[sp.max_backups:]:
            try:
                _delete_file(sp.drive_id, old["id"], token)
            except Exception:
                logger.warning("backup cleanup: delete %s failed", old.get("name"), exc_info=True)
