"""Encrypted, TTL-bounded wizard state persistence.

State is serialized to JSON, then encrypted with the project Fernet key
(ACME_SECRET_KEY) before being written. Files are mode 0o600.

Wizards typically hold short-lived OAuth/Graph access tokens with broad
scopes — encrypting at rest limits leakage if the data dir is exposed.
"""
import json
import os
import time
import uuid
from pathlib import Path

from app.config import decrypt_value, encrypt_value

TTL_SECONDS = 1800  # 30 minutes — short enough to bound token exposure


def new_wizard_id() -> str:
    return uuid.uuid4().hex


def _state_dir(data_dir: str | Path) -> Path:
    p = Path(data_dir) / "wizard_state"
    p.mkdir(parents=True, exist_ok=True)
    return p


def _state_path(data_dir: str | Path, wizard_id: str) -> Path:
    return _state_dir(data_dir) / f"{wizard_id}.json"


def save_state(data_dir: str | Path, wizard_id: str, state: dict) -> None:
    path = _state_path(data_dir, wizard_id)
    payload = json.dumps({"ts": time.time(), "state": state})
    encrypted = encrypt_value(payload)
    tmp = path.with_suffix(".tmp")
    # Write with restrictive perms from the start.
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    try:
        with os.fdopen(fd, "w") as f:
            f.write(encrypted)
    except Exception:
        os.close(fd)
        raise
    os.chmod(tmp, 0o600)
    tmp.replace(path)
    # Some filesystems reset perms on rename.
    os.chmod(path, 0o600)


def load_state(data_dir: str | Path, wizard_id: str) -> dict | None:
    path = _state_path(data_dir, wizard_id)
    if not path.exists():
        return None
    try:
        encrypted = path.read_text()
        decrypted = decrypt_value(encrypted)
        data = json.loads(decrypted)
        if time.time() - data["ts"] > TTL_SECONDS:
            path.unlink(missing_ok=True)
            return None
        return data["state"]
    except Exception:
        return None


def clear_state(data_dir: str | Path, wizard_id: str) -> None:
    _state_path(data_dir, wizard_id).unlink(missing_ok=True)


def gc_expired(data_dir: str | Path) -> None:
    for f in _state_dir(data_dir).glob("*.json"):
        try:
            data = json.loads(decrypt_value(f.read_text()))
            if time.time() - data["ts"] > TTL_SECONDS:
                f.unlink(missing_ok=True)
        except Exception:
            f.unlink(missing_ok=True)
