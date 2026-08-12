"""Backup encryption helpers (separate key from runtime ACME_SECRET_KEY).

The pattern follows Home Assistant's backup encryption:
the backup key is generated once during the SharePoint wizard, shown to the
operator in a printable hex format (8-group, easy to type into a password
manager or write down), and stored encrypted inside the project config.

If the operator loses ACME_SECRET_KEY, they can still recover backups with
the backup key alone via tools/restore-backup.py — disaster-recovery scenario.
"""
from __future__ import annotations

import base64
from cryptography.fernet import Fernet


def generate_backup_key() -> str:
    """Generate a fresh Fernet key (32 random bytes, urlsafe-base64)."""
    return Fernet.generate_key().decode("ascii")


def encrypt_bytes(plaintext: bytes, key_b64: str) -> bytes:
    """Encrypt arbitrary bytes with the given Fernet key (base64-encoded)."""
    return Fernet(key_b64.encode()).encrypt(plaintext)


def decrypt_bytes(data: bytes, key_b64: str) -> bytes:
    """Decrypt Fernet-encrypted bytes; raises ValueError on wrong key/corruption."""
    try:
        return Fernet(key_b64.encode()).decrypt(data)
    except Exception as exc:
        raise ValueError("wrong key or corrupted data") from exc


def key_to_hex_display(key_b64: str) -> str:
    """Format the Fernet key as 8 groups of 8 hex chars: 'AABBCCDD-EEFF0011-...'

    Easier to read aloud, type, or write on paper than the raw base64.
    """
    raw = base64.urlsafe_b64decode(key_b64.encode())
    hex_str = raw.hex().upper()
    return "-".join(hex_str[i:i + 8] for i in range(0, len(hex_str), 8))


def hex_display_to_key(display: str) -> str:
    """Inverse of key_to_hex_display. Tolerant of spaces and dashes."""
    hex_str = display.replace("-", "").replace(" ", "").strip().lower()
    raw = bytes.fromhex(hex_str)
    return base64.urlsafe_b64encode(raw).decode("ascii")


def emergency_kit_text(key_b64: str, generated_at: str) -> str:
    """A printable plain-text 'kit' with the backup key + manual restore steps.

    Operator should keep this in a password manager / vault / printed copy.
    """
    key_hex = key_to_hex_display(key_b64)
    return f"""acme-deployer — Emergency Decryption Kit
==========================================
Generated: {generated_at}

BACKUP ENCRYPTION KEY (hex)
----------------------------
{key_hex}

MANUAL DECRYPTION (Python 3, no acme-deployer install required)
----------------------------------------------------------------
pip install cryptography

# Save the encrypted backup as 'backup.enc' in the same directory.
python3 - <<'PY'
import base64, binascii, json
from cryptography.fernet import Fernet

key_hex = "{key_hex}"
key_b64 = base64.urlsafe_b64encode(
    binascii.unhexlify(key_hex.replace("-", ""))
).decode()

with open("backup.enc", "rb") as fh:
    data = fh.read()

plaintext = Fernet(key_b64.encode()).decrypt(data)
config = json.loads(plaintext)
print(json.dumps(config, indent=2))
PY

The decoded JSON is the full acme-deployer configuration (Synology NASes,
Azure DNS credentials, OAuth registrations, etc.). Field values that were
encrypted-at-rest with ACME_SECRET_KEY remain prefixed 'ENC:' inside this
JSON — they are recoverable only if you also still have ACME_SECRET_KEY.

Keep this kit in a SAFE, OFFLINE location (password manager, vault, paper).
"""


__all__ = [
    "generate_backup_key",
    "encrypt_bytes",
    "decrypt_bytes",
    "key_to_hex_display",
    "hex_display_to_key",
    "emergency_kit_text",
]
