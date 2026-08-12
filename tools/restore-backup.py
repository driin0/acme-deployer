#!/usr/bin/env python3
"""Standalone offline restore tool for acme-deployer SharePoint backups.

Decrypts an acme-deployer-backup-*.enc file using the backup encryption
key (the one shown by the wizard / emergency-kit). Outputs a JSON dump of
the configuration to stdout, suitable for inspection or piping into a
restore on a fresh deployment.

Requirements: just `cryptography` (pip install cryptography). Does NOT
need the rest of the acme-deployer codebase or its environment.

Usage examples:
  python3 tools/restore-backup.py --file backup.enc \\
      --key AABBCCDD-EEFF0011-22334455-66778899-AABBCCDD-EEFF0011-22334455-66778899
  python3 tools/restore-backup.py --file backup.enc --key-file emergency-kit.txt
  python3 tools/restore-backup.py --file backup.enc --key-env BACKUP_KEY > config.json

Recover the YAML config (subject to ACME_SECRET_KEY for inner secrets):
  python3 tools/restore-backup.py --file backup.enc --key ... --yaml > config.yaml
"""
from __future__ import annotations

import argparse
import base64
import binascii
import json
import os
import re
import sys


def hex_display_to_key(display: str) -> str:
    """Convert 'AABBCCDD-EEFF0011-...' (or hex with whitespace) to a Fernet
    base64-urlsafe key string."""
    cleaned = re.sub(r"[\s\-]", "", display).strip()
    raw = binascii.unhexlify(cleaned)
    if len(raw) != 32:
        raise SystemExit(
            f"error: expected a 32-byte key (64 hex chars), got {len(raw)} bytes"
        )
    return base64.urlsafe_b64encode(raw).decode("ascii")


def extract_key_from_emergency_kit(text: str) -> str:
    """Find the 'BACKUP ENCRYPTION KEY (hex)' block in an emergency-kit .txt."""
    m = re.search(
        r"BACKUP ENCRYPTION KEY[^\n]*\n[-]+\n([A-Fa-f0-9-\s]+)",
        text,
    )
    if not m:
        raise SystemExit("error: could not find a key block in --key-file")
    return m.group(1).strip()


def main() -> int:
    p = argparse.ArgumentParser(
        description="Decrypt an acme-deployer SharePoint backup .enc file.",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog=__doc__,
    )
    p.add_argument("--file", "-f", required=True,
                   help="Path to the encrypted backup (.enc).")
    g = p.add_mutually_exclusive_group(required=True)
    g.add_argument("--key", help="Backup key in 8-group hex format.")
    g.add_argument("--key-file",
                   help="Path to an emergency-kit .txt; the script extracts the key from it.")
    g.add_argument("--key-env",
                   help="Name of an environment variable holding the key.")
    p.add_argument("--yaml", action="store_true",
                   help="Render the recovered config as YAML instead of JSON.")
    args = p.parse_args()

    try:
        from cryptography.fernet import Fernet
    except ImportError:
        print("error: cryptography is required (pip install cryptography)", file=sys.stderr)
        return 2

    if args.key:
        key_b64 = hex_display_to_key(args.key)
    elif args.key_env:
        raw = os.environ.get(args.key_env, "")
        if not raw:
            raise SystemExit(f"error: environment variable {args.key_env} is empty")
        key_b64 = hex_display_to_key(raw)
    else:
        with open(args.key_file, "r", encoding="utf-8") as fh:
            key_b64 = hex_display_to_key(extract_key_from_emergency_kit(fh.read()))

    with open(args.file, "rb") as fh:
        encrypted = fh.read()

    try:
        plaintext = Fernet(key_b64.encode()).decrypt(encrypted)
    except Exception as e:
        print(f"error: decryption failed (wrong key or corrupted file): {e}",
              file=sys.stderr)
        return 1

    config = json.loads(plaintext)

    if args.yaml:
        try:
            import yaml
        except ImportError:
            print("error: --yaml requires PyYAML (pip install pyyaml)", file=sys.stderr)
            return 2
        print(yaml.safe_dump(config, default_flow_style=False, allow_unicode=True))
    else:
        print(json.dumps(config, indent=2))
    return 0


if __name__ == "__main__":
    sys.exit(main())
