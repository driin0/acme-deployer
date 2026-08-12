import pytest

from app.backup.crypto import (
    decrypt_bytes,
    emergency_kit_text,
    encrypt_bytes,
    generate_backup_key,
    hex_display_to_key,
    key_to_hex_display,
)


def test_generate_backup_key_format():
    k = generate_backup_key()
    assert isinstance(k, str)
    # Fernet keys are 32 raw bytes urlsafe-base64-encoded → 44 chars with '='
    assert len(k) == 44
    assert k.endswith("=")


def test_roundtrip_encrypt_decrypt():
    key = generate_backup_key()
    plaintext = b"hello world payload"
    encrypted = encrypt_bytes(plaintext, key)
    assert encrypted != plaintext
    assert decrypt_bytes(encrypted, key) == plaintext


def test_decrypt_wrong_key_raises_value_error():
    k1 = generate_backup_key()
    k2 = generate_backup_key()
    encrypted = encrypt_bytes(b"data", k1)
    with pytest.raises(ValueError, match="wrong key"):
        decrypt_bytes(encrypted, k2)


def test_decrypt_corrupted_raises_value_error():
    key = generate_backup_key()
    with pytest.raises(ValueError, match="wrong key"):
        decrypt_bytes(b"not-fernet-payload", key)


def test_hex_display_format():
    key = generate_backup_key()
    display = key_to_hex_display(key)
    # 32 bytes = 64 hex chars → 8 groups of 8 chars separated by '-'
    parts = display.split("-")
    assert len(parts) == 8
    for p in parts:
        assert len(p) == 8
        int(p, 16)  # parses as hex
    # all uppercase
    assert display == display.upper()


def test_hex_display_roundtrip():
    key = generate_backup_key()
    display = key_to_hex_display(key)
    recovered = hex_display_to_key(display)
    assert recovered == key


def test_hex_display_tolerant_of_whitespace_and_case():
    key = generate_backup_key()
    display = key_to_hex_display(key)
    # User pastes lowercase with extra spaces/newlines
    messy = display.lower().replace("-", " - \n  ")
    assert hex_display_to_key(messy) == key


def test_emergency_kit_contains_key_and_instructions():
    key = generate_backup_key()
    kit = emergency_kit_text(key, "2026-05-06 12:34 UTC")
    assert key_to_hex_display(key) in kit
    assert "MANUAL DECRYPTION" in kit
    assert "pip install cryptography" in kit
    assert "Fernet" in kit
    assert "2026-05-06 12:34 UTC" in kit
    # Sanity: the kit should not leak the raw base64 key anywhere
    assert key not in kit
