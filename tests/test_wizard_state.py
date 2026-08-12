import json
import os
import stat

from app.wizard_state import (
    TTL_SECONDS, clear_state, gc_expired, load_state, new_wizard_id, save_state,
)


def test_new_wizard_id_is_hex_string():
    wid = new_wizard_id()
    assert len(wid) == 32
    assert all(c in "0123456789abcdef" for c in wid)


def test_save_and_load_roundtrip(tmp_data_dir):
    wid = new_wizard_id()
    state = {"step": "device", "token": "abc123", "items": [1, 2, 3]}
    save_state(tmp_data_dir, wid, state)
    assert load_state(tmp_data_dir, wid) == state


def test_load_missing_returns_none(tmp_data_dir):
    assert load_state(tmp_data_dir, "nonexistent") is None


def test_clear_removes_state(tmp_data_dir):
    wid = new_wizard_id()
    save_state(tmp_data_dir, wid, {"step": "intro"})
    clear_state(tmp_data_dir, wid)
    assert load_state(tmp_data_dir, wid) is None


def test_clear_missing_is_noop(tmp_data_dir):
    clear_state(tmp_data_dir, "missing")  # must not raise


def test_load_expired_returns_none(tmp_data_dir, monkeypatch):
    wid = new_wizard_id()
    save_state(tmp_data_dir, wid, {"step": "device"})
    monkeypatch.setattr("app.wizard_state.TTL_SECONDS", -1)
    assert load_state(tmp_data_dir, wid) is None


def test_gc_removes_expired(tmp_data_dir, monkeypatch):
    wid = new_wizard_id()
    save_state(tmp_data_dir, wid, {"step": "device"})
    monkeypatch.setattr("app.wizard_state.TTL_SECONDS", -1)
    gc_expired(tmp_data_dir)
    assert not (tmp_data_dir / "wizard_state" / f"{wid}.json").exists()


def test_gc_keeps_fresh(tmp_data_dir):
    wid = new_wizard_id()
    save_state(tmp_data_dir, wid, {"step": "device"})
    gc_expired(tmp_data_dir)
    assert load_state(tmp_data_dir, wid) is not None


def test_atomic_write_leaves_no_tmp(tmp_data_dir):
    wid = new_wizard_id()
    save_state(tmp_data_dir, wid, {"step": "done"})
    assert list((tmp_data_dir / "wizard_state").glob("*.tmp")) == []


def test_state_file_is_encrypted_on_disk(tmp_data_dir):
    wid = new_wizard_id()
    secret_token = "secret-bearer-token-EXTREMELY-SENSITIVE-DO-NOT-LEAK"
    save_state(tmp_data_dir, wid, {"step": "device", "token": secret_token})
    raw = (tmp_data_dir / "wizard_state" / f"{wid}.json").read_text()
    assert secret_token not in raw, "wizard_state must not store tokens in cleartext"
    # Plaintext JSON would also include the literal "step" key as a UTF-8 string
    assert '"step"' not in raw


def test_state_file_has_owner_only_permissions(tmp_data_dir):
    wid = new_wizard_id()
    save_state(tmp_data_dir, wid, {"step": "device"})
    path = tmp_data_dir / "wizard_state" / f"{wid}.json"
    mode = stat.S_IMODE(path.stat().st_mode)
    assert mode == 0o600, f"expected 0o600, got {oct(mode)}"


def test_ttl_default_is_30_minutes():
    # Reduced from 2h to 30 min to limit token-in-state exposure window.
    assert TTL_SECONDS == 1800


def test_corrupt_file_returns_none(tmp_data_dir):
    wid = new_wizard_id()
    path = tmp_data_dir / "wizard_state"
    path.mkdir(parents=True, exist_ok=True)
    (path / f"{wid}.json").write_text("not-valid-encrypted-base64-{{garbage}}")
    assert load_state(tmp_data_dir, wid) is None


# ── WizardSession class ───────────────────────────────────────────────────────

def test_wizard_session_save_load_clear(tmp_data_dir):
    from app.routers._wizard_base import WizardSession
    from starlette.requests import Request

    fake_req = type("R", (), {"session": {}})()
    sess = WizardSession(fake_req, "test_key")
    assert sess.load() == {}
    sess.save({"step": "device", "token": "abc"})
    assert "test_key" in fake_req.session
    assert sess.load() == {"step": "device", "token": "abc"}
    sess.clear()
    assert "test_key" not in fake_req.session
    assert sess.load() == {}
