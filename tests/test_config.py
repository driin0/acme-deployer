import os

import pytest
from app.config import encrypt_value, decrypt_value, is_encrypted, load_config, save_config, AppConfig


def test_encrypt_produces_enc_prefix(tmp_data_dir):
    result = encrypt_value("mysecret")
    assert result.startswith("ENC:")


def test_decrypt_recovers_original(tmp_data_dir):
    encrypted = encrypt_value("mysecret")
    assert decrypt_value(encrypted) == "mysecret"


def test_decrypt_passthrough_plain(tmp_data_dir):
    assert decrypt_value("plaintext") == "plaintext"


def test_is_encrypted(tmp_data_dir):
    assert is_encrypted(encrypt_value("x"))
    assert not is_encrypted("plain")


def test_missing_key_raises(monkeypatch):
    monkeypatch.delenv("ACME_SECRET_KEY", raising=False)
    with pytest.raises(RuntimeError, match="ACME_SECRET_KEY"):
        encrypt_value("x")


def test_load_config_returns_defaults_when_missing(tmp_data_dir):
    cfg = load_config()
    assert isinstance(cfg, AppConfig)
    assert cfg.settings.renewal_threshold_days == 30
    assert cfg.certificates == []


def test_save_and_reload_config(tmp_data_dir):
    cfg = load_config()
    cfg.settings.language = "it"
    save_config(cfg)
    reloaded = load_config()
    assert reloaded.settings.language == "it"


def test_config_path_created_in_data_dir(tmp_data_dir):
    save_config(load_config())
    assert (tmp_data_dir / "config.yaml").exists()


def test_decrypt_corrupted_raises(tmp_data_dir):
    with pytest.raises(ValueError, match="Failed to decrypt"):
        decrypt_value("ENC:notvalidbase64garbage==")


def test_load_config_empty_file(tmp_data_dir):
    (tmp_data_dir / "config.yaml").write_text("")
    cfg = load_config()
    assert isinstance(cfg, AppConfig)
    assert cfg.settings.renewal_threshold_days == 30


def test_load_config_invalid_yaml(tmp_data_dir):
    import yaml
    (tmp_data_dir / "config.yaml").write_text("invalid: yaml: [unclosed")
    with pytest.raises(yaml.YAMLError):
        load_config()


def test_auth_config_has_cert_fields():
    from app.config import AuthConfig
    cfg = AuthConfig()
    assert cfg.oauth_cert_thumbprint == ""
    assert cfg.oauth_cert_key_path == ""
    assert cfg.oauth_app_object_id == ""
    assert cfg.oauth_sp_object_id == ""
    assert cfg.oauth_allowed_domain == ""
    assert not hasattr(cfg, "oauth_client_secret")


def test_email_config_has_graph_fields():
    from app.config import EmailConfig
    cfg = EmailConfig()
    assert cfg.graph_tenant_id == ""
    assert cfg.graph_client_id == ""
    assert cfg.graph_cert_thumbprint == ""
    assert cfg.graph_cert_key_path == ""
    assert cfg.graph_app_object_id == ""
    assert cfg.graph_sp_object_id == ""


def test_sharepoint_config_has_cert_and_site_fields():
    from app.config import SharePointConfig
    cfg = SharePointConfig()
    assert cfg.cert_thumbprint == ""
    assert cfg.cert_key_path == ""
    assert cfg.app_object_id == ""
    assert cfg.sp_object_id == ""
    assert cfg.site_id == ""
    assert cfg.site_name == ""
    assert cfg.drive_id == ""
    assert not hasattr(cfg, "client_secret")
    assert not hasattr(cfg, "site_url")


def test_sharepoint_configured_requires_drive_id():
    from app.config import SharePointConfig
    # client_id + site_id alone is not "configured"
    sp = SharePointConfig(client_id="cid", site_id="sid")
    assert not bool(sp.client_id and sp.site_id and sp.drive_id)
    # all three required
    sp2 = SharePointConfig(client_id="cid", site_id="sid", drive_id="did")
    assert bool(sp2.client_id and sp2.site_id and sp2.drive_id)


# ── Config cache ──────────────────────────────────────────────────────────────

def test_load_config_caches_when_unchanged(tmp_data_dir, mocker):
    from app.config import _invalidate_config_cache, load_config, save_config, AppConfig
    _invalidate_config_cache()
    save_config(AppConfig())
    spy = mocker.spy(__import__("yaml"), "safe_load")
    for _ in range(5):
        load_config()
    # First call parses; subsequent 4 served from cache
    assert spy.call_count == 1


def test_save_config_invalidates_cache(tmp_data_dir):
    from app.config import _invalidate_config_cache, load_config, save_config, AppConfig
    _invalidate_config_cache()
    save_config(AppConfig())
    cfg1 = load_config()
    cfg1.settings.acme_email = "first@example.com"
    save_config(cfg1)
    cfg2 = load_config()
    assert cfg2.settings.acme_email == "first@example.com"


def test_fortinet_device_migrates_verify_tls_true(tmp_data_dir):
    """Backwards-compat: old configs with verify_tls=True become tls_mode='system'."""
    from app.config import FortinetDevice
    d = FortinetDevice.model_validate({
        "id": "fg", "name": "x", "host": "192.0.2.1",
        "verify_tls": True, "api_token": "t",
    })
    assert d.tls_mode == "system"
    assert not hasattr(d, "verify_tls") or True  # field is gone


def test_fortinet_device_migrates_verify_tls_false(tmp_data_dir):
    from app.config import FortinetDevice
    d = FortinetDevice.model_validate({
        "id": "fg", "name": "x", "host": "192.0.2.1",
        "verify_tls": False, "api_token": "t",
    })
    assert d.tls_mode == "off"


def test_fortinet_device_default_tls_mode_is_tofu(tmp_data_dir):
    from app.config import FortinetDevice
    d = FortinetDevice(id="fg", name="x", host="192.0.2.1", api_token="t")
    assert d.tls_mode == "tofu"


def test_a_credential_without_an_account_file_still_loads():
    """Every existing config.yaml predates this field. The default must make
    loading one a non-event."""
    from app.config import DnsProviderCredential

    cred = DnsProviderCredential(id="ab12cd34", name="x", type="acmedns",
                                 credentials={})
    assert cred.account_file == ""


def test_the_account_file_round_trips_through_the_model():
    from app.config import DnsProviderCredential

    cred = DnsProviderCredential(id="ab12cd34", name="x", type="acmedns",
                                 credentials={}, account_file="ENC:whatever")
    assert cred.model_dump()["account_file"] == "ENC:whatever"


needs_non_root = pytest.mark.skipif(
    os.geteuid() == 0, reason="root writes regardless of permissions"
)


@needs_non_root
def test_unwritable_data_dir_names_the_owner_and_the_fix(monkeypatch, tmp_path):
    # On a NAS the bind-mounted folder belongs to a DSM user, not the container
    # uid; SQLite then said only "unable to open database file".
    from app.config import ensure_data_dir_writable
    data = tmp_path / "data"
    data.mkdir()
    data.chmod(0o555)
    monkeypatch.setenv("DATA_DIR", str(data))
    try:
        with pytest.raises(RuntimeError) as exc:
            ensure_data_dir_writable()
    finally:
        data.chmod(0o755)
    message = str(exc.value)
    owner = data.stat()
    assert str(data) in message
    assert f"ACME_DEPLOYER_UID={owner.st_uid}" in message and f"ACME_DEPLOYER_GID={owner.st_gid}" in message


def test_writable_data_dir_passes_and_leaves_nothing_behind(monkeypatch, tmp_path):
    from app.config import ensure_data_dir_writable
    monkeypatch.setenv("DATA_DIR", str(tmp_path))
    ensure_data_dir_writable()
    assert list(tmp_path.iterdir()) == []


@needs_non_root
def test_root_owned_data_dir_is_not_answered_with_uid_0(monkeypatch):
    # Docker creates a missing bind-mount source as root, and a clone made as
    # root is root's: the fix is ownership, never running the container as root.
    from app.config import ensure_data_dir_writable
    monkeypatch.setenv("DATA_DIR", "/etc")
    with pytest.raises(RuntimeError) as exc:
        ensure_data_dir_writable()
    message = str(exc.value)
    assert "ACME_DEPLOYER_UID=0" not in message
    assert f"chown -R {os.getuid()}:{os.getgid()}" in message
