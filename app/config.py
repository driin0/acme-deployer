import os
import tempfile
from pathlib import Path
from typing import Literal
from cryptography.fernet import Fernet
from pydantic import BaseModel, Field, ConfigDict, model_validator
import yaml

def _get_data_dir() -> Path:
    return Path(os.getenv("DATA_DIR", "/data"))


def _get_config_path() -> Path:
    return _get_data_dir() / "config.yaml"


def _get_db_path() -> Path:
    return _get_data_dir() / "acme-deployer.db"


def _get_lego_path() -> Path:
    return _get_data_dir() / "lego"


def get_db_path() -> Path:
    return _get_db_path()


def ensure_data_dir_writable() -> None:
    """Fail naming the owner and the fix, not with SQLite's "unable to open
    database file", when the mounted directory belongs to another user — the
    usual state of a folder created on a NAS."""
    data_dir = _get_data_dir()
    try:
        data_dir.mkdir(parents=True, exist_ok=True)
        # Create a file rather than trust os.access: NAS shares carry ACLs.
        with tempfile.NamedTemporaryFile(dir=data_dir):
            pass
    except PermissionError:
        uid, gid = os.getuid(), os.getgid()
        owner = data_dir.stat()
        problem = f"{data_dir} is not writable by uid {uid} gid {gid}"
        chown = f"chown -R {uid}:{gid} on the host directory mounted there"
        if owner.st_uid == 0:
            # Docker creates a missing bind-mount source as root. Running the
            # container as root is not the fix.
            raise RuntimeError(f"{problem}; it belongs to root. Run {chown}.") from None
        raise RuntimeError(
            f"{problem}; it belongs to uid {owner.st_uid} gid {owner.st_gid}. Set "
            f"ACME_DEPLOYER_UID={owner.st_uid} and ACME_DEPLOYER_GID={owner.st_gid} in "
            f".env and recreate the container, or run {chown}."
        ) from None


def get_lego_path() -> Path:
    return _get_lego_path()


def _get_fernet() -> Fernet:
    key = os.environ.get("ACME_SECRET_KEY")
    if not key:
        raise RuntimeError("ACME_SECRET_KEY environment variable is required")
    return Fernet(key.encode())


def encrypt_value(value: str) -> str:
    return "ENC:" + _get_fernet().encrypt(value.encode()).decode()


def decrypt_value(value: str) -> str:
    if not isinstance(value, str) or not value.startswith("ENC:"):
        return value
    try:
        return _get_fernet().decrypt(value[4:].encode()).decode()
    except Exception as e:
        raise ValueError(f"Failed to decrypt config value: {e}") from e


def is_encrypted(value: str) -> bool:
    return isinstance(value, str) and value.startswith("ENC:")


# Fields whose string value is a secret (encrypted as-is).
_SENSITIVE_LEAF = {"password", "smtp_password", "secret", "backup_encryption_key", "api_token"}
# Fields whose dict *values* are secrets (keys are env var names, not secrets).
_SENSITIVE_DICT = {"credentials", "dns_env"}


def _encrypt_config_dict(data: object) -> object:
    if isinstance(data, dict):
        out = {}
        for k, v in data.items():
            if k in _SENSITIVE_DICT and isinstance(v, dict):
                out[k] = {
                    dk: encrypt_value(dv) if isinstance(dv, str) and dv and not is_encrypted(dv) else dv
                    for dk, dv in v.items()
                }
            elif k in _SENSITIVE_LEAF and isinstance(v, str) and v and not is_encrypted(v):
                out[k] = encrypt_value(v)
            else:
                out[k] = _encrypt_config_dict(v)
        return out
    if isinstance(data, list):
        return [_encrypt_config_dict(item) for item in data]
    return data


def _decrypt_config_dict(data: object) -> object:
    if isinstance(data, dict):
        out = {}
        for k, v in data.items():
            if k in _SENSITIVE_DICT and isinstance(v, dict):
                out[k] = {dk: decrypt_value(dv) if isinstance(dv, str) else dv for dk, dv in v.items()}
            elif k in _SENSITIVE_LEAF and isinstance(v, str):
                out[k] = decrypt_value(v)
            else:
                out[k] = _decrypt_config_dict(v)
        return out
    if isinstance(data, list):
        return [_decrypt_config_dict(item) for item in data]
    return data


class SynologyTarget(BaseModel):
    type: Literal["synology"] = "synology"
    nas_id: str = ""
    host: str = ""
    port: int = Field(default=5001, ge=1, le=65535)
    username: str = ""
    password: str = ""
    device_id: str = ""
    as_default: bool = False
    services: list[str] = []


class FortinetTarget(BaseModel):
    """Reference to a configured Fortinet device + per-cert assignment flags."""
    type: Literal["fortinet"] = "fortinet"
    device_id: str = ""           # FK → FortinetDevice.id
    as_admin_cert: bool = False   # set as admin GUI cert (system global)
    as_ssl_vpn_cert: bool = False # set as SSL-VPN server cert
    # Future: SSL-inspection profile names where this cert should be assigned
    ssl_inspection_profiles: list[str] = []


class Certificate(BaseModel):
    name: str
    domains: list[str] = []
    dns_provider: str = ""
    dns_env: dict[str, str] = {}
    dns_credential_id: str = ""
    targets: list[SynologyTarget | FortinetTarget] = []


class Settings(BaseModel):
    acme_email: str = ""
    renewal_threshold_days: int = 30
    check_time: str = "02:00"
    language: str = "en"


class AuthConfig(BaseModel):
    oauth_enabled: bool = False
    totp_enabled: bool = True
    oauth_tenant_id: str = ""
    oauth_client_id: str = ""
    oauth_cert_thumbprint: str = ""
    oauth_cert_key_path: str = ""
    oauth_app_object_id: str = ""
    oauth_sp_object_id: str = ""
    oauth_allowed_domain: str = ""


class EmailConfig(BaseModel):
    model_config = ConfigDict(populate_by_name=True)
    enabled: bool = False
    method: str = "smtp"
    smtp_host: str = ""
    smtp_port: int = 587
    smtp_user: str = ""
    smtp_password: str = ""
    from_address: str = Field(default="", alias="from")
    to: list[str] = []
    graph_tenant_id: str = ""
    graph_client_id: str = ""
    graph_cert_thumbprint: str = ""
    graph_cert_key_path: str = ""
    graph_app_object_id: str = ""
    graph_sp_object_id: str = ""


class WebhookConfig(BaseModel):
    enabled: bool = False
    url: str = ""
    secret: str = ""


class NotifiersConfig(BaseModel):
    email: EmailConfig = Field(default_factory=EmailConfig)
    webhook: WebhookConfig = Field(default_factory=WebhookConfig)


class SharePointConfig(BaseModel):
    enabled: bool = False
    tenant_id: str = ""
    client_id: str = ""
    cert_thumbprint: str = ""
    cert_key_path: str = ""
    app_object_id: str = ""
    sp_object_id: str = ""
    site_id: str = ""
    site_name: str = ""
    drive_id: str = ""
    library: str = "Backups/AcmeDeployer"
    max_backups: int = 10
    # Per-deployment Fernet key used to encrypt config snapshots before upload.
    # Stored encrypted-at-rest with ACME_SECRET_KEY (the project Fernet);
    # exposed to the operator only via the wizard / "show key" flow.
    # Empty value falls back to ACME_SECRET_KEY for backwards compat.
    backup_encryption_key: str = ""


class BackupConfig(BaseModel):
    sharepoint: SharePointConfig = Field(default_factory=SharePointConfig)


class AzureDnsCredential(BaseModel):
    id: str = ""
    name: str = ""
    tenant_id: str = ""
    client_id: str = ""
    app_object_id: str = ""
    sp_object_id: str = ""
    cert_thumbprint: str = ""
    pfx_path: str = ""
    subscription_id: str = ""
    dns_zones: list[str] = []


class SynologyNas(BaseModel):
    id: str = ""
    name: str = ""
    host: str = ""
    port: int = Field(default=5001, ge=1, le=65535)
    username: str = ""
    password: str = ""
    device_id: str = ""
    requires_2fa: bool = False


class FortinetDevice(BaseModel):
    """A Fortinet appliance reachable over its REST API.

    Auth uses a long-lived API token created via System -> Administrators
    -> REST API admin. The token is sent as `Authorization: Bearer <token>`
    on every request.

    TLS modes (`tls_mode`):
      - 'system' — verify against host CA store (use if the appliance has a
        publicly-signed cert)
      - 'tofu'   — Trust-On-First-Use: download the leaf cert on first
        contact and pin it (default; safe for self-signed firewalls)
      - 'off'    — disable verification (discouraged)
    """
    id: str = ""
    name: str = ""
    host: str = ""
    port: int = Field(default=443, ge=1, le=65535)
    api_token: str = ""
    vdom: str = ""
    tls_mode: Literal["system", "tofu", "off"] = "tofu"

    @model_validator(mode="before")
    @classmethod
    def _migrate_verify_tls(cls, data):
        """Backwards-compat: older configs had a boolean verify_tls field.
        Map True → 'system', False → 'off'. New tls_mode wins if both
        are present.
        """
        if isinstance(data, dict) and "verify_tls" in data and "tls_mode" not in data:
            data = {**data, "tls_mode": "system" if data.get("verify_tls") else "off"}
            data.pop("verify_tls", None)
        elif isinstance(data, dict):
            data.pop("verify_tls", None)
        return data


class DnsProviderCredential(BaseModel):
    id: str = ""
    name: str = ""
    type: str = ""
    credentials: dict[str, str] = {}
    # The provider's account file (currently only acme-dns' acmedns.json),
    # encrypted with the same Fernet the credential values use. Held here
    # rather than as a key inside `credentials` because run_lego turns every
    # entry of that dict into an environment variable, and this is not one.
    # Empty string, not None, so an existing config.yaml loads unchanged.
    account_file: str = ""


class AppConfig(BaseModel):
    settings: Settings = Field(default_factory=Settings)
    auth: AuthConfig = Field(default_factory=AuthConfig)
    certificates: list[Certificate] = []
    notifiers: NotifiersConfig = Field(default_factory=NotifiersConfig)
    backup: BackupConfig = Field(default_factory=BackupConfig)
    azure_dns_credentials: list[AzureDnsCredential] = []
    synology_nas: list[SynologyNas] = []
    fortinet_devices: list[FortinetDevice] = []
    dns_provider_credentials: list[DnsProviderCredential] = []


# load_config() is called from every UI request and from background tasks;
# YAML parse + Fernet decrypt of every secret field is wasted work when
# nothing changed. We cache the parsed AppConfig keyed on (path, mtime, size).
_config_cache: tuple[str, float, int, AppConfig] | None = None


def _invalidate_config_cache() -> None:
    global _config_cache
    _config_cache = None


def load_config() -> AppConfig:
    global _config_cache
    config_path = _get_config_path()
    if not config_path.exists():
        return AppConfig()
    st = config_path.stat()
    cache_key = (str(config_path), st.st_mtime, st.st_size)
    if _config_cache is not None:
        c_path, c_mtime, c_size, cached = _config_cache
        if (c_path, c_mtime, c_size) == cache_key:
            return cached
    with open(config_path, encoding="utf-8") as f:
        data = yaml.safe_load(f) or {}
    data = _decrypt_config_dict(data)
    cfg = AppConfig.model_validate(data)
    _config_cache = (*cache_key, cfg)
    return cfg


def save_config(config: AppConfig) -> None:
    config_path = _get_config_path()
    config_path.parent.mkdir(parents=True, exist_ok=True)
    data = config.model_dump(by_alias=True)
    data = _encrypt_config_dict(data)
    with open(config_path, "w", encoding="utf-8") as f:
        yaml.dump(data, f, default_flow_style=False, allow_unicode=True)
    _invalidate_config_cache()
