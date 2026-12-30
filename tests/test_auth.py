import pytest
from app.auth import hash_password, verify_password, generate_totp_secret, verify_totp
from app.auth import generate_setup_token, consume_setup_token


def test_password_hash_and_verify():
    hashed = hash_password("mysecret")
    assert verify_password("mysecret", hashed)
    assert not verify_password("wrong", hashed)


def test_totp_verify():
    import pyotp
    secret = generate_totp_secret()
    code = pyotp.TOTP(secret).now()
    assert verify_totp(secret, code)
    assert not verify_totp(secret, "000000")


def test_setup_token_valid(tmp_data_dir):
    token = generate_setup_token()
    assert len(token) == 36  # UUID4
    assert consume_setup_token(token) is True


def test_setup_token_invalid(tmp_data_dir):
    generate_setup_token()
    assert consume_setup_token("wrong-token") is False


def test_setup_token_single_use(tmp_data_dir):
    token = generate_setup_token()
    consume_setup_token(token)
    assert consume_setup_token(token) is False


def test_get_msal_app_builds_confidential_client(tmp_data_dir, tmp_path, mocker):
    """_get_msal_app must use cert credentials, not client_secret."""
    import msal
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric import rsa

    from app.auth import _get_msal_app

    # Prevent network calls during authority discovery
    mocker.patch(
        "msal.authority.tenant_discovery",
        return_value={
            "authorization_endpoint": "https://login.microsoftonline.com/tenant-id/oauth2/v2.0/authorize",
            "token_endpoint": "https://login.microsoftonline.com/tenant-id/oauth2/v2.0/token",
        },
    )

    key_file = tmp_path / "key.pem"
    # msal >= 1.40 parses the key on construction, so it has to be a real one
    key_file.write_bytes(
        rsa.generate_private_key(public_exponent=65537, key_size=2048).private_bytes(
            serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
            serialization.NoEncryption(),
        )
    )

    class FakeCfg:
        class auth:
            oauth_client_id = "client-id"
            oauth_tenant_id = "tenant-id"
            oauth_cert_thumbprint = "AABBCCDDEEFF"
            oauth_cert_key_path = str(key_file)

    app = _get_msal_app(FakeCfg())
    assert isinstance(app, msal.ConfidentialClientApplication)
