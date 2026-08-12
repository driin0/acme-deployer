import base64
import datetime
import requests

from cryptography import x509
from cryptography.hazmat.backends import default_backend
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import NameOID

GRAPH = "https://graph.microsoft.com/v1.0"


def generate_cert(display_name: str, years: int = 20):
    """Returns (cert_pem: str, key_pem: str, thumbprint: str)."""
    key = rsa.generate_private_key(
        public_exponent=65537, key_size=4096, backend=default_backend()
    )
    subject = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, display_name)])
    now = datetime.datetime.now(datetime.timezone.utc)
    cert = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(subject)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now)
        .not_valid_after(now + datetime.timedelta(days=365 * years))
        .sign(key, hashes.SHA256(), default_backend())
    )
    cert_pem = cert.public_bytes(serialization.Encoding.PEM).decode()
    key_pem = key.private_bytes(
        serialization.Encoding.PEM,
        serialization.PrivateFormat.TraditionalOpenSSL,
        serialization.NoEncryption(),
    ).decode()
    thumbprint = cert.fingerprint(hashes.SHA1()).hex().upper()
    return cert_pem, key_pem, thumbprint


def _h(token: str) -> dict:
    return {"Authorization": f"Bearer {token}", "Content-Type": "application/json"}


def create_app_registration(
    token: str,
    display_name: str,
    cert_pem: str,
    required_scopes: list[dict] | None = None,
    redirect_uris: list[str] | None = None,
) -> dict:
    """Returns {"client_id": ..., "app_object_id": ...}."""
    cert_obj = x509.load_pem_x509_certificate(cert_pem.encode(), default_backend())
    cert_b64 = base64.b64encode(
        cert_obj.public_bytes(serialization.Encoding.DER)
    ).decode()
    body: dict = {
        "displayName": display_name,
        "keyCredentials": [
            {
                "type": "AsymmetricX509Cert",
                "usage": "Verify",
                "key": cert_b64,
                "displayName": display_name,
            }
        ],
    }
    if required_scopes:
        body["requiredResourceAccess"] = required_scopes
    if redirect_uris:
        body["web"] = {"redirectUris": redirect_uris}
    r = requests.post(f"{GRAPH}/applications", headers=_h(token), json=body)
    r.raise_for_status()
    data = r.json()
    return {"client_id": data["appId"], "app_object_id": data["id"]}


def create_service_principal(token: str, client_id: str) -> str:
    """Returns sp_object_id."""
    r = requests.post(
        f"{GRAPH}/servicePrincipals",
        headers=_h(token),
        json={"appId": client_id},
    )
    r.raise_for_status()
    return r.json()["id"]


def enable_assignment_required(token: str, sp_object_id: str) -> None:
    requests.patch(
        f"{GRAPH}/servicePrincipals/{sp_object_id}",
        headers=_h(token),
        json={"appRoleAssignmentRequired": True},
    ).raise_for_status()


def assign_user(token: str, sp_object_id: str, user_oid: str) -> None:
    requests.post(
        f"{GRAPH}/servicePrincipals/{sp_object_id}/appRoleAssignments",
        headers=_h(token),
        json={
            "principalId": user_oid,
            "resourceId": sp_object_id,
            "appRoleId": "00000000-0000-0000-0000-000000000000",
        },
    ).raise_for_status()


def add_mail_send_permission(
    token: str, app_object_id: str, sp_object_id: str
) -> None:
    """Adds Mail.Send app role to the app registration and grants admin consent."""
    GRAPH_SP_APP_ID = "00000003-0000-0000-c000-000000000000"  # Microsoft Graph
    MAIL_SEND_ROLE_ID = "b633e1c5-b582-4048-a93e-9f11b44c7e96"  # Mail.Send

    r = requests.get(
        f"{GRAPH}/servicePrincipals?$filter=appId eq '{GRAPH_SP_APP_ID}'",
        headers=_h(token),
    )
    r.raise_for_status()
    graph_sp_id = r.json()["value"][0]["id"]

    requests.patch(
        f"{GRAPH}/applications/{app_object_id}",
        headers=_h(token),
        json={
            "requiredResourceAccess": [
                {
                    "resourceAppId": GRAPH_SP_APP_ID,
                    "resourceAccess": [{"id": MAIL_SEND_ROLE_ID, "type": "Role"}],
                }
            ]
        },
    ).raise_for_status()

    requests.post(
        f"{GRAPH}/servicePrincipals/{sp_object_id}/appRoleAssignments",
        headers=_h(token),
        json={
            "principalId": sp_object_id,
            "resourceId": graph_sp_id,
            "appRoleId": MAIL_SEND_ROLE_ID,
        },
    ).raise_for_status()


def grant_delegated_consent(token: str, sp_object_id: str, scopes: list[str]) -> None:
    """Pre-grants admin consent for delegated permissions so users skip the consent screen."""
    GRAPH_SP_APP_ID = "00000003-0000-0000-c000-000000000000"
    r = requests.get(
        f"{GRAPH}/servicePrincipals?$filter=appId eq '{GRAPH_SP_APP_ID}'",
        headers=_h(token),
    )
    r.raise_for_status()
    graph_sp_id = r.json()["value"][0]["id"]
    requests.post(
        f"{GRAPH}/oauth2PermissionGrants",
        headers=_h(token),
        json={
            "clientId": sp_object_id,
            "consentType": "AllPrincipals",
            "resourceId": graph_sp_id,
            "scope": " ".join(scopes),
        },
    ).raise_for_status()


def delete_app_registration(token: str, app_object_id: str) -> None:
    requests.delete(
        f"{GRAPH}/applications/{app_object_id}", headers=_h(token)
    ).raise_for_status()
