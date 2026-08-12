import msal
import requests as _req
from pathlib import Path
from app.config import EmailConfig, load_config
from app.notifiers.base import Notifier, NotificationPayload


def _get_token() -> str:
    cfg = load_config()
    email_cfg = cfg.notifiers.email
    private_key = Path(email_cfg.graph_cert_key_path).read_bytes()
    app = msal.ConfidentialClientApplication(
        client_id=email_cfg.graph_client_id,
        authority=f"https://login.microsoftonline.com/{email_cfg.graph_tenant_id}",
        client_credential={
            "thumbprint": email_cfg.graph_cert_thumbprint,
            "private_key": private_key,
        },
    )
    result = app.acquire_token_for_client(["https://graph.microsoft.com/.default"])
    if "access_token" not in result:
        raise RuntimeError(f"Graph token error: {result.get('error_description')}")
    return result["access_token"]


class GraphNotifier(Notifier):
    def __init__(self, cfg: EmailConfig):
        self.cfg = cfg

    def send(self, payload: NotificationPayload) -> None:
        token = _get_token()
        subject = f"acme-deployer: {len(payload.renewed)} renewed, {len(payload.failed)} failed"
        body = f"Renewed: {', '.join(payload.renewed)}\nFailed: {', '.join(payload.failed)}"
        message = {
            "message": {
                "subject": subject,
                "body": {"contentType": "Text", "content": body},
                "toRecipients": [
                    {"emailAddress": {"address": a}} for a in self.cfg.to
                ],
            }
        }
        _req.post(
            f"https://graph.microsoft.com/v1.0/users/{self.cfg.from_address}/sendMail",
            json=message,
            headers={"Authorization": f"Bearer {token}"},
        ).raise_for_status()
