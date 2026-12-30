import httpx
from app.config import WebhookConfig, decrypt_value
from app.notifiers.base import Notifier, NotificationPayload


class WebhookNotifier(Notifier):
    def __init__(self, cfg: WebhookConfig):
        self.cfg = cfg

    def send(self, payload: NotificationPayload) -> None:
        headers = {}
        if self.cfg.secret:
            headers["X-Webhook-Secret"] = decrypt_value(self.cfg.secret)
        resp = httpx.post(
            self.cfg.url,
            json={"renewed": payload.renewed, "failed": payload.failed},
            headers=headers,
            timeout=10,
        )
        if not resp.is_success:
            # Not raise_for_status(): its message carries the URL, which is a secret.
            raise RuntimeError(f"Webhook returned HTTP {resp.status_code}")
