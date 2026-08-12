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
        httpx.post(
            self.cfg.url,
            json={"renewed": payload.renewed, "failed": payload.failed},
            headers=headers,
            timeout=10,
        ).raise_for_status()
