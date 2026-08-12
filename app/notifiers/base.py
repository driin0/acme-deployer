from dataclasses import dataclass
from abc import ABC, abstractmethod
from app.config import AppConfig


@dataclass
class NotificationPayload:
    results: list[dict]
    config: AppConfig

    @property
    def renewed(self) -> list[str]:
        return [r["cert"] for r in self.results if r["status"] == "renewed"]

    @property
    def failed(self) -> list[str]:
        return [r["cert"] for r in self.results if r["status"] == "failed"]


class Notifier(ABC):
    @abstractmethod
    def send(self, payload: NotificationPayload) -> None: ...


def dispatch_notifiers(payload: NotificationPayload, cfg: AppConfig) -> None:
    from app.notifiers.smtp import SmtpNotifier
    from app.notifiers.graph import GraphNotifier
    from app.notifiers.webhook import WebhookNotifier

    if cfg.notifiers.email.enabled:
        if cfg.notifiers.email.method == "smtp":
            SmtpNotifier(cfg.notifiers.email).send(payload)
        elif cfg.notifiers.email.method == "graph":
            GraphNotifier(cfg.notifiers.email).send(payload)

    if cfg.notifiers.webhook.enabled:
        WebhookNotifier(cfg.notifiers.webhook).send(payload)
