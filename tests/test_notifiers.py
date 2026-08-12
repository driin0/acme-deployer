import pytest
from unittest.mock import patch
from app.notifiers.base import NotificationPayload, dispatch_notifiers
from app.config import AppConfig


def _cfg_with_smtp():
    cfg = AppConfig()
    cfg.notifiers.email.enabled = True
    cfg.notifiers.email.method = "smtp"
    cfg.notifiers.email.smtp_host = "mail.example.com"
    cfg.notifiers.email.smtp_port = 587
    cfg.notifiers.email.smtp_user = "user"
    cfg.notifiers.email.smtp_password = "pass"
    cfg.notifiers.email.from_address = "acme@example.com"
    cfg.notifiers.email.to = ["admin@example.com"]
    return cfg


def test_dispatch_smtp(tmp_data_dir):
    cfg = _cfg_with_smtp()
    payload = NotificationPayload(results=[{"cert": "test", "status": "renewed"}], config=cfg)
    with patch("app.notifiers.smtp.SmtpNotifier.send") as mock_send:
        dispatch_notifiers(payload, cfg)
    mock_send.assert_called_once()


def test_dispatch_webhook(tmp_data_dir):
    cfg = AppConfig()
    cfg.notifiers.webhook.enabled = True
    cfg.notifiers.webhook.url = "https://hook.example.com/notify"
    payload = NotificationPayload(results=[{"cert": "test", "status": "renewed"}], config=cfg)
    with patch("app.notifiers.webhook.WebhookNotifier.send") as mock_send:
        dispatch_notifiers(payload, cfg)
    mock_send.assert_called_once()


def test_no_dispatch_when_disabled(tmp_data_dir):
    cfg = AppConfig()
    payload = NotificationPayload(results=[], config=cfg)
    with patch("app.notifiers.smtp.SmtpNotifier.send") as mock_smtp, \
         patch("app.notifiers.webhook.WebhookNotifier.send") as mock_wh:
        dispatch_notifiers(payload, cfg)
    mock_smtp.assert_not_called()
    mock_wh.assert_not_called()
