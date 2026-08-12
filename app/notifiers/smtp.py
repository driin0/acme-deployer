import smtplib
from email.mime.text import MIMEText
from app.config import EmailConfig, decrypt_value
from app.notifiers.base import Notifier, NotificationPayload


class SmtpNotifier(Notifier):
    def __init__(self, cfg: EmailConfig):
        self.cfg = cfg

    def send(self, payload: NotificationPayload) -> None:
        subject = f"acme-deployer: {len(payload.renewed)} renewed, {len(payload.failed)} failed"
        body = self._build_body(payload)
        msg = MIMEText(body, "plain", "utf-8")
        msg["Subject"] = subject
        msg["From"] = self.cfg.from_address
        msg["To"] = ", ".join(self.cfg.to)
        with smtplib.SMTP(self.cfg.smtp_host, self.cfg.smtp_port) as server:
            server.starttls()
            server.login(self.cfg.smtp_user, decrypt_value(self.cfg.smtp_password))
            server.sendmail(self.cfg.from_address, self.cfg.to, msg.as_string())

    def _build_body(self, payload: NotificationPayload) -> str:
        lines = ["acme-deployer renewal report", ""]
        if payload.renewed:
            lines.append("Renewed: " + ", ".join(payload.renewed))
        if payload.failed:
            lines.append("Failed: " + ", ".join(payload.failed))
        return "\n".join(lines)
