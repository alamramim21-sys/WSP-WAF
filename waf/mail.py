"""Outbound email for control-plane flows (verification, etc.).

Backends:
  - console: log message body (default in development)
  - smtp: stdlib smtplib against SMTP_HOST

Never log verification tokens at INFO in production; console backend is
explicitly for non-production.
"""
from __future__ import annotations

import logging
import smtplib
import ssl
from email.message import EmailMessage
from typing import Protocol

log = logging.getLogger("wsp.mail")


class MailBackend(Protocol):
    def send(self, *, to: str, subject: str, text: str, html: str | None = None) -> None: ...


class ConsoleMailBackend:
    def send(self, *, to: str, subject: str, text: str, html: str | None = None) -> None:
        log.info("mail.console to=%s subject=%s\n%s", to, subject, text)


class SMTPMailBackend:
    def __init__(
        self,
        host: str,
        port: int = 587,
        username: str = "",
        password: str = "",
        use_tls: bool = True,
        use_ssl: bool = False,
        from_addr: str = "noreply@localhost",
        timeout: float = 15.0,
    ) -> None:
        self.host = host
        self.port = port
        self.username = username
        self.password = password
        self.use_tls = use_tls
        self.use_ssl = use_ssl
        self.from_addr = from_addr
        self.timeout = timeout

    def send(self, *, to: str, subject: str, text: str, html: str | None = None) -> None:
        msg = EmailMessage()
        msg["From"] = self.from_addr
        msg["To"] = to
        msg["Subject"] = subject
        msg.set_content(text)
        if html:
            msg.add_alternative(html, subtype="html")

        if self.use_ssl:
            context = ssl.create_default_context()
            with smtplib.SMTP_SSL(self.host, self.port, timeout=self.timeout, context=context) as smtp:
                if self.username:
                    smtp.login(self.username, self.password)
                smtp.send_message(msg)
        else:
            with smtplib.SMTP(self.host, self.port, timeout=self.timeout) as smtp:
                smtp.ehlo()
                if self.use_tls:
                    context = ssl.create_default_context()
                    smtp.starttls(context=context)
                    smtp.ehlo()
                if self.username:
                    smtp.login(self.username, self.password)
                smtp.send_message(msg)
        log.info("mail.smtp sent to=%s subject=%s", to, subject)


_backend: MailBackend | None = None


def init_mail_backend(settings) -> MailBackend:
    """Create and cache the process-wide mail backend from settings."""
    global _backend
    backend_name = str(getattr(settings, "mail_backend", "console") or "console").strip().lower()
    if backend_name == "smtp":
        host = str(getattr(settings, "smtp_host", "") or "").strip()
        if not host:
            raise RuntimeError("SMTP_HOST is required when MAIL_BACKEND=smtp")
        _backend = SMTPMailBackend(
            host=host,
            port=int(getattr(settings, "smtp_port", 587) or 587),
            username=str(getattr(settings, "smtp_username", "") or ""),
            password=str(getattr(settings, "smtp_password", "") or ""),
            use_tls=bool(getattr(settings, "smtp_use_tls", True)),
            use_ssl=bool(getattr(settings, "smtp_use_ssl", False)),
            from_addr=str(getattr(settings, "mail_from", "") or "noreply@localhost"),
        )
    else:
        _backend = ConsoleMailBackend()
    log.info("mail backend=%s", backend_name)
    return _backend


def get_mail_backend() -> MailBackend:
    global _backend
    if _backend is None:
        from .settings import settings
        return init_mail_backend(settings)
    return _backend


def send_email_verification(*, to: str, token: str, base_url: str = "") -> None:
    """Send account email-verification message."""
    base = (base_url or "").rstrip("/")
    # Prefer explicit link if a public control-plane URL is configured
    if base:
        link = f"{base}/cp/auth/verify-email?email={to}&token={token}"
        text = (
            f"Verify your WSP PRIME account.\n\n"
            f"Open: {link}\n\n"
            f"Or POST /cp/auth/verify-email with JSON "
            f'{{"email":"{to}","token":"{token}"}}\n'
        )
        html = (
            f"<p>Verify your WSP PRIME account.</p>"
            f'<p><a href="{link}">Verify email</a></p>'
            f"<p>If the link does not work, use token <code>{token}</code> "
            f"with email <code>{to}</code>.</p>"
        )
    else:
        text = (
            f"Verify your WSP PRIME account.\n\n"
            f"POST /cp/auth/verify-email with JSON:\n"
            f'{{"email":"{to}","token":"{token}"}}\n'
        )
        html = (
            f"<p>Verify your WSP PRIME account.</p>"
            f"<p>Use token <code>{token}</code> with email <code>{to}</code> "
            f"via <code>POST /cp/auth/verify-email</code>.</p>"
        )
    get_mail_backend().send(
        to=to,
        subject="Verify your WSP PRIME account",
        text=text,
        html=html,
    )
