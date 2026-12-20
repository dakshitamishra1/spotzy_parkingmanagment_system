"""Send transactional mail only after the database transaction commits."""

import logging
import smtplib
import ssl
from contextlib import contextmanager
from email.message import EmailMessage

from pydantic import SecretStr

from app.config.settings import settings

logger = logging.getLogger(__name__)


def send_verification_email(recipient: str, token: SecretStr) -> None:
    # The browser fragment stays out of the HTTP request and server access logs.
    link = f"{settings.FRONTEND_ORIGIN}/verify-email#token={token.get_secret_value()}"
    message = EmailMessage()
    message["Subject"] = "Verify your Spotzy email"
    message.set_content(
        "Confirm your email address to finish creating your Spotzy account.\n\n"
        f"{link}\n\nThis link expires in {settings.EMAIL_VERIFICATION_MINUTES} minutes. "
        "If you did not create this account, ignore this email."
    )
    _send(recipient, message)


def send_password_reset_email(recipient: str, token: SecretStr) -> None:
    link = f"{settings.FRONTEND_ORIGIN}/reset-password#token={token.get_secret_value()}"
    message = EmailMessage()
    message["Subject"] = "Reset your Spotzy password"
    message.set_content(
        f"Choose a new password for your Spotzy account.\n\n{link}\n\n"
        f"This link expires in {settings.PASSWORD_RESET_MINUTES} minutes. "
        "If you did not request a password reset, ignore this email."
    )
    _send(recipient, message)


@contextmanager
def smtp_connection():
    """Use the same connection settings for delivery and the local SMTP check."""
    with smtplib.SMTP(settings.SMTP_HOST, settings.SMTP_PORT, timeout=10) as smtp:
        if settings.SMTP_STARTTLS:
            smtp.starttls(context=ssl.create_default_context())
        if settings.SMTP_USERNAME and settings.SMTP_PASSWORD:
            smtp.login(
                settings.SMTP_USERNAME, settings.SMTP_PASSWORD.get_secret_value()
            )
        yield smtp


def smtp_problem(error: Exception) -> str:
    # Never include raw SMTP responses, which may contain addresses or secrets.
    if isinstance(error, smtplib.SMTPAuthenticationError):
        return "SMTP authentication failed. Check SMTP_USERNAME and SMTP_PASSWORD."
    if isinstance(error, smtplib.SMTPSenderRefused):
        return "The mail provider rejected EMAIL_FROM. Use an authorized sender."
    if isinstance(error, smtplib.SMTPRecipientsRefused):
        return "The mail provider rejected the recipient."
    if isinstance(error, (ssl.SSLError, smtplib.SMTPNotSupportedError)):
        return "Check the provider's STARTTLS port, certificate and login support."
    if isinstance(error, smtplib.SMTPResponseException):
        return f"The mail server returned SMTP status {error.smtp_code}."
    if settings.SMTP_HOST in {"localhost", "127.0.0.1", "::1"}:
        return f"Check the local SMTP server on port {settings.SMTP_PORT} or configure an outgoing mail provider."
    return "Check SMTP_HOST, SMTP_PORT and network connectivity."


def _send(recipient: str, message: EmailMessage) -> None:
    message["From"] = settings.EMAIL_FROM
    message["To"] = recipient
    try:
        with smtp_connection() as smtp:
            smtp.send_message(message)
    except (OSError, UnicodeError) as exc:
        logger.error("Email delivery failed. %s", smtp_problem(exc))
