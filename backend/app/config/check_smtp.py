"""Check the configured mail transport without sending an email or opening a database."""

from app.config.settings import settings
from app.services.email_service import smtp_connection, smtp_problem


def main() -> int:
    if settings.SMTP_HOST in {"localhost", "127.0.0.1", "::1"}:
        print(
            "Using local SMTP. A capture server keeps messages in its own test inbox."
        )
    if settings.EMAIL_FROM == "spotzy@example.com":
        print(
            "EMAIL_FROM is a placeholder. Configure a real sender for inbox delivery."
        )
    try:
        with smtp_connection() as smtp:
            status, _ = smtp.noop()
            if status != 250:
                print(f"SMTP check failed with status {status}.")
                return 1
    except (OSError, UnicodeError) as exc:
        print(f"SMTP check failed. {smtp_problem(exc)}")
        return 1
    if settings.SMTP_USERNAME:
        print("SMTP connection and authentication succeeded. No email was sent.")
    else:
        print("SMTP connection succeeded without authentication. No email was sent.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
