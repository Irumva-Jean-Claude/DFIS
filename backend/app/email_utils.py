"""Email notifications — gracefully disabled when SMTP is not configured.

Notifications are sent in a background thread so a slow mail server never blocks
a request; every attempt (sent or failed) is recorded in the email_log table.
"""
import smtplib, logging, threading
from email.mime.text import MIMEText
from email.mime.multipart import MIMEMultipart
from . import config, policy
from .db import SessionLocal, EmailLog

log = logging.getLogger(__name__)


def enabled() -> bool:
    return bool(config.SMTP_HOST and config.SMTP_FROM)


_enabled = enabled  # backwards-compatible alias


def _record(to, subject, event, ok, error=None):
    try:
        db = SessionLocal()
        try:
            db.add(EmailLog(recipient=to[:200], subject=subject[:300], event=event,
                            status="sent" if ok else "failed", error=(str(error)[:300] if error else None)))
            db.commit()
        finally:
            db.close()
    except Exception as e:  # logging must never break the caller
        log.warning("Could not record email log: %s", e)


def send_now(to: str, subject: str, body: str, event: str = "notification", html: str = None):
    """Send synchronously. Returns (ok, error_message)."""
    if not enabled():
        return False, "Email is not configured (set DFIS_SMTP_HOST and DFIS_SMTP_FROM in .env)."
    if not to:
        return False, "No recipient address."
    org = policy.current().org_name
    try:
        msg = MIMEMultipart("alternative")
        msg["Subject"] = f"[{org}] {subject}"
        msg["From"] = config.SMTP_FROM
        msg["To"] = to
        msg.attach(MIMEText(body, "plain"))
        if html:
            msg.attach(MIMEText(html, "html"))
        with smtplib.SMTP(config.SMTP_HOST, config.SMTP_PORT, timeout=10) as s:
            if config.SMTP_TLS:
                s.starttls()
            if config.SMTP_USER:
                s.login(config.SMTP_USER, config.SMTP_PASS)
            s.sendmail(msg["From"], [to], msg.as_string())
        _record(to, subject, event, True)
        return True, None
    except Exception as e:
        log.warning("Email send failed to %s: %s", to, e)
        _record(to, subject, event, False, e)
        return False, f"{type(e).__name__}: {e}"


def send(to: str, subject: str, body: str, html: str = None, event: str = "notification") -> bool:
    """Fire-and-forget: queue the message on a background thread."""
    if not enabled() or not to:
        return False
    threading.Thread(target=send_now, args=(to, subject, body, event, html), daemon=True).start()
    return True


def _org():
    return policy.current().org_name


def notify_password_reset(user_email: str, username: str, temp_pw: str):
    if not policy.current().email_password_reset:
        return
    send(user_email, "Your password has been reset",
         f"Hello {username},\n\nYour password has been reset by an administrator.\n"
         f"Temporary password: {temp_pw}\n\nYou must change it at next login.\n\n{_org()}", event="password_reset")


def notify_account_approved(user_email: str, username: str):
    if not policy.current().email_account_approved:
        return
    send(user_email, "Your account has been approved",
         f"Hello {username},\n\nYour account has been approved and is now active.\n"
         f"You may now log in to {_org()}.", event="account_approved")


def notify_custody_transfer(to_email: str, to_name: str, evidence_ref: str, from_name: str, reason: str):
    if not policy.current().email_custody:
        return
    send(to_email, f"Custody transfer — {evidence_ref}",
         f"Hello {to_name},\n\nEvidence {evidence_ref} has been transferred to your custody by {from_name}.\n"
         f"Reason: {reason}\n\nPlease acknowledge receipt in the system.\n\n{_org()}", event="custody_transfer")


def notify_case_assigned(to_email: str, to_name: str, case_ref: str, case_title: str):
    if not policy.current().email_case_assigned:
        return
    send(to_email, f"Case assigned — {case_ref}",
         f"Hello {to_name},\n\nYou have been assigned to case {case_ref}: {case_title}.\n\n{_org()}", event="case_assigned")
