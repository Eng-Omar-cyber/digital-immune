"""Invitation delivery through configured SMTP, never returning tokens to the API."""
import os
import re
import smtplib
import ssl
from email.message import EmailMessage
from urllib.parse import urlsplit

# Conservative ASCII mailbox syntax for the university demo; no display names.
_LOCAL = re.compile(r"[A-Za-z0-9!#$%&'*+/=?^_`{|}~.-]{1,64}")
_LABEL = re.compile(r"[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?")


def normalize_email(value: str) -> str:
    value = value.strip().lower()
    if len(value) > 254 or value.count("@") != 1:
        raise ValueError("Invalid email address")
    local, domain = value.split("@")
    if (not _LOCAL.fullmatch(local) or local.startswith(".") or local.endswith(".")
            or ".." in local or "." not in domain
            or not all(_LABEL.fullmatch(part) for part in domain.split("."))):
        raise ValueError("Invalid email address")
    return value


def public_origin() -> str:
    value = os.environ.get("DIGITAL_IMMUNE_PUBLIC_ORIGIN", "").strip()
    if not value or any(c.isspace() or ord(c) < 32 for c in value):
        raise ValueError("Public origin unavailable")
    url = urlsplit(value)
    port = url.port  # reject invalid ports
    if (not url.hostname or url.username is not None or url.password is not None
            or url.query or url.fragment or url.path not in ("", "/")
            or "\\" in value or "?" in value or "#" in value):
        raise ValueError("Invalid public origin")
    if url.scheme != "https" and not (
        url.scheme == "http" and url.hostname in ("localhost", "127.0.0.1", "::1")
    ):
        raise ValueError("Use HTTPS, or HTTP on loopback only")
    return f"{url.scheme}://{url.netloc}"


def invitation_ttl_hours() -> int:
    hours = int(os.environ.get("DIGITAL_IMMUNE_INVITATION_TTL_HOURS", "24"))
    if not 1 <= hours <= 168:
        raise ValueError("Invalid invitation validity period")
    return hours


def send_invitation(*, email: str, company_name: str, token: str, ttl_hours: int) -> None:
    """Perform actual SMTP delivery. Caller converts delivery errors to Failed."""
    host = os.environ.get("DIGITAL_IMMUNE_SMTP_HOST", "").strip()
    mode = os.environ.get("DIGITAL_IMMUNE_SMTP_SECURITY", "starttls").lower().strip()
    if not host or any(c.isspace() for c in host) or mode not in ("starttls", "ssl"):
        raise ValueError("SMTP configuration unavailable")
    port = int(os.environ.get("DIGITAL_IMMUNE_SMTP_PORT", "465" if mode == "ssl" else "587"))
    if not 1 <= port <= 65535:
        raise ValueError("Invalid SMTP port")
    username = os.environ.get("DIGITAL_IMMUNE_SMTP_USERNAME", "")
    password = os.environ.get("DIGITAL_IMMUNE_SMTP_PASSWORD", "")
    if bool(username) != bool(password):
        raise ValueError("SMTP credentials must be configured together")
    sender = normalize_email(os.environ.get("DIGITAL_IMMUNE_SMTP_FROM", ""))
    recipient = normalize_email(email)
    link = public_origin() + "/dashboard/activate.html#token=" + token
    msg = EmailMessage()
    msg["Subject"] = "Digital Immune - activate your company account"
    msg["From"] = sender
    msg["To"] = recipient
    msg.set_content(
        f"You have been invited to administer {company_name} in Digital Immune.\n\n"
        f"Set your password using this link (valid for {ttl_hours} hours):\n{link}\n\n"
        "The link is for one-time use. Do not share it. Opening the link alone will not activate your account.\n"
        "If you did not expect this invitation, ignore this message.\n"
    )
    context = ssl.create_default_context()
    if mode == "ssl":
        connection = smtplib.SMTP_SSL(host, port, timeout=10, context=context)
    else:
        connection = smtplib.SMTP(host, port, timeout=10)
    with connection as smtp:
        if mode == "starttls":
            smtp.ehlo()
            smtp.starttls(context=context)
            smtp.ehlo()
        if username:
            smtp.login(username, password)
        if smtp.send_message(msg, from_addr=sender, to_addrs=[recipient]):
            raise smtplib.SMTPException("Recipient refused")
