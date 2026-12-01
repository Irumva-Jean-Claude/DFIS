"""Administrator-editable system policy (stored in the system_config table).

Defaults come from the environment/config so behaviour is unchanged until an
administrator saves a change in System Settings.
"""
import re
import time
from pydantic import BaseModel, Field
from . import config
from .db import SessionLocal, SystemConfig

KEY = "policy"


class Policy(BaseModel):
    # organization & branding
    org_name: str = Field(default=config.ORG_NAME, min_length=2, max_length=120)
    org_contact: str = Field(default="", max_length=300)
    timezone_label: str = Field(default="UTC", max_length=40)
    report_footer: str = Field(default="", max_length=300)
    login_banner: str = Field(default="OFFICIAL USE ONLY — Authorized personnel only", max_length=400)
    # password policy
    password_min_length: int = Field(default=10, ge=8, le=64)
    password_require_upper: bool = False
    password_require_special: bool = False
    # lockout & sessions
    lock_threshold: int = Field(default=config.LOCK_THRESHOLD, ge=3, le=20)
    lock_minutes: int = Field(default=config.LOCK_MINUTES, ge=1, le=1440)
    session_idle_minutes: int = Field(default=config.SESSION_IDLE_MINUTES, ge=5, le=240)
    token_minutes: int = Field(default=config.ACCESS_TOKEN_MINUTES, ge=5, le=1440)
    # e-mail notification switches (only effective when SMTP is configured)
    email_custody: bool = True
    email_case_assigned: bool = True
    email_account_approved: bool = True
    email_password_reset: bool = True
    # accounts
    require_user_approval: bool = config.REQUIRE_USER_APPROVAL


_cache = {"at": 0.0, "val": None}


def invalidate():
    _cache["at"] = 0.0


def current() -> Policy:
    if _cache["val"] is not None and time.monotonic() - _cache["at"] < 5:
        return _cache["val"]
    db = SessionLocal()
    try:
        row = db.get(SystemConfig, KEY)
        try:
            val = Policy(**(row.value if row and row.value else {}))
        except Exception:
            val = Policy()  # corrupt stored value: fall back to safe defaults
    finally:
        db.close()
    _cache.update(at=time.monotonic(), val=val)
    return val


def password_problems(p: str, pol: Policy | None = None) -> list[str]:
    pol = pol or current()
    out = []
    if len(p) < pol.password_min_length:
        out.append(f"at least {pol.password_min_length} characters")
    if not re.search(r"[A-Za-z]", p) or not re.search(r"\d", p):
        out.append("letters and digits")
    if pol.password_require_upper and not (re.search(r"[A-Z]", p) and re.search(r"[a-z]", p)):
        out.append("both upper- and lower-case letters")
    if pol.password_require_special and not re.search(r"[^A-Za-z0-9]", p):
        out.append("a special character")
    return out
