"""Synthetic Instagram-style authentication lab.

This module simulates the TARGET side of the assessment: credential verification,
MFA challenges, session issuing, lockout, rate limiting, WAF blocking and anomaly
detection. It never contacts any external system. Every account is synthetic.
"""

from __future__ import annotations

import random
import secrets
import threading
import time
from typing import Any, Optional

from pydantic import BaseModel, Field
from sqlalchemy import func
from sqlalchemy.orm import Session

from .models import Account, LabConfig, SourceState, TelemetryEvent
from .passwords import verify_password

SUCCESS = "success"
MFA_REQUIRED = "mfa_required"
INVALID = "invalid_credentials"
LOCKED = "locked"
RATE_LIMITED = "rate_limited"
BLOCKED = "blocked"
OUTCOMES = [SUCCESS, MFA_REQUIRED, INVALID, LOCKED, RATE_LIMITED, BLOCKED]

RULE_LABELS = {
    "credential_burst": "Credential burst (burst of failed logins)",
    "password_spraying_pattern": "Password spraying pattern",
    "credential_stuffing_pattern": "Credential stuffing pattern",
    "dictionary_attack_pattern": "Dictionary attack sequence",
    "account_enumeration_probe": "Account enumeration probe",
    "account_lockout": "Account lockout",
    "rate_limit_exceeded": "Rate limiting",
    "waf_block_active": "Security gateway block (active)",
}

DEFAULT_LAB: dict[str, Any] = {
    "rate_limit_window_seconds": 60,
    "rate_limit_max_attempts": 12,
    "lockout_threshold": 5,
    "lockout_duration_seconds": 180,
    "waf_enabled": True,
    "waf_block_duration_seconds": 25,
    "detection_sensitivity": 2,
    "enumeration_leak": True,
    "mfa_enforced": True,
    "base_latency_ms": 6.0,
    "timing_leak_ms": 14.0,
    "success_latency_ms": 18.0,
    "session_cookie_secure": False,
    "session_cookie_httponly": False,
    "session_cookie_samesite": "None",
    "session_token_bytes": 8,
    "session_rotation": False,
    "session_lifetime_minutes": 43200,
    "password_min_length": 6,
    "password_require_complexity": False,
    "password_breach_check": False,
    "mfa_methods": ["totp", "sms"],
}

# detection_sensitivity -> thresholds inside one rate-limit window
THRESHOLDS: dict[int, dict[str, int]] = {
    1: {"burst": 20, "spray": 7, "stuffing": 14, "dictionary": 10, "enumeration": 8},
    2: {"burst": 10, "spray": 4, "stuffing": 8, "dictionary": 5, "enumeration": 4},
    3: {"burst": 6, "spray": 3, "stuffing": 5, "dictionary": 3, "enumeration": 3},
}

SENSITIVITY_LABELS = {0: "Off", 1: "Low", 2: "Medium", 3: "High"}


class LabSettings(BaseModel):
    model_config = {"extra": "ignore"}

    rate_limit_window_seconds: int = Field(60, ge=1, le=86400)
    rate_limit_max_attempts: int = Field(12, ge=1, le=100000)
    lockout_threshold: int = Field(5, ge=1, le=1000)
    lockout_duration_seconds: int = Field(180, ge=1, le=2592000)
    waf_enabled: bool = True
    waf_block_duration_seconds: int = Field(25, ge=1, le=86400)
    detection_sensitivity: int = Field(2, ge=0, le=3)
    enumeration_leak: bool = True
    mfa_enforced: bool = True
    base_latency_ms: float = Field(6.0, ge=0, le=5000)
    timing_leak_ms: float = Field(14.0, ge=0, le=5000)
    success_latency_ms: float = Field(18.0, ge=0, le=5000)
    session_cookie_secure: bool = False
    session_cookie_httponly: bool = False
    session_cookie_samesite: str = "None"
    session_token_bytes: int = Field(8, ge=4, le=64)
    session_rotation: bool = False
    session_lifetime_minutes: int = Field(43200, ge=1)
    password_min_length: int = Field(6, ge=1, le=128)
    password_require_complexity: bool = False
    password_breach_check: bool = False
    mfa_methods: list[str] = Field(default_factory=lambda: ["totp", "sms"])


def get_lab_settings(db: Session) -> LabSettings:
    row = db.get(LabConfig, 1)
    if row is None:
        row = LabConfig(id=1, data=dict(DEFAULT_LAB))
        db.add(row)
        db.commit()
    data = dict(DEFAULT_LAB)
    data.update(row.data or {})
    return LabSettings(**data)


def set_lab_settings(db: Session, updates: dict[str, Any]) -> LabSettings:
    current = get_lab_settings(db).model_dump()
    merged = {**current, **{k: v for k, v in updates.items() if k in LabSettings.model_fields}}
    settings = LabSettings(**merged)
    row = db.get(LabConfig, 1)
    if row is None:
        row = LabConfig(id=1, data=settings.model_dump())
        db.add(row)
    else:
        row.data = settings.model_dump()
    db.commit()
    return settings


def add_event(
    db: Session,
    assessment_id: int | None,
    kind: str,
    level: str,
    message: str,
    data: dict | None = None,
) -> TelemetryEvent:
    """Append a telemetry event and commit it."""
    event = TelemetryEvent(
        assessment_id=assessment_id,
        kind=kind,
        level=level,
        message=message,
        data=data or {},
        created_at=time.time(),
    )
    db.add(event)
    db.commit()
    return event


class SyntheticAuthLab:
    """The local, in-process synthetic authentication service under test."""

    def __init__(self) -> None:
        self._lock = threading.RLock()
        self._seen: set[tuple] = set()

    # ------------------------------------------------------------------ state
    def reset(self, db: Session) -> None:
        """Clear lockouts, rate-limit windows, gateway blocks and failed counters."""
        with self._lock:
            for account in db.query(Account).all():
                account.failed_attempts = 0
                account.locked_until = None
                account.last_outcome = None
                account.last_attempt_at = None
            db.query(SourceState).delete()
            self._seen.clear()
            db.commit()

    # ------------------------------------------------------------------ helpers
    @staticmethod
    def _make(
        outcome: str,
        status_code: int,
        message: str,
        detected: bool,
        rule: str | None,
        user_exists: bool,
        latency_ms: float,
        headers: dict | None = None,
        mfa_challenged: bool = False,
    ) -> dict:
        return {
            "outcome": outcome,
            "status_code": status_code,
            "message": message,
            "detected": bool(detected),
            "detection_rule": rule,
            "user_exists": bool(user_exists),
            "latency_ms": round(max(0.0, float(latency_ms)), 2),
            "mfa_challenged": bool(mfa_challenged),
            "session": None,
            "mfa_challenge": None,
            "headers": headers or {},
        }

    def _event(self, db: Session, assessment_id: int | None, kind: str, level: str, message: str, data: dict) -> None:
        add_event(db, assessment_id, kind, level, message, data)

    def _emit_once(self, db: Session, assessment_id: int | None, key_name: str, kind: str, level: str, message: str, data: dict) -> None:
        key = ("event", assessment_id, key_name)
        if key in self._seen:
            return
        self._seen.add(key)
        self._event(db, assessment_id, kind, level, message, data)

    def _apply_detection(
        self,
        db: Session,
        source: SourceState,
        result: dict,
        settings: LabSettings,
        now: float,
        assessment_id: int | None,
        password: str | None = None,
    ) -> None:
        """Run the target's anomaly detection rules over the current window."""
        if result["detected"]:
            return
        sensitivity = int(settings.detection_sensitivity)
        if sensitivity <= 0:
            return
        thresholds = THRESHOLDS.get(sensitivity, THRESHOLDS[2])
        trials = list(source.trials or [])
        failures = [t for t in trials if t.get("o") == INVALID]

        rules: list[str] = []
        if len(failures) >= thresholds["burst"]:
            rules.append("credential_burst")
        if len({t.get("u") for t in failures if not t.get("x")}) >= thresholds["enumeration"]:
            rules.append("account_enumeration_probe")
        spray_users = {t.get("u") for t in failures if t.get("p") == password}
        if len(spray_users) >= thresholds["spray"]:
            rules.append("password_spraying_pattern")
        if len({t.get("u") for t in failures}) >= thresholds["stuffing"]:
            rules.append("credential_stuffing_pattern")
        consecutive = 0
        for t in reversed(trials):
            if t.get("o") == INVALID:
                consecutive += 1
            else:
                break
        if consecutive >= thresholds["dictionary"]:
            rules.append("dictionary_attack_pattern")
        if not rules:
            return

        rule = rules[0]
        result["detected"] = True
        result["detection_rule"] = rule
        blocked_now = False
        if rule == "credential_burst" and settings.waf_enabled:
            source.blocked_until = now + settings.waf_block_duration_seconds
            source.blocked_reason = rule
            blocked_now = True
        key = ("rule", assessment_id, rule)
        if key in self._seen:
            return
        self._seen.add(key)
        label = RULE_LABELS.get(rule, rule)
        self._event(
            db,
            assessment_id,
            "defense.detection",
            "warn",
            f"Detection triggered: {label} ({rule})",
            {
                "rule": rule,
                "label": label,
                "failures_in_window": len(failures),
                "source_ip": source.source_ip,
                "waf_blocked": blocked_now,
                "block_duration_seconds": settings.waf_block_duration_seconds if blocked_now else 0,
            },
        )
        if blocked_now:
            self._emit_once(
                db,
                assessment_id,
                "waf_block",
                "defense.waf_block",
                "critical",
                f"Security gateway blocked {source.source_ip} for {settings.waf_block_duration_seconds}s after a credential burst",
                {
                    "rule": rule,
                    "source_ip": source.source_ip,
                    "block_duration_seconds": settings.waf_block_duration_seconds,
                    "failures_in_window": len(failures),
                },
            )

    # ------------------------------------------------------------------ auth
    def authenticate(
        self,
        db: Session,
        *,
        username: str,
        password: str,
        source_ip: str = "203.0.113.10",
        user_agent: str = "",
        assessment_id: int | None = None,
        rng: random.Random | None = None,
    ) -> dict:
        """Process one login attempt against the synthetic target."""
        settings = get_lab_settings(db)
        now = time.time()
        rng = rng or random.Random()
        uname = (username or "").strip().lower()
        password = password or ""

        with self._lock:
            source = db.get(SourceState, source_ip)
            if source is None:
                source = SourceState(
                    source_ip=source_ip,
                    window_start=now,
                    total=0,
                    failures=0,
                    trials=[],
                    blocked_until=0.0,
                    blocked_reason=None,
                    updated_at=now,
                )
                db.add(source)
                db.flush()
            if now - (source.window_start or now) > settings.rate_limit_window_seconds:
                source.window_start = now
                source.total = 0
                source.failures = 0
                source.trials = []

            account = db.query(Account).filter(func.lower(Account.username) == uname).first()
            user_exists = account is not None
            jitter = rng.uniform(0.0, 1.5)
            base = settings.base_latency_ms

            if settings.waf_enabled and (source.blocked_until or 0.0) > now:
                result = self._make(
                    BLOCKED, 403, "Request blocked by security gateway.", True,
                    "waf_block_active", user_exists, min(base, 2.0) + jitter * 0.2,
                )
            elif (source.total or 0) >= settings.rate_limit_max_attempts:
                retry_after = max(1, int((source.window_start or now) + settings.rate_limit_window_seconds - now))
                result = self._make(
                    RATE_LIMITED, 429, "Too many requests. Slow down and try again later.", True,
                    "rate_limit_exceeded", user_exists, min(base, 3.0) + jitter * 0.2,
                    headers={"Retry-After": str(retry_after)},
                )
                self._emit_once(
                    db, assessment_id, "rate_limit", "defense.rate_limit", "warn",
                    f"Rate limit engaged for {source_ip}: {settings.rate_limit_max_attempts} attempts per {settings.rate_limit_window_seconds}s window",
                    {"rule": "rate_limit_exceeded", "source_ip": source_ip, "threshold": settings.rate_limit_max_attempts, "window_seconds": settings.rate_limit_window_seconds},
                )
            else:
                source.total = (source.total or 0) + 1
                if user_exists and (account.locked_until or 0.0) > now:
                    result = self._make(
                        LOCKED, 423, "This account is temporarily locked after repeated failed attempts.",
                        True, "account_lockout", True, base + jitter,
                    )
                elif user_exists and verify_password(password, account.password_hash, account.password_salt):
                    if account.mfa_enabled and settings.mfa_enforced:
                        result = self._make(
                            MFA_REQUIRED, 202,
                            "Password accepted. Enter the 6-digit verification code sent to your device.",
                            False, None, True, base + settings.success_latency_ms * 0.8 + jitter,
                            mfa_challenged=True,
                        )
                        result["mfa_challenge"] = {
                            "methods": list(settings.mfa_methods),
                            "expires_in_seconds": 300,
                            "max_attempts": 5,
                        }
                        account.failed_attempts = 0
                        account.locked_until = None
                        account.last_outcome = MFA_REQUIRED
                        self._event(
                            db, assessment_id, "auth.mfa_challenge", "warn",
                            f"MFA challenge issued for {account.username}: password was valid, second factor required",
                            {"username": account.username, "methods": list(settings.mfa_methods), "source_ip": source_ip},
                        )
                    else:
                        token = secrets.token_hex(max(4, int(settings.session_token_bytes)))
                        session = {
                            "token_preview": token[:6] + "...",
                            "token_length": len(token),
                            "cookie_secure": settings.session_cookie_secure,
                            "cookie_httponly": settings.session_cookie_httponly,
                            "cookie_samesite": settings.session_cookie_samesite,
                            "lifetime_minutes": settings.session_lifetime_minutes,
                            "rotation": settings.session_rotation,
                            "mfa_required": bool(account.mfa_enabled),
                            "mfa_enforced": settings.mfa_enforced,
                        }
                        result = self._make(
                            SUCCESS, 200, "Login successful. Session issued.", False, None,
                            True, base + settings.success_latency_ms + jitter,
                        )
                        result["session"] = session
                        account.failed_attempts = 0
                        account.locked_until = None
                        account.last_outcome = SUCCESS
                        self._event(
                            db, assessment_id, "auth.session_issued", "critical",
                            f"Valid credentials accepted for {account.username} with no second factor",
                            {"username": account.username, "session": session, "source_ip": source_ip},
                        )
                elif user_exists:
                    if settings.enumeration_leak:
                        message = "Incorrect password. Please try again."
                        latency = base + settings.timing_leak_ms + jitter
                    else:
                        message = "Incorrect username or password."
                        latency = base + jitter
                    result = self._make(INVALID, 401, message, False, None, True, latency)
                    account.failed_attempts = (account.failed_attempts or 0) + 1
                    account.last_outcome = INVALID
                    if account.failed_attempts >= settings.lockout_threshold:
                        account.locked_until = now + settings.lockout_duration_seconds
                        account.last_outcome = LOCKED
                        result["account_locked_now"] = True
                        self._event(
                            db, assessment_id, "defense.lockout", "warn",
                            f"Account locked: {account.username} after {account.failed_attempts} failed attempts",
                            {
                                "username": account.username,
                                "threshold": settings.lockout_threshold,
                                "duration_seconds": settings.lockout_duration_seconds,
                                "source_ip": source_ip,
                            },
                        )
                else:
                    message = "No account found with that username." if settings.enumeration_leak else "Incorrect username or password."
                    result = self._make(INVALID, 401, message, False, None, False, base + jitter)

                trials = list(source.trials or [])
                trials.append({"u": uname, "p": password, "o": result["outcome"], "x": bool(user_exists)})
                source.trials = trials[-300:]
                if result["outcome"] == INVALID:
                    source.failures = (source.failures or 0) + 1
                if user_exists:
                    account.last_attempt_at = now
                self._apply_detection(db, source, result, settings, now, assessment_id, password=password)

            source.updated_at = now
            db.commit()
            returned = dict(result)

        latency_ms = float(returned.get("latency_ms") or 0.0)
        if latency_ms > 0:
            time.sleep(latency_ms / 1000.0)
        return returned


LAB = SyntheticAuthLab()
