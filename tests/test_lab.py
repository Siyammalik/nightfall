"""Unit tests for the synthetic authentication lab (target side)."""

from __future__ import annotations

import time

import pytest

from app.database import SessionLocal
from app.lab import (
    BLOCKED,
    INVALID,
    LAB,
    LOCKED,
    MFA_REQUIRED,
    RATE_LIMITED,
    SUCCESS,
    get_lab_settings,
    set_lab_settings,
)
from app.models import Account
from app.passwords import classify_password, hash_password, verify_password


@pytest.fixture
def db():
    session = SessionLocal()
    try:
        yield session
    finally:
        session.close()


def _attempt(db, username, password, ip="198.51.100.7"):
    return LAB.authenticate(db, username=username, password=password, source_ip=ip)


def _quiet(db, **overrides):
    """Make the lab instant and verbose about failures for unit tests."""
    base = {
        "base_latency_ms": 0.0,
        "success_latency_ms": 0.0,
        "timing_leak_ms": 0.0,
    }
    base.update(overrides)
    return set_lab_settings(db, base)


def test_password_hashing_roundtrip():
    digest, salt = hash_password("s3cret!")
    assert digest != "s3cret!"
    assert verify_password("s3cret!", digest, salt) is True
    assert verify_password("wrong", digest, salt) is False


def test_password_classification():
    weak = {"password", "wanderlust", "123456"}
    assert classify_password("password", weak) == "weak"
    assert classify_password("wanderlust2024", weak) == "weak"
    assert classify_password("123456!", weak) == "weak"
    assert classify_password("Tr0ub4dor&3xyz", weak) == "strong"
    assert classify_password("ishita_art", weak) == "medium"


def test_success_without_mfa_issues_session(db):
    _quiet(db)
    res = _attempt(db, "aarav.shoots", "123456")
    assert res["outcome"] == SUCCESS
    assert res["status_code"] == 200
    assert res["user_exists"] is True
    assert res["detected"] is False
    assert res["session"] is not None
    assert res["session"]["cookie_secure"] is False
    assert res["session"]["token_length"] == 16  # 8 bytes hex encoded
    assert res["session"]["token_preview"].endswith("...") and len(res["session"]["token_preview"]) == 9
    account = db.query(Account).filter_by(username="aarav.shoots").one()
    assert account.failed_attempts == 0
    assert account.last_outcome == SUCCESS


def test_session_flags_reflect_configuration(db):
    _quiet(db, session_cookie_secure=True, session_cookie_httponly=True, session_cookie_samesite="Lax", session_token_bytes=32)
    res = _attempt(db, "alex.rider", "qwerty")
    assert res["outcome"] == SUCCESS
    session = res["session"]
    assert session["cookie_secure"] is True
    assert session["cookie_httponly"] is True
    assert session["cookie_samesite"] == "Lax"
    assert session["token_length"] == 64


def test_mfa_challenge_requires_second_factor(db):
    _quiet(db)
    res = _attempt(db, "lens.of.ravi", "R@vi!lens#92")
    assert res["outcome"] == MFA_REQUIRED
    assert res["status_code"] == 202
    assert res["mfa_challenged"] is True
    assert res["session"] is None
    assert "totp" in res["mfa_challenge"]["methods"]
    account = db.query(Account).filter_by(username="lens.of.ravi").one()
    assert account.last_outcome == MFA_REQUIRED


def test_mfa_not_enforced_issues_session_for_enrolled_account(db):
    _quiet(db, mfa_enforced=False)
    res = _attempt(db, "lens.of.ravi", "R@vi!lens#92")
    assert res["outcome"] == SUCCESS
    assert res["session"]["mfa_required"] is True
    assert res["session"]["mfa_enforced"] is False


def test_enumeration_leak_messages_and_timing(db):
    _quiet(db, timing_leak_ms=14.0, detection_sensitivity=0)
    existing = _attempt(db, "maya.captures", "definitely-wrong", ip="198.51.100.21")
    missing = _attempt(db, "no.such.user", "definitely-wrong", ip="198.51.100.22")
    assert existing["outcome"] == INVALID and existing["status_code"] == 401
    assert missing["outcome"] == INVALID and missing["status_code"] == 401
    assert existing["user_exists"] is True and missing["user_exists"] is False
    assert existing["message"] == "Incorrect password. Please try again."
    assert missing["message"] == "No account found with that username."
    assert existing["latency_ms"] >= 14.0
    assert missing["latency_ms"] < 5.0


def test_no_enumeration_leak_returns_generic_error(db):
    _quiet(db, enumeration_leak=False, timing_leak_ms=14.0, detection_sensitivity=0)
    existing = _attempt(db, "maya.captures", "wrong", ip="198.51.100.23")
    missing = _attempt(db, "no.such.user", "wrong", ip="198.51.100.24")
    assert existing["message"] == missing["message"] == "Incorrect username or password."
    assert existing["latency_ms"] < 5.0 and missing["latency_ms"] < 5.0


def test_lockout_after_threshold(db):
    _quiet(db, lockout_threshold=3, lockout_duration_seconds=120, detection_sensitivity=0)
    ip = "198.51.100.31"
    assert _attempt(db, "ishita.art", "bad-1", ip)["outcome"] == INVALID
    assert _attempt(db, "ishita.art", "bad-2", ip)["outcome"] == INVALID
    third = _attempt(db, "ishita.art", "bad-3", ip)
    assert third["outcome"] == INVALID
    assert third.get("account_locked_now") is True
    locked = _attempt(db, "ishita.art", "ishita_art", ip)
    assert locked["outcome"] == LOCKED
    assert locked["status_code"] == 423
    assert locked["detected"] is True
    assert locked["detection_rule"] == "account_lockout"
    assert locked["session"] is None
    # a different account is not affected
    assert _attempt(db, "aarav.shoots", "123456", ip)["outcome"] == SUCCESS
    # reset clears the lock
    LAB.reset(db)
    assert _attempt(db, "ishita.art", "ishita_art", ip)["outcome"] == SUCCESS


def test_rate_limit_per_source(db):
    _quiet(db, rate_limit_max_attempts=2, rate_limit_window_seconds=60, detection_sensitivity=0, lockout_threshold=50)
    ip = "198.51.100.41"
    assert _attempt(db, "maya.captures", "bad", ip)["outcome"] == INVALID
    assert _attempt(db, "maya.captures", "bad", ip)["outcome"] == INVALID
    limited = _attempt(db, "maya.captures", "sunset2024", ip)
    assert limited["outcome"] == RATE_LIMITED
    assert limited["status_code"] == 429
    assert limited["detection_rule"] == "rate_limit_exceeded"
    assert "Retry-After" in limited["headers"]
    # another source address is not throttled
    assert _attempt(db, "maya.captures", "sunset2024", "198.51.100.42")["outcome"] == SUCCESS


def test_gateway_blocks_after_burst(db):
    _quiet(db, detection_sensitivity=3, waf_enabled=True, waf_block_duration_seconds=30, lockout_threshold=50, rate_limit_max_attempts=500)
    ip = "198.51.100.51"
    users = ["maya.captures", "aarav.shoots", "alex.rider", "ananya.dance", "arjun.edits", "emma.plants"]
    results = [_attempt(db, u, "wrong-password", ip) for u in users]
    # thresholds for high sensitivity: burst at 6 failures
    assert results[-1]["detected"] is True
    assert results[-1]["detection_rule"] == "credential_burst"
    blocked = _attempt(db, "maya.captures", "sunset2024", ip)
    assert blocked["outcome"] == BLOCKED
    assert blocked["status_code"] == 403
    assert blocked["detection_rule"] == "waf_block_active"
    assert blocked["session"] is None
    # a different IP still reaches authentication
    assert _attempt(db, "maya.captures", "sunset2024", "198.51.100.52")["outcome"] == SUCCESS


def test_gateway_disabled_never_blocks(db):
    _quiet(db, detection_sensitivity=3, waf_enabled=False, lockout_threshold=50, rate_limit_max_attempts=500)
    ip = "198.51.100.61"
    for u in ["maya.captures", "aarav.shoots", "alex.rider", "ananya.dance", "arjun.edits", "emma.plants", "ishita.art"]:
        res = _attempt(db, u, "wrong-password", ip)
        assert res["outcome"] == INVALID


def test_password_spraying_pattern_detection(db):
    _quiet(db, detection_sensitivity=2, lockout_threshold=50, rate_limit_max_attempts=500)
    ip = "198.51.100.71"
    users = ["maya.captures", "meera.music", "mira.bakes", "neha.sketch"]
    results = [_attempt(db, u, "Summer2026", ip) for u in users]
    # sensitivity 2: same password failed on 4 distinct users within the window
    assert results[-1]["detected"] is True
    assert results[-1]["detection_rule"] == "password_spraying_pattern"


def test_dictionary_sequence_detection(db):
    _quiet(db, detection_sensitivity=3, lockout_threshold=50, rate_limit_max_attempts=500)
    ip = "198.51.100.81"
    results = [_attempt(db, "maya.captures", pw, ip) for pw in ("aaa111", "bbb222", "ccc333")]
    assert results[-1]["detected"] is True
    assert results[-1]["detection_rule"] == "dictionary_attack_pattern"


def test_enumeration_probe_detection(db):
    _quiet(db, detection_sensitivity=2, lockout_threshold=50, rate_limit_max_attempts=500)
    ip = "198.51.100.91"
    results = [_attempt(db, f"ghost.user{i}", f"pw-{i}", ip) for i in range(4)]
    for res in results:
        assert res["outcome"] == INVALID
        assert res["user_exists"] is False
    assert results[-1]["detected"] is True
    assert results[-1]["detection_rule"] == "account_enumeration_probe"


def test_detection_disabled_means_no_detection(db):
    _quiet(db, detection_sensitivity=0, lockout_threshold=50, rate_limit_max_attempts=500)
    ip = "198.51.100.101"
    for i in range(12):
        res = _attempt(db, f"ghost.user{i}", "same-password", ip)
        assert res["outcome"] == INVALID
        assert res["detected"] is False


def test_latency_is_simulated_wall_clock(db):
    set_lab_settings(db, {"base_latency_ms": 40.0, "timing_leak_ms": 0.0, "success_latency_ms": 0.0, "detection_sensitivity": 0})
    started = time.perf_counter()
    res = _attempt(db, "maya.captures", "wrong", "198.51.100.111")
    elapsed_ms = (time.perf_counter() - started) * 1000
    assert res["outcome"] == INVALID
    assert elapsed_ms >= 30.0  # the lab slept for the simulated response time
