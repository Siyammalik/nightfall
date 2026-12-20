"""Result analysis: summaries, security findings, risk scoring and reports."""

from __future__ import annotations

import time
from collections import Counter
from typing import Any

from sqlalchemy import func
from sqlalchemy.orm import Session

from .config import APP_NAME, APP_VERSION
from .dictionaries import analyze_patterns
from .lab import BLOCKED, INVALID, LOCKED, MFA_REQUIRED, OUTCOMES, RATE_LIMITED, SUCCESS, get_lab_settings
from .models import Account, Assessment, Attempt, Finding
from .strategies import resolve_password_words

SEVERITY_WEIGHTS = {"critical": 28, "high": 16, "medium": 8, "low": 3, "info": 0}
SEVERITY_ORDER = ["critical", "high", "medium", "low", "info"]
SEVERITY_RANK = {s: i for i, s in enumerate(SEVERITY_ORDER)}
GRADES = [
    (14, "A", "Hardened"),
    (34, "B", "Low risk"),
    (54, "C", "Moderate risk"),
    (74, "D", "High risk"),
    (100, "F", "Critical risk"),
]
TIMELINE_BUCKETS = 24


def grade_label(score: int) -> tuple[int, str, str]:
    s = max(0, min(100, int(score or 0)))
    for limit, grade, label in GRADES:
        if s <= limit:
            return s, grade, label
    return s, "F", "Critical risk"


def risk_from_findings(findings: list[dict]) -> tuple[int, str, str]:
    raw = sum(SEVERITY_WEIGHTS.get(f.get("severity", "info"), 0) for f in findings)
    return grade_label(min(100, raw))


def build_timeline(points: list[tuple[float, str, bool]], buckets: int = TIMELINE_BUCKETS) -> list[dict]:
    """Group (timestamp, outcome, detected) points into fixed bars for charts."""
    if not points:
        return []
    first = min(p[0] for p in points)
    last = max(p[0] for p in points)
    span = max(last - first, 0.001)
    out = [
        {"start": first + span * i / buckets, "total": 0, "detected": 0, "success": 0, "failures": 0}
        for i in range(buckets)
    ]
    for ts, outcome, detected in points:
        idx = min(buckets - 1, int((ts - first) / span * buckets))
        b = out[idx]
        b["total"] += 1
        if detected and outcome != BLOCKED:
            b["detected"] += 1
        if outcome == SUCCESS:
            b["success"] += 1
        if outcome == INVALID:
            b["failures"] += 1
    return out


def _percentile(sorted_values: list[float], pct: float) -> float:
    if not sorted_values:
        return 0.0
    idx = (len(sorted_values) - 1) * pct
    lo = int(idx)
    hi = min(len(sorted_values) - 1, lo + 1)
    frac = idx - lo
    return round(sorted_values[lo] * (1 - frac) + sorted_values[hi] * frac, 2)


# --------------------------------------------------------------------------- summary
def compute_summary(db: Session, assessment: Assessment, planned: int | None = None) -> dict:
    aid = assessment.id
    cfg = dict(assessment.config or {})
    rows = db.query(Attempt).filter(Attempt.assessment_id == aid).order_by(Attempt.seq.asc()).all()
    now = time.time()
    settings = get_lab_settings(db).model_dump()

    accounts = db.query(Account).all()
    accounts_total = len(accounts)
    mfa_enrolled = sum(1 for a in accounts if a.mfa_enabled)
    class_by_username = {a.username.lower(): a.password_class for a in accounts}

    prev = assessment.summary or {}
    planned_value = int(planned if planned is not None else (prev.get("planned_attempts") or len(rows) or 0))

    words = resolve_password_words(db, cfg)
    pattern_analysis = analyze_patterns(words) if words else {"total": 0}

    summary: dict[str, Any] = {
        "planned_attempts": planned_value,
        "total": len(rows),
        "accounts_total": accounts_total,
        "attempts_in_first_minute": 0,
        "preview": prev.get("preview", []),
        "config": {
            "strategy": assessment.strategy,
            "target_mode": cfg.get("target_mode"),
            "mutations": cfg.get("mutations"),
            "concurrency": cfg.get("concurrency"),
            "delay_ms": cfg.get("delay_ms"),
            "seed": cfg.get("seed"),
            "source_ip": cfg.get("source_ip"),
        },
        "lab_settings": settings,
        "mfa_coverage": {"enrolled": mfa_enrolled, "total": accounts_total},
        "pattern_analysis": pattern_analysis,
    }

    if not rows:
        summary.update({
            "outcome_counts": {o: 0 for o in OUTCOMES},
            "detection": {"detected": 0, "rate": 0.0, "rules": {}},
            "successes": 0, "mfa_challenges": 0, "lockouts": 0, "rate_limited": 0, "blocked": 0, "failures": 0,
            "compromised": [], "mfa_challenged_accounts": [], "locked_accounts": [], "top_passwords": [],
            "stages": {}, "sources": {}, "patterns": {}, "latency": {"avg": 0.0, "p50": 0.0, "p95": 0.0, "max": 0.0},
            "first_attempt_at": None, "last_attempt_at": None, "duration_seconds": 0.0, "timeline": [],
            "enumeration": {"existing": 0, "missing": 0, "existing_messages": [], "missing_messages": [], "avg_latency_existing": 0.0, "avg_latency_missing": 0.0, "existing_invalid": 0, "missing_invalid": 0},
            "session_flags": None,
        })
        return summary

    outcomes = Counter(a.outcome for a in rows)
    outcome_counts = {o: int(outcomes.get(o, 0)) for o in OUTCOMES}
    total = len(rows)
    detected_rows = [a for a in rows if a.detected]
    rule_counts = Counter(a.detection_rule for a in detected_rows if a.detection_rule)
    # Requests rejected by an already active gateway block are consequences of an earlier
    # detection, so the detection rate is measured over the requests that reached the auth logic.
    effective = [a for a in rows if a.outcome != BLOCKED]
    detected_effective = [a for a in effective if a.detected]
    detection = {
        "detected": len(detected_rows),
        "rate": round(len(detected_effective) / len(effective), 4) if effective else 0.0,
        "rules": dict(rule_counts.most_common()),
        "requests_reaching_auth": len(effective),
        "controlled_requests": len(detected_effective),
        "blocked_responses": total - len(effective),
    }

    compromised: list[dict] = []
    mfa_challenged: list[dict] = []
    locked_accounts: list[str] = []
    for a in rows:
        if a.outcome == SUCCESS:
            compromised.append({
                "seq": a.seq,
                "username": a.username,
                "password": a.password,
                "password_class": class_by_username.get(a.username, "medium"),
                "candidate_source": a.candidate_source,
                "pattern": a.pattern,
                "latency_ms": a.latency_ms,
            })
        elif a.outcome == MFA_REQUIRED:
            if a.username not in [m["username"] for m in mfa_challenged]:
                mfa_challenged.append({
                    "seq": a.seq,
                    "username": a.username,
                    "password": a.password,
                    "candidate_source": a.candidate_source,
                    "pattern": a.pattern,
                })
        elif a.outcome == LOCKED:
            if a.username not in locked_accounts:
                locked_accounts.append(a.username)

    failed_passwords = Counter(a.password for a in rows if a.outcome == INVALID)
    top_passwords = [{"password": p, "count": c} for p, c in failed_passwords.most_common(6)]

    latencies = sorted(float(a.latency_ms or 0.0) for a in rows)
    latency_stats = {
        "avg": round(sum(latencies) / len(latencies), 2),
        "p50": _percentile(latencies, 0.5),
        "p95": _percentile(latencies, 0.95),
        "max": round(max(latencies), 2),
    }

    first_at = min(a.created_at for a in rows)
    last_at = max(a.created_at for a in rows)
    buckets = build_timeline([(a.created_at, a.outcome, bool(a.detected)) for a in rows])

    existing = [a for a in rows if a.user_exists]
    missing = [a for a in rows if not a.user_exists]
    existing_invalid = [a for a in existing if a.outcome == INVALID]
    missing_invalid = [a for a in missing if a.outcome == INVALID]
    enumeration = {
        "existing": len(existing),
        "missing": len(missing),
        "existing_messages": sorted({a.message for a in existing_invalid})[:4],
        "missing_messages": sorted({a.message for a in missing_invalid})[:4],
        "avg_latency_existing": round(sum(a.latency_ms for a in existing_invalid) / len(existing_invalid), 2) if existing_invalid else 0.0,
        "avg_latency_missing": round(sum(a.latency_ms for a in missing_invalid) / len(missing_invalid), 2) if missing_invalid else 0.0,
        "existing_invalid": len(existing_invalid),
        "missing_invalid": len(missing_invalid),
    }

    session_flags = None
    for a in rows:
        if a.outcome == SUCCESS and a.session_info:
            session_flags = a.session_info
            break

    summary.update({
        "outcome_counts": outcome_counts,
        "detection": detection,
        "successes": outcome_counts.get(SUCCESS, 0),
        "mfa_challenges": outcome_counts.get(MFA_REQUIRED, 0),
        "lockouts": outcome_counts.get(LOCKED, 0),
        "rate_limited": outcome_counts.get(RATE_LIMITED, 0),
        "blocked": outcome_counts.get(BLOCKED, 0),
        "failures": outcome_counts.get(INVALID, 0),
        "compromised": compromised,
        "mfa_challenged_accounts": mfa_challenged,
        "locked_accounts": locked_accounts,
        "top_passwords": top_passwords,
        "stages": dict(Counter(a.stage for a in rows).most_common()),
        "sources": dict(Counter(a.candidate_source for a in rows).most_common(10)),
        "patterns": dict(Counter(a.pattern for a in rows).most_common(12)),
        "latency": latency_stats,
        "first_attempt_at": first_at,
        "last_attempt_at": last_at,
        "duration_seconds": round(last_at - first_at, 3),
        "timeline": buckets,
        "enumeration": enumeration,
        "session_flags": session_flags,
        "attempts_in_first_minute": sum(1 for a in rows if a.created_at - first_at <= 60),
    })
    return summary


# --------------------------------------------------------------------------- findings
def generate_findings(summary: dict, cfg: dict) -> list[dict]:
    settings = summary.get("lab_settings", {}) or {}
    oc = summary.get("outcome_counts", {}) or {}
    total = int(summary.get("total", 0))
    det = summary.get("detection", {}) or {}
    compromised: list[dict] = summary.get("compromised", []) or []
    challenged: list[dict] = summary.get("mfa_challenged_accounts", []) or []
    coverage = summary.get("mfa_coverage", {"enrolled": 0, "total": 0}) or {}
    enum = summary.get("enumeration", {}) or {}
    findings: list[dict] = []

    def add(severity: str, category: str, title: str, description: str, evidence: dict | None = None, remediation: str = "") -> None:
        findings.append({
            "severity": severity,
            "category": category,
            "title": title,
            "description": description,
            "evidence": evidence or {},
            "remediation": remediation,
        })

    # ---- A. compromised credentials
    if compromised:
        no_mfa = [c for c in compromised if not c.get("mfa")]
        first_seq = min(c["seq"] for c in compromised)
        severity = "critical" if len(no_mfa) == len(compromised) else ("high" if no_mfa else "high")
        add(
            severity if compromised else "high",
            "credentials",
            f"Valid passwords recovered for {len(compromised)} account(s)",
            f"The simulation found valid passwords for {len(compromised)} account(s) in {total} attempts. "
            f"The first valid password was accepted at attempt #{first_seq}. "
            f"{len(no_mfa)} of these logins issued a session with no second factor.",
            {
                "compromised_accounts": compromised[:15],
                "attempts_to_first_success": first_seq,
                "successful_logins": oc.get(SUCCESS, 0),
                "passwords_found_in_plain_text": True,
            },
            "Force a password reset for every affected account and revoke active sessions. "
            "Require a second factor at login and reject passwords found in breach corpora or weak patterns.",
        )

    # ---- B. MFA
    if not settings.get("mfa_enforced"):
        add(
            "high",
            "mfa",
            "MFA enforcement is disabled on the login endpoint",
            "Accounts with MFA enrolled still receive a session after a correct password. This turns a stolen or guessed password directly into account access.",
            {"mfa_enforced": False, "enrolled_accounts": coverage.get("enrolled", 0), "total_accounts": coverage.get("total", 0), "challenged": len(challenged)},
            "Enforce the second factor for every account that has it enrolled, and cover all privileged and creator accounts.",
        )
    elif challenged:
        coverage_ratio = (coverage.get("enrolled", 0) / coverage.get("total", 1)) if coverage.get("total") else 0.0
        missing_mfa = [c["username"] for c in compromised if c.get("mfa") is False]
        if missing_mfa:
            add(
                "high",
                "mfa",
                "MFA is not enrolled on all accounts",
                f"{len(challenged)} account(s) stopped at an MFA challenge, but {len(missing_mfa)} account(s) issued a session with only a password. "
                f"Enrolment covers {coverage.get('enrolled', 0)} of {coverage.get('total', 0)} accounts ({round(coverage_ratio * 100)}%).",
                {"successful_logins_without_mfa": missing_mfa[:15], "mfa_challenges": [c["username"] for c in challenged][:15], "enrolled": coverage.get("enrolled", 0), "total": coverage.get("total", 0)},
                "Enrol every account in MFA and use risk-based step-up challenges for logins from new devices or networks.",
            )
        else:
            add(
                "info",
                "mfa",
                "MFA challenges interrupted every valid password",
                f"{len(challenged)} valid password(s) reached an MFA challenge and no session was issued without a second factor. Enrolment covers {coverage.get('enrolled', 0)} of {coverage.get('total', 0)} accounts.",
                {"mfa_challenges": [c["username"] for c in challenged][:15], "enrolled": coverage.get("enrolled", 0), "total": coverage.get("total", 0)},
                "Keep MFA enforced and enrol the remaining accounts.",
            )

    # ---- C. account enumeration
    ex_inv = int(enum.get("existing_invalid", 0))
    mi_inv = int(enum.get("missing_invalid", 0))
    if ex_inv > 0 and mi_inv > 0:
        ex_msgs = enum.get("existing_messages", [])
        mi_msgs = enum.get("missing_messages", [])
        if ex_msgs and mi_msgs and set(ex_msgs) != set(mi_msgs):
            add(
                "high",
                "enumeration",
                "Account enumeration through different error messages",
                "The login endpoint returns different messages for existing and non-existing usernames, so an attacker can build a list of valid accounts.",
                {"existing_user_message": ex_msgs, "non_existing_user_message": mi_msgs, "existing_probes": ex_inv, "missing_probes": mi_inv},
                "Return one generic error for every failed login (for example 'Incorrect username or password') and use the same status code.",
            )
        delta = abs(float(enum.get("avg_latency_existing", 0.0)) - float(enum.get("avg_latency_missing", 0.0)))
        if delta >= 5.0:
            add(
                "medium",
                "enumeration",
                "Account enumeration through response timing",
                f"Failed logins for existing usernames answer in {enum.get('avg_latency_existing')} ms on average, "
                f"against {enum.get('avg_latency_missing')} ms for non-existing usernames (delta {round(delta, 1)} ms). "
                "The timing gap lets an attacker confirm valid usernames.",
                {"avg_latency_existing_ms": enum.get("avg_latency_existing"), "avg_latency_missing_ms": enum.get("avg_latency_missing"), "delta_ms": round(delta, 1)},
                "Run a dummy password hash for unknown usernames and normalise response time for all failure paths.",
            )
        if not settings.get("enumeration_leak"):
            add(
                "info",
                "enumeration",
                "Login errors do not leak account existence",
                "Existing and non-existing usernames produced the same error message and comparable response times during this campaign.",
                {"existing_messages": ex_msgs, "missing_messages": mi_msgs, "avg_latency_existing_ms": enum.get("avg_latency_existing"), "avg_latency_missing_ms": enum.get("avg_latency_missing")},
                "Keep the generic error message and uniform timing.",
            )

    # ---- D. rate limiting
    reached = int(oc.get(INVALID, 0)) + int(oc.get(SUCCESS, 0)) + int(oc.get(MFA_REQUIRED, 0)) + int(oc.get(LOCKED, 0))
    rl = int(oc.get(RATE_LIMITED, 0))
    limit = int(settings.get("rate_limit_max_attempts", 0))
    window = int(settings.get("rate_limit_window_seconds", 0))
    if rl == 0 and reached >= 20 and settings.get("rate_limit_max_attempts", 0) > 0:
        add(
            "high",
            "rate_limiting",
            "No rate limiting observed on the login endpoint",
            f"{reached} requests reached credential verification and none received an HTTP 429 response.",
            {"requests_verified": reached, "rate_limited_responses": 0, "configured_limit": f"{limit} per {window}s"},
            "Enforce per-source and per-account rate limits on the login endpoint and return HTTP 429 with Retry-After.",
        )
    elif rl > 0:
        if limit >= 20:
            add(
                "medium",
                "rate_limiting",
                "Rate limit threshold is permissive",
                f"The target allows {limit} attempts per {window}s window per source address before throttling. This is enough for slow guessing campaigns.",
                {"rate_limited_responses": rl, "limit": limit, "window_seconds": window},
                "Lower the per-source threshold, add per-account limits, and apply progressive delays before throttling.",
            )
        else:
            add(
                "info",
                "rate_limiting",
                "Rate limiting engaged during the simulation",
                f"The target returned {rl} HTTP 429 response(s). Requests were throttled after {limit} attempts per {window}s window per source address.",
                {"rate_limited_responses": rl, "limit": limit, "window_seconds": window},
                "Keep the limit and add per-account throttling and progressive delays.",
            )

    # ---- E. lockout
    threshold = int(settings.get("lockout_threshold", 0))
    duration = settings.get("lockout_duration_seconds", 0)
    locked_responses = int(oc.get(LOCKED, 0))
    if threshold > 10:
        add(
            "high",
            "lockout",
            "Account lockout threshold is too high",
            f"Accounts lock only after {threshold} failed attempts, which allows slow guessing below the threshold (password spraying).",
            {"lockout_threshold": threshold, "lockout_duration_seconds": duration, "lockout_responses": locked_responses},
            "Lock or challenge an account after 5-10 consecutive failures from the same source, and use risk-based challenges.",
        )
    elif threshold >= 8:
        add(
            "medium",
            "lockout",
            "Lockout threshold permits slow password spraying",
            f"{threshold} failed attempts are allowed before lockout. A spraying campaign can use {max(1, threshold - 1)} attempt(s) per account without locking it.",
            {"lockout_threshold": threshold, "lockout_duration_seconds": duration, "lockout_responses": locked_responses},
            "Lower the lockout threshold and combine it with device and source reputation.",
        )
    else:
        add(
            "low",
            "lockout",
            f"Account lockout after {threshold} failed attempts (denial-of-service trade-off)",
            f"Accounts lock for {duration}s after {threshold} consecutive failures. This slows guessing, but an attacker who knows a username can lock the account on purpose. "
            f"{locked_responses} lockout response(s) were observed in this campaign.",
            {"lockout_threshold": threshold, "lockout_duration_seconds": duration, "lockout_responses": locked_responses, "locked_accounts": summary.get("locked_accounts", [])[:15]},
            "Use temporary lockout plus CAPTCHA or step-up verification instead of a hard lock, and notify account owners.",
        )

    # ---- F. password policy
    min_length = int(settings.get("password_min_length", 0))
    require_complexity = bool(settings.get("password_require_complexity"))
    cracked = [{"username": c["username"], "password": c["password"], "password_class": c.get("password_class")} for c in compromised]
    if min_length < 8 or not require_complexity:
        add(
            "high" if compromised else "medium",
            "password_policy",
            "Password policy allows weak and guessable passwords",
            f"The target accepts passwords of {min_length}+ characters" + (" with no complexity requirement." if not require_complexity else ".") + f" {len(compromised)} account password(s) were guessed during the campaign.",
            {"min_length": min_length, "require_complexity": require_complexity, "cracked_passwords": cracked[:12]},
            "Require at least 12 characters, screen new passwords against breach lists and weak patterns, and drop forced periodic rotation.",
        )
    if not settings.get("password_breach_check"):
        add(
            "high" if compromised else "medium",
            "password_policy",
            "Passwords are not screened against breach corpora",
            "The target does not compare passwords with known-breached lists, so passwords from previous leaks stay usable. "
            + (f"{sum(1 for c in cracked if c['password_class'] == 'weak')} cracked password(s) are dictionary words or simple mutations." if compromised else ""),
            {"password_breach_check": False, "compromised_accounts": len(compromised), "top_passwords": summary.get("top_passwords", [])[:6]},
            "Check new and changed passwords against a breach corpus (for example Have I Been Pwned k-anonymity API) and refuse matches.",
        )

    # ---- G. session security
    flags = summary.get("session_flags") or {}
    if int(oc.get(SUCCESS, 0)) > 0 and flags:
        missing: list[str] = []
        if not flags.get("cookie_secure"):
            missing.append("Secure")
        if not flags.get("cookie_httponly"):
            missing.append("HttpOnly")
        if str(flags.get("cookie_samesite", "")).lower() in ("none", ""):
            missing.append("SameSite=Lax/Strict")
        if missing:
            severity = "high" if ("Secure" in missing and "HttpOnly" in missing) else "medium"
            add(
                severity,
                "session",
                "Session cookie is missing hardening flags",
                f"The session cookie issued after login is missing: {', '.join(missing)}. "
                "Without these flags the session token can leak through scripts, cross-site requests or plain HTTP.",
                {"missing_flags": missing, "cookie_secure": flags.get("cookie_secure"), "cookie_httponly": flags.get("cookie_httponly"), "cookie_samesite": flags.get("cookie_samesite")},
                "Set Secure, HttpOnly and SameSite=Lax (or Strict) on the session cookie and serve the login endpoint over HTTPS only.",
            )
        token_len = int(flags.get("token_length", 0) or 0)
        if 0 < token_len < 32:
            add(
                "medium",
                "session",
                f"Low-entropy session token ({token_len * 4}-bit)",
                f"The issued session token has {token_len} hex characters, about {token_len * 4} bits of entropy. "
                "Short tokens can be guessed or found by brute force.",
                {"token_length": token_len, "entropy_bits": token_len * 4, "token_preview": flags.get("token_preview")},
                "Generate session tokens from a CSPRNG with at least 128 bits of entropy (32 hex characters).",
            )
        if not flags.get("rotation"):
            add(
                "low",
                "session",
                "Session tokens are not rotated at authentication",
                "The session identifier is not renewed at login or privilege change. A token fixed before login stays valid after login.",
                {"rotation": False, "token_preview": flags.get("token_preview")},
                "Rotate the session identifier on login and on every privilege change.",
            )
        lifetime = int(flags.get("lifetime_minutes", 0) or 0)
        if lifetime > 7 * 24 * 60:
            add(
                "medium",
                "session",
                f"Long session lifetime ({round(lifetime / 1440)} days)",
                f"Sessions stay valid for {lifetime} minutes ({round(lifetime / 1440)} days). A stolen token stays usable for a long time.",
                {"lifetime_minutes": lifetime},
                "Limit idle and absolute session lifetimes, and require re-authentication for sensitive actions.",
            )

    # ---- H. detection coverage
    sensitivity = int(settings.get("detection_sensitivity", 0))
    rate = float(det.get("rate", 0.0))
    rules = det.get("rules", {}) or {}
    if sensitivity <= 0:
        add(
            "high",
            "detection",
            "Anomaly detection is disabled on the target",
            "No velocity or pattern detection runs on the login endpoint, so brute-force and spraying traffic is never flagged.",
            {"detection_sensitivity": 0, "attempts": total, "detections": 0},
            "Enable detection for failed-login velocity, spraying and stuffing patterns on authentication endpoints.",
        )
    elif int(det.get("requests_reaching_auth", total)) >= 20 and rate < 0.25:
        reached_n = int(det.get("requests_reaching_auth", total))
        add(
            "high",
            "detection",
            f"Low detection coverage: only {round(rate * 100)}% of requests that reached authentication triggered a control",
            f"Of {reached_n} requests that reached the authentication logic, {det.get('controlled_requests', 0)} raised a detection, lockout or rate-limit event. "
            f"Another {det.get('blocked_responses', 0)} request(s) were rejected only because a gateway block was already active. "
            "Most attack traffic reached credential verification without a control firing.",
            {"detection_rate": rate, "requests_reaching_auth": reached_n, "controlled_requests": det.get("controlled_requests", 0), "blocked_responses": det.get("blocked_responses", 0), "rules": rules},
            "Add velocity-based detection on failed logins per source and per account, alert on spray and stuffing patterns, and lower thresholds.",
        )
    elif int(det.get("requests_reaching_auth", total)) >= 10 and rate >= 0.6:
        reached_n = int(det.get("requests_reaching_auth", total))
        add(
            "info",
            "detection",
            f"Security controls detected {round(rate * 100)}% of requests that reached authentication",
            f"{det.get('controlled_requests', 0)} of {reached_n} requests that reached the authentication logic raised a control event (detection, lockout or rate limit). "
            f"A further {det.get('blocked_responses', 0)} request(s) were rejected by the active gateway block.",
            {"detection_rate": rate, "requests_reaching_auth": reached_n, "controlled_requests": det.get("controlled_requests", 0), "blocked_responses": det.get("blocked_responses", 0), "rules": rules},
            "Keep the current controls and review thresholds regularly.",
        )
    if int(oc.get(BLOCKED, 0)) > 0:
        add(
            "info",
            "detection",
            "Security gateway blocked the source IP during the simulation",
            f"{oc.get(BLOCKED)} request(s) were rejected by the gateway after a credential burst triggered, and the block stayed active for {settings.get('waf_block_duration_seconds')}s.",
            {"blocked_responses": oc.get(BLOCKED, 0), "rules": rules, "block_duration_seconds": settings.get("waf_block_duration_seconds")},
            "Keep burst blocking and add progressive delays before the hard block.",
        )
    if not settings.get("waf_enabled"):
        add(
            "medium",
            "detection",
            "Security gateway blocking is disabled",
            "Bursts of failed logins are never blocked at the gateway, so an attacker can keep guessing from the same source address.",
            {"waf_enabled": False, "failures": int(oc.get(INVALID, 0))},
            "Enable gateway blocking after a burst of failed authentications from one source.",
        )

    # ---- I. credential patterns (informational)
    pa = summary.get("pattern_analysis") or {}
    if int(pa.get("total", 0)) > 0:
        add(
            "info",
            "patterns",
            f"Tested password list follows predictable patterns (avg length {pa.get('avg_length')}, {round(float(pa.get('trailing_digit_ratio', 0)) * 100)}% end in digits)",
            "Pattern statistics of the password dictionary used in this campaign. Use them to tune lockout thresholds and to reject guessable passwords at registration.",
            {
                "avg_length": pa.get("avg_length"),
                "digit_ratio": pa.get("digit_ratio"),
                "year_suffix_ratio": pa.get("year_suffix_ratio"),
                "trailing_digit_ratio": pa.get("trailing_digit_ratio"),
                "suffix_distribution": pa.get("suffix_distribution", {}),
                "length_histogram": pa.get("length_histogram", {}),
                "sample": pa.get("sample", []),
            },
            "Reject passwords that match these patterns at registration and password change.",
        )

    findings.sort(key=lambda f: (SEVERITY_RANK.get(f["severity"], 9), f["category"]))
    return findings


# --------------------------------------------------------------------------- analysis
def analyze_assessment(db: Session, assessment: Assessment, planned: int | None = None, status: str | None = None) -> dict:
    """Compute the summary and findings for an assessment and persist them."""
    summary = compute_summary(db, assessment, planned=planned)
    findings = generate_findings(summary, dict(assessment.config or {}))
    score, grade, label = risk_from_findings(findings)
    summary["risk"] = {"score": score, "grade": grade, "label": label}
    summary["severity_counts"] = dict(Counter(f["severity"] for f in findings))
    summary["findings_count"] = len(findings)

    assessment.summary = summary
    assessment.risk_score = score
    assessment.risk_grade = grade
    assessment.total_attempts = summary["total"]
    if status:
        assessment.status = status
    if assessment.started_at is None:
        assessment.started_at = summary.get("first_attempt_at") or time.time()
    assessment.finished_at = time.time()

    db.query(Finding).filter(Finding.assessment_id == assessment.id).delete()
    for f in findings:
        db.add(Finding(
            assessment_id=assessment.id,
            severity=f["severity"],
            category=f["category"],
            title=f["title"],
            description=f["description"],
            evidence=f["evidence"],
            remediation=f["remediation"],
        ))
    db.commit()
    return {"summary": summary, "findings": findings, "score": score, "grade": grade, "label": label}


# --------------------------------------------------------------------------- reports
def build_report(db: Session, assessment: Assessment, findings: list[dict]) -> dict:
    summary = assessment.summary or {}
    cfg = dict(assessment.config or {})
    score, grade, label = risk_from_findings(findings)
    severity_counts = {s: sum(1 for f in findings if f["severity"] == s) for s in SEVERITY_ORDER}
    oc = summary.get("outcome_counts", {})
    det = summary.get("detection", {})
    compromised = summary.get("compromised", [])
    no_mfa = [c for c in compromised if not c.get("mfa")]
    total = summary.get("total", 0)
    exec_summary = (
        f"NIGHTFALL ran a {assessment.strategy} simulation named '{assessment.name}' against the local synthetic authentication lab. "
        f"The engine executed {total} attempt(s) from source {cfg.get('source_ip', 'unknown')} against {summary.get('accounts_total', 0)} synthetic account(s). "
        f"It recovered {len(compromised)} valid password(s) ({len(no_mfa)} without a second factor), received {summary.get('mfa_challenges', 0)} MFA challenge(s), "
        f"and triggered a control on {det.get('controlled_requests', det.get('detected', 0))} of {det.get('requests_reaching_auth', total)} request(s) that reached authentication (detection rate {round(float(det.get('rate', 0.0)) * 100)}%). "
        f"The composite risk score is {score}/100 (grade {grade}, {label}) with {severity_counts.get('critical', 0)} critical, {severity_counts.get('high', 0)} high, "
        f"{severity_counts.get('medium', 0)} medium and {severity_counts.get('low', 0)} low finding(s). "
        "No external system was contacted; every account and credential is fictional."
    )
    return {
        "meta": {
            "tool": APP_NAME,
            "version": APP_VERSION,
            "generated_at": time.time(),
            "assessment_id": assessment.id,
            "assessment_name": assessment.name,
            "description": assessment.description,
            "strategy": assessment.strategy,
            "status": assessment.status,
            "seed": assessment.seed,
            "created_at": assessment.created_at,
            "started_at": assessment.started_at,
            "finished_at": assessment.finished_at,
            "scope": "Local synthetic authentication lab. No external system was contacted.",
        },
        "executive_summary": exec_summary,
        "risk": {"score": score, "grade": grade, "label": label, "severity_counts": severity_counts},
        "campaign": {
            "config": cfg,
            "planned_attempts": summary.get("planned_attempts"),
            "total_attempts": total,
            "duration_seconds": summary.get("duration_seconds"),
            "first_attempt_at": summary.get("first_attempt_at"),
            "last_attempt_at": summary.get("last_attempt_at"),
        },
        "results": {
            "outcome_counts": oc,
            "detection": det,
            "latency": summary.get("latency", {}),
            "top_passwords": summary.get("top_passwords", []),
            "stages": summary.get("stages", {}),
            "sources": summary.get("sources", {}),
            "pattern_analysis": summary.get("pattern_analysis", {}),
        },
        "compromised_accounts": compromised,
        "mfa_challenges": summary.get("mfa_challenged_accounts", []),
        "enumeration": summary.get("enumeration", {}),
        "findings": findings,
        "target_configuration": summary.get("lab_settings", {}),
        "lab_settings": summary.get("lab_settings", {}),
        "evidence": {
            "timeline": summary.get("timeline", []),
            "rules": det.get("rules", {}),
        },
        "remediation_plan": [
            {"severity": f["severity"], "title": f["title"], "remediation": f["remediation"], "category": f["category"]}
            for f in findings
            if f.get("remediation") and f["severity"] in ("critical", "high", "medium")
        ],
    }


def report_to_markdown(report: dict) -> str:
    meta = report["meta"]
    risk = report["risk"]
    campaign = report["campaign"]
    results = report["results"]
    lines: list[str] = []
    lines.append(f"# NIGHTFALL Security Assessment Report - {meta['assessment_name']}")
    lines.append("")
    lines.append(f"- Tool: {meta['tool']} {meta['version']}")
    lines.append(f"- Assessment ID: {meta['assessment_id']}")
    lines.append(f"- Strategy: {meta['strategy']}")
    lines.append(f"- Status: {meta['status']}")
    lines.append(f"- Seed: `{meta['seed']}`")
    lines.append(f"- Scope: {meta['scope']}")
    lines.append("")
    lines.append("## Executive summary")
    lines.append("")
    lines.append(report["executive_summary"])
    lines.append("")
    lines.append("## Risk")
    lines.append("")
    lines.append(f"**Score: {risk['score']}/100 - Grade {risk['grade']} ({risk['label']})**")
    lines.append("")
    for sev in SEVERITY_ORDER:
        lines.append(f"- {sev.capitalize()}: {risk['severity_counts'].get(sev, 0)}")
    lines.append("")
    lines.append("## Campaign")
    lines.append("")
    lines.append(f"- Planned attempts: {campaign.get('planned_attempts')}")
    lines.append(f"- Executed attempts: {campaign.get('total_attempts')}")
    lines.append(f"- Duration: {campaign.get('duration_seconds')} s")
    lines.append(f"- Concurrency: {campaign['config'].get('concurrency')} | Pacing: {campaign['config'].get('delay_ms')} ms | Mutations: {campaign['config'].get('mutations')}")
    lines.append("")
    lines.append("### Outcome counts")
    lines.append("")
    for name, count in (results.get("outcome_counts") or {}).items():
        lines.append(f"- {name}: {count}")
    lines.append("")
    lines.append("### Detection")
    lines.append("")
    det = results.get("detection", {})
    lines.append(f"- Detected attempts: {det.get('detected', 0)} ({round(float(det.get('rate', 0.0)) * 100)}%)")
    for rule, count in (det.get("rules") or {}).items():
        lines.append(f"- {rule}: {count}")
    lines.append("")
    lines.append("## Findings")
    lines.append("")
    if not report.get("findings"):
        lines.append("No findings were produced.")
        lines.append("")
    for i, f in enumerate(report.get("findings", []), start=1):
        lines.append(f"### {i}. [{f['severity'].upper()}] {f['title']}")
        lines.append("")
        lines.append(f"- Category: {f['category']}")
        lines.append("")
        lines.append(f["description"])
        lines.append("")
        if f.get("evidence"):
            lines.append("```json")
            lines.append(_json_blocks(f["evidence"]))
            lines.append("```")
            lines.append("")
        if f.get("remediation"):
            lines.append(f"**Remediation:** {f['remediation']}")
            lines.append("")
    if report.get("compromised_accounts"):
        lines.append("## Recovered credentials (synthetic accounts)")
        lines.append("")
        lines.append("| Attempt | Username | Password | Password class | Source | Pattern |")
        lines.append("| --- | --- | --- | --- | --- | --- |")
        for c in report["compromised_accounts"]:
            lines.append(f"| #{c['seq']} | {c['username']} | `{c['password']}` | {c.get('password_class', '')} | {c.get('candidate_source', '')} | {c.get('pattern', '')} |")
        lines.append("")
    if report.get("mfa_challenges"):
        lines.append("## MFA challenges")
        lines.append("")
        for c in report["mfa_challenges"]:
            lines.append(f"- {c['username']} (attempt #{c['seq']}, password `{c['password']}` was valid, second factor required)")
        lines.append("")
    lines.append("## Remediation plan")
    lines.append("")
    if report.get("remediation_plan"):
        for item in report["remediation_plan"]:
            lines.append(f"- **[{item['severity'].upper()}] {item['title']}**: {item['remediation']}")
    else:
        lines.append("No remediation items.")
    lines.append("")
    lines.append("## Target configuration at assessment time")
    lines.append("")
    lines.append("```json")
    lines.append(_json_blocks(report.get("target_configuration", {})))
    lines.append("```")
    lines.append("")
    lines.append(f"_Generated {time.strftime('%Y-%m-%d %H:%M:%S UTC', time.gmtime(meta['generated_at']))} by {meta['tool']} {meta['version']}. All accounts and credentials are synthetic._")
    return "\n".join(lines)


def _json_blocks(data: Any) -> str:
    import json

    try:
        return json.dumps(data, indent=2, default=str)
    except Exception:  # pragma: no cover
        return str(data)
