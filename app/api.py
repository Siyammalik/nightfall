"""HTTP API for NIGHTFALL (all routes are mounted under /api)."""

from __future__ import annotations

import time
from typing import Optional

from fastapi import APIRouter, Depends, HTTPException, Query
from fastapi.responses import PlainTextResponse
from pydantic import BaseModel, ConfigDict, Field, ValidationError, field_validator
from sqlalchemy import func
from sqlalchemy.orm import Session

from . import lab as labmod
from . import runner, scoring, strategies
from .config import APP_NAME, APP_VERSION, DEFAULT_SEED
from .database import get_db
from .dictionaries import ALL_WEAK_WORDS, analyze_patterns, mutate_word
from .lab import (
    BLOCKED,
    DEFAULT_LAB,
    INVALID,
    LAB,
    LOCKED,
    MFA_REQUIRED,
    OUTCOMES,
    RATE_LIMITED,
    RULE_LABELS,
    SUCCESS,
    add_event,
    get_lab_settings,
    set_lab_settings,
)
from .models import Account, Assessment, Attempt, Dictionary, Finding, TelemetryEvent
from .passwords import classify_password, hash_password

router = APIRouter()


# --------------------------------------------------------------------------- serializers
def event_to_dict(e: TelemetryEvent) -> dict:
    return {
        "id": e.id,
        "assessment_id": e.assessment_id,
        "kind": e.kind,
        "level": e.level,
        "message": e.message,
        "data": e.data or {},
        "created_at": e.created_at,
    }


def attempt_to_dict(a: Attempt) -> dict:
    return {
        "id": a.id,
        "assessment_id": a.assessment_id,
        "seq": a.seq,
        "username": a.username,
        "password": a.password,
        "outcome": a.outcome,
        "status_code": a.status_code,
        "message": a.message,
        "latency_ms": a.latency_ms,
        "detected": a.detected,
        "detection_rule": a.detection_rule,
        "user_exists": a.user_exists,
        "mfa_challenged": a.mfa_challenged,
        "stage": a.stage,
        "candidate_source": a.candidate_source,
        "pattern": a.pattern,
        "source_ip": a.source_ip,
        "session_info": a.session_info,
        "created_at": a.created_at,
    }


def finding_to_dict(f: Finding) -> dict:
    return {
        "id": f.id,
        "assessment_id": f.assessment_id,
        "severity": f.severity,
        "category": f.category,
        "title": f.title,
        "description": f.description,
        "evidence": f.evidence or {},
        "remediation": f.remediation,
        "created_at": f.created_at,
    }


def account_to_dict(a: Account, now: float | None = None) -> dict:
    now = now or time.time()
    locked = (a.locked_until or 0) > now
    return {
        "id": a.id,
        "username": a.username,
        "display_name": a.display_name,
        "email": a.email,
        "phone": a.phone,
        "category": a.category,
        "bio": a.bio,
        "password_class": a.password_class,
        "password_source": a.password_source,
        "mfa_enabled": a.mfa_enabled,
        "mfa_method": a.mfa_method,
        "is_active": a.is_active,
        "failed_attempts": a.failed_attempts or 0,
        "locked": locked,
        "locked_seconds_remaining": round(max(0.0, (a.locked_until or 0) - now), 1) if locked else 0.0,
        "last_outcome": a.last_outcome,
        "last_attempt_at": a.last_attempt_at,
        "created_at": a.created_at,
    }


def dictionary_to_dict(d: Dictionary, include_words: bool = False) -> dict:
    words = list(d.words or [])
    out = {
        "id": d.id,
        "name": d.name,
        "kind": d.kind,
        "description": d.description,
        "source": d.source,
        "builtin": d.builtin,
        "words_count": len(words),
        "preview": words[:12],
        "patterns": analyze_patterns(words) if d.kind == "password" else {},
        "created_at": d.created_at,
    }
    if include_words:
        out["words"] = words
    return out


def _brief_assessment(a: Assessment, done: int, detected: int, successes: int) -> dict:
    summary = a.summary or {}
    cfg = a.config or {}
    planned = int(summary.get("planned_attempts") or done or 0)
    active = runner.is_active(a.id)
    return {
        "id": a.id,
        "name": a.name,
        "strategy": a.strategy,
        "status": a.status,
        "risk_score": a.risk_score,
        "risk_grade": a.risk_grade,
        "created_at": a.created_at,
        "started_at": a.started_at,
        "finished_at": a.finished_at,
        "done_attempts": done,
        "planned_attempts": planned,
        "successes": successes,
        "detections": detected,
        "detection_rate": round(detected / done, 4) if done else 0.0,
        "progress": round(min(100.0, done / planned * 100), 1) if planned else 0.0,
        "active": active,
        "config_summary": {
            "target_mode": cfg.get("target_mode"),
            "concurrency": cfg.get("concurrency"),
            "delay_ms": cfg.get("delay_ms"),
            "max_attempts": cfg.get("max_attempts"),
            "mutations": cfg.get("mutations"),
        },
    }


def assessment_detail(db: Session, aid: int) -> dict:
    a = db.get(Assessment, aid)
    if a is None:
        raise HTTPException(404, "Assessment not found")
    rows = db.query(Attempt.created_at, Attempt.outcome, Attempt.detected, Attempt.detection_rule, Attempt.latency_ms).filter(Attempt.assessment_id == aid).all()
    done = len(rows)
    points = [(r[0], r[1], bool(r[2])) for r in rows]
    outcome_counts = {o: 0 for o in OUTCOMES}
    rule_counts: dict[str, int] = {}
    for _ts, outcome, detected, rule, _lat in rows:
        outcome_counts[outcome] = outcome_counts.get(outcome, 0) + 1
        if detected and rule:
            rule_counts[rule] = rule_counts.get(rule, 0) + 1
    latencies = [float(r[4] or 0.0) for r in rows]
    reaching = sum(1 for p in points if p[1] != BLOCKED)
    detected_effective = sum(1 for p in points if p[2] and p[1] != BLOCKED)
    detected = sum(1 for p in points if p[2])
    successes = outcome_counts.get(SUCCESS, 0)
    summary = a.summary or {}
    planned = int(summary.get("planned_attempts") or done or 0)
    findings = db.query(Finding).filter(Finding.assessment_id == aid).all()
    findings_sorted = sorted(
        (finding_to_dict(f) for f in findings),
        key=lambda f: (scoring.SEVERITY_RANK.get(f["severity"], 9), f["category"], f["id"]),
    )
    active = runner.is_active(aid)
    return {
        "id": a.id,
        "name": a.name,
        "description": a.description,
        "strategy": a.strategy,
        "status": a.status,
        "seed": a.seed,
        "risk_score": a.risk_score,
        "risk_grade": a.risk_grade,
        "risk_label": scoring.grade_label(a.risk_score)[2] if a.risk_grade != "-" else None,
        "created_at": a.created_at,
        "started_at": a.started_at,
        "finished_at": a.finished_at,
        "config": a.config or {},
        "summary": summary,
        "planned_attempts": planned,
        "done_attempts": done,
        "progress": round(min(100.0, done / planned * 100), 1) if planned else 0.0,
        "live": {
            "active": active,
            "paused": a.status == "paused",
            "can_start": a.status in ("draft", "failed") and not active,
            "can_pause": a.status == "running" and active,
            "can_resume": a.status == "paused" and active,
            "can_stop": a.status in ("running", "paused") and active,
            "finished": a.status in ("completed", "stopped"),
        },
        "stats": {
            "done": done,
            "successes": successes,
            "detections": detected,
            "detection_rate": round(detected_effective / reaching, 4) if reaching else 0.0,
            "requests_reaching_auth": reaching,
            "avg_latency_ms": round(sum(latencies) / len(latencies), 2) if latencies else 0.0,
            "outcome_counts": outcome_counts,
            "rule_counts": rule_counts,
            "timeline": scoring.build_timeline(points),
        },
        "findings": findings_sorted,
    }


# --------------------------------------------------------------------------- meta
@router.get("/meta")
def meta() -> dict:
    return {
        "app": {"name": APP_NAME, "version": APP_VERSION},
        "strategies": strategies.STRATEGY_INFO,
        "target_modes": strategies.TARGET_MODES,
        "outcomes": OUTCOMES,
        "rule_labels": RULE_LABELS,
        "severities": scoring.SEVERITY_ORDER,
        "sensitivity_labels": {str(k): v for k, v in labmod.SENSITIVITY_LABELS.items()},
        "lab_defaults": DEFAULT_LAB,
        "default_seed": DEFAULT_SEED,
    }


# --------------------------------------------------------------------------- dashboard
@router.get("/dashboard")
def dashboard(db: Session = Depends(get_db)) -> dict:
    now = time.time()
    accounts = db.query(Account).all()
    assessments = db.query(Assessment).order_by(Assessment.id.desc()).all()

    total_attempts = db.query(func.count(Attempt.id)).scalar() or 0
    rows = db.query(Attempt.outcome, func.count(Attempt.id)).group_by(Attempt.outcome).all()
    outcome_counts = {o: 0 for o in OUTCOMES}
    for outcome, count in rows:
        outcome_counts[outcome] = int(count)
    detected = db.query(func.count(Attempt.id)).filter(Attempt.detected == True).scalar() or 0  # noqa: E712
    reaching_auth = db.query(func.count(Attempt.id)).filter(Attempt.outcome != BLOCKED).scalar() or 0
    detected_effective = (
        db.query(func.count(Attempt.id))
        .filter(Attempt.detected == True, Attempt.outcome != BLOCKED)  # noqa: E712
        .scalar()
        or 0
    )
    avg_latency = db.query(func.avg(Attempt.latency_ms)).scalar() or 0.0

    attempts_by = dict(db.query(Attempt.assessment_id, func.count(Attempt.id)).group_by(Attempt.assessment_id).all())
    detected_by = dict(db.query(Attempt.assessment_id, func.count(Attempt.id)).filter(Attempt.detected == True).group_by(Attempt.assessment_id).all())  # noqa: E712
    success_by = dict(db.query(Attempt.assessment_id, func.count(Attempt.id)).filter(Attempt.outcome == SUCCESS).group_by(Attempt.assessment_id).all())

    latest = assessments[0] if assessments else None
    if latest is None:
        risk = {"score": 0, "grade": "-", "label": "No assessments yet"}
    elif latest.status in ("completed", "stopped") and latest.summary:
        risk = {
            "score": latest.risk_score,
            "grade": latest.risk_grade,
            "label": scoring.grade_label(latest.risk_score)[2],
            "assessment_id": latest.id,
            "assessment_name": latest.name,
        }
    else:
        risk = {
            "score": 0,
            "grade": "-",
            "label": "Assessment in progress" if latest.status in ("running", "paused") else "Not assessed",
            "assessment_id": latest.id,
            "assessment_name": latest.name,
        }

    events = db.query(TelemetryEvent).order_by(TelemetryEvent.id.desc()).limit(30).all()
    recent_attempts = db.query(Attempt).order_by(Attempt.id.desc()).limit(15).all()
    strategy_rows = db.query(Assessment.strategy, func.count(Assessment.id)).group_by(Assessment.strategy).all()

    return {
        "generated_at": now,
        "totals": {
            "accounts": len(accounts),
            "mfa_accounts": sum(1 for a in accounts if a.mfa_enabled),
            "locked_accounts": sum(1 for a in accounts if (a.locked_until or 0) > now),
            "dictionaries": db.query(func.count(Dictionary.id)).scalar() or 0,
            "assessments": len(assessments),
            "active_assessments": sum(1 for a in assessments if a.status in ("running", "paused")),
            "attempts": total_attempts,
            "successes": outcome_counts.get(SUCCESS, 0),
            "detections": detected,
            "detection_rate": round(detected_effective / reaching_auth, 4) if reaching_auth else 0.0,
            "requests_reaching_auth": reaching_auth,
            "mfa_challenges": outcome_counts.get(MFA_REQUIRED, 0),
            "lockouts": outcome_counts.get(LOCKED, 0),
            "rate_limited": outcome_counts.get(RATE_LIMITED, 0),
            "blocked": outcome_counts.get(BLOCKED, 0),
            "avg_latency_ms": round(float(avg_latency), 2),
        },
        "risk": risk,
        "outcome_counts": outcome_counts,
        "risk_history": [
            {"id": a.id, "name": a.name, "score": a.risk_score, "grade": a.risk_grade, "strategy": a.strategy, "created_at": a.created_at}
            for a in reversed(assessments)
            if a.status in ("completed", "stopped")
        ][-10:],
        "assessments": [
            _brief_assessment(a, int(attempts_by.get(a.id, 0)), int(detected_by.get(a.id, 0)), int(success_by.get(a.id, 0)))
            for a in assessments[:12]
        ],
        "strategy_breakdown": [{"strategy": s, "count": int(c)} for s, c in strategy_rows],
        "events": [event_to_dict(e) for e in events],
        "recent_attempts": [attempt_to_dict(a) for a in recent_attempts],
    }


# --------------------------------------------------------------------------- accounts
class AccountCreate(BaseModel):
    model_config = ConfigDict(extra="ignore")

    username: str = Field(min_length=2, max_length=60)
    password: str = Field(min_length=1, max_length=120)
    display_name: str = ""
    email: str = ""
    category: str = "creator"
    bio: str = ""
    mfa_enabled: bool = False
    password_source: str = "manual entry"


@router.get("/accounts")
def list_accounts(db: Session = Depends(get_db)) -> dict:
    now = time.time()
    rows = db.query(Account).order_by(Account.username.asc()).all()
    return {
        "total": len(rows),
        "mfa_enrolled": sum(1 for a in rows if a.mfa_enabled),
        "locked": sum(1 for a in rows if (a.locked_until or 0) > now),
        "items": [account_to_dict(a, now) for a in rows],
    }


@router.post("/accounts", status_code=201)
def create_account(payload: AccountCreate, db: Session = Depends(get_db)) -> dict:
    username = payload.username.strip().lower()
    if len(username) < 2 or " " in username:
        raise HTTPException(422, "Username must be at least 2 characters and contain no spaces")
    if db.query(Account).filter(func.lower(Account.username) == username).first():
        raise HTTPException(409, "An account with that username already exists")
    pw_hash, salt = hash_password(payload.password)
    phone_digits = sum(ord(c) for c in username) % 100
    account = Account(
        username=username,
        display_name=payload.display_name or username,
        email=payload.email or f"{username.replace('.', '_')}@lab.example",
        phone=f"+91-98•••••{phone_digits:02d}",
        category=payload.category or "creator",
        bio=payload.bio,
        password_hash=pw_hash,
        password_salt=salt,
        password_class=classify_password(payload.password, ALL_WEAK_WORDS),
        password_source=payload.password_source or "manual entry",
        mfa_enabled=payload.mfa_enabled,
        mfa_method="totp" if payload.mfa_enabled else "",
        created_at=time.time(),
    )
    db.add(account)
    db.commit()
    db.refresh(account)
    add_event(
        db, None, "lab.account_created", "info",
        f"Synthetic account added: {account.username} ({account.password_class} password, MFA {'on' if account.mfa_enabled else 'off'})",
        {"username": account.username, "password_class": account.password_class, "mfa_enabled": account.mfa_enabled},
    )
    return account_to_dict(account)


# --------------------------------------------------------------------------- dictionaries
class DictionaryCreate(BaseModel):
    model_config = ConfigDict(extra="ignore")

    name: str = Field(min_length=2, max_length=100)
    description: str = ""
    kind: str = "password"
    source: str = "custom"
    words: list[str] = Field(default_factory=list)
    text: Optional[str] = None

    @field_validator("kind")
    @classmethod
    def _kind_ok(cls, v: str) -> str:
        if v not in ("password", "username"):
            raise ValueError("kind must be 'password' or 'username'")
        return v


@router.get("/dictionaries")
def list_dictionaries(db: Session = Depends(get_db)) -> dict:
    rows = db.query(Dictionary).order_by(Dictionary.id.asc()).all()
    return {"total": len(rows), "items": [dictionary_to_dict(d) for d in rows]}


@router.post("/dictionaries", status_code=201)
def create_dictionary(payload: DictionaryCreate, db: Session = Depends(get_db)) -> dict:
    name = payload.name.strip()
    if db.query(Dictionary).filter(func.lower(Dictionary.name) == name.lower()).first():
        raise HTTPException(409, "A dictionary with that name already exists")
    raw: list[str] = []
    if payload.text:
        raw.extend(payload.text.splitlines())
    raw.extend(payload.words or [])
    words: list[str] = []
    seen: set[str] = set()
    for item in raw:
        value = str(item).strip()
        if not value:
            continue
        if payload.kind == "username":
            value = value.lower()
        if value not in seen:
            seen.add(value)
            words.append(value)
        if len(words) >= 5000:
            break
    if not words:
        raise HTTPException(422, "The dictionary needs at least one word or username")
    dictionary = Dictionary(
        name=name,
        kind=payload.kind,
        description=payload.description,
        source=payload.source or "custom",
        words=words,
        builtin=False,
        created_at=time.time(),
    )
    db.add(dictionary)
    db.commit()
    db.refresh(dictionary)
    add_event(db, None, "lab.dictionary_created", "info", f"Custom {payload.kind} dictionary created: '{name}' with {len(words)} entries", {"dictionary_id": dictionary.id, "words": len(words), "kind": payload.kind})
    return dictionary_to_dict(dictionary, include_words=True)


@router.get("/dictionaries/{dict_id}")
def get_dictionary(dict_id: int, db: Session = Depends(get_db)) -> dict:
    dictionary = db.get(Dictionary, dict_id)
    if dictionary is None:
        raise HTTPException(404, "Dictionary not found")
    out = dictionary_to_dict(dictionary, include_words=True)
    if dictionary.kind == "password":
        out["mutations_sample"] = [
            {"word": w, "variants": [{"password": v, "pattern": p} for v, p in mutate_word(w)[:10]]}
            for w in (dictionary.words or [])[:3]
        ]
    return out


# --------------------------------------------------------------------------- lab config
@router.get("/lab/config")
def get_lab_config(db: Session = Depends(get_db)) -> dict:
    settings = get_lab_settings(db).model_dump()
    settings["_sensitivity_labels"] = {str(k): v for k, v in labmod.SENSITIVITY_LABELS.items()}
    return settings


@router.put("/lab/config")
def update_lab_config(payload: dict, db: Session = Depends(get_db)) -> dict:
    allowed = set(labmod.LabSettings.model_fields)
    updates = {k: v for k, v in (payload or {}).items() if k in allowed}
    if not updates:
        raise HTTPException(422, "No valid configuration fields were provided")
    try:
        settings = set_lab_settings(db, updates)
    except ValidationError as exc:
        raise HTTPException(422, f"Invalid lab configuration: {exc.errors()[0].get('msg', 'validation error')}")
    add_event(
        db, None, "lab.config_changed", "warn",
        "Target lab configuration updated: " + ", ".join(sorted(updates.keys())),
        {"changed": updates},
    )
    return settings.model_dump()


@router.post("/lab/reset")
def reset_lab(db: Session = Depends(get_db)) -> dict:
    LAB.reset(db)
    add_event(db, None, "lab.reset", "info", "Lab state reset: lockouts, failed-attempt counters, rate-limit windows and gateway blocks cleared", {})
    return {"ok": True}


# --------------------------------------------------------------------------- assessments
class AssessmentCreate(BaseModel):
    model_config = ConfigDict(extra="ignore")

    name: str = Field(min_length=1, max_length=140)
    description: str = ""
    strategy: str = "dictionary"
    dictionary_id: Optional[int] = None
    custom_passwords: list[str] = Field(default_factory=list)
    mutations: bool = True
    target_mode: str = "all"
    usernames: list[str] = Field(default_factory=list)
    username_dictionary_id: Optional[int] = None
    spray_count: int = Field(3, ge=1, le=50)
    max_attempts: int = Field(250, ge=1, le=5000)
    concurrency: int = Field(5, ge=1, le=32)
    delay_ms: int = Field(100, ge=0, le=60000)
    jitter_ms: int = Field(0, ge=0, le=60000)
    seed: int = DEFAULT_SEED
    source_ip: str = "203.0.113.10"
    user_agent: str = "NightfallSim/1.0 (lab)"
    start: bool = True

    @field_validator("strategy")
    @classmethod
    def _strategy_ok(cls, v: str) -> str:
        if v not in strategies.STRATEGY_IDS:
            raise ValueError(f"Unknown strategy '{v}'")
        return v

    @field_validator("target_mode")
    @classmethod
    def _mode_ok(cls, v: str) -> str:
        if v not in strategies.TARGET_MODES:
            raise ValueError(f"Unknown target mode '{v}'")
        return v


@router.get("/assessments")
def list_assessments(db: Session = Depends(get_db)) -> dict:
    rows = db.query(Assessment).order_by(Assessment.id.desc()).all()
    attempts_by = dict(db.query(Attempt.assessment_id, func.count(Attempt.id)).group_by(Attempt.assessment_id).all())
    detected_by = dict(db.query(Attempt.assessment_id, func.count(Attempt.id)).filter(Attempt.detected == True).group_by(Attempt.assessment_id).all())  # noqa: E712
    success_by = dict(db.query(Attempt.assessment_id, func.count(Attempt.id)).filter(Attempt.outcome == SUCCESS).group_by(Attempt.assessment_id).all())
    return {
        "total": len(rows),
        "items": [
            _brief_assessment(a, int(attempts_by.get(a.id, 0)), int(detected_by.get(a.id, 0)), int(success_by.get(a.id, 0)))
            for a in rows
        ],
    }


@router.post("/assessments", status_code=201)
def create_assessment(payload: AssessmentCreate, db: Session = Depends(get_db)) -> dict:
    cfg = payload.model_dump(exclude={"name", "description", "strategy", "start"})
    cfg["custom_passwords"] = [str(p).strip() for p in (cfg.get("custom_passwords") or []) if str(p).strip()][:1000]
    cfg["usernames"] = [str(u).strip().lower() for u in (cfg.get("usernames") or []) if str(u).strip()][:500]
    cfg["target_mode"] = payload.target_mode

    if cfg.get("dictionary_id") is not None:
        dictionary = db.get(Dictionary, int(cfg["dictionary_id"]))
        if dictionary is None or dictionary.kind != "password":
            raise HTTPException(422, "Password dictionary not found")
    if cfg.get("username_dictionary_id") is not None:
        dictionary = db.get(Dictionary, int(cfg["username_dictionary_id"]))
        if dictionary is None or dictionary.kind != "username":
            raise HTTPException(422, "Username dictionary not found")
    if payload.strategy in ("dictionary", "spraying", "stuffing", "hybrid") and cfg.get("dictionary_id") is None and not cfg["custom_passwords"]:
        raise HTTPException(422, "Select a password dictionary or provide custom passwords")

    plan = strategies.build_plan(db, payload.strategy, cfg)
    if not plan:
        raise HTTPException(422, "These settings generate no candidates. Check targets, dictionary and target mode.")
    preview = [c.to_dict() for c in plan[:8]]

    assessment = Assessment(
        name=payload.name.strip(),
        description=payload.description,
        strategy=payload.strategy,
        status="draft",
        config=cfg,
        summary={"planned_attempts": len(plan), "preview": preview},
        seed=int(cfg.get("seed") or 0),
        created_at=time.time(),
    )
    db.add(assessment)
    db.commit()
    db.refresh(assessment)
    add_event(
        db, assessment.id, "assessment.created", "info",
        f"Assessment '{assessment.name}' created: {assessment.strategy} strategy, {len(plan)} planned candidate(s)",
        {
            "strategy": assessment.strategy,
            "planned_attempts": len(plan),
            "target_mode": cfg.get("target_mode"),
            "concurrency": cfg.get("concurrency"),
            "delay_ms": cfg.get("delay_ms"),
            "seed": cfg.get("seed"),
        },
    )
    if payload.start:
        runner.start_assessment(assessment.id)
    return assessment_detail(db, assessment.id)


@router.get("/assessments/{aid}")
def get_assessment(aid: int, db: Session = Depends(get_db)) -> dict:
    return assessment_detail(db, aid)


@router.post("/assessments/{aid}/start")
def start_assessment(aid: int, db: Session = Depends(get_db)) -> dict:
    assessment = db.get(Assessment, aid)
    if assessment is None:
        raise HTTPException(404, "Assessment not found")
    if assessment.status not in ("draft", "failed"):
        raise HTTPException(409, f"Assessment is '{assessment.status}'. Only draft assessments can be started.")
    if runner.is_active(aid):
        raise HTTPException(409, "Assessment is already running")
    # Mark as running before the worker thread starts so the response and polls see a consistent state.
    assessment.status = "running"
    assessment.started_at = assessment.started_at or time.time()
    assessment.finished_at = None
    db.commit()
    if not runner.start_assessment(aid):
        if not runner.is_active(aid):
            db.refresh(assessment)
            assessment.status = "draft" if not assessment.total_attempts else "failed"
            db.commit()
        raise HTTPException(409, "Assessment could not be started")
    return assessment_detail(db, aid)


@router.post("/assessments/{aid}/pause")
def pause_assessment(aid: int, db: Session = Depends(get_db)) -> dict:
    assessment = db.get(Assessment, aid)
    if assessment is None:
        raise HTTPException(404, "Assessment not found")
    if not runner.pause_assessment(aid):
        raise HTTPException(409, "Assessment is not running")
    assessment.status = "paused"
    db.commit()
    add_event(db, aid, "assessment.paused", "info", f"Assessment '{assessment.name}' paused by operator", {"done": assessment.total_attempts})
    return assessment_detail(db, aid)


@router.post("/assessments/{aid}/resume")
def resume_assessment(aid: int, db: Session = Depends(get_db)) -> dict:
    assessment = db.get(Assessment, aid)
    if assessment is None:
        raise HTTPException(404, "Assessment not found")
    if not runner.resume_assessment(aid):
        raise HTTPException(409, "Assessment is not paused")
    assessment.status = "running"
    db.commit()
    add_event(db, aid, "assessment.resumed", "info", f"Assessment '{assessment.name}' resumed by operator", {})
    return assessment_detail(db, aid)


@router.post("/assessments/{aid}/stop")
def stop_assessment(aid: int, db: Session = Depends(get_db)) -> dict:
    assessment = db.get(Assessment, aid)
    if assessment is None:
        raise HTTPException(404, "Assessment not found")
    if not runner.stop_assessment(aid):
        raise HTTPException(409, "Assessment is not running")
    add_event(db, aid, "assessment.stop_requested", "warn", f"Stop requested for assessment '{assessment.name}'", {})
    return assessment_detail(db, aid)


@router.get("/assessments/{aid}/attempts")
def list_attempts(
    aid: int,
    limit: int = Query(100, ge=1, le=500),
    offset: int = Query(0, ge=0),
    outcome: Optional[str] = Query(None),
    detected: Optional[str] = Query(None),
    username: Optional[str] = Query(None),
    db: Session = Depends(get_db),
) -> dict:
    if db.get(Assessment, aid) is None:
        raise HTTPException(404, "Assessment not found")
    q = db.query(Attempt).filter(Attempt.assessment_id == aid)
    if outcome:
        q = q.filter(Attempt.outcome == outcome)
    if detected in ("1", "true", "yes"):
        q = q.filter(Attempt.detected == True)  # noqa: E712
    elif detected in ("0", "false", "no"):
        q = q.filter(Attempt.detected == False)  # noqa: E712
    if username:
        q = q.filter(Attempt.username.ilike(f"%{username}%"))
    total = q.count()
    rows = q.order_by(Attempt.seq.desc()).offset(offset).limit(limit).all()
    return {"total": total, "limit": limit, "offset": offset, "items": [attempt_to_dict(r) for r in rows]}


@router.get("/assessments/{aid}/events")
def list_assessment_events(
    aid: int,
    limit: int = Query(150, ge=1, le=500),
    db: Session = Depends(get_db),
) -> dict:
    if db.get(Assessment, aid) is None:
        raise HTTPException(404, "Assessment not found")
    rows = (
        db.query(TelemetryEvent)
        .filter(TelemetryEvent.assessment_id == aid)
        .order_by(TelemetryEvent.id.desc())
        .limit(limit)
        .all()
    )
    return {"items": [event_to_dict(e) for e in rows]}


@router.get("/assessments/{aid}/report")
def get_report(aid: int, db: Session = Depends(get_db)) -> dict:
    assessment = db.get(Assessment, aid)
    if assessment is None:
        raise HTTPException(404, "Assessment not found")
    if assessment.status not in ("completed", "stopped") or not assessment.summary:
        raise HTTPException(409, "The report is available after the assessment finishes")
    findings = db.query(Finding).filter(Finding.assessment_id == aid).all()
    findings_sorted = sorted(
        (finding_to_dict(f) for f in findings),
        key=lambda f: (scoring.SEVERITY_RANK.get(f["severity"], 9), f["category"], f["id"]),
    )
    return scoring.build_report(db, assessment, findings_sorted)


@router.get("/assessments/{aid}/report.md")
def get_report_markdown(aid: int, db: Session = Depends(get_db)) -> PlainTextResponse:
    report = get_report(aid, db)
    markdown = scoring.report_to_markdown(report)
    return PlainTextResponse(
        markdown,
        media_type="text/markdown; charset=utf-8",
        headers={"Content-Disposition": f'attachment; filename="nightfall-assessment-{aid}.md"'},
    )


# --------------------------------------------------------------------------- global feeds
@router.get("/events")
def list_events(limit: int = Query(100, ge=1, le=500), after_id: Optional[int] = Query(None), db: Session = Depends(get_db)) -> dict:
    q = db.query(TelemetryEvent)
    if after_id is not None:
        q = q.filter(TelemetryEvent.id > after_id)
    rows = q.order_by(TelemetryEvent.id.desc()).limit(limit).all()
    return {"items": [event_to_dict(e) for e in rows]}


@router.get("/attempts")
def list_recent_attempts(limit: int = Query(50, ge=1, le=500), after_id: Optional[int] = Query(None), db: Session = Depends(get_db)) -> dict:
    q = db.query(Attempt)
    if after_id is not None:
        q = q.filter(Attempt.id > after_id)
    rows = q.order_by(Attempt.id.desc()).limit(limit).all()
    return {"items": [attempt_to_dict(a) for a in rows]}


@router.get("/health")
def health() -> dict:
    return {"status": "ok", "app": APP_NAME, "version": APP_VERSION, "time": time.time()}
