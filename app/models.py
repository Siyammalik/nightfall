"""SQLAlchemy ORM models for NIGHTFALL."""

from __future__ import annotations

import time

from sqlalchemy import JSON, Boolean, Float, ForeignKey, Integer, String, Text
from sqlalchemy.orm import Mapped, mapped_column

from .database import Base


class Account(Base):
    """A synthetic Instagram-style account in the local authentication lab."""

    __tablename__ = "accounts"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    username: Mapped[str] = mapped_column(String(80), unique=True, index=True)
    display_name: Mapped[str] = mapped_column(String(120), default="")
    email: Mapped[str] = mapped_column(String(160), default="")
    phone: Mapped[str] = mapped_column(String(40), default="")
    category: Mapped[str] = mapped_column(String(40), default="creator")
    bio: Mapped[str] = mapped_column(String(240), default="")
    password_hash: Mapped[str] = mapped_column(String(128))
    password_salt: Mapped[str] = mapped_column(String(64))
    password_class: Mapped[str] = mapped_column(String(16), default="medium")  # weak | medium | strong
    password_source: Mapped[str] = mapped_column(String(80), default="unique")
    mfa_enabled: Mapped[bool] = mapped_column(Boolean, default=False)
    mfa_method: Mapped[str] = mapped_column(String(24), default="totp")
    is_active: Mapped[bool] = mapped_column(Boolean, default=True)
    failed_attempts: Mapped[int] = mapped_column(Integer, default=0)
    locked_until: Mapped[float | None] = mapped_column(Float, nullable=True)
    last_attempt_at: Mapped[float | None] = mapped_column(Float, nullable=True)
    last_outcome: Mapped[str | None] = mapped_column(String(32), nullable=True)
    created_at: Mapped[float] = mapped_column(Float, default=time.time)


class Dictionary(Base):
    """A password or username dictionary used to build attack candidates."""

    __tablename__ = "dictionaries"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    name: Mapped[str] = mapped_column(String(120), unique=True)
    kind: Mapped[str] = mapped_column(String(16), default="password")  # password | username
    description: Mapped[str] = mapped_column(Text, default="")
    source: Mapped[str] = mapped_column(String(160), default="custom")
    words: Mapped[list] = mapped_column(JSON, default=list)
    builtin: Mapped[bool] = mapped_column(Boolean, default=False)
    created_at: Mapped[float] = mapped_column(Float, default=time.time)


class LabConfig(Base):
    """Single row (id=1) holding the JSON configuration of the synthetic target."""

    __tablename__ = "lab_config"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    data: Mapped[dict] = mapped_column(JSON, default=dict)


class Assessment(Base):
    """One attack simulation campaign against the local synthetic target."""

    __tablename__ = "assessments"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    name: Mapped[str] = mapped_column(String(160))
    description: Mapped[str] = mapped_column(Text, default="")
    strategy: Mapped[str] = mapped_column(String(32), default="dictionary")
    status: Mapped[str] = mapped_column(String(16), default="draft", index=True)  # draft|running|paused|completed|stopped|failed
    config: Mapped[dict] = mapped_column(JSON, default=dict)
    summary: Mapped[dict] = mapped_column(JSON, default=dict)
    risk_score: Mapped[int] = mapped_column(Integer, default=0)
    risk_grade: Mapped[str] = mapped_column(String(2), default="-")
    total_attempts: Mapped[int] = mapped_column(Integer, default=0)
    seed: Mapped[int] = mapped_column(Integer, default=0)
    created_at: Mapped[float] = mapped_column(Float, default=time.time)
    started_at: Mapped[float | None] = mapped_column(Float, nullable=True)
    finished_at: Mapped[float | None] = mapped_column(Float, nullable=True)


class Attempt(Base):
    """A single authentication attempt executed by the engine."""

    __tablename__ = "attempts"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    assessment_id: Mapped[int] = mapped_column(ForeignKey("assessments.id", ondelete="CASCADE"), index=True)
    seq: Mapped[int] = mapped_column(Integer, default=0, index=True)
    username: Mapped[str] = mapped_column(String(80), index=True)
    password: Mapped[str] = mapped_column(String(160), default="")
    outcome: Mapped[str] = mapped_column(String(24), index=True)
    status_code: Mapped[int] = mapped_column(Integer, default=0)
    message: Mapped[str] = mapped_column(String(240), default="")
    latency_ms: Mapped[float] = mapped_column(Float, default=0.0)
    detected: Mapped[bool] = mapped_column(Boolean, default=False)
    detection_rule: Mapped[str | None] = mapped_column(String(64), nullable=True)
    user_exists: Mapped[bool] = mapped_column(Boolean, default=False)
    mfa_challenged: Mapped[bool] = mapped_column(Boolean, default=False)
    stage: Mapped[str] = mapped_column(String(24), default="dictionary")
    candidate_source: Mapped[str] = mapped_column(String(80), default="")
    pattern: Mapped[str] = mapped_column(String(64), default="")
    source_ip: Mapped[str] = mapped_column(String(64), default="")
    session_info: Mapped[dict | None] = mapped_column(JSON, nullable=True)
    created_at: Mapped[float] = mapped_column(Float, default=time.time, index=True)


class Finding(Base):
    """A security finding produced by the analysis of an assessment."""

    __tablename__ = "findings"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    assessment_id: Mapped[int] = mapped_column(ForeignKey("assessments.id", ondelete="CASCADE"), index=True)
    severity: Mapped[str] = mapped_column(String(16), default="info")  # critical|high|medium|low|info
    category: Mapped[str] = mapped_column(String(32), default="general")
    title: Mapped[str] = mapped_column(String(200))
    description: Mapped[str] = mapped_column(Text, default="")
    evidence: Mapped[dict] = mapped_column(JSON, default=dict)
    remediation: Mapped[str] = mapped_column(Text, default="")
    created_at: Mapped[float] = mapped_column(Float, default=time.time)


class TelemetryEvent(Base):
    """A timestamped telemetry / audit event raised by the lab or the engine."""

    __tablename__ = "events"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    assessment_id: Mapped[int | None] = mapped_column(Integer, nullable=True, index=True)
    kind: Mapped[str] = mapped_column(String(48), default="engine")
    level: Mapped[str] = mapped_column(String(16), default="info")  # info|success|warn|critical
    message: Mapped[str] = mapped_column(String(300), default="")
    data: Mapped[dict] = mapped_column(JSON, default=dict)
    created_at: Mapped[float] = mapped_column(Float, default=time.time, index=True)


class SourceState(Base):
    """Per-source-IP throttling, blocking and anomaly-detection window state of the target."""

    __tablename__ = "source_state"

    source_ip: Mapped[str] = mapped_column(String(64), primary_key=True)
    window_start: Mapped[float] = mapped_column(Float, default=0.0)
    total: Mapped[int] = mapped_column(Integer, default=0)
    failures: Mapped[int] = mapped_column(Integer, default=0)
    trials: Mapped[list] = mapped_column(JSON, default=list)
    blocked_until: Mapped[float] = mapped_column(Float, default=0.0)
    blocked_reason: Mapped[str | None] = mapped_column(String(64), nullable=True)
    updated_at: Mapped[float] = mapped_column(Float, default=0.0)
