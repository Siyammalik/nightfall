"""Background assessment runner: concurrency, pacing, pause/resume/stop and live persistence."""

from __future__ import annotations

import random
import threading
import time
from typing import Callable

from sqlalchemy.exc import OperationalError

from . import scoring, strategies
from .config import DEFAULT_SEED
from .database import SessionLocal
from .lab import LAB, add_event
from .models import Assessment, Attempt

_CONTROLS: dict[int, "Control"] = {}
_CONTROLS_LOCK = threading.Lock()


class Control:
    def __init__(self, assessment_id: int) -> None:
        self.id = assessment_id
        self.pause = threading.Event()
        self.stop = threading.Event()
        self.thread: threading.Thread | None = None
        self.done = False


class Pacer:
    """Global attempt scheduler: hands out evenly spaced time slots (with optional jitter)."""

    def __init__(self, delay_ms: float, jitter_ms: float = 0.0, seed: int = 0) -> None:
        self.interval = max(0.0, float(delay_ms or 0)) / 1000.0
        self.jitter = max(0.0, float(jitter_ms or 0)) / 1000.0
        self.lock = threading.Lock()
        self.next_time = time.monotonic()
        self.rng = random.Random(int(seed) ^ 0x5F3759DF)

    def wait(self, control: Control) -> None:
        if self.interval <= 0 and self.jitter <= 0:
            return
        with self.lock:
            now = time.monotonic()
            slot = max(now, self.next_time)
            gap = self.interval + (self.rng.uniform(0, self.jitter) if self.jitter else 0.0)
            self.next_time = slot + gap
        while not control.stop.is_set():
            remaining = slot - time.monotonic()
            if remaining <= 0:
                break
            time.sleep(min(remaining, 0.05))


def _persist_attempt(session, factory: Callable[[], Attempt], attempts: int = 6) -> Attempt | None:
    for i in range(attempts):
        try:
            attempt = factory()
            session.add(attempt)
            session.commit()
            return attempt
        except OperationalError:
            try:
                session.rollback()
            except Exception:
                pass
            time.sleep(0.05 * (i + 1))
        except Exception:
            try:
                session.rollback()
            except Exception:
                pass
            return None
    return None


def _run(control: Control) -> None:
    aid = control.id
    db = SessionLocal()
    try:
        assessment = db.get(Assessment, aid)
        if assessment is None:
            return
        cfg = dict(assessment.config or {})
        strategy = assessment.strategy
        seed = int(cfg.get("seed") or DEFAULT_SEED)
        plan = strategies.build_plan(db, strategy, cfg)
        planned = len(plan)
        if planned == 0:
            assessment.status = "failed"
            assessment.finished_at = time.time()
            assessment.summary = {**(assessment.summary or {}), "error": "No candidates generated"}
            db.commit()
            add_event(db, aid, "assessment.failed", "critical", f"Assessment '{assessment.name}' failed: no candidates were generated", {})
            return

        assessment.status = "running"
        assessment.started_at = time.time()
        assessment.finished_at = None
        assessment.summary = {**(assessment.summary or {}), "planned_attempts": planned}
        db.commit()

        concurrency = max(1, min(32, int(cfg.get("concurrency") or 5)))
        delay_ms = int(cfg.get("delay_ms") or 0)
        add_event(
            db, aid, "assessment.started", "info",
            f"Assessment '{assessment.name}' started: {strategy} strategy, {planned} candidate(s), concurrency {concurrency}, pacing {delay_ms} ms",
            {"strategy": strategy, "planned_attempts": planned, "concurrency": concurrency, "delay_ms": delay_ms, "seed": seed},
        )

        pacer = Pacer(delay_ms, float(cfg.get("jitter_ms") or 0), seed)
        next_index = {"value": 0}
        index_lock = threading.Lock()
        source_ip = str(cfg.get("source_ip") or "203.0.113.10")
        user_agent = str(cfg.get("user_agent") or "NightfallSim/1.0 (lab)")

        def worker(worker_id: int) -> None:
            wdb = SessionLocal()
            rng = random.Random(seed * 131 + worker_id * 17 + 7)
            try:
                while not control.stop.is_set():
                    while control.pause.is_set() and not control.stop.is_set():
                        time.sleep(0.05)
                    if control.stop.is_set():
                        break
                    with index_lock:
                        i = next_index["value"]
                        if i >= len(plan):
                            break
                        next_index["value"] = i + 1
                    candidate = plan[i]
                    pacer.wait(control)
                    if control.stop.is_set():
                        break
                    try:
                        res = LAB.authenticate(
                            wdb,
                            username=candidate.username,
                            password=candidate.password,
                            source_ip=source_ip,
                            user_agent=user_agent,
                            assessment_id=aid,
                            rng=rng,
                        )
                    except Exception as exc:  # keep the campaign alive on single-attempt errors
                        try:
                            wdb.rollback()
                        except Exception:
                            pass
                        try:
                            add_event(wdb, aid, "engine.error", "warn", f"Attempt {i + 1} failed inside the lab: {exc}", {"seq": i + 1, "username": candidate.username})
                        except Exception:
                            pass
                        continue
                    seq = i + 1

                    def factory(seq: int = seq, candidate= candidate, res: dict = res) -> Attempt:
                        return Attempt(
                            assessment_id=aid,
                            seq=seq,
                            username=candidate.username,
                            password=candidate.password,
                            outcome=res["outcome"],
                            status_code=res["status_code"],
                            message=res["message"],
                            latency_ms=res.get("latency_ms", 0.0),
                            detected=bool(res.get("detected")),
                            detection_rule=res.get("detection_rule"),
                            user_exists=bool(res.get("user_exists")),
                            mfa_challenged=bool(res.get("mfa_challenged")),
                            stage=candidate.stage,
                            candidate_source=candidate.candidate_source,
                            pattern=candidate.pattern,
                            source_ip=source_ip,
                            session_info=res.get("session"),
                            created_at=time.time(),
                        )

                    attempt = _persist_attempt(wdb, factory)
                    if attempt is None:
                        try:
                            add_event(wdb, aid, "engine.error", "warn", f"Attempt {seq} could not be saved (database busy)", {"seq": seq})
                        except Exception:
                            pass
            finally:
                try:
                    wdb.close()
                except Exception:
                    pass

        threads = [
            threading.Thread(target=worker, args=(k,), name=f"nightfall-{aid}-w{k}", daemon=True)
            for k in range(concurrency)
        ]
        for t in threads:
            t.start()
        while any(t.is_alive() for t in threads):
            for t in threads:
                t.join(0.25)

        stopped = control.stop.is_set()
        status = "stopped" if stopped else "completed"
        db.expire_all()
        assessment = db.get(Assessment, aid)
        if assessment is None:
            return
        result = scoring.analyze_assessment(db, assessment, planned=planned, status=status)
        summary = result["summary"]
        if stopped:
            add_event(
                db, aid, "assessment.stopped", "warn",
                f"Assessment '{assessment.name}' stopped by operator after {summary['total']} of {planned} attempts",
                {"total": summary["total"], "planned": planned, "successes": summary["successes"]},
            )
        else:
            add_event(
                db, aid, "assessment.completed", "success",
                f"Assessment '{assessment.name}' completed: {summary['total']} attempts, {summary['successes']} success(es), risk {result['score']}/100 (grade {result['grade']})",
                {
                    "total": summary["total"],
                    "successes": summary["successes"],
                    "risk_score": result["score"],
                    "risk_grade": result["grade"],
                    "detection_rate": summary["detection"]["rate"],
                },
            )
    except Exception as exc:  # pragma: no cover - defensive
        try:
            db.rollback()
            a = db.get(Assessment, aid)
            if a is not None:
                a.status = "failed"
                a.finished_at = time.time()
                a.summary = {**(a.summary or {}), "error": str(exc)}
                db.commit()
            add_event(db, aid, "assessment.failed", "critical", f"Assessment failed: {exc}", {})
        except Exception:
            pass
    finally:
        try:
            db.close()
        except Exception:
            pass
        control.done = True


def start_assessment(assessment_id: int) -> bool:
    with _CONTROLS_LOCK:
        existing = _CONTROLS.get(assessment_id)
        if existing and existing.thread and existing.thread.is_alive():
            return False
        control = Control(assessment_id)
        thread = threading.Thread(target=_run, args=(control,), name=f"nightfall-assessment-{assessment_id}", daemon=True)
        control.thread = thread
        _CONTROLS[assessment_id] = control
        thread.start()
        return True


def is_active(assessment_id: int) -> bool:
    control = _CONTROLS.get(assessment_id)
    return bool(control and control.thread and control.thread.is_alive())


def pause_assessment(assessment_id: int) -> bool:
    control = _CONTROLS.get(assessment_id)
    if not control or not control.thread or not control.thread.is_alive() or control.stop.is_set():
        return False
    control.pause.set()
    return True


def resume_assessment(assessment_id: int) -> bool:
    control = _CONTROLS.get(assessment_id)
    if not control or not control.thread or not control.thread.is_alive() or control.stop.is_set():
        return False
    control.pause.clear()
    return True


def stop_assessment(assessment_id: int) -> bool:
    control = _CONTROLS.get(assessment_id)
    if not control or not control.thread or not control.thread.is_alive():
        return False
    control.stop.set()
    control.pause.clear()
    return True


def recover_interrupted() -> None:
    """Called at startup: close assessments left running by a previous process."""
    db = SessionLocal()
    try:
        stale = db.query(Assessment).filter(Assessment.status.in_(["running", "paused"])).all()
        for a in stale:
            aid = a.id
            name = a.name
            if a.total_attempts or (a.summary or {}).get("planned_attempts"):
                scoring.analyze_assessment(db, a, status="stopped")
            else:
                a.status = "stopped"
                a.finished_at = time.time()
                db.commit()
            add_event(db, aid, "assessment.interrupted", "warn", f"Assessment '{name}' was interrupted by a server restart and closed as stopped", {})
    finally:
        db.close()
